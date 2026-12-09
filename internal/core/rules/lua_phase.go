package rules

import (
	"context"
	"net/url"
	"strconv"
	"strings"

	"My-OpenWaf/internal/core/action"
	"My-OpenWaf/internal/core/pipeline"
	"My-OpenWaf/internal/observability"
	"My-OpenWaf/internal/pluginenv"
	"My-OpenWaf/internal/waf/luaplugin"
)

// LuaPluginEvaluator 抽象 Lua 插件引擎，避免 rules 包直接依赖具体实现，
// 也便于测试注入。
type LuaPluginEvaluator interface {
	HasScripts(stage luaplugin.Stage) bool
	Evaluate(ctx context.Context, stage luaplugin.Stage, req luaplugin.RequestView) luaplugin.Decision
}

/**
 * luaPhase 在管道中执行自定义 Lua 策略。
 *
 * 阶段名依 stage 取值：StagePre 得到 lua_pre，其余得到 lua_post。
 */
type luaPhase struct {
	engine LuaPluginEvaluator
	stage  luaplugin.Stage
}

/**
 * NewLuaPhase 创建 Lua 插件阶段。
 *
 * stage 决定执行时机：StagePre 在昂贵检测（OWASP/CVE）之前，可提早放行或拦截；
 * StagePost 在全部内置阶段之后，能读到内置引擎的判定结果。
 */
func NewLuaPhase(engine LuaPluginEvaluator, stage luaplugin.Stage) pipeline.Phase {
	return &luaPhase{engine: engine, stage: stage}
}

func (p *luaPhase) Name() string {
	if p.stage == luaplugin.StagePre {
		return "lua_pre"
	}
	return "lua_post"
}

/**
 * Execute 执行 Lua 策略阶段，并在最外层记录阶段级调用、命中与耗时。
 *
 * 只有前置阶段（lua_pre）属于管道阶段级指标：后置脚本由引擎在判定之后调用，
 * 不在管道内执行，把它的耗时记到 lua_pre 会污染阶段画像，因此直接透传。
 */
func (p *luaPhase) Execute(ctx *pipeline.RequestCtx) (action.Result, bool) {
	if p.stage != luaplugin.StagePre {
		return p.run(ctx)
	}
	start, scale := observability.BeginPhase(observability.PhaseLuaPre)
	res, stop := p.run(ctx)
	observability.EndPhase(observability.PhaseLuaPre, start, scale, stop || res.Matched)
	return res, stop
}

/**
 * run 运行该阶段的全部脚本并把判定转换为管道结果。
 *
 * 脚本返回的动作经 action.Normalize 归一化并校验：不认识的动作一律忽略
 * （按未判定处理），避免脚本笔误导致意外拦截。allow 在此阶段等同放行并
 * 短路后续阶段，与 ACL 的 allow 语义一致。
 *
 * 计时只留在 Execute 一处，避免逐脚本打点放大开销。
 */
func (p *luaPhase) run(ctx *pipeline.RequestCtx) (action.Result, bool) {
	if p.engine == nil || !p.engine.HasScripts(p.stage) {
		return action.Result{}, false
	}

	runCtx := ctx.ContextOrBackground()
	if runCtx.Err() != nil {
		return action.Result{}, false
	}

	dec := p.engine.Evaluate(runCtx, p.stage, BuildLuaRequestView(ctx))
	if runCtx.Err() != nil {
		return action.Result{}, false
	}
	// 请求改写与判定是两条独立通道：脚本可以只改请求、只判定，或两者都做。
	// pre 阶段在管道内、上游请求尚未发出，改写才有意义，因此只在此阶段应用；
	// post 阶段响应已经回完（见 engine.applyPostLuaDecision）。
	// 改写就地生效并立即记入管道上下文：后续阶段（OWASP/CVE/Bot 等）看到的
	// 是改写后的请求，这正是 pre「在昂贵检测之前改变检测对象」的定位。数据面
	// 在管道返回后再把同一份意图写回 Hertz 请求，供代理与日志使用。
	if p.stage == luaplugin.StagePre && dec.RequestMutation != nil {
		mutation := pipeline.RequestMutator{
			Method:        dec.RequestMutation.Method,
			Path:          dec.RequestMutation.Path,
			RawQuery:      dec.RequestMutation.RawQuery,
			Body:          dec.RequestMutation.Body,
			SetHeaders:    dec.RequestMutation.SetHeaders,
			DeleteHeaders: dec.RequestMutation.DeleteHeaders,
		}
		if err := ctx.ApplyRequestMutation(mutation); err != nil {
			// 改写非法不改变判定语义：脚本仍可给出动作，只是改写不生效。
			// 这里保持 fail-safe，与 Lua「脚本出错不使站点不可用」一致。
			ctx.SetRequestMutation(pipeline.RequestMutator{})
		} else {
			syncDeletedDerivedHeaders(ctx, mutation.DeleteHeaders)
			ctx.SetRequestMutation(mutation)
		}
	}
	// 脚本级 skip_phases 只对 pre 阶段有意义：post 与响应阶段执行时内置检测
	// 早已完成，声明跳过不会改变任何结果。与请求改写一致，在管道内立即生效。
	if p.stage == luaplugin.StagePre && len(dec.SkipPhases) > 0 {
		merged := make([]string, 0, len(ctx.SkipPhases)+len(dec.SkipPhases))
		merged = append(merged, ctx.SkipPhases...)
		merged = append(merged, dec.SkipPhases...)
		ctx.SetSkipPhases(merged)
	}
	if !dec.HasAction() {
		return action.Result{}, false
	}

	act := action.Normalize(action.Type(dec.Action))
	if !action.IsValid(act) {
		// 脚本给了无法识别的动作：忽略而非拦截。自定义策略的笔误
		// 不应升级为对正常流量的误封。
		return action.Result{}, false
	}

	res := action.Result{
		Type:      act,
		RuleID:    dec.ScriptID,
		RuleIDStr: dec.ScriptName,
		Matched:   true,
		Phase:     p.Name(),
		Category:  "lua_plugin",
		MatchDesc: dec.Message,
	}
	if dec.RedirectTo != "" {
		res.RedirectTo = dec.RedirectTo
	}
	if dec.StatusCode > 0 {
		res.StatusCode = dec.StatusCode
	}
	if len(dec.SetHeaders) > 0 {
		headers := dec.SetHeaders
		res.SetHeaders = &headers
	}
	if dec.ResponseBody != "" {
		body := dec.ResponseBody
		res.ResponseBody = &body
	}
	if len(dec.Tags) > 0 {
		tags := dec.Tags
		res.Tags = &tags
	}

	// tag 与 observe 是非终止动作，交由上层记录后继续；其余为终止动作。
	terminal := act != action.Tag && act != action.Observe
	return res, terminal
}

/**
 * syncDeletedDerivedHeaders 清空被删除请求头对应的派生字段。
 *
 * ApplyRequestMutation 只在头存在时更新 UserAgent/ContentType；删除头时旧值
 * 会残留，后续 CVE 检测、文件上传解析与脚本视图便继续按已被删除的类型处理
 * 请求。这里只补删除语义：设置场景已由 ApplyRequestMutation 完成。
 *
 * @param ctx 已应用改写的管道上下文。
 * @param deleted 脚本声明删除的头名，大小写不敏感。
 */
func syncDeletedDerivedHeaders(ctx *pipeline.RequestCtx, deleted []string) {
	if ctx == nil {
		return
	}
	for _, name := range deleted {
		switch strings.ToLower(strings.TrimSpace(name)) {
		case "user-agent":
			ctx.UserAgent = ctx.Headers["user-agent"]
		case "content-type":
			ctx.ContentType = ctx.Headers["content-type"]
		}
	}
}

/**
 * BuildLuaRequestView 把管道上下文转为脚本可见的只读视图。
 *
 * 导出供 engine 包在管道之外执行后置脚本时复用——后置阶段需读到内置判定，
 * 无法作为普通管道阶段实现。
 *
 * 传副本而非指针：脚本无法借它改写 WAF 内部状态。Body 按管道已截断的
 * 检查窗口传递，不额外读取。
 *
 * 该函数只服务前置阶段；Runtime 固定标注 lua_pre。后置脚本必须另行覆盖
 * Runtime（见 BuildLuaPostRuntimeView），否则脚本无法区分自己跑在内置判定
 * 之前还是之后。
 */
func BuildLuaRequestView(ctx *pipeline.RequestCtx) luaplugin.RequestView {
	if ctx == nil {
		return luaplugin.RequestView{}
	}
	if ctx.QueryParams == nil && ctx.QueryValues == nil {
		PopulateLuaQueryParams(ctx)
	}
	view := luaplugin.RequestView{
		RequestID:     ctx.RequestID,
		Method:        ctx.Method,
		Path:          ctx.Path,
		OriginalPath:  OriginalRequestPath(ctx),
		RawQuery:      ctx.RawQuery,
		Host:          ctx.Host,
		UserAgent:     ctx.UserAgent,
		SiteID:        ctx.SiteID,
		ContentType:   ctx.ContentType,
		Headers:       ctx.Headers,
		RawHeaders:    BuildRawHeaders(ctx.Headers, ctx.HeaderKeys),
		ContentLength: BuildContentLength(ctx.Headers, len(ctx.Body)),
		BodyTruncated: len(ctx.Body) >= luaplugin.MaxRequestStageBodyBytes,
		QueryParams:   ctx.QueryParams,
		QueryValues:   ctx.QueryValues,
		TLSVersion:    ctx.TLS.TLSVersion,
		TLSJA3:        ctx.TLS.JA3Hash,
		TLSJA4:        ctx.TLS.JA4,
		TLSSNI:        ctx.TLS.SNI,
		Runtime:       buildLuaRuntimeView(ctx, "lua_pre", luaplugin.StagePre),
		Env:           WithPluginEnvStage(ctx.PluginEnv, "pre", "lua_pre"),
	}
	if ctx.ClientIP != nil {
		view.ClientIP = ctx.ClientIP.String()
	}
	if len(ctx.Body) > 0 {
		view.Body = string(ctx.Body)
	}
	return view
}

/**
 * buildLuaRuntimeView 构造脚本可见的只读运行时参数视图。
 *
 * 只放「由宿主确定、脚本无法自行声明」的四项：阶段、管道阶段名、请求 ID
 * 与进程构建版本。脚本名、站点配置等脚本自身的属性不在此列——让脚本从
 * ctx 自报脚本名，等于把日志溯源交给被观测方。server_version 与
 * ctx.env.runtime.server_version 同源，旧脚本只读 ctx.runtime 时也能拿到
 * 同一版本号，不必为排查版本差异改写两套字段。
 *
 * 返回 nil 而非空表时，脚本侧 ctx.runtime 仍是一个可索引的表（api.go 的
 * stringMapToTable 对 nil map 返回空表），访问缺失键得到 nil 而不是报错。
 */
func buildLuaRuntimeView(ctx *pipeline.RequestCtx, phase string, stage luaplugin.Stage) map[string]string {
	if ctx == nil || phase == "" {
		return nil
	}
	return map[string]string{
		"stage":          string(stage),
		"phase":          phase,
		"request_id":     ctx.RequestID,
		"server_version": pluginenv.ServerVersion(),
	}
}

/**
 * BuildLuaPostRuntimeView 构造后置阶段脚本可见的运行时参数视图。
 *
 * 导出供 engine 包在管道之外执行后置脚本时复用：后置阶段不在管道里，拿不到
 * 管道阶段对象，但阶段名对脚本必须与前置阶段可区分。
 */
func BuildLuaPostRuntimeView(ctx *pipeline.RequestCtx) map[string]string {
	return buildLuaRuntimeView(ctx, "lua_post", luaplugin.StagePost)
}

/**
 * BuildRawHeaders 用原始大小写的头名重建请求头视图。
 *
 * HeaderKeys 记录的是入站原始键名，Headers 则以小写键存储值；两者按小写
 * 对齐即可还原大小写。没有原始键名记录时回退到小写视图——宁可丢大小写，
 * 也不让脚本看到空表。
 *
 * 导出供数据面复用：Lua 与 JavaScript 两个插件阶段看到的大小写视图必须
 * 来自同一份逻辑，否则同一请求在两套脚本里会得到不同的头名。
 *
 * @param headers 小写键的请求头映射。
 * @param keys 入站原始键名序列。
 * @return 原始大小写键名的头映射。
 */
func BuildRawHeaders(headers map[string]string, keys []string) map[string]string {
	if len(headers) == 0 {
		return nil
	}
	if len(keys) == 0 {
		return headers
	}
	raw := make(map[string]string, len(keys))
	for _, key := range keys {
		value, ok := headers[strings.ToLower(key)]
		if !ok {
			continue
		}
		raw[key] = value
	}
	if len(raw) == 0 {
		return headers
	}
	return raw
}

/**
 * BuildContentLength 读取请求体在传输层的声明长度。
 *
 * Content-Length 缺失（分块传输或测试直接构造的上下文）时回退为已读取
 * 字节数：脚本拿到的 0 只应表示「确实没有请求体」。
 *
 * 导出供数据面复用，理由同 BuildRawHeaders：两个插件阶段不能对同一请求
 * 给出不同的长度视图。
 *
 * @param headers 小写键的请求头映射。
 * @param bodyLen 已读取的请求体字节数。
 * @return 声明长度或回退值。
 */
func BuildContentLength(headers map[string]string, bodyLen int) int64 {
	if raw, ok := headers["content-length"]; ok {
		if value, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64); err == nil && value >= 0 {
			return value
		}
	}
	return int64(bodyLen)
}

/**
 * PopulateLuaQueryParams 为 Lua 请求上下文解析一次原始查询串。
 *
 * QueryParams 保留首个值以兼容既有脚本，QueryValues 则按请求顺序保留每个
 * 解码后的值，供新脚本使用。
 */
func PopulateLuaQueryParams(ctx *pipeline.RequestCtx) {
	if ctx == nil || ctx.RawQuery == "" {
		return
	}
	values, err := url.ParseQuery(ctx.RawQuery)
	if err != nil {
		return
	}
	ctx.QueryParams = make(map[string]string, len(values))
	ctx.QueryValues = make(map[string][]string, len(values))
	for key, items := range values {
		if len(items) == 0 {
			continue
		}
		ctx.QueryParams[key] = items[0]
		ctx.QueryValues[key] = append([]string(nil), items...)
	}
}
