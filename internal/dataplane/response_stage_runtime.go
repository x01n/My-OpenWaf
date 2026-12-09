package dataplane

import (
	"context"
	"log/slog"
	"strings"

	"github.com/cloudwego/hertz/pkg/app"

	"My-OpenWaf/internal/core/action"
	"My-OpenWaf/internal/core/engine"
	"My-OpenWaf/internal/core/pipeline"
	"My-OpenWaf/internal/core/rules"
	"My-OpenWaf/internal/pluginenv"
	"My-OpenWaf/internal/proxy"
	"My-OpenWaf/internal/snapshot"
	"My-OpenWaf/internal/store"
	"My-OpenWaf/internal/waf/bot/geoip"
	"My-OpenWaf/internal/waf/iprep"
	"My-OpenWaf/internal/waf/jsplugin"
	"My-OpenWaf/internal/waf/luaplugin"
)

/**
 * 本文件是响应阶段脚本（Lua 与 JavaScript）与统一环境在数据面的接线点。
 *
 * 三个 lookup 在 init 中注册到 proxy：proxy 无法导入 dataplane（会成环），
 * 只能由数据面反向注入。注册本身不依赖 handler 的 Options，因此不改变
 * handler 主流程；真正携带执行器与环境快照的运行时对象由
 * ContextWithLuaResponseStageRuntime / ContextWithJSResponseRuntime /
 * ContextWithPluginEnv 挂到请求上下文，调用位置见各函数的文档注释。
 */
func init() {
	proxy.SetLuaResponseStageLookup(LuaResponseStageRuntimeFromRequestContext)
	proxy.SetJSResponseRuntimeLookup(JSResponseRuntimeFromRequestContext)
	proxy.SetPluginEnvLookup(pluginEnvFromRequestContext)
	proxy.SetResponsePhaseOrderLookup(responsePhaseOrderFromRequestContext)
	proxy.SetResponseStageVerdictLookup(responseStageVerdictFromRequestContext)
}

// luaResponseStageRuntimeKey 保存本次请求的响应阶段 Lua 运行时。
const luaResponseStageRuntimeKey = "dataplane_lua_response_stage_runtime"

// pluginEnvContextKey 保存本次请求的统一脚本环境快照。
//
// 响应阶段 JS 与 Lua 都需要请求期已算出的上游地址、Geo 与 IP 声誉，而这些
// 数据只有数据面持有；proxy 通过注入的查找函数按键读取。
const pluginEnvContextKey = "dataplane_plugin_env"

/**
 * luaResponseStageRuntime 是响应阶段 Lua 执行所需的运行时快照。
 *
 * Env 保存请求期一次性算出的完整环境（含上游地址、Geo 与 IP 声誉）；阶段
 * 字段由 proxy 在构造视图时覆盖，保证同一请求里响应阶段脚本看到的
 * stage/phase 始终是 response/lua_response。
 */
type luaResponseStageRuntime struct {
	Engine *luaplugin.Engine
	Env    pluginenv.Env
	Log    *slog.Logger
}

/**
 * ContextWithPluginEnv 把本次请求的统一环境快照挂到请求上下文。
 *
 * proxy 的响应阶段变换器通过 SetPluginEnvLookup 注册的查找函数读取它，
 * 因此响应阶段脚本能拿到请求期的上游地址、Geo 与 IP 声誉；未挂载时这些
 * 字段保持零值，脚本仍可执行。
 *
 * @param c Hertz 请求上下文。
 * @param env 本次请求的统一环境。
 */
func ContextWithPluginEnv(c *app.RequestContext, env pluginenv.Env) {
	if c == nil {
		return
	}
	c.Set(pluginEnvContextKey, env)
}

/**
 * PluginEnvFromRequestContext 取回本次请求的统一环境快照。
 *
 * @param c Hertz 请求上下文，可为 nil。
 * @return 环境快照与是否存在挂载值。
 */
func PluginEnvFromRequestContext(c *app.RequestContext) (pluginenv.Env, bool) {
	if c == nil {
		return pluginenv.Env{}, false
	}
	value, ok := c.Get(pluginEnvContextKey)
	if !ok {
		return pluginenv.Env{}, false
	}
	env, _ := value.(pluginenv.Env)
	return env, true
}

// responseStageVerdictContextKey 保存本次请求的内置判定视图。
const responseStageVerdictContextKey = "dataplane_response_stage_verdict"

/**
 * ContextWithResponseStageVerdict 把本次请求的内置判定挂到请求上下文。
 *
 * 调用位置：数据面在管道返回之后、准备转发上游响应之前，与统一环境
 * （ContextWithPluginEnv）同一处。只有确实存在响应阶段脚本时才挂载，
 * 避免给没有响应脚本的请求增加开销。
 *
 * 挂载的是判定结果本身而不是 reqCtx：响应阶段在代理之后执行，那时池化的
 * RequestCtx 可能已经归还，直接持有会让脚本读到下一个请求的数据。
 *
 * @param c Hertz 请求上下文，可为 nil。
 * @param verdict 判定视图。
 */
func ContextWithResponseStageVerdict(c *app.RequestContext, verdict proxy.ResponseStageVerdictView) {
	if c == nil {
		return
	}
	c.Set(responseStageVerdictContextKey, verdict)
}

/**
 * responseStageVerdictFromRequestContext 取回本次请求的判定视图。
 *
 * 作为 proxy.SetResponseStageVerdictLookup 的实现注册到 proxy；未挂载时
 * 返回零值，响应阶段脚本照常执行，只是看不到内置结论。
 *
 * @param c Hertz 请求上下文，可为 nil。
 * @param siteID 站点标识；判定在管道内已按站点过滤，此处不再二次筛选。
 * @return 判定视图。
 */
func responseStageVerdictFromRequestContext(c *app.RequestContext, siteID uint) proxy.ResponseStageVerdictView {
	if c == nil {
		return proxy.ResponseStageVerdictView{}
	}
	value, ok := c.Get(responseStageVerdictContextKey)
	if !ok {
		return proxy.ResponseStageVerdictView{}
	}
	view, _ := value.(proxy.ResponseStageVerdictView)
	return view
}

/**
 * buildResponseStageVerdict 把管道结果换算为响应阶段脚本可见的判定视图。
 *
 * 终止判定与观察命中分列：Verdict 表达「内置管道给出的最终结论」（未命中
 * 时为 nil，而不是 Matched=false 的空结构），ObserveHits 表达全部仅观察
 * 命中。两者的字段与 post / review 阶段同源，脚本迁移时读取逻辑不变。
 *
 * @param result 管道结果。
 * @return 判定视图。
 */
func buildResponseStageVerdict(result engine.ProcessResult) proxy.ResponseStageVerdictView {
	var view proxy.ResponseStageVerdictView
	if result.Action.Matched {
		hit := responseStageVerdictFromResult(result.Action)
		view.Verdict = &hit
	}
	if n := len(result.ObserveHits); n > 0 {
		if n > pluginenv.MaxObserveHitsForScript {
			n = pluginenv.MaxObserveHitsForScript
		}
		view.ObserveHits = make([]proxy.ResponseStageVerdict, 0, n)
		for _, hit := range result.ObserveHits[:n] {
			view.ObserveHits = append(view.ObserveHits, responseStageVerdictFromResult(hit))
		}
	}
	return view
}

/**
 * responseStageVerdictFromResult 把单条判定换算为响应阶段视图。
 *
 * @param result 单条判定。
 * @return 中立判定。
 */
func responseStageVerdictFromResult(result action.Result) proxy.ResponseStageVerdict {
	view := proxy.ResponseStageVerdict{
		Matched:      result.Matched,
		Phase:        result.Phase,
		Action:       string(result.Type),
		Category:     result.Category,
		RuleID:       result.RuleID,
		RuleIDStr:    result.RuleIDStr,
		RuleName:     result.RuleName,
		RuleDesc:     result.RuleDesc,
		MatchDesc:    result.MatchDesc,
		MatchSnippet: result.MatchSnippet,
		MatchScore:   result.MatchScore,
		MatchPart:    result.MatchPart,
		StatusCode:   result.StatusCode,
		RedirectTo:   result.RedirectTo,
	}
	// Tags 由规则侧持有，拷贝一份交给挂载视图，避免与调用方共享底层数组。
	if result.Tags != nil {
		view.Tags = append([]string(nil), (*result.Tags)...)
	}
	return view
}

/**
 * ContextWithLuaResponseStageRuntime 把响应阶段 Lua 执行器挂到请求上下文。
 *
 * 调用位置：数据面在完成 WAF 管道、准备转发上游响应之前，与
 * ContextWithLuaResponseMutations 同一处（internal/dataplane/handler.go
 * 的响应改写挂载点）。未调用时 proxy 的查找返回 nil，响应阶段按 fail-open
 * 跳过。
 *
 * @param c Hertz 请求上下文。
 * @param engine Lua 插件引擎，可为 nil。
 * @param env 本次请求的统一环境。
 * @param log 诊断日志，nil 时使用默认 logger。
 */
func ContextWithLuaResponseStageRuntime(c *app.RequestContext, engine *luaplugin.Engine, env pluginenv.Env, log *slog.Logger) {
	if c == nil || engine == nil {
		return
	}
	if log == nil {
		log = slog.Default()
	}
	c.Set(luaResponseStageRuntimeKey, luaResponseStageRuntime{Engine: engine, Env: env, Log: log})
}

/**
 * LuaResponseStageRuntimeFromRequestContext 取回响应阶段 Lua 执行器。
 *
 * 没有脚本或运行时未挂载时返回 nil，proxy 据此跳过整个阶段。返回值是一个
 * 闭包，把引擎、环境与日志固定在本次请求上，proxy 侧只看到中立的
 * LuaResponseStageRunner。
 *
 * @param c Hertz 请求上下文。
 * @param siteID 站点标识，保留用于与 JS 侧查找函数签名一致。
 * @return 响应阶段执行器或 nil。
 */
func LuaResponseStageRuntimeFromRequestContext(c *app.RequestContext, siteID uint) proxy.LuaResponseStageRunner {
	if c == nil {
		return nil
	}
	value, ok := c.Get(luaResponseStageRuntimeKey)
	if !ok {
		return nil
	}
	runtime, _ := value.(luaResponseStageRuntime)
	if runtime.Engine == nil || !runtime.Engine.HasScripts(luaplugin.StageResponse) {
		return nil
	}
	_ = siteID
	return func(ctx context.Context, view proxy.LuaResponseStageView) proxy.LuaResponseStageDecision {
		return executeLuaResponseStage(ctx, runtime, view)
	}
}

/**
 * executeLuaResponseStage 把 proxy 的中立视图翻译为脚本引擎视图并执行。
 *
 * 环境以 proxy 构造的视图为主、数据面运行时快照为补充：视图携带最新的
 * 阶段标识与请求侧字段，运行时快照携带响应路径无法重算的 Geo、IP 声誉与
 * 上游地址。合并只补空值，任何一侧已填好的数据都不会被另一侧覆盖。
 *
 * 失败语义为 fail-open：脚本报错、超时或给出不支持的动作都只记录日志并
 * 返回零值决策，上游响应按原样继续。这与 Lua「脚本出错不使站点不可用」
 * 的既有约定一致。
 *
 * @param ctx 请求上下文，取消会中断脚本。
 * @param runtime 响应阶段运行时。
 * @param view proxy 构造的只读视图。
 * @return 脚本决策；无有效产出时返回零值。
 */
func executeLuaResponseStage(ctx context.Context, runtime luaResponseStageRuntime, view proxy.LuaResponseStageView) proxy.LuaResponseStageDecision {
	env := pluginenv.Merge(view.Env, runtime.Env)
	request := luaplugin.RequestView{
		RequestID:     view.RequestID,
		ClientIP:      view.ClientIP,
		Method:        view.Method,
		Path:          view.Path,
		RawQuery:      view.RawQuery,
		Host:          view.Host,
		UserAgent:     view.UserAgent,
		SiteID:        view.SiteID,
		ContentType:   view.ContentType,
		Headers:       view.RequestHeaders,
		RawHeaders:    view.RequestRawHeaders,
		ContentLength: view.RequestContentLength,
		Env:           env,
		Runtime: map[string]string{
			"stage":          "response",
			"phase":          "lua_response",
			"request_id":     view.RequestID,
			"server_version": pluginenv.ServerVersion(),
		},
		Response: luaplugin.ResponseView{
			StatusCode:       view.Status,
			ContentType:      view.ResponseContentType,
			Headers:          view.ResponseHeaders,
			RawHeaders:       view.ResponseRawHeaders,
			Body:             view.Body,
			ContentLength:    view.ResponseContentLength,
			BodyTruncated:    view.BodyTruncated,
			RequestHost:      view.Host,
			RequestUserAgent: view.UserAgent,
			TLS:              env.TLS,
			Geo:              env.Geo,
		},
		// 内置判定与仅观察命中：响应阶段脚本按检测结论改写响应时必须能读到。
		// 与 JS 侧的 snapshot.verdict / snapshot.observe_hits 同源同形。
		Verdict:     toLuaResponseVerdict(view.Verdict),
		ObserveHits: toLuaResponseVerdicts(view.ObserveHits),
	}
	// Phase/Action 与 Verdict 同源，兼容只读这两个字段的既有脚本。
	if view.Verdict != nil {
		request.Phase = view.Verdict.Phase
		request.Action = view.Verdict.Action
	}
	dec := runtime.Engine.EvaluateResponse(ctx, request)
	decision := proxy.LuaResponseStageDecision{
		Action:     dec.Action,
		Message:    dec.Message,
		StatusCode: dec.StatusCode,
		SetHeaders: dec.SetHeaders,
		BlockedBy:  dec.ScriptName,
	}
	// response 子表是脚本改写的规范通道；顶层的 status_code/response_body
	// 与 headers 是判定通道的既有写法。两者同时出现时以子表为准，因为
	// 它语义更具体。
	if mutation := dec.ResponseMutation; mutation != nil {
		if mutation.StatusCode != 0 {
			decision.StatusCode = mutation.StatusCode
		}
		decision.Body = mutation.Body
		if len(mutation.SetHeaders) > 0 {
			decision.SetHeaders = mutation.SetHeaders
		}
		decision.DeleteHeaders = mutation.DeleteHeaders
	}
	// 顶层 response_body 在请求阶段用于自带拦截页正文；响应阶段若直接丢弃，
	// 同一写法在两个阶段语义不一致。子表未给 body 时补上顶层值。
	if decision.Body == nil && len(dec.ResponseBody) > 0 {
		body := dec.ResponseBody
		decision.Body = &body
	}
	if !luaResponseActionSupported(decision.Action) {
		if runtime.Log != nil {
			runtime.Log.Warn("lua response action is not supported, ignoring",
				slog.String("script", dec.ScriptName),
				slog.String("action", decision.Action))
		}
		decision.Action = ""
	}
	return decision
}

/**
 * responseStagePluginEnv 返回响应阶段脚本可见的统一环境。
 *
 * 管道已算出的 reqCtx.PluginEnv 是最完整的来源：Geo 与 IP 声誉查询在管道
 * 入口只做一次，复用它可以避免响应路径重复查询。请求被请求阶段 JS 的终止
 * 裁决短路时管道没有运行，此时按同一数据源（站点运行时与全局解析器）补算
 * 一次，保证两条路径产出的字段一致。
 *
 * @param reqCtx 请求上下文。
 * @param rt 站点运行时。
 * @param prot 生效防护配置。
 * @param geoResolver GeoIP 解析器，可为 nil。
 * @param ipRep IP 声誉检查器，可为 nil。
 * @return 统一环境快照。
 */
func responseStagePluginEnv(
	reqCtx *pipeline.RequestCtx,
	rt *snapshot.SiteRuntime,
	prot *store.ProtectionConfig,
	geoResolver *geoip.MaxMindResolver,
	ipRep *iprep.IPReputation,
) pluginenv.Env {
	if reqCtx != nil && reqCtx.PluginEnv.Runtime.ServerVersion != "" {
		return reqCtx.PluginEnv
	}
	return rules.BuildPluginEnv(reqCtx, rt, prot, geoResolver, ipRep)
}

/**
 * hasJSResponseScripts 报告快照中是否存在适用于该站点的响应阶段 JS 脚本。
 *
 * 只有存在时才需要把统一环境挂到请求上下文：否则 proxy 侧不会构建响应阶段
 * 变换器，挂载只是无用的每请求开销。
 *
 * @param scripts 快照中的全部 JS 脚本。
 * @param siteID 站点标识。
 * @return 存在适用的响应阶段脚本时为 true。
 */
func hasJSResponseScripts(scripts []*jsplugin.Script, siteID uint) bool {
	for _, script := range scripts {
		if script != nil && script.Stage() == store.JSStageResponse && script.AppliesTo(siteID) {
			return true
		}
	}
	return false
}

/**
 * luaResponseActionSupported 报告动作是否可在响应阶段执行。
 *
 * challenge 家族在响应阶段合法：proxy 只标记阻断并回传挑战类型，由持有挑战
 * 管理器的数据面按具体类型渲染，不存在「用通用状态码页面顶替」的降级。block
 * 经 action.Normalize 折叠为 intercept。
 *
 * @param raw 脚本给出的动作字符串。
 * @return 空动作或受支持的响应阶段动作时为 true。
 */
func luaResponseActionSupported(raw string) bool {
	switch action.Normalize(action.Type(raw)) {
	case "", action.Allow, action.Intercept, action.Drop,
		action.Challenge, action.CaptchaChallenge, action.ShieldChallenge, action.ChainChallenge:
		return true
	default:
		return false
	}
}

/**
 * pluginEnvFromRequestContext 从 hertz 请求上下文构造插件环境中的请求侧字段。
 *
 * 数据面是唯一能读取 TLS 指纹、Geo 与 IP 声誉的层，因此由它提供这一部分。
 * 已挂载的统一环境快照是主来源，本函数只补齐请求入口才能读到、且可能比
 * 快照更新的字段；任一非空字段都不会被零值覆盖。
 *
 * @param c Hertz 请求上下文，可为 nil。
 * @return 请求侧环境。
 */
func pluginEnvFromRequestContext(c *app.RequestContext) pluginenv.Env {
	var env pluginenv.Env
	if stored, ok := PluginEnvFromRequestContext(c); ok {
		env = stored
	}
	if env.Runtime.ServerVersion == "" {
		env.Runtime.ServerVersion = pluginenv.ServerVersion()
	}
	if c == nil {
		return env
	}
	if env.Runtime.RequestID == "" {
		env.Runtime.RequestID = string(c.Response.Header.Peek("X-Request-ID"))
		if env.Runtime.RequestID == "" {
			env.Runtime.RequestID = string(c.Request.Header.Peek("X-Request-ID"))
		}
	}
	if env.Site.Host == "" {
		env.Site.Host = string(c.Host())
	}
	if env.TLS == (pluginenv.TLS{}) {
		if fp, ok := tlsFingerprintFromRequestContext(c); ok {
			env.TLS = pluginenv.TLS{
				Version: fp.TLSVersion,
				JA3:     fp.JA3Hash,
				JA4:     fp.JA4,
				SNI:     fp.SNI,
				ALPN:    strings.Join(fp.ALPN, ","),
			}
		}
	}
	return env
}

// responsePhaseOrderContextKey 保存本次请求声明的响应脚本阶段顺序。
const responsePhaseOrderContextKey = "dataplane_response_phase_order"

/**
 * ContextWithResponsePhaseOrder 把脚本声明的响应阶段顺序挂到请求上下文。
 *
 * 顺序由请求期脚本通过 order= / order! 声明，只有响应阶段脚本确实存在时
 * 才挂载；空顺序不写入，proxy 侧查找返回 nil 并保持默认执行顺序。
 *
 * @param c Hertz 请求上下文，可为 nil。
 * @param order 归一化后的响应阶段顺序。
 */
func ContextWithResponsePhaseOrder(c *app.RequestContext, order []string) {
	if c == nil || len(order) == 0 {
		return
	}
	c.Set(responsePhaseOrderContextKey, order)
}

/**
 * responsePhaseOrderFromRequestContext 取回本次请求声明的响应阶段顺序。
 *
 * 由 proxy 通过 SetResponsePhaseOrderLookup 反向调用；proxy 无法导入
 * dataplane，只能由数据面注入查找函数。
 *
 * @param c Hertz 请求上下文，可为 nil。
 * @return 响应阶段顺序；未挂载或类型不符时返回 nil。
 */
func responsePhaseOrderFromRequestContext(c *app.RequestContext) []string {
	if c == nil {
		return nil
	}
	value, ok := c.Get(responsePhaseOrderContextKey)
	if !ok {
		return nil
	}
	order, _ := value.([]string)
	return order
}

/**
 * resolveResponsePhaseOrder 解析本次请求生效的响应脚本阶段顺序。
 *
 * 优先取本次请求的瞬时声明（order=），其次取按站点/策略持久化的粘性计划
 * （order!）。两者都只保留响应脚本阶段名，指令里混入的请求阶段名与 hook 名
 * 被忽略。未声明时返回 nil，响应管道保持默认顺序。
 *
 * @param reqCtx 本次请求上下文，可为 nil。
 * @param eng 引擎，可为 nil。
 * @param policyID 站点策略 ID。
 * @param siteID 站点 ID。
 * @return 归一化后的响应阶段顺序。
 */
func resolveResponsePhaseOrder(reqCtx *pipeline.RequestCtx, eng *engine.Engine, policyID, siteID uint) []string {
	if reqCtx != nil {
		if order := pluginenv.NormalizeResponsePhaseOrder(reqCtx.PhaseOrder()); len(order) > 0 {
			return order
		}
	}
	if eng != nil {
		if plan, ok := eng.ScriptPlan(policyID, siteID); ok {
			if order := pluginenv.NormalizeResponsePhaseOrder(plan); len(order) > 0 {
				return order
			}
		}
	}
	return nil
}

/**
 * toLuaResponseVerdict 把中立判定转换为 Lua 脚本可见的判定视图。
 *
 * 字段逐一对应；契约是「Lua 侧与 JS 侧同名同形」，因此这里不做任何裁剪，
 * 也不重命名。入参为 nil（内置管道无命中）时返回零值，脚本靠 matched 判定。
 *
 * @param v 中立判定，可为 nil。
 * @return Lua 判定视图。
 */
func toLuaResponseVerdict(v *proxy.ResponseStageVerdict) luaplugin.VerdictView {
	if v == nil {
		return luaplugin.VerdictView{}
	}
	out := luaplugin.VerdictView{
		Matched:      v.Matched,
		Phase:        v.Phase,
		Action:       v.Action,
		Category:     v.Category,
		RuleID:       v.RuleID,
		RuleIDStr:    v.RuleIDStr,
		RuleName:     v.RuleName,
		RuleDesc:     v.RuleDesc,
		MatchDesc:    v.MatchDesc,
		MatchSnippet: v.MatchSnippet,
		MatchScore:   v.MatchScore,
		MatchPart:    v.MatchPart,
		StatusCode:   v.StatusCode,
		RedirectTo:   v.RedirectTo,
	}
	if len(v.Tags) > 0 {
		out.Tags = append([]string(nil), v.Tags...)
	}
	return out
}

/**
 * toLuaResponseVerdicts 批量转换观察命中，并按同一上限截断。
 *
 * @param hits 中立观察命中。
 * @return Lua 判定列表；无命中时返回空切片（脚本用 #ctx.observe_hits 判定）。
 */
func toLuaResponseVerdicts(hits []proxy.ResponseStageVerdict) []luaplugin.VerdictView {
	if len(hits) == 0 {
		return nil
	}
	n := len(hits)
	if n > pluginenv.MaxObserveHitsForScript {
		n = pluginenv.MaxObserveHitsForScript
	}
	out := make([]luaplugin.VerdictView, 0, n)
	for i := range hits[:n] {
		out = append(out, toLuaResponseVerdict(&hits[i]))
	}
	return out
}
