package dataplane

import (
	"context"
	"log/slog"
	"net"

	"github.com/cloudwego/hertz/pkg/app"

	"My-OpenWaf/internal/core/action"
	"My-OpenWaf/internal/core/engine"
	"My-OpenWaf/internal/core/pipeline"
	"My-OpenWaf/internal/core/rules"
	"My-OpenWaf/internal/pluginenv"
	"My-OpenWaf/internal/proxy"
	"My-OpenWaf/internal/snapshot"
	"My-OpenWaf/internal/store"
	"My-OpenWaf/internal/waf/jsplugin"
	"My-OpenWaf/internal/waf/luaplugin"
)

/**
 * 本文件是服务端→客户端方向的帧消息脚本检测通道。
 *
 * 与客户端方向（JS 请求阶段 + Lua pre）对称：响应方向执行 JS 响应阶段与
 * Lua response 阶段，随后照常进入内置检测。帧泵拿不到真实的上游 HTTP 响应
 * （状态行与响应头在握手阶段已被代理层消费），因此脚本看到的是一份伪响应
 * 快照：状态码固定为 101（语义为「WebSocket 已升级」），响应头为空，净荷
 * 是本条消息解压后的明文。
 *
 * 脚本只能给出裁决与留痕：帧已缓冲且重编码代价高，状态码、响应体与响应头
 * 改写在此一律丢弃，不产生第二套帧改写通道。
 */

const (
	// wsFramePseudoResponseStatus 是帧消息伪响应快照的状态码。
	//
	// 它不是任何真实上游响应的状态码：帧路径在握手完成后才开始，脚本需要
	// 一个「已升级」的稳定标识来区分响应阶段的其他来源。
	wsFramePseudoResponseStatus = 101
	// wsFramePseudoResponseContentType 是帧消息伪响应快照的内容类型。
	wsFramePseudoResponseContentType = "application/websocket"
)

/**
 * wsFrameResponseRuntime 是帧消息（服务端→客户端方向）可用的响应阶段运行时。
 *
 * jsScripts 为空且 luaEngine 为 nil 表示站点未配置任何响应阶段脚本，调用方
 * 必须完全不进入脚本阶段，服务端方向保持既有行为。
 */
type wsFrameResponseRuntime struct {
	// jsScripts 是已按站点过滤的响应阶段 JS 脚本，保持快照顺序。
	jsScripts []*jsplugin.Script
	// jsExecutor 为 QuickJS 响应执行器；nil 表示运行时不可用（如未启用
	// QuickJS 的构建），按脚本自身 failure_mode 处理。
	jsExecutor jsplugin.ResponseExecutor
	// luaEngine 是持有 response 阶段脚本的 Lua 插件引擎；nil 表示无脚本。
	luaEngine *luaplugin.Engine
}

/**
 * configured 报告是否存在任何响应阶段脚本。
 *
 * @return 配置了 JS 或 Lua 响应脚本时为 true。
 */
func (r wsFrameResponseRuntime) configured() bool {
	return len(r.jsScripts) > 0 || r.luaEngine != nil
}

/**
 * resolveWSFrameResponseRuntime 从引擎解析帧检测用的响应阶段运行时。
 *
 * 脚本列表取自引擎当前快照（与代理层响应变换链看到的 sn.JSPlugins 同源），
 * 并按响应阶段与站点适用性过滤；执行器取自引擎热替换的 JavaScript 引擎。
 * Lua 侧只保留持有 response 阶段脚本的引擎实例，脚本过滤由引擎自身按阶段
 * 与站点完成。
 *
 * @param eng     WAF 引擎，可为 nil。
 * @param siteID 站点标识，用于脚本适用范围过滤。
 * @return 响应阶段运行时快照；无脚本时为零值。
 */
func resolveWSFrameResponseRuntime(eng *engine.Engine, siteID uint) wsFrameResponseRuntime {
	var runtime wsFrameResponseRuntime
	if eng == nil {
		return runtime
	}
	if resolver := eng.Resolver(); resolver != nil {
		if sn := resolver.Snapshot(); sn != nil {
			for _, script := range sn.JSPlugins {
				if script == nil || script.Stage() != store.JSStageResponse || !script.AppliesTo(siteID) {
					continue
				}
				runtime.jsScripts = append(runtime.jsScripts, script)
			}
		}
	}
	if len(runtime.jsScripts) > 0 {
		// 避免把 typed nil 装进接口：jsplugin.Engine 为 nil 指针时接口仍非
		// nil，会绕过执行器的可用性判断。
		if current := eng.JSPlugins(); current != nil {
			runtime.jsExecutor = current
		}
	}
	if lp := eng.LuaPlugins(); lp != nil && lp.HasScripts(luaplugin.StageResponse) {
		runtime.luaEngine = lp
	}
	return runtime
}

/**
 * inspectWSFrameResponsePayload 检测一条服务端→客户端方向的消息净荷。
 *
 * 执行顺序固定为「JS 响应阶段脚本 → Lua response 阶段脚本 → 内置检测」。
 * 脚本给出终止裁决且响应侧配置为中断时短路后续阶段，与客户端方向的脚本
 * 接管语义一致；其余情况先累积脚本观察命中，再把内置结果作为最终动作返回，
 * 因此脚本观察命中始终排在内置命中之前，与真实执行序一致。
 *
 * @param ctx               请求生命周期上下文。
 * @param reqID             请求 ID。
 * @param clientIP          已解析的客户端 IP。
 * @param c                 Hertz 请求上下文（握手请求）。
 * @param rt                站点运行时快照。
 * @param eng               WAF 引擎。
 * @param runtime           响应阶段运行时。
 * @param responseIntercept 响应侧命中是否中断隧道。
 * @param detectState       主请求升级前确定的检测状态。
 * @param payload           消息净荷（已解压明文）。
 * @return 引擎处理结果。
 */
func inspectWSFrameResponsePayload(
	ctx context.Context,
	reqID string,
	clientIP net.IP,
	c *app.RequestContext,
	rt snapshot.SiteRuntime,
	eng *engine.Engine,
	runtime wsFrameResponseRuntime,
	responseIntercept bool,
	detectState wsFrameDetectionState,
	payload []byte,
) engine.ProcessResult {
	reqCtx := newWSFrameRequestCtx(ctx, reqID, clientIP, c, rt, detectState, payload)
	defer pipeline.ReleaseCtx(reqCtx)
	scriptResult, takenOver := runWSFrameResponseScriptStages(ctx, c, reqCtx, rt, eng, runtime, responseIntercept, payload)
	if takenOver {
		return scriptResult
	}
	result := eng.Process(reqCtx)
	if len(scriptResult.ObserveHits) > 0 {
		result.ObserveHits = append(scriptResult.ObserveHits, result.ObserveHits...)
	}
	return result
}

/**
 * runWSFrameResponseScriptStages 依次执行 JS 与 Lua 响应阶段脚本。
 *
 * 任一步骤给出终止裁决且响应侧配置为中断时立即返回 takenOver=true，调用方
 * 不得再跑后续阶段；otherwise 返回累积的观察命中与 takenOver=false。
 *
 * @param ctx               请求生命周期上下文。
 * @param c                 Hertz 请求上下文（提供握手请求侧字段与已挂载的判定视图）。
 * @param reqCtx            本条消息的管道上下文。
 * @param rt                站点运行时快照。
 * @param eng               WAF 引擎（提供 Geo 与 IP 声誉数据源）。
 * @param runtime           响应阶段运行时。
 * @param responseIntercept 响应侧命中是否中断隧道。
 * @param payload           消息净荷。
 * @return 累积结果与是否接管（true 表示调用方不得再跑内置检测）。
 */
func runWSFrameResponseScriptStages(
	ctx context.Context,
	c *app.RequestContext,
	reqCtx *pipeline.RequestCtx,
	rt snapshot.SiteRuntime,
	eng *engine.Engine,
	runtime wsFrameResponseRuntime,
	responseIntercept bool,
	payload []byte,
) (engine.ProcessResult, bool) {
	env := wsFrameResponseEnv(c, reqCtx, rt, eng)
	// 内置判定来自握手请求：数据面在升级前已把它挂到请求上下文，帧脚本
	// 通过同一条注入机制读取，不存在第二份判定来源。
	verdictView := responseStageVerdictFromRequestContext(c, rt.Site.ID)
	var observeHits []action.Result

	if len(runtime.jsScripts) > 0 {
		snapshot := wsFrameResponseJSSnapshot(reqCtx, c, rt, env, verdictView, payload)
		for _, script := range runtime.jsScripts {
			plan, err := executeWSFrameJSResponseScript(ctx, runtime.jsExecutor, script, snapshot, env)
			if err != nil {
				jsplugin.ObserveScriptFault(runtime.jsExecutor, script, store.JSStageResponse, err)
				if script.FailureMode() == store.JSFailureModeClosed {
					// fail-closed 构造的是终止裁决，同样服从响应侧策略：未配置
					// 中断时降级为观察命中并继续后续阶段，不能在小帧脚本失败时
					// 绕过 ResponseIntercept 静默关链。
					if terminal, taken := wsFrameAccumulateScriptVerdict(
						wsFrameJSResponseFailClosedVerdict(script), responseIntercept, &observeHits); taken {
						return engine.ProcessResult{Site: &rt, Action: terminal, ObserveHits: observeHits}, true
					}
				}
				continue
			}
			verdict, ok := wsFrameJSResponseVerdict(script, plan)
			if !ok {
				continue
			}
			if terminal, taken := wsFrameAccumulateScriptVerdict(verdict, responseIntercept, &observeHits); taken {
				return engine.ProcessResult{Site: &rt, Action: terminal, ObserveHits: observeHits}, true
			}
		}
	}

	if runtime.luaEngine != nil {
		luaRuntime := luaResponseStageRuntime{Engine: runtime.luaEngine, Env: env, Log: slog.Default()}
		view := wsFrameLuaResponseView(reqCtx, c, rt, env, verdictView, payload)
		decision := executeLuaResponseStage(ctx, luaRuntime, view)
		if verdict, ok := wsFrameLuaResponseVerdict(decision); ok {
			if terminal, taken := wsFrameAccumulateScriptVerdict(verdict, responseIntercept, &observeHits); taken {
				return engine.ProcessResult{Site: &rt, Action: terminal, ObserveHits: observeHits}, true
			}
		}
	}
	return engine.ProcessResult{ObserveHits: observeHits}, false
}

/**
 * wsFrameAccumulateScriptVerdict 按响应侧策略解释一条脚本裁决。
 *
 * observe 与非终止动作只留痕并继续后续阶段；终止动作仅在响应侧配置为中断
 * 时交给帧泵关闭隧道，否则降级为观察命中——与 wsPump.applyResult 对服务端
 * 方向的处置完全一致。
 *
 * @param verdict           脚本裁决。
 * @param responseIntercept 响应侧命中是否中断隧道。
 * @param hits              观察命中累积目标。
 * @return 需要中断时的终止裁决与 true；否则返回零值与 false。
 */
func wsFrameAccumulateScriptVerdict(verdict action.Result, responseIntercept bool, hits *[]action.Result) (action.Result, bool) {
	if !verdict.Matched {
		return action.Result{}, false
	}
	if verdict.IsTerminal() {
		if responseIntercept {
			return verdict, true
		}
		*hits = append(*hits, verdict)
		return action.Result{}, false
	}
	// allow 与标签类动作在帧路径没有可落地效果：allow 不改变内置检测，
	// 标签没有审计通道。只有显式 observe 需要留痕。
	if action.Normalize(verdict.Type) == action.Observe {
		*hits = append(*hits, verdict)
	}
	return action.Result{}, false
}

/**
 * wsFrameResponseEnv 返回帧响应阶段脚本可见的统一环境。
 *
 * 优先复用数据面在握手请求管道结束后挂载的环境快照（含上游地址、Geo 与
 * IP 声誉），未挂载时按同一数据源补算一次。两条路径产出的字段口径一致。
 *
 * @param c      Hertz 请求上下文，可为 nil。
 * @param reqCtx 本条消息的管道上下文。
 * @param rt     站点运行时快照。
 * @param eng    WAF 引擎。
 * @return 统一环境快照。
 */
func wsFrameResponseEnv(c *app.RequestContext, reqCtx *pipeline.RequestCtx, rt snapshot.SiteRuntime, eng *engine.Engine) pluginenv.Env {
	if stored, ok := PluginEnvFromRequestContext(c); ok && stored.Runtime.ServerVersion != "" {
		return stored
	}
	return responseStagePluginEnv(reqCtx, &rt, rt.EffectiveProtection, eng.GeoResolver(), eng.IPReputation())
}

/**
 * wsFrameResponseJSSnapshot 构造帧消息的伪响应快照。
 *
 * 状态码与内容类型表达「WebSocket 已升级」，响应头为空 map（不伪造上游
 * 响应头）；请求侧字段与 newWSFrameRequestCtx 同源。内置判定直接取握手
 * 请求已挂载的视图，脚本据此按检测结论做判断。
 *
 * Body 样本按响应快照上限截断：QuickJS 快照编码对超限响应体直接报错，
 * 不截断会让大帧在 fail-closed 脚本下静默阻断隧道；截断只影响脚本看到的
 * 样本，不影响送检与转发内容。
 *
 * @param reqCtx      本条消息的管道上下文。
 * @param c           Hertz 请求上下文。
 * @param rt          站点运行时快照。
 * @param env         统一环境快照。
 * @param verdictView 握手请求的内置判定视图。
 * @param payload     消息净荷。
 * @return JavaScript 响应快照。
 */
func wsFrameResponseJSSnapshot(
	reqCtx *pipeline.RequestCtx,
	c *app.RequestContext,
	rt snapshot.SiteRuntime,
	env pluginenv.Env,
	verdictView proxy.ResponseStageVerdictView,
	payload []byte,
) jsplugin.ResponseSnapshot {
	body, truncated := wsFrameResponseBodySample(payload, jsplugin.MaxResponseSnapshotBodyBytes)
	return jsplugin.ResponseSnapshot{
		RequestID:        reqCtx.RequestID,
		SiteID:           rt.Site.ID,
		Status:           wsFramePseudoResponseStatus,
		Path:             string(c.Path()),
		ContentType:      wsFramePseudoResponseContentType,
		Body:             body,
		Headers:          map[string]string{},
		Method:           string(c.Method()),
		RawQuery:         string(c.URI().QueryString()),
		ClientIP:         clientIPString(reqCtx),
		RequestHeaders:   cloneStringMap(reqCtx.Headers),
		RequestHost:      string(c.Host()),
		RequestUserAgent: string(c.UserAgent()),
		ContentLength:    int64(len(payload)),
		BodyTruncated:    truncated,
		TLS:              env.TLS,
		Geo:              env.Geo,
		Verdict:          proxy.JSReviewVerdictPtr(verdictView.Verdict),
		ObserveHits:      proxy.JSReviewVerdicts(verdictView.ObserveHits),
	}
}

/**
 * wsFrameLuaResponseView 构造帧消息的 Lua 响应阶段视图。
 *
 * 字段来源与 JS 伪快照一致；响应体按 Lua 响应阶段样本上限截断，脚本的
 * 改写意图在帧路径上被丢弃，只有裁决与说明生效。
 *
 * @param reqCtx      本条消息的管道上下文。
 * @param c           Hertz 请求上下文。
 * @param rt          站点运行时快照。
 * @param env         统一环境快照。
 * @param verdictView 握手请求的内置判定视图。
 * @param payload     消息净荷。
 * @return 中立响应阶段视图。
 */
func wsFrameLuaResponseView(
	reqCtx *pipeline.RequestCtx,
	c *app.RequestContext,
	rt snapshot.SiteRuntime,
	env pluginenv.Env,
	verdictView proxy.ResponseStageVerdictView,
	payload []byte,
) proxy.LuaResponseStageView {
	body, truncated := wsFrameResponseBodySample(payload, luaplugin.MaxResponseStageBodyBytes)
	return proxy.LuaResponseStageView{
		RequestID:             reqCtx.RequestID,
		SiteID:                rt.Site.ID,
		ClientIP:              clientIPString(reqCtx),
		Method:                string(c.Method()),
		Path:                  string(c.Path()),
		RawQuery:              string(c.URI().QueryString()),
		Host:                  string(c.Host()),
		UserAgent:             string(c.UserAgent()),
		ContentType:           string(c.Request.Header.ContentType()),
		RequestHeaders:        cloneStringMap(reqCtx.Headers),
		RequestRawHeaders:     rules.BuildRawHeaders(reqCtx.Headers, reqCtx.HeaderKeys),
		RequestContentLength:  wsFrameHandshakeContentLength(c),
		Status:                wsFramePseudoResponseStatus,
		ResponseContentType:   wsFramePseudoResponseContentType,
		ResponseHeaders:       map[string]string{},
		ResponseRawHeaders:    map[string]string{},
		Body:                  body,
		ResponseContentLength: int64(len(payload)),
		BodyTruncated:         truncated,
		Verdict:               verdictView.Verdict,
		ObserveHits:           verdictView.ObserveHits,
		Env:                   env,
	}
}

/**
 * wsFrameHandshakeContentLength 读取握手请求声明的内容长度。
 *
 * @param c Hertz 请求上下文，可为 nil。
 * @return 声明长度；缺失时回退为已读取的请求体字节数。
 */
func wsFrameHandshakeContentLength(c *app.RequestContext) int64 {
	if c == nil {
		return 0
	}
	if value := c.Request.Header.ContentLength(); value >= 0 {
		return int64(value)
	}
	return int64(len(c.Request.Body()))
}

/**
 * wsFrameResponseBodySample 按上限截断响应体样本。
 *
 * @param payload 消息净荷。
 * @param limit   样本上限。
 * @return 样本字符串与是否发生截断。
 */
func wsFrameResponseBodySample(payload []byte, limit int) (string, bool) {
	if limit <= 0 || len(payload) <= limit {
		return string(payload), false
	}
	return string(payload[:limit]), true
}

/**
 * executeWSFrameJSResponseScript 执行单条 JS 响应阶段脚本。
 *
 * 执行器为 nil（含 typed nil 的 *jsplugin.Engine）时返回 ErrCGODisabled，
 * 与请求阶段的可用性判断一致；支持统一环境的执行器走带 env 入口。
 *
 * @param ctx      请求上下文，取消会中断脚本。
 * @param executor 响应执行器，可为 nil。
 * @param script   已编译的响应脚本。
 * @param snapshot 伪响应快照。
 * @param env      统一环境快照。
 * @return 响应变更计划与执行错误。
 */
func executeWSFrameJSResponseScript(
	ctx context.Context,
	executor jsplugin.ResponseExecutor,
	script *jsplugin.Script,
	snapshot jsplugin.ResponseSnapshot,
	env jsplugin.EnvView,
) (jsplugin.ResponseMutationPlan, error) {
	if executor == nil {
		return jsplugin.ResponseMutationPlan{}, jsplugin.ErrCGODisabled
	}
	if engineExecutor, isEngine := executor.(*jsplugin.Engine); isEngine && engineExecutor == nil {
		return jsplugin.ResponseMutationPlan{}, jsplugin.ErrCGODisabled
	}
	if envExecutor, ok := executor.(jsplugin.EnvResponseExecutor); ok {
		return envExecutor.ExecuteResponseWithEnv(ctx, script, snapshot, env)
	}
	return executor.ExecuteResponse(ctx, script, snapshot)
}

/**
 * wsFrameJSResponseVerdict 把 JS 响应阶段变更计划转成帧级裁决。
 *
 * 帧已缓冲且重编码代价高：状态码、响应体与响应头改写在此没有落地通道，
 * 按设计整体丢弃，只保留动作与说明字段。
 *
 * @param script 产生计划的脚本。
 * @param plan   脚本返回的变更计划。
 * @return 裁决与是否存在裁决（计划没有 action 时为 false）。
 */
func wsFrameJSResponseVerdict(script *jsplugin.Script, plan jsplugin.ResponseMutationPlan) (action.Result, bool) {
	if plan.Action == nil {
		return action.Result{}, false
	}
	verdict := action.Result{
		Type:      action.Normalize(action.Type(*plan.Action)),
		Matched:   true,
		Phase:     pluginenv.ResponsePhaseJSPluginResponse,
		Category:  "js_plugin",
		RuleID:    script.ID(),
		RuleIDStr: script.Name(),
	}
	if plan.Message != nil {
		verdict.MatchDesc = *plan.Message
	}
	return verdict, true
}

/**
 * wsFrameLuaResponseVerdict 把 Lua 响应阶段决策转成帧级裁决。
 *
 * 只取动作、说明与状态码；响应体与响应头改写按同一原则丢弃。空动作表示
 * 脚本只做了改写，没有裁决，此时返回 false。
 *
 * @param decision 脚本决策。
 * @return 裁决与是否存在裁决。
 */
func wsFrameLuaResponseVerdict(decision proxy.LuaResponseStageDecision) (action.Result, bool) {
	if decision.Action == "" {
		return action.Result{}, false
	}
	return action.Result{
		Type:       action.Normalize(action.Type(decision.Action)),
		Matched:    true,
		Phase:      pluginenv.ResponsePhaseLuaResponse,
		Category:   "lua_plugin",
		RuleIDStr:  decision.BlockedBy,
		RuleName:   decision.BlockedBy,
		MatchDesc:  decision.Message,
		StatusCode: decision.StatusCode,
	}, true
}

/**
 * wsFrameJSResponseFailClosedVerdict 构造 JS 响应脚本 fail-closed 的帧级裁决。
 *
 * @param script 执行失败的脚本，可为 nil。
 * @return 终止裁决。
 */
func wsFrameJSResponseFailClosedVerdict(script *jsplugin.Script) action.Result {
	return wsFrameJSFailClosedVerdictFor(script,
		"JavaScript 响应脚本执行失败",
		"javascript response script failed closed on websocket frame")
}

/**
 * wsFrameJSFailClosedVerdictFor 构造 JS 脚本 fail-closed 的统一帧级裁决。
 *
 * 阶段与规则标识沿用脚本裁决的词汇（js_plugin + 脚本 ID/名称），审计事件
 * 与管理端筛选无需为失败路径单开一套口径；MatchDesc 只说明失败形态，不
 * 携带脚本内部错误细节。
 *
 * @param script     执行失败的脚本，可为 nil。
 * @param ruleName   失败形态的规则名称。
 * @param matchDesc  失败形态的命中说明。
 * @return 终止裁决。
 */
func wsFrameJSFailClosedVerdictFor(script *jsplugin.Script, ruleName, matchDesc string) action.Result {
	verdict := action.Result{
		Type:      action.Intercept,
		Matched:   true,
		Phase:     "js_plugin",
		Category:  "js_plugin",
		RuleName:  ruleName,
		MatchDesc: matchDesc,
	}
	if script != nil {
		verdict.RuleID = script.ID()
		verdict.RuleIDStr = script.Name()
	}
	return verdict
}
