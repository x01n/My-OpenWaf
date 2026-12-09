package dataplane

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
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
	"My-OpenWaf/internal/waf/jsplugin"
)

/**
 * 本文件是 WebSocket 握手响应的脚本裁决通道。
 *
 * 握手与帧消息的差别在于「响应」是什么：帧路径的响应是伪 101 + 空头 + 帧
 * 净荷，握手路径的响应是上游真实的 101 状态行与响应头，且没有响应体。
 * 代理层此前把上游 101 原样中继给客户端，响应阶段脚本因此完全看不到这次
 * 握手——这是「响应侧完全接管」在 WS 入口上的缺口。
 *
 * 设计约束（与 HTTP 响应路径对齐）：
 *   - 脚本按快照顺序执行，前一个脚本的头改写对后一个脚本与 Lua 阶段可见，
 *     与 jsPluginResponseTransformer 逐脚本刷新快照的语义一致；
 *   - 状态码与响应体在 101 上没有落地通道，按协议固定值处理，脚本给出的
 *     覆盖值整体丢弃；
 *   - 终止动作受站点 WS 响应侧动作（ResponseIntercept）控制：配置为中断
 *     时拒绝握手，否则降级为观察命中并继续——与帧泵对服务端方向的处置
 *     同口径；
 *   - 逐跳头与 Sec-WebSocket-Extensions 禁止改写：前者由代理层统一管理，
 *     后者是帧泵 RSV1 合规判定的输入，改写会让双方对帧级扩展的认识错位。
 */

// wsHandshakeRedactedHeaderValue 是脚本快照里敏感响应头的替换值。
//
// 与代理层响应快照同字面量：脚本需要区分「头存在」与「头缺失」，但不能
// 读到 Cookie 等敏感值。脱敏只作用于脚本视图，实际转发的头保持原值。
const wsHandshakeRedactedHeaderValue = "[redacted]"

// wsHandshakeHeaderLine 是上游 101 响应头里的一行。
//
// raw 保留原始行（含行尾换行符）用于无损重组；name/value 是解析结果，
// 只在改写与快照构造时使用。ok 为 false 表示该行不是合法头行（畸形行
// 由 sanitize 阶段放行原样中继，改写阶段不得触碰）。
type wsHandshakeHeaderLine struct {
	raw   string
	name  string
	value string
	ok    bool
}

// wsHandshakeHeaderBlock 是有序的响应头行块与终止空行。
//
// 保持行序与重复头是必须的：Set-Cookie 等头不能合并成单值，改写只能
// 逐行进行。eol 是终止空行的换行序列，sanitize 之后固定为 "\r\n"，
// 保留字段是为了不假设上游分隔符。
type wsHandshakeHeaderBlock struct {
	lines []wsHandshakeHeaderLine
	eol   string
}

/**
 * parseWSHandshakeResponseHeaderBlock 把上游 101 响应头原始串解析成行块。
 *
 * 解析口径与 sanitizeWebSocketUpgradeResponseHeaders 完全一致：按 '\n'
 * 切行、空行（"\r\n" 或 "\n"）终止、其余行交给 splitHTTPHeaderLine。
 * 保持同一口径是重组正确的前提。
 *
 * @param raw 已清洗的上游响应头原始串。
 * @return 行块；无头行时返回带默认终止序列的空块。
 */
func parseWSHandshakeResponseHeaderBlock(raw string) wsHandshakeHeaderBlock {
	block := wsHandshakeHeaderBlock{eol: "\r\n"}
	for len(raw) > 0 {
		line := raw
		if idx := strings.IndexByte(raw, '\n'); idx >= 0 {
			line = raw[:idx+1]
			raw = raw[idx+1:]
		} else {
			raw = ""
		}
		if line == "\r\n" || line == "\n" {
			block.eol = line
			break
		}
		name, value, ok := splitHTTPHeaderLine(line)
		block.lines = append(block.lines, wsHandshakeHeaderLine{
			raw:   line,
			name:  name,
			value: value,
			ok:    ok,
		})
	}
	return block
}

/**
 * render 把行块重组为可写给客户端的响应头串。
 *
 * @return 逐行原样 + 终止空行的响应头串。
 */
func (b wsHandshakeHeaderBlock) render() string {
	var out strings.Builder
	for _, line := range b.lines {
		out.WriteString(line.raw)
	}
	out.WriteString(b.eol)
	return out.String()
}

/**
 * headerMaps 构造脚本快照的双视图。
 *
 * 小写视图供脚本按规范化名读取，原始视图保留上游大小写；两者对敏感头
 * 都替换为脱敏占位符，与代理层 responseHeadersLower/responseHeadersRaw
 * 的隐私边界一致。重复头按「后值覆盖」语义，与 Hertz Header.VisitAll
 * 对多值头的既有快照行为一致。
 *
 * @return 小写归一视图与原始大小写视图。
 */
func (b wsHandshakeHeaderBlock) headerMaps() (map[string]string, map[string]string) {
	lower := make(map[string]string, len(b.lines))
	raw := make(map[string]string, len(b.lines))
	for _, line := range b.lines {
		if !line.ok {
			continue
		}
		value := line.value
		if pluginenv.SensitiveHeader(line.name) {
			value = wsHandshakeRedactedHeaderValue
		}
		lower[strings.ToLower(line.name)] = value
		raw[line.name] = value
	}
	return lower, raw
}

/**
 * wsHandshakeHeaderRewriteAllowed 报告脚本是否可以改写指定响应头。
 *
 * 逐跳头与长度类头由 pluginenv 的响应头黑名单统一管理；这里额外拒绝
 * Sec-WebSocket-Extensions：帧泵用它的存在性决定 RSV1 是否必须为 0
 * （RFC 6455 §5.2），脚本改写会让客户端与帧泵对帧级扩展的认识错位。
 *
 * @param name 头名。
 * @return 允许改写时为 true。
 */
func wsHandshakeHeaderRewriteAllowed(name string) bool {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return false
	}
	if pluginenv.IsForbiddenResponseHeader(trimmed) {
		return false
	}
	return !strings.EqualFold(trimmed, "Sec-WebSocket-Extensions")
}

/**
 * applyResponseHeaderRewrites 把脚本的头变更应用到行块。
 *
 * 删除先于设置：同一计划里既删又设时，设置生效（与 HTTP 响应路径
 * 「先删后设」的落地顺序一致）。被禁止的头静默跳过，不中断其余改写。
 *
 * @param set  要新增或覆盖的头。
 * @param del  要删除的头名。
 */
func (b *wsHandshakeHeaderBlock) applyResponseHeaderRewrites(set map[string]string, del []string) {
	for _, name := range del {
		if !wsHandshakeHeaderRewriteAllowed(name) {
			continue
		}
		b.deleteHeader(name)
	}
	for name, value := range set {
		if !wsHandshakeHeaderRewriteAllowed(name) {
			continue
		}
		b.setHeader(name, value)
	}
}

/**
 * setHeader 用单行表达指定头。
 *
 * 语义与 net/http Header.Set 一致：第一处匹配行的值被替换、其余同名行
 * 删除；没有匹配行时追加到块尾。值里出现 CR/LF 时整体放弃改写——行块
 * 是逐字节写给客户端的，注入换行可以伪造任意响应头。
 *
 * @param name  头名。
 * @param value 新值。
 */
func (b *wsHandshakeHeaderBlock) setHeader(name, value string) {
	if strings.ContainsAny(value, "\r\n") {
		return
	}
	ending := b.eol
	replaced := false
	kept := make([]wsHandshakeHeaderLine, 0, len(b.lines)+1)
	for _, line := range b.lines {
		if !line.ok || !strings.EqualFold(line.name, name) {
			kept = append(kept, line)
			continue
		}
		if replaced {
			continue
		}
		replaced = true
		ending = wsHandshakeHeaderLineEnding(line.raw)
		kept = append(kept, wsHandshakeHeaderLine{
			raw:   name + ": " + value + ending,
			name:  name,
			value: value,
			ok:    true,
		})
	}
	if !replaced {
		kept = append(kept, wsHandshakeHeaderLine{
			raw:   name + ": " + value + ending,
			name:  name,
			value: value,
			ok:    true,
		})
	}
	b.lines = kept
}

/**
 * deleteHeader 删除所有同名头行。
 *
 * @param name 头名，大小写不敏感。
 */
func (b *wsHandshakeHeaderBlock) deleteHeader(name string) {
	kept := make([]wsHandshakeHeaderLine, 0, len(b.lines))
	for _, line := range b.lines {
		if line.ok && strings.EqualFold(line.name, name) {
			continue
		}
		kept = append(kept, line)
	}
	b.lines = kept
}

/**
 * wsHandshakeHeaderLineEnding 提取原始行的换行序列。
 *
 * @param raw 含行尾的原始行。
 * @return 该行的换行序列；无法识别时回退为 "\r\n"。
 */
func wsHandshakeHeaderLineEnding(raw string) string {
	switch {
	case strings.HasSuffix(raw, "\r\n"):
		return "\r\n"
	case strings.HasSuffix(raw, "\n"):
		return "\n"
	}
	return "\r\n"
}

/**
 * wsHandshakeScriptBlockError 表示响应阶段脚本终止了本次 WS 握手。
 *
 * 错误在 101 写给客户端之前返回，因此 handler 仍可写标准错误页；handler
 * 通过 wsHandshakeScriptRejection 识别后补写安全事件，避免脚本阻断在审计
 * 中失声。携带完整裁决是为了让审计字段与管理端筛选沿用同一套词汇。
 */
type wsHandshakeScriptBlockError struct {
	// Verdict 是脚本给出的终止裁决。
	Verdict action.Result
}

// Error 实现 error 接口，说明稳定可断言。
func (e *wsHandshakeScriptBlockError) Error() string {
	if e == nil {
		return "websocket handshake blocked by response script"
	}
	if e.Verdict.MatchDesc != "" {
		return "websocket handshake blocked by response script: " + e.Verdict.MatchDesc
	}
	return "websocket handshake blocked by response script"
}

/**
 * wsHandshakeScriptRejection 从错误链中提取握手响应脚本裁决。
 *
 * @param err 转发链路返回的错误。
 * @return 终止裁决详情；不是该类型时返回 nil。
 */
func wsHandshakeScriptRejection(err error) *wsHandshakeScriptBlockError {
	var target *wsHandshakeScriptBlockError
	if errors.As(err, &target) {
		return target
	}
	return nil
}

/**
 * wsHandshakeResponseJSSnapshot 构造真实 101 握手的 JS 响应快照。
 *
 * 与帧路径的伪快照不同：响应头是上游实际下发的头（改写后的当前形态），
 * 响应体为空（101 无体），状态码固定 101。请求侧字段与帧路径同源，内置
 * 判定直接取握手请求已挂载的视图。
 *
 * @param reqCtx      握手请求的管道上下文。
 * @param c           Hertz 请求上下文。
 * @param rt          站点运行时快照。
 * @param env         统一环境快照。
 * @param verdictView 握手请求的内置判定视图。
 * @param block       当前响应头行块。
 * @return JavaScript 响应快照。
 */
func wsHandshakeResponseJSSnapshot(
	reqCtx *pipeline.RequestCtx,
	c *app.RequestContext,
	rt snapshot.SiteRuntime,
	env pluginenv.Env,
	verdictView proxy.ResponseStageVerdictView,
	block wsHandshakeHeaderBlock,
) jsplugin.ResponseSnapshot {
	headers, rawHeaders := block.headerMaps()
	return jsplugin.ResponseSnapshot{
		RequestID:        reqCtx.RequestID,
		SiteID:           rt.Site.ID,
		Status:           http.StatusSwitchingProtocols,
		Path:             string(c.Path()),
		ContentType:      headers["content-type"],
		Body:             "",
		Headers:          headers,
		RawHeaders:       rawHeaders,
		Method:           string(c.Method()),
		RawQuery:         string(c.URI().QueryString()),
		ClientIP:         clientIPString(reqCtx),
		RequestHeaders:   cloneStringMap(reqCtx.Headers),
		RequestHost:      string(c.Host()),
		RequestUserAgent: string(c.UserAgent()),
		ContentLength:    0,
		BodyTruncated:    false,
		TLS:              env.TLS,
		Geo:              env.Geo,
		Verdict:          proxy.JSReviewVerdictPtr(verdictView.Verdict),
		ObserveHits:      proxy.JSReviewVerdicts(verdictView.ObserveHits),
	}
}

/**
 * wsHandshakeLuaResponseView 构造真实 101 握手的 Lua 响应阶段视图。
 *
 * 字段来源与 JS 快照一致；响应体为空、长度声明为 0，脚本的响应体改写
 * 在握手路径没有落地通道，只有裁决与头改写生效。
 *
 * @param reqCtx      握手请求的管道上下文。
 * @param c           Hertz 请求上下文。
 * @param rt          站点运行时快照。
 * @param env         统一环境快照。
 * @param verdictView 握手请求的内置判定视图。
 * @param block       当前响应头行块。
 * @return 中立响应阶段视图。
 */
func wsHandshakeLuaResponseView(
	reqCtx *pipeline.RequestCtx,
	c *app.RequestContext,
	rt snapshot.SiteRuntime,
	env pluginenv.Env,
	verdictView proxy.ResponseStageVerdictView,
	block wsHandshakeHeaderBlock,
) proxy.LuaResponseStageView {
	headers, rawHeaders := block.headerMaps()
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
		Status:                http.StatusSwitchingProtocols,
		ResponseContentType:   headers["content-type"],
		ResponseHeaders:       headers,
		ResponseRawHeaders:    rawHeaders,
		Body:                  "",
		ResponseContentLength: 0,
		BodyTruncated:         false,
		Verdict:               verdictView.Verdict,
		ObserveHits:           verdictView.ObserveHits,
		Env:                   env,
	}
}

/**
 * applyWSHandshakeResponseScripts 在 101 写回客户端之前执行响应阶段脚本。
 *
 * 无响应脚本时原样返回上游头串，握手行为与接入本通道之前逐字节一致。
 * 有脚本时按「JS 响应脚本 → Lua response 脚本」顺序执行，前一步的头改写
 * 对后一步可见；脚本明确给出终止裁决且站点 WS 响应侧配置为中断时返回
 * wsHandshakeScriptBlockError，调用方不得再写 101。
 *
 * 降级语义：ResponseIntercept=false（站点默认 observe）时终止裁决降级为
 * 观察命中并继续，与帧泵对服务端方向的处置完全一致；失败语义沿用各自
 * 引擎的既有约定（JS 按脚本 failure_mode，Lua fail-open）。
 *
 * @param ctx         请求生命周期上下文。
 * @param reqID       请求 ID。
 * @param clientIP    已解析的客户端 IP。
 * @param c           Hertz 请求上下文。
 * @param rt          站点运行时快照。
 * @param eng         WAF 引擎，可为 nil。
 * @param detectState 主请求升级前确定的帧检测状态。
 * @param rawHeaders  已清洗的上游 101 响应头原始串。
 * @return 改写后的响应头串与终止错误。
 */
func applyWSHandshakeResponseScripts(
	ctx context.Context,
	reqID string,
	clientIP net.IP,
	c *app.RequestContext,
	rt snapshot.SiteRuntime,
	eng *engine.Engine,
	detectState wsFrameDetectionState,
	rawHeaders string,
) (string, error) {
	runtime := resolveWSFrameResponseRuntime(eng, rt.Site.ID)
	if !runtime.configured() {
		return rawHeaders, nil
	}
	responseIntercept := wsInspectionPolicyForRuntime(rt).ResponseIntercept

	reqCtx := newWSFrameRequestCtx(ctx, reqID, clientIP, c, rt, detectState, nil)
	defer pipeline.ReleaseCtx(reqCtx)
	// newWSFrameRequestCtx 面向帧消息，把请求体内容类型固定为
	// application/octet-stream。握手是真实 HTTP 请求且没有请求体，脚本看到
	// 的必须是请求自身的 Content-Type，否则按内容类型分支的脚本会在握手
	// 路径上误判。请求头映射已由 populateRequestCtxHeaders 填好，这里只
	// 对齐单值字段。
	reqCtx.Body = nil
	reqCtx.ContentType = string(c.Request.Header.ContentType())

	env := wsFrameResponseEnv(c, reqCtx, rt, eng)
	verdictView := responseStageVerdictFromRequestContext(c, rt.Site.ID)
	block := parseWSHandshakeResponseHeaderBlock(rawHeaders)
	var observeHits []action.Result
	// 降级为观察命中的裁决必须留痕：握手的 101 会照常写出，只有日志能
	// 说明某条响应脚本认为这次握手命中。defer 保证脚本给出终止裁决、
	// 提前返回错误时已累积的观察命中同样不丢。字段集与帧泵 logAttrs
	// 对齐，不输出 MatchDesc——脚本 message 可能携带业务数据。
	defer func() {
		for _, hit := range observeHits {
			slog.Default().WarnContext(ctx, "websocket handshake response script verdict observed",
				slog.String("request_id", reqID),
				slog.String("phase", hit.Phase),
				slog.String("action", string(action.Normalize(hit.Type))),
				slog.Uint64("rule_id", uint64(hit.RuleID)),
				slog.String("rule_id_str", hit.RuleIDStr),
				slog.String("rule_name", hit.RuleName),
			)
		}
	}()

	if len(runtime.jsScripts) > 0 {
		for _, script := range runtime.jsScripts {
			snapshot := wsHandshakeResponseJSSnapshot(reqCtx, c, rt, env, verdictView, block)
			plan, err := executeWSFrameJSResponseScript(ctx, runtime.jsExecutor, script, snapshot, env)
			if err != nil {
				jsplugin.ObserveScriptFault(runtime.jsExecutor, script, store.JSStageResponse, err)
				if script.FailureMode() == store.JSFailureModeClosed {
					// fail-closed 构造的是终止裁决，同样服从响应侧策略：未配置
					// 中断时降级为观察命中并继续后续阶段，不能在小帧脚本失败时
					// 绕过 ResponseIntercept 静默关链。
					if terminal, taken := wsFrameAccumulateScriptVerdict(
						wsFrameJSResponseFailClosedVerdict(script), responseIntercept, &observeHits); taken {
						return "", &wsHandshakeScriptBlockError{Verdict: terminal}
					}
				}
				continue
			}
			// 头改写先落地：后续脚本与 Lua 阶段看到的就是改写后的视图，
			// 与 HTTP 响应脚本逐脚本刷新快照的语义一致。
			block.applyResponseHeaderRewrites(plan.SetHeaders, plan.DeleteHeaders)
			verdict, ok := wsFrameJSResponseVerdict(script, plan)
			if !ok {
				continue
			}
			if terminal, taken := wsFrameAccumulateScriptVerdict(verdict, responseIntercept, &observeHits); taken {
				return "", &wsHandshakeScriptBlockError{Verdict: terminal}
			}
		}
	}

	if runtime.luaEngine != nil {
		luaRuntime := luaResponseStageRuntime{Engine: runtime.luaEngine, Env: env, Log: slog.Default()}
		view := wsHandshakeLuaResponseView(reqCtx, c, rt, env, verdictView, block)
		decision := executeLuaResponseStage(ctx, luaRuntime, view)
		block.applyResponseHeaderRewrites(decision.SetHeaders, decision.DeleteHeaders)
		if verdict, ok := wsFrameLuaResponseVerdict(decision); ok {
			if terminal, taken := wsFrameAccumulateScriptVerdict(verdict, responseIntercept, &observeHits); taken {
				return "", &wsHandshakeScriptBlockError{Verdict: terminal}
			}
		}
	}
	return block.render(), nil
}
