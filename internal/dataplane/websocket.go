package dataplane

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cloudwego/hertz/pkg/app"

	"My-OpenWaf/internal/core/action"
	"My-OpenWaf/internal/core/engine"
	"My-OpenWaf/internal/core/pipeline"
	"My-OpenWaf/internal/core/rules"
	dpmetrics "My-OpenWaf/internal/dataplane/metrics"
	"My-OpenWaf/internal/pluginenv"
	"My-OpenWaf/internal/proxy"
	"My-OpenWaf/internal/security"
	"My-OpenWaf/internal/snapshot"
	"My-OpenWaf/internal/store"
	"My-OpenWaf/internal/upstream"
)

const wsInspectFrameLimit = 4096
const websocketUpstreamResponseHeaderLimit = 1 << 20

// wsSecurityEventCategory 是 WS 帧检测终止命中的审计事件分类。
// 与 HTTP 管道命中共用 SecurityEvent 流，按分类过滤即可只看 WebSocket 命。
const wsSecurityEventCategory = "websocket_message"

// IsWebSocketUpgrade 检查请求是否为 WebSocket 升级握手。
func IsWebSocketUpgrade(c *app.RequestContext) bool {
	return strings.EqualFold(string(c.GetHeader("Upgrade")), "websocket") &&
		headerContainsToken(c.GetHeader("Connection"), []byte("upgrade"))
}

// WebSocket 握手头检查的稳定 reason 常量：命中即拒绝握手并写入审计。
// 取值稳定，供测试断言与管理端筛选；语义见 validateWebSocketHandshakeHeaders。
const (
	// wsHandshakeKeyMissing 表示 Sec-WebSocket-Key 缺失。
	wsHandshakeKeyMissing = "sec_websocket_key_missing"
	// wsHandshakeKeyInvalid 表示 Sec-WebSocket-Key 不是 16 字节的 base64。
	wsHandshakeKeyInvalid = "sec_websocket_key_invalid"
	// wsHandshakeKeyDuplicate 表示存在多条 Sec-WebSocket-Key 头行。
	wsHandshakeKeyDuplicate = "sec_websocket_key_duplicate"
	// wsHandshakeVersionMissing 表示 Sec-WebSocket-Version 缺失。
	wsHandshakeVersionMissing = "sec_websocket_version_missing"
	// wsHandshakeVersionInvalid 表示 Sec-WebSocket-Version 取值不是 13。
	wsHandshakeVersionInvalid = "sec_websocket_version_invalid"
	// wsHandshakeVersionDuplicate 表示存在多条 Sec-WebSocket-Version 头行。
	wsHandshakeVersionDuplicate = "sec_websocket_version_duplicate"
	// wsHandshakeUpgradeDuplicate 表示存在多条 Upgrade 头行。
	wsHandshakeUpgradeDuplicate = "upgrade_duplicate"
	// wsHandshakeConnDuplicate 表示存在多条 Connection 头行。
	wsHandshakeConnDuplicate = "connection_duplicate"
	// wsHandshakeBodyConflict 表示升级声明与请求体头（非 0 CL 或 TE）并存。
	wsHandshakeBodyConflict = "body_header_conflict"
	// wsHandshakeProxyConnection 表示 Proxy-Connection 携带 upgrade token。
	wsHandshakeProxyConnection = "proxy_connection_injection"
	// wsUpstreamAcceptMissing 表示上游 101 响应缺少 Sec-WebSocket-Accept。
	wsUpstreamAcceptMissing = "sec_websocket_accept_missing"
	// wsUpstreamAcceptDuplicate 表示上游 101 响应有多条 Sec-WebSocket-Accept。
	wsUpstreamAcceptDuplicate = "sec_websocket_accept_duplicate"
	// wsUpstreamAcceptMismatch 表示上游 accept 与本次握手发出的 key 不匹配。
	wsUpstreamAcceptMismatch = "sec_websocket_accept_mismatch"
)

// webSocketAcceptGUID 是 RFC 6455 §1.3 规定的握手固定 GUID。
const webSocketAcceptGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

// wsHandshakeCheckResult 是一次 WebSocket 握手头检查的判定结果。
type wsHandshakeCheckResult struct {
	// Reason 稳定原因常量；空串表示握手头合规。
	Reason string
	// Detail 人读诊断描述（含被检查头形态），只进安全日志，不进审计事件。
	Detail string
}

/**
 * isValidWebSocketKey 校验 Sec-WebSocket-Key 是否为 16 字节随机值的 base64 编码。
 *
 * 容忍省略 padding 的 raw 变体：部分客户端生成 key 时不补齐 padding，
 * 但值本身仍是 16 字节随机数的标准 base64 字母表编码。
 *
 * @param value 头值。
 * @return 解码后恰好 16 字节时返回 true。
 */
func isValidWebSocketKey(value string) bool {
	trimmed := strings.TrimSpace(value)
	decoded, err := base64.StdEncoding.DecodeString(trimmed)
	if err != nil {
		decoded, err = base64.RawStdEncoding.DecodeString(trimmed)
	}
	return err == nil && len(decoded) == 16
}

/**
 * computeWebSocketAccept 按 RFC 6455 §4.2.2 计算上游应返回的 accept 值。
 *
 * @param key 握手请求中写出的 Sec-WebSocket-Key 原值。
 * @return base64(SHA1(key + GUID))。
 */
func computeWebSocketAccept(key string) string {
	sum := sha1.Sum([]byte(strings.TrimSpace(key) + webSocketAcceptGUID))
	return base64.StdEncoding.EncodeToString(sum[:])
}

/**
 * canonicalWebSocketKey 把 key 解码为 16 字节后重新做标准 base64 编码。
 *
 * 只用于 accept 校验的兼容分支：部分上游先把 key 解码再规范编码，随后
 * 用规范值参与 accept 计算；正面对照仍是按原值计算（RFC 6455 §4.2.2）。
 *
 * @param key 握手请求中写出的 Sec-WebSocket-Key。
 * @return 规范编码值；无法解码为 16 字节时 ok 为 false。
 */
func canonicalWebSocketKey(key string) (string, bool) {
	trimmed := strings.TrimSpace(key)
	decoded, err := base64.StdEncoding.DecodeString(trimmed)
	if err != nil {
		decoded, err = base64.RawStdEncoding.DecodeString(trimmed)
	}
	if err != nil || len(decoded) != 16 {
		return "", false
	}
	return base64.StdEncoding.EncodeToString(decoded), true
}

/**
 * validateWebSocketUpgradeAccept 校验上游 101 响应的 Sec-WebSocket-Accept。
 *
 * 校验目的不是策略判断，而是确认「回话的上游确实处理了本次握手」：
 * accept 由本端发出的 key 唯一确定，缺失、重复或不匹配都说明上游响应
 * 与本连接不对应（串流、缓存投毒、错误后端或中间人），继续中继会把
 * 帧流接到错误对端。
 *
 * key 为空时返回放行：ForwardWebSocket 的兼容/测试调用路径可能没有
 * Sec-WebSocket-Key（生产 h1 升级已由 validateWebSocketHandshakeHeaders
 * 拒绝缺失 key 的握手），此时无法也无需校验。
 *
 * @param rawHeaders 上游 101 的原始头行文本（每行以 CRLF 结尾）。
 * @param key        本次握手请求中写出的 Sec-WebSocket-Key。
 * @return 检查结果；Reason 为空串表示通过。
 */
func validateWebSocketUpgradeAccept(rawHeaders string, key string) wsHandshakeCheckResult {
	key = strings.TrimSpace(key)
	if key == "" {
		return wsHandshakeCheckResult{}
	}
	count := 0
	accept := ""
	for raw := rawHeaders; len(raw) > 0; {
		line := raw
		if idx := strings.IndexByte(raw, '\n'); idx >= 0 {
			line = raw[:idx+1]
			raw = raw[idx+1:]
		} else {
			raw = ""
		}
		name, value, ok := splitHTTPHeaderLine(strings.TrimRight(line, "\r\n"))
		if !ok || !strings.EqualFold(name, "Sec-WebSocket-Accept") {
			continue
		}
		count++
		accept = value
	}
	switch {
	case count == 0:
		return wsHandshakeCheckResult{Reason: wsUpstreamAcceptMissing, Detail: "upstream Sec-WebSocket-Accept is absent"}
	case count > 1:
		return wsHandshakeCheckResult{Reason: wsUpstreamAcceptDuplicate, Detail: "multiple upstream Sec-WebSocket-Accept header lines"}
	case accept == "":
		return wsHandshakeCheckResult{Reason: wsUpstreamAcceptMismatch, Detail: "upstream Sec-WebSocket-Accept is empty"}
	}
	if accept == computeWebSocketAccept(key) {
		return wsHandshakeCheckResult{}
	}
	if canonical, ok := canonicalWebSocketKey(key); ok && accept == computeWebSocketAccept(canonical) {
		return wsHandshakeCheckResult{}
	}
	return wsHandshakeCheckResult{Reason: wsUpstreamAcceptMismatch, Detail: "upstream Sec-WebSocket-Accept does not match Sec-WebSocket-Key"}
}

/**
 * wsUpstreamHandshakeError 表示上游 101 响应未通过代理侧握手校验。
 *
 * 由 ForwardWebSocket / bridgeH2ExtendedConnectToWebSocket 返回，
 * handler 用 wsUpstreamHandshakeRejection 识别后补写审计事件。
 */
type wsUpstreamHandshakeError struct {
	// Check 是失败的具体校验结果。
	Check wsHandshakeCheckResult
}

// Error 实现 error 接口，reason 稳定可断言。
func (e *wsUpstreamHandshakeError) Error() string {
	return "websocket upstream handshake rejected: reason=" + e.Check.Reason
}

/**
 * wsUpstreamHandshakeRejection 从错误链中提取上游握手校验失败。
 *
 * @param err 转发链路返回的错误。
 * @return 握手校验失败详情；不是该类型时返回 nil。
 */
func wsUpstreamHandshakeRejection(err error) *wsUpstreamHandshakeError {
	var target *wsUpstreamHandshakeError
	if errors.As(err, &target) {
		return target
	}
	return nil
}

/**
 * forwardedWebSocketKey 返回 h1 升级分支实际发往上游的 Sec-WebSocket-Key。
 *
 * buildWebSocketHandshakeRequest 在非合成模式下原样透传该头，因此可以
 * 用请求头值反推上游收到的 key。
 *
 * @param c Hertz 请求上下文。
 * @return 头值；缺失时为空串。
 */
func forwardedWebSocketKey(c *app.RequestContext) string {
	if c == nil {
		return ""
	}
	return strings.TrimSpace(string(c.GetHeader("Sec-WebSocket-Key")))
}

/**
 * validateWebSocketHandshakeHeaders 检查 WebSocket 升级握手的协议头合规性。
 *
 * 只检查 RFC 6455 §4.1/§4.2 与 RFC 7230 对握手请求明确规定、且各实现
 * 存在解析差异的项，全部为「解析差异/走私面」而不做策略判断：
 *
 *  1. Sec-WebSocket-Key：必须存在且唯一，值为 base64 编码的 16 字节随机数；
 *  2. Sec-WebSocket-Version：必须存在且唯一，值为 13；
 *  3. Upgrade / Connection：各允许一条头行（单行多 token 合法），重复
 *     头行说明对端或中间件在合并行为上存在差异，按协议违规拒绝；
 *  4. Upgrade: websocket 与请求体声明（非 0 Content-Length 或
 *     Transfer-Encoding）并存：握手请求没有请求体，并存是走私形态；
 *  5. Proxy-Connection 携带 upgrade token：非标准代理头注入。
 *
 * 合规浏览器握手（Chrome/Firefox/Safari/标准 WS 客户端）逐项放行；
 * Content-Length: 0 与 Proxy-Connection 的非 upgrade 值同样放行。
 *
 * 注意：本函数只适用于 h1 升级分支。h2 扩展 CONNECT（RFC 8441）没有
 * Sec-WebSocket-* 头，不得调用。
 *
 * @param c Hertz 请求上下文。
 * @return 检查结果；Reason 为空串表示放行。
 */
func validateWebSocketHandshakeHeaders(c *app.RequestContext) wsHandshakeCheckResult {
	if c == nil {
		return wsHandshakeCheckResult{}
	}
	header := &c.Request.Header

	// Sec-WebSocket-Key：存在性、唯一性与 base64/16 字节校验。
	keys := header.PeekAll("Sec-WebSocket-Key")
	switch {
	case len(keys) == 0:
		return wsHandshakeCheckResult{Reason: wsHandshakeKeyMissing, Detail: "Sec-WebSocket-Key is absent"}
	case len(keys) > 1:
		return wsHandshakeCheckResult{Reason: wsHandshakeKeyDuplicate, Detail: "multiple Sec-WebSocket-Key header lines"}
	}
	if !isValidWebSocketKey(string(keys[0])) {
		return wsHandshakeCheckResult{Reason: wsHandshakeKeyInvalid, Detail: "Sec-WebSocket-Key must be base64 of 16 bytes"}
	}

	// Sec-WebSocket-Version：存在性、唯一性与取值校验。
	versions := header.PeekAll("Sec-WebSocket-Version")
	switch {
	case len(versions) == 0:
		return wsHandshakeCheckResult{Reason: wsHandshakeVersionMissing, Detail: "Sec-WebSocket-Version is absent"}
	case len(versions) > 1:
		return wsHandshakeCheckResult{Reason: wsHandshakeVersionDuplicate, Detail: "multiple Sec-WebSocket-Version header lines"}
	}
	if strings.TrimSpace(string(versions[0])) != "13" {
		return wsHandshakeCheckResult{Reason: wsHandshakeVersionInvalid, Detail: "Sec-WebSocket-Version must be 13"}
	}

	// 重复 Upgrade / Connection：单行多 token 合法，多行重复是解析差异面。
	if upgrades := header.PeekAll("Upgrade"); len(upgrades) > 1 {
		return wsHandshakeCheckResult{Reason: wsHandshakeUpgradeDuplicate, Detail: "multiple Upgrade header lines"}
	}
	if connections := header.PeekAll("Connection"); len(connections) > 1 {
		return wsHandshakeCheckResult{Reason: wsHandshakeConnDuplicate, Detail: "multiple Connection header lines"}
	}

	// 请求体声明与升级并存：握手请求没有请求体。Content-Length: 0 不携带
	// 体，与部分合规客户端（语言运行时）一致，放行；非 0 与 chunked 都是
	// 走私形态。
	if header.ContentLength() > 0 {
		return wsHandshakeCheckResult{Reason: wsHandshakeBodyConflict, Detail: "Upgrade coexists with non-zero Content-Length"}
	}
	if len(header.Peek("Transfer-Encoding")) > 0 {
		return wsHandshakeCheckResult{Reason: wsHandshakeBodyConflict, Detail: "Upgrade coexists with Transfer-Encoding"}
	}

	// Proxy-Connection 注入：只拦携带 upgrade token 的形态（keep-alive 等
	// 历史遗留值不改变升级语义，放行以免误伤老旧代理链）。
	for _, value := range header.PeekAll("Proxy-Connection") {
		if headerContainsToken(value, []byte("upgrade")) {
			return wsHandshakeCheckResult{Reason: wsHandshakeProxyConnection, Detail: "Proxy-Connection carries upgrade token"}
		}
	}
	return wsHandshakeCheckResult{}
}

/**
 * isConnectRequest 报告入站请求是否为任意 CONNECT 请求。
 *
 * CONNECT 在 HTTP 语义上没有请求体：h2/h3 扩展 CONNECT 的流数据是隧道载荷，
 * HTTP/1.1 CONNECT 的后续字节同样属于隧道而非请求体。所有需要触碰请求体
 * （预读、快照、采样）的路径都必须跳过 CONNECT，否则会在隧道建立前阻塞在
 * 永不结束的流上。这里刻意不区分 ":protocol" 取值，与
 * IsH2ExtendedWebSocketConnect 的「仅 WebSocket 隧道」语义不同。
 *
 * 比较按 ASCII 大小写不敏感：标准方法名是全大写 CONNECT，但跳过预读属于
 * fail-open 方向（少扫一段体，不会误拦截），把非规范大小写也纳入更安全；
 * 方法违规本身仍由 proto:005 独立判定。
 *
 * @param c Hertz 请求上下文。
 * @return 请求方法为 CONNECT（大小写不敏感）时为 true。
 */
func isConnectRequest(c *app.RequestContext) bool {
	if c == nil {
		return false
	}
	return bytes.EqualFold(c.Method(), []byte(http.MethodConnect))
}

/**
 * IsH2ExtendedWebSocketConnect 报告入站请求是否为 RFC 8441 扩展 CONNECT
 * WebSocket 流：CONNECT 方法且 ":protocol" 伪头值为 "websocket"。
 *
 * RFC 8441 §4 只定义了 "websocket" 这一个 :protocol 取值，其他取值的扩展
 * CONNECT 不是 WebSocket 隧道，必须排除在 WS 升级与帧检测之外。:protocol
 * 是 token（理论大小写敏感），这里按大小写不敏感比较以兼容发送端差异。
 *
 * @param c Hertz 请求上下文。
 * @return 命中扩展 CONNECT WebSocket 时为 true。
 */
func IsH2ExtendedWebSocketConnect(c *app.RequestContext) bool {
	if !isConnectRequest(c) {
		return false
	}
	return strings.EqualFold(h2ProtoHeaderValue(c), "websocket")
}

// h2ProtoHeaderValue 返回 ":protocol" 伪头值；空串表示并非扩展 CONNECT。
func h2ProtoHeaderValue(c *app.RequestContext) string {
	if c == nil {
		return ""
	}
	return string(c.GetHeader(":protocol"))
}

// headerContainsToken 判断以逗号分隔的请求头值中是否含有指定 token。
func headerContainsToken(value []byte, token []byte) bool {
	for len(value) > 0 {
		part := value
		if comma := bytes.IndexByte(value, ','); comma >= 0 {
			part = value[:comma]
			value = value[comma+1:]
		} else {
			value = nil
		}
		part = bytes.TrimSpace(part)
		if asciiEqualFoldBytes(part, string(token)) {
			return true
		}
	}
	return false
}

/**
 * normalizeWebSocketUpstreamTarget 把上游基础 scheme 改写为其 WebSocket 形式：
 *
 *   - http     -> ws
 *   - https    -> wss
 *   - h2c      -> ws（明文 h2 prior knowledge，WebSocket 握手仍为 HTTP/1.1 明文）
 *   - tls/grpcs/grpc+tls/grpc+https -> wss（与 https 同语义，走 TLS 拨号）
 *   - grpc     -> ws（与 h2c 同语义）
 *
 * h3 不在此归一：QUIC 使用二进制帧而非 HTTP/1.1 明文握手，无法承载本函数
 * 之后的 WebSocket 握手；h3 upstream 应在调用方被排除出 WS 转发路径，
 * 不做静默重写。
 */
func normalizeWebSocketUpstreamTarget(target string) string {
	// RPC 别名必须优先于通用前缀替换：
	// grpc+https:// 这类别名包含 "https://" 子串，若先做通用替换会得到
	// "grpc+wss://"，别名此后永远无法匹配；tls/grpcs 同理。
	if transport, rest, ok := upstream.RPCUpstreamAliasForURL(target); ok {
		switch transport {
		case "https":
			return "wss://" + rest
		case "h2c":
			return "ws://" + rest
		}
	}
	target = strings.Replace(target, "http://", "ws://", 1)
	target = strings.Replace(target, "https://", "wss://", 1)
	target = strings.Replace(target, "h2c://", "ws://", 1)
	return target
}

// asciiEqualFoldBytes 以 ASCII 大小写不敏感的方式比较字节切片与字符串。
func asciiEqualFoldBytes(got []byte, want string) bool {
	if len(got) != len(want) {
		return false
	}
	for i, b := range got {
		if 'A' <= b && b <= 'Z' {
			b += 'a' - 'A'
		}
		if b != want[i] {
			return false
		}
	}
	return true
}

/**
 * wsFrameDetectionState 携带主请求在升级为 WebSocket 之前已确定的检测状态，
 * 供帧级检测复用，避免每帧重复消耗 anti_replay nonce 与请求级配额。
 *
 * 握手请求作为普通 HTTP 请求先走完整管道，帧检测随后为每条消息新建
 * pipeline.RequestCtx；不复制这三项会让帧检测脱离主请求已经做出的判定：
 *   - antiReplayConsumedNonce：主请求管道真正比较过的 X-Nonce 值，缺省会导致
 *     每帧重新 ValidateAndRotate，幂等窗口过后被判为重放并中断隧道；
 *   - skipPhases：脚本声明的跳过阶段与阶段顺序指令，缺省会让脚本对 WS 帧失效；
 *   - originalPath：入站原始路径，缺省会让 skip_path_by_phase 的双路径匹配
 *     退化为「改写后的最终路径」单路径匹配。
 */
type wsFrameDetectionState struct {
	antiReplayConsumedNonce string
	skipPhases              []string
	originalPath            string
	// extensionsAbsent 表示升级响应的 Sec-WebSocket-Extensions 为空，即握手
	// 已明确证明双方没有协商任何帧级扩展。
	//
	// RFC 6455 §5.2 要求「没有扩展定义时 RSV1 必须为 0」。旧实现不看协商
	// 结果，任何 RSV1 都触发解压，等于让未协商的「压缩」帧绕过按明文设计的
	// 检测。零值为 false（未证明），此时保持既有解压行为——只有各协议的握手
	// 分支在拿到上游响应头后才回填该字段，因此生产路径全部被覆盖，而直接
	// 构造帧泵的测试与兼容入口不受影响。
	extensionsAbsent bool
	// onBlockEvent 在帧检测给出终止动作时回调，把命中落进数据面的
	// SecurityEvent 审计流；nil 表示该装配点不产生审计事件（如兼容
	// 入口 inspectWebSocketClientFrames 或测试装配）。
	onBlockEvent func(direction wsDirection, opcode byte, size int, result action.Result)
}

/**
 * wsBlockEventSecurityEvent 把帧检测的终止命中投影为审计事件。
 *
 * 事件与 HTTP 管道命中同归 SecurityEvent 流，管理端无需另开 WebSocket 通道；
 * 消息净荷永不进入事件（MatchDesc 只带方向、opcode 与字节数，可折叠展示）。
 *
 * @param direction 命中帧的传播方向。
 * @param opcode    命中消息的帧类型。
 * @param size      实际送检的净荷字节数。
 * @param result    引擎给出的终止判定。
 * @return 可直接交给 recordSecurityEvent 的审计事件。
 */
func wsBlockEventSecurityEvent(rt snapshot.SiteRuntime, reqID, clientIP, host, path, method, userAgent string, direction wsDirection, opcode byte, size int, result action.Result) store.SecurityEvent {
	return store.SecurityEvent{
		SiteID:    rt.Site.ID,
		RequestID: reqID,
		ClientIP:  clientIP,
		Host:      host,
		Path:      path,
		Method:    method,
		UserAgent: userAgent,
		RuleID:    result.RuleID,
		RuleIDStr: result.RuleIDStr,
		RuleName:  result.RuleName,
		Phase:     result.Phase,
		Action:    string(action.Normalize(result.Type)),
		Category:  wsSecurityEventCategory,
		MatchPart: "body",
		MatchDesc: "websocket message blocked: direction=" + direction.String() + " opcode=" + strconv.Itoa(int(opcode)) + " inspected_bytes=" + strconv.Itoa(size),
	}
}

/**
 * wsFrameDetectionStateFromRequestCtx 从主请求的管道上下文提取帧检测复用状态。
 *
 * 仅在升级握手已通过完整请求管道之后调用。reqCtx 为 nil（手工构造的兼容
 * 路径）时返回零值，帧检测退化为不携带主请求状态的独立检测。
 *
 * @param reqCtx 主请求的管道上下文。
 * @return 供 WS 帧检测复用的状态快照。
 */
func wsFrameDetectionStateFromRequestCtx(reqCtx *pipeline.RequestCtx) wsFrameDetectionState {
	if reqCtx == nil {
		return wsFrameDetectionState{}
	}
	// 快照必须携带 anti_replay 阶段真正比较过的那一个值——X-Nonce 请求头，
	// 而不是 reqCtx.AntiReplayConsumedNonce（那是 Cookie nonce）。两者不同源：
	// 阶段以 X-Nonce 头去比对 AntiReplayConsumedNonce，因此只有把主请求的
	// X-Nonce 头值填回去，帧上下文才会命中 `nonce == AntiReplayConsumedNonce`
	// 的跳过分支。填错值会让每帧重新 ValidateAndRotate，8 秒幂等窗后
	// isReplay=true → intercept → 隧道中断。
	xNonce, _ := lookupRequestHeader(reqCtx, "x-nonce")
	return wsFrameDetectionState{
		antiReplayConsumedNonce: xNonce,
		// 复制切片：状态快照由帧检测持有，不与主请求上下文的池化复用
		// 共享底层数组。
		skipPhases:   append([]string(nil), reqCtx.SkipPhases...),
		originalPath: reqCtx.OriginalPath,
	}
}

/**
 * lookupRequestHeader 按小写键读取请求头，回退到大小写不敏感匹配。
 *
 * 主请求上下文由 populateRequestCtxHeaders 填充为小写键；测试或兼容路径
 * 可能手工构造非小写键，回退保证两条路径语义一致。
 *
 * @param reqCtx 管道上下文。
 * @param name   小写头名。
 * @return 头值与是否存在。
 */
func lookupRequestHeader(reqCtx *pipeline.RequestCtx, name string) (string, bool) {
	if reqCtx == nil || reqCtx.Headers == nil {
		return "", false
	}
	if value, ok := reqCtx.Headers[name]; ok {
		return value, true
	}
	for key, value := range reqCtx.Headers {
		if strings.EqualFold(key, name) {
			return value, true
		}
	}
	return "", false
}

/**
 * ForwardWebSocket 转发 WS 握手并检视文本/二进制帧。
 *
 * @param ctx         请求上下文。
 * @param reqID       请求 ID。
 * @param c           Hertz 请求上下文。
 * @param rt          站点运行时快照。
 * @param base        上游基础地址。
 * @param clientIP    已解析的客户端 IP。
 * @param eng         WAF 引擎。
 * @param metrics     数据面指标。
 * @param detectState 主请求升级前确定的帧检测状态。
 * @return 转发错误；帧级阻断已就地处置，返回 nil。
 */
func ForwardWebSocket(ctx context.Context, reqID string, c *app.RequestContext, rt snapshot.SiteRuntime, base string, clientIP net.IP, eng *engine.Engine, metrics *dpmetrics.Metrics, detectState wsFrameDetectionState) error {
	requestPath := string(c.Path())
	if forwardPath, ok := proxy.ForwardPath(c); ok {
		// 路径转发规则命中：WebSocket 握手行同样使用剥离前缀后的路径。
		requestPath = forwardPath
	}
	target := strings.TrimRight(base, "/") + requestPath
	q := c.URI().QueryString()
	if len(q) > 0 {
		target += "?" + string(q)
	}
	target = normalizeWebSocketUpstreamTarget(target)

	dialer := net.Dialer{Timeout: 10 * time.Second}
	host := hostFromURL(target)
	var upConn net.Conn
	var err error

	if strings.HasPrefix(strings.ToLower(target), "wss://") {
		upConn, err = tlsDialWebSocketUpstream(&dialer, host, rt)
	} else {
		upConn, err = dialer.Dial("tcp", host)
	}
	if err != nil {
		return err
	}
	defer upConn.Close()

	hdr, err := buildWebSocketHandshakeHeaders(c, pathAndQuery(target), host, strings.ToLower(strings.SplitN(target, "://", 2)[0]), rt, clientIP)
	if err != nil {
		return err
	}
	if _, err := io.WriteString(upConn, hdr); err != nil {
		return err
	}

	upReader := bufio.NewReader(upConn)
	statusLine, respHeaders, err := readHTTPResponseHead(upReader)
	if err != nil {
		return err
	}
	respHeaders, err = sanitizeWebSocketUpgradeResponseHeaders(respHeaders)
	if err != nil {
		return err
	}
	// 接受值必须对应本次发往上游的 key：否则中继的是另一条握手的帧流。
	// 校验在写回客户端之前完成，失败时客户端仍是干净的 502。
	if reject := validateWebSocketUpgradeAccept(respHeaders, forwardedWebSocketKey(c)); reject.Reason != "" {
		return &wsUpstreamHandshakeError{Check: reject}
	}
	// 响应阶段脚本接管：101 尚未写给客户端，脚本可以对这次握手给出终止
	// 裁决或改写响应头。调用顺序在上游协议校验之后：脚本看到的是「已确认
	// 合法的上游 101」，不得把畸形握手字段当可信输入；无脚本时本调用
	// 原样返回，握手行为与接入前逐字节一致。
	respHeaders, err = applyWSHandshakeResponseScripts(ctx, reqID, clientIP, c, rt, eng, detectState, respHeaders)
	if err != nil {
		return err
	}
	// 扩展协商结果在拿到上游 101 之后才确定，回填给帧泵：
	// 未协商任何扩展时，RSV1 必须为 0（RFC 6455 §5.2）。
	detectState.extensionsAbsent = wsExtensionsAbsent(httpHeaderFromRaw(respHeaders, "Sec-WebSocket-Extensions"))
	clientConn := c.GetConn()
	if _, err := io.WriteString(clientConn, statusLine); err != nil {
		return err
	}
	if _, err := io.WriteString(clientConn, respHeaders); err != nil {
		return err
	}

	if metrics != nil {
		metrics.RecordWebSocketConnectionStart()
		defer metrics.RecordWebSocketConnectionEnd()
	}

	// 在可写回的上游连接上保持 WS 保活：如果 TCP 保活穿透 NAT/防火墙
	// 超过之后仍难以为空档长链路与客户端保活，就在这里定时发 WS ping；
	// 客户端一侧的 ping 现在由帧泵原样转发给上游，由上游回 pong。
	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		// WS ping（FIN + opcode 9）；按 RFC 6455 客户端必须掩码，
		// 掩码位 + 全零掩码键对空负载不改变任何字节，兼容严格校验的
		// 上游实现（大部分服务器容忍未掩码 empty ping，此处一并合规）。
		ping := []byte{0x89, 0x80, 0x00, 0x00, 0x00, 0x00}
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if _, err := upConn.Write(ping); err != nil {
					return
				}
			}
		}
	}()

	policy := wsInspectionPolicyForRuntime(rt)
	err = runWSInspectionRelay(
		ctx,
		policy,
		reqID,
		clientIP,
		c,
		rt,
		eng,
		metrics,
		detectState,
		clientConn,
		clientConn,
		upReader,
		upConn,
		func() { _ = upConn.Close() },
		func() { _ = clientConn.Close() },
	)
	if errors.Is(err, errWebSocketInspectionBlocked) {
		// 帧级阻断已经通过关闭隧道完成处置，不向上层冒泡为上游错误，
		// 否则 handler 会尝试在已升级的连接上渲染 502 页面。
		return nil
	}
	return err
}

type wsUpstreamTLSConfigKey struct {
	serverName   string
	skipVerify   bool
	clientCertFP string
}

var (
	wsUpstreamTLSConfigMu  sync.RWMutex
	wsUpstreamTLSConfigMap = make(map[wsUpstreamTLSConfigKey]*tls.Config)
)

func wsUpstreamTLSConfig(rt snapshot.SiteRuntime) *tls.Config {
	cert, hasCert, err := upstream.UpstreamClientCertificate(rt)
	if err != nil {
		slog.Warn("ws upstream dial skipped client cert", slog.String("site_host", rt.Site.Host), slog.String("error", err.Error()))
		return nil
	}
	if !hasCert {
		return nil
	}

	key := wsUpstreamTLSConfigKey{
		serverName:   rt.Site.UpstreamTLSServerName,
		skipVerify:   rt.Site.UpstreamTLSSkipVerify,
		clientCertFP: upstream.UpstreamClientCertFingerprint(rt),
	}
	wsUpstreamTLSConfigMu.RLock()
	if cfg, ok := wsUpstreamTLSConfigMap[key]; ok {
		wsUpstreamTLSConfigMu.RUnlock()
		return cfg
	}
	wsUpstreamTLSConfigMu.RUnlock()

	cfg := upstream.HTTPSClientTLSConfigWithClientCert(key.serverName, key.skipVerify, cert, true)
	cfg.ClientSessionCache = tls.NewLRUClientSessionCache(32)

	wsUpstreamTLSConfigMu.Lock()
	defer wsUpstreamTLSConfigMu.Unlock()
	if existing, ok := wsUpstreamTLSConfigMap[key]; ok {
		return existing
	}
	wsUpstreamTLSConfigMap[key] = cfg
	return cfg
}

var tlsDialWebSocketUpstream = func(dialer *net.Dialer, host string, rt snapshot.SiteRuntime) (net.Conn, error) {
	if cfg := wsUpstreamTLSConfig(rt); cfg != nil {
		return tls.DialWithDialer(dialer, "tcp", host, cfg)
	}
	return upstream.TLSDialWithDialer(dialer, host, rt.Site.UpstreamTLSServerName, rt.Site.UpstreamTLSSkipVerify)
}

/**
 * wsHandshakeSynthesis 描述出站 h1 握手需要由代理自行合成的 RFC 6455 协商项。
 *
 * h2 扩展 CONNECT（RFC 8441 §5）的客户端不带 Upgrade、Connection 与
 * Sec-WebSocket-Key，桥接到 h1 ws 上游时必须由本端补齐；普通 h1 升级的
 * 客户端已自带这些头，零值表示完全保持既有透传语义。
 */
type wsHandshakeSynthesis struct {
	// upgrade 为 true 时丢弃客户端 Upgrade 并强制写入 Upgrade: websocket。
	upgrade bool
	// key 是合成模式下写入的 Sec-WebSocket-Key，必须为 16 字节的 base64 编码。
	key string
	// addVersion 为 true 且客户端未携带 Sec-WebSocket-Version 时补 13。
	addVersion bool
}

func buildWebSocketHandshakeHeaders(c *app.RequestContext, requestTarget string, upstreamHost string, upstreamProto string, rt snapshot.SiteRuntime, clientIP net.IP) (string, error) {
	return buildWebSocketHandshakeRequest(c, requestTarget, upstreamHost, upstreamProto, rt, clientIP, wsHandshakeSynthesis{})
}

/**
 * buildWebSocketHandshakeRequest 构造发往 h1 ws 上游的握手请求头。
 *
 * @param c              Hertz 请求上下文。
 * @param requestTarget  请求行中的 path+query。
 * @param upstreamHost   上游 host，用于解析 Host 头。
 * @param upstreamProto  上游 scheme（ws/wss），参与 X-Forwarded-Proto 推导。
 * @param rt             站点运行时快照。
 * @param clientIP       已解析的客户端 IP。
 * @param synth          合成项；零值表示 h1 升级的纯透传行为。
 * @return 完整的 h1 握手请求头串。
 */
func buildWebSocketHandshakeRequest(c *app.RequestContext, requestTarget string, upstreamHost string, upstreamProto string, rt snapshot.SiteRuntime, clientIP net.IP, synth wsHandshakeSynthesis) (string, error) {
	if synth.upgrade && !isValidWebSocketKey(synth.key) {
		return "", errors.New("websocket handshake synthesis requires a valid Sec-WebSocket-Key")
	}

	method := string(c.Method())
	if method == "" {
		method = http.MethodGet
	}

	var hdr strings.Builder
	hdr.WriteString(method)
	hdr.WriteByte(' ')
	hdr.WriteString(requestTarget)
	hdr.WriteString(" HTTP/1.1\r\n")
	clientVersionSeen := false
	connectionHeaderStripper := proxy.NewRequestConnectionHeaderStripper(c)
	c.Request.Header.VisitAll(func(k, v []byte) {
		// HTTP/2 与 HTTP/3 的伪头（如 ":protocol"）不是合法的 HTTP/1.1 头字段，
		// 转发到 h1 上游握手前必须丢弃。
		if len(k) > 0 && k[0] == ':' {
			return
		}
		key := strings.ToLower(string(k))
		switch key {
		case "host", "connection", "keep-alive", "proxy-connection", "te", "trailer", "transfer-encoding", "forwarded", "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto":
			return
		}
		// Upgrade 是 hop-by-hop 头，跨代理必须重建而不是透传：客户端原始值
		// 由下方按 RFC 6455 §4.1 统一写为 websocket。此前只在合成模式下跳过，
		// h1 路径依赖 Connection 令牌剥离顺带丢掉客户端 Upgrade，结果是出站
		// 握手既无客户端 Upgrade、也无重建值——严格上游按 §4.1 一律 400。
		if key == "upgrade" {
			return
		}
		if synth.upgrade {
			switch key {
			case "sec-websocket-key":
				// h2 扩展 CONNECT 客户端不带该头，由下方写入合成的 16 字节值。
				return
			case "sec-websocket-version":
				clientVersionSeen = true
			}
		}
		if connectionHeaderStripper.ShouldStrip(k) {
			return
		}
		hdr.Write(k)
		hdr.WriteString(": ")
		hdr.Write(v)
		hdr.WriteString("\r\n")
	})

	host, err := snapshot.ResolveOutboundHost(rt, upstreamHost, string(c.Host()))
	if err != nil {
		return "", err
	}
	origHost := string(c.Host())
	hdr.WriteString("Host: ")
	hdr.WriteString(host)
	hdr.WriteString("\r\n")
	hdr.WriteString("Connection: Upgrade\r\n")
	hdr.WriteString("Upgrade: websocket\r\n")
	if synth.upgrade {
		hdr.WriteString("Sec-WebSocket-Key: ")
		hdr.WriteString(synth.key)
		hdr.WriteString("\r\n")
		if synth.addVersion && !clientVersionSeen {
			hdr.WriteString("Sec-WebSocket-Version: 13\r\n")
		}
	}
	forwardingHeaders := make(http.Header)
	security.RebuildOutboundForwardingHeaders(forwardingHeaders, clientIP, origHost, rt.PreserveOriginalHost, security.TrustedInboundForwardedProto(c))
	for _, name := range []string{"X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto"} {
		if value := forwardingHeaders.Get(name); value != "" {
			hdr.WriteString(name)
			hdr.WriteString(": ")
			hdr.WriteString(value)
			hdr.WriteString("\r\n")
		}
	}
	hdr.WriteString("\r\n")
	return hdr.String(), nil
}

func webSocketForwardedProto(c *app.RequestContext, upstreamProto string) string {
	if v := trimRequestHeaderValue(c.GetHeader("X-Forwarded-Proto")); v != "" {
		return strings.ToLower(v)
	}
	if webSocketOriginHasHTTPSScheme(c.Request.Header.Peek("Origin")) {
		return "https"
	}
	if upstreamProto == "wss" {
		return "https"
	}
	return "http"
}

func webSocketOriginHasHTTPSScheme(raw []byte) bool {
	const httpsScheme = "https://"
	return len(raw) >= len(httpsScheme) && asciiEqualFoldBytes(raw[:len(httpsScheme)], httpsScheme)
}

/**
 * wsExtensionsAbsent 报告本次握手是否没有协商任何帧级扩展。
 *
 * 判据只看上游升级响应：`Sec-WebSocket-Extensions` 为空说明 permessage-deflate
 * 等扩展没有生效，此后任何 RSV1 置位的帧都违反 RFC 6455 §5.2。上游返回了
 * 非空扩展时一律按「已协商」处理（不再逐 token 校验是否被客户端提议），
 * 以免对不严格的上游实现误判违规而中断长连接。
 *
 * @param serverExtensions 升级响应里的 Sec-WebSocket-Extensions 取值。
 * @return true 表示未协商任何扩展。
 */
func wsExtensionsAbsent(serverExtensions string) bool {
	return strings.TrimSpace(serverExtensions) == ""
}

/**
 * sanitizeWebSocketUpgradeResponseHeaders 清洗上游 101 响应头。
 */
func sanitizeWebSocketUpgradeResponseHeaders(raw string) (string, error) {
	var connectionHeaders connectionHeaderTokensForWebSocket
	var lines []string
	hasWebSocketUpgrade := false
	hasConnectionUpgrade := false
	for len(raw) > 0 {
		line := raw
		if idx := strings.IndexByte(raw, '\n'); idx >= 0 {
			line = raw[:idx+1]
			raw = raw[idx+1:]
		} else {
			raw = ""
		}
		if line == "\r\n" || line == "\n" {
			break
		}
		name, value, ok := splitHTTPHeaderLine(line)
		if !ok {
			lines = append(lines, line)
			continue
		}
		if strings.EqualFold(name, "Connection") {
			if headerContainsToken([]byte(value), []byte("upgrade")) {
				hasConnectionUpgrade = true
			}
			connectionHeaders.add(value)
			continue
		}
		if strings.EqualFold(name, "Upgrade") && headerContainsToken([]byte(value), []byte("websocket")) {
			hasWebSocketUpgrade = true
		}
		lines = append(lines, line)
	}
	if !hasWebSocketUpgrade {
		return "", errors.New("websocket upstream handshake missing Upgrade: websocket")
	}
	if !hasConnectionUpgrade {
		return "", errors.New("websocket upstream handshake missing Connection: Upgrade")
	}

	var out strings.Builder
	for _, line := range lines {
		name, _, ok := splitHTTPHeaderLine(line)
		if ok && proxy.IsHopByHop(name) && !strings.EqualFold(name, "Upgrade") {
			continue
		}
		if ok && connectionHeaders.contains(name) && !strings.EqualFold(name, "Upgrade") {
			continue
		}
		// RFC 9110 §8.6：1xx 响应不得携带 Content-Length。上游 101 声明的长度
		// 会让部分客户端/中间解析器把升级后的 WS 帧流误读成响应体；h2 桥接
		// 路径（applyH2DirectUpstreamResponseHeaders）已排除长度类头，h1 与
		// 其同口径，避免两条桥接路径对同一上游响应产生不同的帧边界认识。
		if ok && strings.EqualFold(name, "Content-Length") {
			continue
		}
		out.WriteString(line)
	}
	out.WriteString("Connection: Upgrade\r\n\r\n")
	return out.String(), nil
}

type connectionHeaderTokensForWebSocket struct {
	inline [8]string
	extra  []string
	n      int
}

func (t *connectionHeaderTokensForWebSocket) add(raw string) {
	for len(raw) > 0 {
		part := raw
		if comma := strings.IndexByte(raw, ','); comma >= 0 {
			part = raw[:comma]
			raw = raw[comma+1:]
		} else {
			raw = ""
		}
		part = strings.Trim(part, " \t\r\n")
		if part == "" || t.contains(part) {
			continue
		}
		if t.n < len(t.inline) {
			t.inline[t.n] = part
			t.n++
			continue
		}
		t.extra = append(t.extra, part)
	}
}

func (t connectionHeaderTokensForWebSocket) contains(name string) bool {
	if name == "" || t.n == 0 && len(t.extra) == 0 {
		return false
	}
	for i := 0; i < t.n; i++ {
		if strings.EqualFold(name, t.inline[i]) {
			return true
		}
	}
	for _, token := range t.extra {
		if strings.EqualFold(name, token) {
			return true
		}
	}
	return false
}

func splitHTTPHeaderLine(line string) (string, string, bool) {
	idx := strings.IndexByte(line, ':')
	if idx <= 0 {
		return "", "", false
	}
	return strings.TrimSpace(line[:idx]), strings.TrimSpace(line[idx+1:]), true
}

/**
 * inspectWebSocketClientFrames 是客户端方向帧泵的兼容包装。
 *
 * 保留该入口供既有调用与测试使用；生产路径统一走
 * runWSInspectionRelay，以便双向检测与指标接入。
 *
 * @param ctx      请求上下文。
 * @param reqID    请求 ID。
 * @param clientIP 客户端 IP。
 * @param src      客户端字节流。
 * @param dst      上游字节流。
 * @param c        Hertz 请求上下文。
 * @param rt       站点运行时快照。
 * @param eng      WAF 引擎。
 * @param done     结果通道，恰好写入一次。
 */
func inspectWebSocketClientFrames(ctx context.Context, reqID string, clientIP net.IP, src net.Conn, dst net.Conn, c *app.RequestContext, rt snapshot.SiteRuntime, eng *engine.Engine, done chan<- error) {
	var result error
	defer func() { done <- result }()
	policy := wsInspectionPolicyForRuntime(rt)
	pump := &wsPump{
		src:       bufio.NewReaderSize(src, 32<<10),
		dst:       dst,
		direction: wsDirectionClientToServer,
		policy:    policy,
		// 该兼容入口不持有主请求上下文，按零值状态检测。
		inspect:  newWSMessageInspector(ctx, reqID, clientIP, c, rt, eng, policy, wsFrameDetectionState{}),
		log:      slog.Default(),
		reqID:    reqID,
		clientIP: clientIP,

		respondPing: true,
	}
	err := pump.run()
	if err != nil && !errors.Is(err, io.EOF) && !isNetClosed(err) && !errors.Is(err, errWebSocketInspectionBlocked) {
		result = err
	}
}

/**
 * wsFrameSkipPhases 在主请求已声明的跳过阶段之后追加帧检测的固定跳过项。
 *
 * rate_limit 与 bot_detection 按「请求」计量，而 WS 帧不是独立 HTTP 请求：
 * 每条消息（含响应方向）都走完整管道会重复消耗请求级配额，并把同一条连接
 * 的 bot 行为分按消息累加放大多倍。bot 行为分按连接计一次，不按消息计。
 *
 * @param declared 主请求管道已生效的跳过阶段。
 * @return 追加固定跳过项后的列表。
 */
func wsFrameSkipPhases(declared []string) []string {
	merged := make([]string, 0, len(declared)+2)
	merged = append(merged, declared...)
	merged = append(merged, pluginenv.SkipPhaseRateLimit, pluginenv.SkipPhaseBotDetection)
	return merged
}

/**
 * newWSFrameRequestCtx 构造单条 WS 消息检测所用的请求上下文。
 *
 * 除消息净荷外，其余判定依据全部继承主请求：anti_replay 已消费的 nonce、
 * 脚本声明的跳过阶段与顺序指令、入站原始路径。URL、请求头、Cookie 已由
 * 握手阶段的完整管道检测过，这里只把净荷作为请求体送入同一引擎。
 *
 * 调用方必须在检测结束后调用 pipeline.ReleaseCtx 归还上下文。
 *
 * @param ctx         请求生命周期上下文。
 * @param reqID       请求 ID。
 * @param clientIP    已解析的客户端 IP。
 * @param c           Hertz 请求上下文。
 * @param rt          站点运行时快照。
 * @param detectState 主请求升级前确定的检测状态。
 * @param payload     消息净荷。
 * @return 已填充字段、尚未执行管道的请求上下文。
 */
func newWSFrameRequestCtx(ctx context.Context, reqID string, clientIP net.IP, c *app.RequestContext, rt snapshot.SiteRuntime, detectState wsFrameDetectionState, payload []byte) *pipeline.RequestCtx {
	reqCtx := pipeline.AcquireCtx()
	reqCtx.Context = ctx
	reqCtx.RequestID = reqID
	reqCtx.Bind = rt.Bind
	reqCtx.ClientIP = clientIP
	reqCtx.Method = string(c.Method())
	reqCtx.Path = string(c.Path())
	reqCtx.OriginalPath = detectState.originalPath
	reqCtx.RawQuery = string(c.URI().QueryString())
	reqCtx.Host = string(c.Host())
	reqCtx.UserAgent = string(c.UserAgent())
	reqCtx.SiteID = rt.Site.ID
	rules.PopulateLuaQueryParams(reqCtx)
	reqCtx.AntiReplayTTL = rt.Site.AntiReplayTTL
	reqCtx.AntiReplayConsumedNonce = detectState.antiReplayConsumedNonce
	// 帧不是可回放的 HTTP 请求：脚本改写无法投递给上游，只读模式下改写整体
	// 丢弃、只保留裁决，与 JS 帧路径的只读执行语义一致。缺省（false）会让
	// Lua pre 改写就地污染帧上下文，使同帧后续内置检测看不到原始净荷。
	reqCtx.RequestMutationReadOnly = true
	reqCtx.Body = payload
	reqCtx.ContentType = "application/octet-stream"
	reqCtx.Protocol = reqInboundProtocol(c)
	// pipeline.ReleaseCtx 会清空 SkipPhases，注入必须发生在 AcquireCtx 之后、
	// eng.Process 之前。
	reqCtx.SetSkipPhases(wsFrameSkipPhases(detectState.skipPhases))
	if fp, ok := tlsFingerprintFromRequestContext(c); ok {
		reqCtx.TLS = fp
	}
	populateRequestCtxHeaders(reqCtx, c)
	return reqCtx
}

type wsFrame struct {
	Raw                []byte
	Opcode             byte
	Payload            []byte
	PayloadLen         uint64
	BufferedPayloadLen uint64
	// FIN 表示当前帧是否终结一条消息。
	FIN bool
	// RSV1 为 permessage-deflate 的压缩标记（仅首帧有效）。
	RSV1 bool
}

func readWSFrame(r io.Reader, payloadLimit int) (wsFrame, error) {
	var header [2]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return wsFrame{}, err
	}
	finOpcode := header[0]
	maskLen := header[1]
	opcode := finOpcode & 0x0F
	masked := maskLen&0x80 != 0
	payloadLen := uint64(maskLen & 0x7F)
	var ext []byte
	var ext2 [2]byte
	var ext8 [8]byte

	switch payloadLen {
	case 126:
		if _, err := io.ReadFull(r, ext2[:]); err != nil {
			return wsFrame{}, err
		}
		ext = ext2[:]
		payloadLen = uint64(binary.BigEndian.Uint16(ext2[:]))
	case 127:
		if _, err := io.ReadFull(r, ext8[:]); err != nil {
			return wsFrame{}, err
		}
		ext = ext8[:]
		payloadLen = binary.BigEndian.Uint64(ext8[:])
	}

	var maskKey [4]byte
	if masked {
		if _, err := io.ReadFull(r, maskKey[:]); err != nil {
			return wsFrame{}, err
		}
	}

	raw := make([]byte, 0, wsFrameRawPrefixCapacity(payloadLen, payloadLimit, masked, len(ext)))
	raw = append(raw, header[:]...)
	raw = append(raw, ext...)
	if masked {
		raw = append(raw, maskKey[:]...)
	}

	raw, decoded, bufferedPayloadLen, err := readWSPayloadPrefix(r, raw, payloadLen, payloadLimit, maskKey, masked)
	if err != nil {
		return wsFrame{}, err
	}
	return wsFrame{
		Raw:                raw,
		Opcode:             opcode,
		Payload:            decoded,
		PayloadLen:         payloadLen,
		BufferedPayloadLen: bufferedPayloadLen,
		FIN:                finOpcode&0x80 != 0,
		RSV1:               finOpcode&0x40 != 0,
	}, nil
}

func wsFrameRawPrefixCapacity(payloadLen uint64, payloadLimit int, masked bool, extLen int) int {
	capHint := 2 + extLen
	if masked {
		capHint += 4
	}
	if payloadLimit < 0 {
		payloadLimit = 0
	}
	bufferedPayloadLen := payloadLen
	if bufferedPayloadLen > uint64(payloadLimit) {
		bufferedPayloadLen = uint64(payloadLimit)
	}
	if bufferedPayloadLen > uint64(int(^uint(0)>>1)-capHint) {
		return capHint
	}
	return capHint + int(bufferedPayloadLen)
}

func readWSPayloadPrefix(r io.Reader, raw []byte, payloadLen uint64, payloadLimit int, maskKey [4]byte, masked bool) ([]byte, []byte, uint64, error) {
	if payloadLen > uint64(1<<63-1) {
		return nil, nil, 0, errors.New("websocket frame too large")
	}
	if payloadLimit < 0 {
		payloadLimit = 0
	}
	bufferedPayloadLen := payloadLen
	if bufferedPayloadLen > uint64(payloadLimit) {
		bufferedPayloadLen = uint64(payloadLimit)
	}
	if bufferedPayloadLen > uint64(int(^uint(0)>>1)) {
		return nil, nil, 0, errors.New("websocket frame too large")
	}
	payloadStart := len(raw)
	raw = append(raw, make([]byte, int(bufferedPayloadLen))...)
	payload := raw[payloadStart:]
	if _, err := io.ReadFull(r, payload); err != nil {
		return nil, nil, 0, err
	}
	decodedLen := len(payload)
	if decodedLen > payloadLimit {
		decodedLen = payloadLimit
	}
	decoded := payload[:decodedLen]
	if masked && decodedLen > 0 {
		decoded = append([]byte(nil), decoded...)
		for i := range decoded {
			decoded[i] ^= maskKey[i%4]
		}
	}
	return raw, decoded, bufferedPayloadLen, nil
}

func readHTTPResponseHead(r *bufio.Reader) (string, string, error) {
	statusLine, err := readHTTPResponseLineLimited(r, websocketUpstreamResponseHeaderLimit)
	if err != nil {
		return "", "", err
	}
	if statusCode := httpStatusCodeFromLine(statusLine); statusCode != http.StatusSwitchingProtocols {
		return "", "", fmt.Errorf("websocket upstream handshake failed with status %d", statusCode)
	}
	remaining := websocketUpstreamResponseHeaderLimit - len(statusLine)
	var headers bytes.Buffer
	for {
		line, err := readHTTPResponseLineLimited(r, remaining)
		if err != nil {
			return "", "", err
		}
		remaining -= len(line)
		headers.WriteString(line)
		if line == "\r\n" {
			break
		}
	}
	return statusLine, headers.String(), nil
}

func httpStatusCodeFromLine(line string) int {
	parts := strings.SplitN(line, " ", 3)
	if len(parts) < 2 {
		return 0
	}
	code, err := strconv.Atoi(strings.TrimSpace(parts[1]))
	if err != nil {
		return 0
	}
	return code
}

func readHTTPResponseLineLimited(r *bufio.Reader, remaining int) (string, error) {
	if remaining <= 0 {
		return "", errors.New("websocket upstream response headers too large")
	}
	line, err := r.ReadString('\n')
	if err != nil {
		return "", err
	}
	if len(line) > remaining {
		return "", errors.New("websocket upstream response headers too large")
	}
	return line, nil
}

func isNetClosed(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "closed") || strings.Contains(msg, "reset by peer")
}

func hostFromURL(u string) string {
	isWSS := strings.HasPrefix(u, "wss://")
	u = strings.TrimPrefix(u, "ws://")
	u = strings.TrimPrefix(u, "wss://")
	parts := strings.SplitN(u, "/", 2)
	host := parts[0]
	if !strings.Contains(host, ":") {
		if isWSS {
			host += ":443"
		} else {
			host += ":80"
		}
	}
	return host
}

func pathAndQuery(u string) string {
	for _, prefix := range []string{"ws://", "wss://", "http://", "https://"} {
		u = strings.TrimPrefix(u, prefix)
	}
	i := strings.Index(u, "/")
	if i < 0 {
		return "/"
	}
	return u[i:]
}
