package dataplane

import (
	"bufio"
	"bytes"
	"compress/flate"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"net"
	"strings"
	"unicode/utf8"

	"github.com/cloudwego/hertz/pkg/app"

	"My-OpenWaf/internal/core/action"
	"My-OpenWaf/internal/core/engine"
	"My-OpenWaf/internal/core/pipeline"
	"My-OpenWaf/internal/core/rules"
	dpmetrics "My-OpenWaf/internal/dataplane/metrics"
	"My-OpenWaf/internal/snapshot"
	"My-OpenWaf/internal/waf/jsplugin"
)

const (
	// wsDefaultMaxFrameBytes 是单帧净荷的默认检测上限（1 MiB）。
	wsDefaultMaxFrameBytes = 1 << 20
	// wsDefaultMaxMessageBytes 是分片重组后单条消息的默认检测上限（1 MiB）。
	wsDefaultMaxMessageBytes = 1 << 20
	// wsDefaultMaxFragments 是单条消息默认允许的最大分片数。
	wsDefaultMaxFragments = 128
	// wsInspectionHardLimit 是配置上限的硬顶，避免错误配置把内存放大到不可控。
	wsInspectionHardLimit = 16 << 20
	// wsMaxFragmentsHardLimit 是分片数配置的硬顶：分片重组为每个分片保留
	// 一份原始帧切片，分片数无界时帧头开销会随配置值无限放大。
	wsMaxFragmentsHardLimit = 1 << 16
	// wsDeflateWindowBytes 是 DEFLATE 滑动窗口大小（RFC 1951 固定 32 KiB）。
	wsDeflateWindowBytes = 32 << 10
	// wsMaxControlPayloadBytes 是 RFC 6455 规定的控制帧净荷上限。
	wsMaxControlPayloadBytes = 125
)

// errWebSocketInspectionBlocked 表示帧检测给出终止动作，调用方必须关闭隧道。
var errWebSocketInspectionBlocked = errors.New("websocket payload blocked by WAF")

// wsDirection 标识帧在隧道中的传播方向。
type wsDirection int

const (
	// wsDirectionClientToServer 是客户端发往服务端的方向。
	wsDirectionClientToServer wsDirection = iota
	// wsDirectionServerToClient 是服务端发往客户端的方向。
	wsDirectionServerToClient
)

// String 返回用于日志与指标的稳定方向名。
func (d wsDirection) String() string {
	if d == wsDirectionServerToClient {
		return "server_to_client"
	}
	return "client_to_server"
}

/**
 * wsInspectionPolicy 是单条 WebSocket 隧道的生效检测策略。
 *
 * 握手请求不在此处判定：它作为普通 HTTP 请求在 handler 中先走完整管道，
 * 本策略只约束升级后的数据帧。
 */
type wsInspectionPolicy struct {
	// Enabled 关闭时隧道退化为逐字节透明转发。
	Enabled bool
	// ResponseEnabled 控制是否解析并检测服务端→客户端方向的帧。
	ResponseEnabled bool
	// ResponseIntercept 为 true 时响应侧命中也中断隧道；默认 false 仅审计。
	ResponseIntercept bool
	// FrameLimit 是单帧净荷的检测上限。
	FrameLimit int
	// MessageLimit 是分片重组后单条消息的检测上限。
	MessageLimit int
	// MaxFragments 是单条消息允许的最大分片数。
	MaxFragments int
	// OverflowBlock 为 true 时超限直接阻断，否则截断检测后继续转发。
	OverflowBlock bool
}

// defaultWSInspectionPolicy 返回产品默认的帧检测策略。
func defaultWSInspectionPolicy() wsInspectionPolicy {
	return wsInspectionPolicy{
		Enabled:         true,
		ResponseEnabled: true,
		FrameLimit:      wsDefaultMaxFrameBytes,
		MessageLimit:    wsDefaultMaxMessageBytes,
		MaxFragments:    wsDefaultMaxFragments,
	}
}

/**
 * wsInspectionPolicyForRuntime 把站点生效保护配置归一化为帧检测策略。
 *
 * EffectiveProtection 为 nil 时返回产品默认值（快照缺失的手工构造场景）。
 * 数值字段 <=0 视为未配置，回落到默认值；超过硬顶时按硬顶截断，避免
 * 单连接内存随配置无界增长。
 *
 * @param rt 站点运行时快照。
 * @return 归一化后的帧检测策略。
 */
func wsInspectionPolicyForRuntime(rt snapshot.SiteRuntime) wsInspectionPolicy {
	p := defaultWSInspectionPolicy()
	cfg := rt.EffectiveProtection
	if cfg == nil {
		return p
	}
	p.Enabled = cfg.WebSocketInspectionEnabled
	p.ResponseEnabled = cfg.WebSocketResponseInspectionEnabled
	switch strings.ToLower(strings.TrimSpace(cfg.WebSocketResponseAction)) {
	case "intercept", "block", "drop":
		p.ResponseIntercept = true
	}
	p.FrameLimit = normalizeWSInspectLimit(cfg.WebSocketMaxFrameBytes, wsDefaultMaxFrameBytes)
	p.MessageLimit = normalizeWSInspectLimit(cfg.WebSocketMaxMessageBytes, wsDefaultMaxMessageBytes)
	p.MaxFragments = normalizeWSMaxFragments(cfg.WebSocketMaxFragments)
	switch strings.ToLower(strings.TrimSpace(cfg.WebSocketOverflowAction)) {
	case "block", "intercept", "drop":
		p.OverflowBlock = true
	}
	return p
}

// normalizeWSInspectLimit 把长度配置归一化到 (0, wsInspectionHardLimit]。
func normalizeWSInspectLimit(value int, fallback int) int {
	if value <= 0 {
		return fallback
	}
	if value > wsInspectionHardLimit {
		return wsInspectionHardLimit
	}
	return value
}

/**
 * normalizeWSMaxFragments 把分片数配置归一化到 (0, wsMaxFragmentsHardLimit]。
 *
 * @param value 配置的分片数上限；<=0 表示未配置。
 * @return 生效的分片数上限。
 */
func normalizeWSMaxFragments(value int) int {
	switch {
	case value <= 0:
		return wsDefaultMaxFragments
	case value > wsMaxFragmentsHardLimit:
		return wsMaxFragmentsHardLimit
	default:
		return value
	}
}

/**
 * wsMessageInspector 对一条已完成（或因超限被截断）的消息净荷执行检测。
 *
 * 返回完整的引擎结果：Action 决定是否终止隧道，ObserveHits 是同一消息内
 * 先产生的仅观察命中，用于指标与审计，不能因为最终动作是 Pass 就丢弃。
 * inspector 自身不得直接关闭连接。
 *
 * direction 决定脚本阶段：客户端方向执行 JS 请求阶段与 Lua pre，服务端
 * 方向执行 JS/Lua 响应阶段；两侧共享同一条内置检测链。
 */
type wsMessageInspector func(direction wsDirection, opcode byte, payload []byte) engine.ProcessResult

/**
 * newWSMessageInspector 复用请求检测链构造消息检测器。
 *
 * 握手阶段的 URL、请求头、Cookie 已由 handler 的完整管道检测过；这里把
 * 帧净荷作为请求体送入同一引擎，从而复用 OWASP、自定义规则与 Lua/JS
 * 请求阶段的既有能力。c 或 eng 为空时返回 nil，帧泵退化为只做重组与
 * 长度约束的透明转发。
 *
 * JS 请求阶段运行时在构造时解析一次：脚本列表来自当前快照，执行器来自
 * 引擎，二者都不随单条消息变化；快照热更新后新隧道的检测器会拿到新脚本。
 * Lua pre 不在此解析：它由引擎的阶段链在每次 Process 时读取当前 Lua 插件
 * 引擎执行，热替换后同样对新消息生效，因此不存在第二份脚本来源。
 *
 * 响应阶段运行时同样只解析一次。未配置任何响应阶段脚本时它保持零值，
 * 服务端方向与接入前逐位一致地只跑内置检测；配置后才改走
 * 「JS 响应阶段 → Lua response 阶段 → 内置检测」。
 *
 * @param ctx         请求上下文。
 * @param reqID       请求 ID，用于审计日志关联。
 * @param clientIP    已解析的客户端 IP。
 * @param c           Hertz 请求上下文（提供路径、头、TLS 指纹）。
 * @param rt          站点运行时快照。
 * @param eng         WAF 引擎。
 * @param policy      隧道生效检测策略（提供响应侧中断开关）。
 * @param detectState 主请求升级前确定的帧检测状态。
 * @return 消息检测器；依赖缺失时返回 nil。
 */
func newWSMessageInspector(ctx context.Context, reqID string, clientIP net.IP, c *app.RequestContext, rt snapshot.SiteRuntime, eng *engine.Engine, policy wsInspectionPolicy, detectState wsFrameDetectionState) wsMessageInspector {
	if eng == nil || c == nil {
		return nil
	}
	jsRuntime := resolveWSFrameJSRuntime(eng)
	responseRuntime := resolveWSFrameResponseRuntime(eng, rt.Site.ID)
	return func(direction wsDirection, _ byte, payload []byte) engine.ProcessResult {
		if direction == wsDirectionServerToClient && responseRuntime.configured() {
			return inspectWSFrameResponsePayload(ctx, reqID, clientIP, c, rt, eng, responseRuntime, policy.ResponseIntercept, detectState, payload)
		}
		return inspectWSFramePayload(ctx, reqID, clientIP, c, rt, eng, jsRuntime, detectState, payload)
	}
}

/**
 * wsFrameJSRuntime 是帧消息检测可用的 JS 请求阶段运行时。
 *
 * scripts 为空表示站点未配置请求阶段脚本，帧检测完全跳过脚本阶段；
 * executor 为 nil 而 scripts 非空表示运行时不具备执行能力（如未启用
 * QuickJS 的构建），此时按脚本自身的 failure_mode 处理，与主请求管道
 * 的失败语义一致。
 */
type wsFrameJSRuntime struct {
	scripts  []*jsplugin.Script
	executor jsplugin.Executor
}

/**
 * resolveWSFrameJSRuntime 从引擎解析帧检测用的 JS 请求阶段运行时。
 *
 * 脚本列表取自引擎当前快照（与主请求管道看到的 sn.JSPlugins 同源），
 * 执行器取自引擎热替换的 JavaScript 引擎。快照或脚本缺失时返回零值，
 * 帧检测退化为纯内置检测，与未接入 JS 之前的行为完全一致。
 *
 * @param eng WAF 引擎，可为 nil。
 * @return 帧检测的 JS 运行时快照。
 */
func resolveWSFrameJSRuntime(eng *engine.Engine) wsFrameJSRuntime {
	if eng == nil {
		return wsFrameJSRuntime{}
	}
	resolver := eng.Resolver()
	if resolver == nil {
		return wsFrameJSRuntime{}
	}
	sn := resolver.Snapshot()
	if sn == nil || len(sn.JSPlugins) == 0 {
		return wsFrameJSRuntime{}
	}
	// 避免把 typed nil 装进接口：jsplugin.Engine 为 nil 指针时接口仍非 nil，
	// 会绕过执行器的可用性判断。
	var executor jsplugin.Executor
	if current := eng.JSPlugins(); current != nil {
		executor = current
	}
	return wsFrameJSRuntime{scripts: sn.JSPlugins, executor: executor}
}

/**
 * inspectWSFramePayload 检测一条 WS 消息净荷。
 *
 * 先执行 JS 请求阶段只读裁决，再跑内置检测链——后者在管道内包含 Lua pre
 * 阶段（rules.PhaseNameLuaPre，默认顺序里排在 ACL 与 OWASP 之间）。相对
 * 顺序因此是「JS 请求阶段 → Lua pre → 其余内置阶段」，与主请求管道逐项
 * 一致：数据面在 handler.go 的 executeJSRequestStage 里先跑 JS 请求脚本，
 * 随后才进 opts.Engine.ProcessResolved 的管道，Lua pre 作为管道阶段在其后
 * 执行。帧路径不得反转这一顺序，否则同一连接在握手与数据帧上会得到相反的
 * 裁决优先级。
 *
 * 裁决语义（JS 与 Lua 同口径）：
 *   - JS 终止裁决或 allow 属于「脚本接管」，短路内置检测与 Lua pre（allow
 *     只放行并留痕，不再让内置规则覆盖脚本意图，与主请求管道语义一致）；
 *   - JS observe 不接管：命中先并入 ObserveHits，再执行内置检测（含 Lua）；
 *   - 未配置 JS 请求脚本时完全跳过 JS 阶段，直接进入内置检测，行为与接入前
 *     逐位一致。
 *
 * @param ctx         请求生命周期上下文。
 * @param reqID       请求 ID。
 * @param clientIP    已解析的客户端 IP。
 * @param c           Hertz 请求上下文。
 * @param rt          站点运行时快照。
 * @param eng         WAF 引擎。
 * @param jsRuntime   JS 请求阶段运行时。
 * @param detectState 主请求升级前确定的检测状态。
 * @param payload     消息净荷。
 * @return 引擎处理结果。
 */
func inspectWSFramePayload(ctx context.Context, reqID string, clientIP net.IP, c *app.RequestContext, rt snapshot.SiteRuntime, eng *engine.Engine, jsRuntime wsFrameJSRuntime, detectState wsFrameDetectionState, payload []byte) engine.ProcessResult {
	reqCtx := newWSFrameRequestCtx(ctx, reqID, clientIP, c, rt, detectState, payload)
	defer pipeline.ReleaseCtx(reqCtx)
	jsResult, takenOver := runWSFrameJSRequestStage(ctx, reqCtx, rt, eng, jsRuntime)
	if takenOver {
		return jsResult
	}
	result := eng.Process(reqCtx)
	if len(jsResult.ObserveHits) > 0 {
		// 脚本观察命中排在引擎命中之前：脚本先于内置检测执行，顺序与真实
		// 执行序一致，管理端按占用顺序读取时不会颠倒因果。
		result.ObserveHits = append(jsResult.ObserveHits, result.ObserveHits...)
	}
	return result
}

/**
 * runWSFrameJSRequestStage 对一条帧消息执行 JS 请求阶段只读裁决。
 *
 * @param ctx       请求生命周期上下文。
 * @param reqCtx    本条消息的管道上下文。
 * @param rt        站点运行时快照。
 * @param eng       WAF 引擎（提供 Geo 与 IP 声誉数据源）。
 * @param jsRuntime JS 请求阶段运行时。
 * @return 脚本结果与是否接管（true 表示调用方不得再跑内置检测）。
 */
func runWSFrameJSRequestStage(ctx context.Context, reqCtx *pipeline.RequestCtx, rt snapshot.SiteRuntime, eng *engine.Engine, jsRuntime wsFrameJSRuntime) (engine.ProcessResult, bool) {
	if len(jsRuntime.scripts) == 0 {
		return engine.ProcessResult{}, false
	}
	pluginEnv := rules.BuildPluginEnv(reqCtx, &rt, rt.EffectiveProtection, eng.GeoResolver(), eng.IPReputation())
	state, failedScript, err := executeJSRequestStageReadOnly(ctx, reqCtx, jsRuntime.scripts, jsRuntime.executor, pluginEnv)
	if err != nil {
		// fail-closed：脚本执行失败必须终止隧道，不能因为没有可渲染的
		// HTTP 响应就静默放行。构造终止裁决交给帧泵统一审计与关链。
		return engine.ProcessResult{Site: &rt, Action: wsFrameJSFailClosedVerdict(failedScript)}, true
	}
	verdict, hasVerdict := state.Verdict()
	if !hasVerdict {
		return engine.ProcessResult{}, false
	}
	if verdict.IsTerminal() || verdict.Type == action.Allow {
		return engine.ProcessResult{Site: &rt, Action: verdict}, true
	}
	// observe：只留痕不接管，继续内置检测。
	return engine.ProcessResult{ObserveHits: []action.Result{verdict}}, false
}

/**
 * wsFrameJSFailClosedVerdict 构造 JS 请求脚本 fail-closed 的帧级裁决。
 *
 * 阶段与规则标识沿用脚本裁决的词汇（js_plugin + 脚本 ID/名称），审计事件
 * 与管理端筛选无需为失败路径单开一套口径；MatchDesc 只说明失败形态，
 * 不携带脚本内部错误细节。
 *
 * @param script 执行失败的脚本，可为 nil。
 * @return 终止裁决。
 */
func wsFrameJSFailClosedVerdict(script *jsplugin.Script) action.Result {
	return wsFrameJSFailClosedVerdictFor(script,
		"JavaScript 请求脚本执行失败",
		"javascript request script failed closed on websocket frame")
}

// wsMessageState 保存一条分片消息的重组状态。
type wsMessageState struct {
	active      bool
	opcode      byte
	compressed  bool
	payload     []byte
	frames      [][]byte
	fragments   int
	passthrough bool
	// payloadBorrowed 表示 payload 直接引用某一帧的净荷切片，而不是累积
	// 缓冲。借用切片与待转发的 Raw 共享底层数组，reset 时必须放弃它而不是
	// 保留容量，否则下一条消息的追加写入会覆盖已转发的帧内容。
	payloadBorrowed bool
}

// reset 清空消息状态并保留底层切片容量复用。
func (s *wsMessageState) reset() {
	if s == nil {
		return
	}
	s.active = false
	s.opcode = 0
	s.compressed = false
	if s.payloadBorrowed {
		s.payload = nil
		s.payloadBorrowed = false
	} else {
		s.payload = s.payload[:0]
	}
	s.frames = s.frames[:0]
	s.fragments = 0
	s.passthrough = false
}

/**
 * appendWSPayload 把帧净荷追加到消息缓冲，按倍增策略扩容。
 *
 * 标准 append 在容量不足时按 1.25 倍增长，重组一条 100 KiB 的消息会经历多次
 * 扩容与整段拷贝（实测首次消息的瞬时分配约为消息大小的 5 倍）。WS 消息重组
 * 是一次写满即止的批处理，倍增策略把拷贝次数压到 log2 级，且不改变内容。
 *
 * @param dst 已累积的消息净荷。
 * @param src 本帧净荷。
 * @return 追加后的切片。
 */
func appendWSPayload(dst, src []byte) []byte {
	need := len(dst) + len(src)
	if need <= cap(dst) {
		return append(dst, src...)
	}
	newCap := cap(dst) * 2
	if newCap < 1024 {
		newCap = 1024
	}
	for newCap < need {
		newCap *= 2
	}
	grown := make([]byte, len(dst), newCap)
	copy(grown, dst)
	return append(grown, src...)
}

/**
 * wsPump 单向解析并转发 WebSocket 帧。
 *
 * 数据帧在消息边界（FIN=1）完成检测后才写入对端；控制帧在分片消息期间
 * 按原序缓存，避免破坏帧顺序。这样攻击载荷不会在检测前落入上游。
 */
type wsPump struct {
	src       *bufio.Reader
	dst       io.Writer
	direction wsDirection
	policy    wsInspectionPolicy
	inspect   wsMessageInspector
	metrics   *dpmetrics.Metrics
	log       *slog.Logger
	reqID     string
	clientIP  net.IP
	deflate   wsDeflateState
	// msgCompressed 表示当前完成消息经由 RFC 7692 解压后送检。
	msgCompressed bool
	// msgTruncated 表示当前消息的送检净荷因上限截断或不完整解压而截断。
	msgTruncated bool
	// extensionsAbsent 来自握手响应：为 true 表示双方未协商任何帧级扩展，
	// 此时 RSV1 必须为 0（RFC 6455 §5.2）。
	extensionsAbsent bool
	// onBlockEvent 在检测给出终止动作时回调（nil 表示该装配点不落审计事件）。
	onBlockEvent func(direction wsDirection, opcode byte, size int, result action.Result)
	// respondPing 保留旧版客户端帧检视入口的自动 pong 语义；
	// 生产隧道使用透明转发，由上游回 pong。
	respondPing bool
}

// wsDeflateState 保存 permessage-deflate 的上下文接管窗口与解压器。
type wsDeflateState struct {
	dict []byte
	// window 是 dict 的复用写缓冲：窗口永远是最近 32 KiB 明文的只读快照，
	// dict 指向 window 内部，下一条消息解压完成后再整体覆写，避免为每条
	// 消息重新分配窗口切片。
	window []byte
	// stream 是补齐 00 00 ff ff 后的压缩流复用缓冲。permessage-deflate 每条
	// 消息都要补 4 字节尾部，用独立缓冲承接可以避免为每条消息新建切片。
	stream []byte
	// reader 是复用的解压器。flate.NewReaderDict 每条消息约 39.6 KB（32 KiB
	// 历史窗口 + Huffman 表），与净荷大小无关；permessage-deflate 的每条消息
	// 是独立 DEFLATE 流，正是 flate.Resetter 的设计用途，Reset 后内部状态
	// 与新实例化等价。
	reader io.ReadCloser
}

/**
 * close 释放复用的解压器。
 *
 * flate 的 reader 不持有文件句柄，Close 只做内部状态清理；但复用实例必须
 * 在隧道结束时归还，否则每条 WebSocket 长连接都会留下一个 32 KiB 的窗口
 * 缓冲直到 GC 回收。
 */
func (d *wsDeflateState) close() {
	if d == nil || d.reader == nil {
		return
	}
	_ = d.reader.Close()
	d.reader = nil
	d.stream = nil
}

/**
 * inflate 解压一条 permessage-deflate 消息，复用解压器与流缓冲。
 *
 * @param compressed 压缩净荷。
 * @param maxOut     解压输出上限。
 * @return 明文、是否因上限截断、以及完全失败时的错误。
 */
func (d *wsDeflateState) inflate(compressed []byte, maxOut int) ([]byte, bool, error) {
	if maxOut <= 0 {
		maxOut = wsDefaultMaxMessageBytes
	}
	d.stream = append(d.stream[:0], compressed...)
	d.stream = append(d.stream, 0x00, 0x00, 0xff, 0xff)
	source := bytes.NewReader(d.stream)
	if d.reader == nil {
		d.reader = flate.NewReaderDict(source, d.dict)
	} else if err := d.reader.(flate.Resetter).Reset(source, d.dict); err != nil {
		// Reset 失败说明实例已不可用，丢弃后由下一条消息重新实例化，
		// 避免带着半初始化状态继续解压。
		_ = d.reader.Close()
		d.reader = nil
		return nil, false, err
	}

	data, err := io.ReadAll(io.LimitReader(d.reader, int64(maxOut)+1))
	truncated := false
	if len(data) > maxOut {
		data = data[:maxOut]
		truncated = true
	}
	// RFC 7692 的每条消息都以 sync flush 结尾，不会写 BFINAL；补回
	// 00 00 ff ff 后解压器仍会读到流结束标记缺失，返回 io.ErrUnexpectedEOF。
	// 这不是数据损坏：此时明文已经完整，按正常结束处理，否则每条压缩消息
	// 都会被误判为截断并丢弃 context takeover 窗口。
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) {
		if len(data) == 0 {
			return nil, truncated, err
		}
		return data, true, err
	}
	return data, truncated, nil
}

/**
 * run 读取帧直至 EOF、I/O 错误或检测终止。
 *
 * @return EOF 或网络关闭错误原样返回；检测终止返回
 *         errWebSocketInspectionBlocked；其余为 I/O 错误。
 */
func (p *wsPump) run() error {
	defer p.deflate.close()
	var state wsMessageState
	for {
		hint, err := p.src.Peek(2)
		if err != nil {
			return err
		}
		opcode := hint[0] & 0x0f
		frame, err := readWSFrame(p.src, p.payloadLimitFor(&state, opcode))
		if err != nil {
			return err
		}
		// RFC 6455 帧语法检查先于任何分发：违规帧一律关闭隧道，
		// 不送检、不转发，避免违规帧穿透到上游或客户端。
		if reason := p.frameProtocolViolation(frame); reason != "" {
			p.logWSProtocolViolation(frame, reason)
			return errWebSocketInspectionBlocked
		}
		if opcode >= 0x8 {
			if err := p.handleControlFrame(frame, &state); err != nil {
				return err
			}
			continue
		}
		if err := p.handleDataFrame(frame, &state); err != nil {
			return err
		}
	}
}

// payloadLimitFor 计算当前帧允许缓冲的净荷字节数。
func (p *wsPump) payloadLimitFor(state *wsMessageState, opcode byte) int {
	if opcode >= 0x8 {
		return wsMaxControlPayloadBytes
	}
	if state.passthrough && opcode == 0 {
		return 0
	}
	if opcode == 0 && !state.active {
		// 没有起始数据帧的 continuation：按协议违规透传，不做检测。
		return 0
	}
	remaining := p.policy.MessageLimit - len(state.payload)
	if remaining < 0 {
		remaining = 0
	}
	limit := p.policy.FrameLimit
	if remaining < limit {
		limit = remaining
	}
	return limit
}

// handleControlFrame 处理控制帧：分片期间按原序缓存，否则立即转发。
//
// 净荷超过 125 字节的控制帧不会到达这里：frameProtocolViolation 在分发前
// 已按 RFC 6455 §5.5 判定违规并关闭隧道。
func (p *wsPump) handleControlFrame(frame wsFrame, state *wsMessageState) error {
	if p.respondPing && frame.Opcode == 0x9 {
		pong := make([]byte, 2, 2+len(frame.Payload))
		pong[0] = 0x8A
		pong[1] = byte(len(frame.Payload))
		pong = append(pong, frame.Payload...)
		return wsWriteAll(p.dst, pong)
	}
	if state.active && !state.passthrough {
		state.frames = append(state.frames, frame.Raw)
		return nil
	}
	return p.forwardFrame(frame)
}

// handleDataFrame 推进分片状态机并在消息完成时检测。
func (p *wsPump) handleDataFrame(frame wsFrame, state *wsMessageState) error {
	// 已进入透传态的消息不再重入检测与超限计数：后续分片原样转发，
	// 否则一条超限消息会被按帧重复统计。
	if state.passthrough && frame.Opcode == 0 {
		if err := p.forwardFrame(frame); err != nil {
			return err
		}
		if frame.FIN {
			state.reset()
		}
		return nil
	}
	if frame.Opcode == 0 {
		if !state.active {
			return p.forwardFrame(frame)
		}
	} else {
		if state.active {
			// 上一条消息未以 FIN 结束就出现新的数据帧：按协议违规处理，
			// 释放已缓存帧后以新帧重新开始。
			if err := p.flushFrames(state); err != nil {
				return err
			}
			state.reset()
		}
		state.active = true
		state.opcode = frame.Opcode
		state.compressed = frame.RSV1
		// 新消息开始：复位上一条消息的审计标注，避免残留值污染下一条日志。
		p.msgCompressed = false
		p.msgTruncated = false
	}

	state.fragments++
	if reason := p.overflowReason(state, frame); reason != "" {
		return p.handleOverflow(state, frame, reason)
	}

	if len(state.payload) == 0 && frame.FIN {
		// 单帧消息：净荷直接引用帧切片，省去一次整段拷贝。该切片与待转发
		// 的 Raw 共享底层数组，只能读；reset 会放弃它而不是保留容量。
		state.payload = frame.Payload
		state.payloadBorrowed = true
	} else {
		state.payload = appendWSPayload(state.payload, frame.Payload)
	}
	state.frames = append(state.frames, frame.Raw)
	if frame.FIN {
		return p.finishMessage(state)
	}
	return nil
}

// 超限原因常量：用于审计日志与测试断言，取值稳定。
const (
	// wsOverflowTooManyFragments 表示单条消息的分片数超过上限。
	wsOverflowTooManyFragments = "too_many_fragments"
	// wsOverflowFrameOverLimit 表示单帧净荷超过 FrameLimit。
	wsOverflowFrameOverLimit = "frame_over_limit"
	// wsOverflowMessageOverLimit 表示重组后的消息净荷超过 MessageLimit。
	wsOverflowMessageOverLimit = "message_over_limit"
	// wsOverflowPayloadUnbuffered 表示净荷未被完整缓冲（防御性兜底）。
	wsOverflowPayloadUnbuffered = "payload_not_buffered"
)

// 帧协议违规原因常量：RFC 6455 对帧语法有强制要求，违规帧说明对端
// 不是合规实现或正在探测解析差异。取值稳定，供审计日志与测试断言。
const (
	// wsProtocolViolationReservedBits 表示 RSV2/RSV3 残留位被置位。
	wsProtocolViolationReservedBits = "reserved_rsv_bits"
	// wsProtocolViolationUnmaskedClientFrame 表示客户端帧未按 RFC 6455 §5.1 掩码。
	wsProtocolViolationUnmaskedClientFrame = "unmasked_client_frame"
	// wsProtocolViolationMaskedServerFrame 表示服务端帧携带了 RFC 6455 §5.3 禁止的掩码。
	wsProtocolViolationMaskedServerFrame = "masked_server_frame"
	// wsProtocolViolationReservedDataOpcode 表示数据侧保留 opcode（0x3-0x7）。
	wsProtocolViolationReservedDataOpcode = "reserved_data_opcode"
	// wsProtocolViolationReservedControlOpcode 表示控制侧保留 opcode（0xB-0xF）。
	wsProtocolViolationReservedControlOpcode = "reserved_control_opcode"
	// wsProtocolViolationFragmentedControlFrame 表示 FIN=0 的分片控制帧。
	wsProtocolViolationFragmentedControlFrame = "fragmented_control_frame"
	// wsProtocolViolationOversizedControlFrame 表示控制帧净荷超过 RFC 6455
	// §5.5 规定的 125 字节上限。此类帧此前被整体透传：读取层只缓冲 125 字节，
	// 剩余部分由转发层补发，等于把违规帧完整送到对端而不触发任何检测或阻断。
	wsProtocolViolationOversizedControlFrame = "oversized_control_frame"
	// wsProtocolViolationUnexpectedRSV1 表示 RSV1 在未协商扩展时被置位，或
	// 控制帧携带 RSV1。前者违反 RFC 6455 §5.2，后者违反 RFC 7692 §6.2
	// （该扩展只定义数据帧首帧的 RSV1）。旧实现不看协商结果，任何 RSV1 都
	// 触发解压，等于让未协商的「压缩」帧绕过按明文设计的检测。
	wsProtocolViolationUnexpectedRSV1 = "unexpected_rsv1"
	// wsProtocolViolationNonMinimalLength 表示净荷长度使用了比必需更长的编码。
	//
	// RFC 6455 §5.2 要求「the minimal number of bytes MUST be used to encode
	// the length」：7 位能表达的值不得使用 126 前缀，16 位能表达的值不得使用
	// 127 前缀。非最小编码是典型的解析差异探测面——同一字节流在不同实现里
	// 可能被解释成不同长度，而两种解释都「看起来合法」。
	wsProtocolViolationNonMinimalLength = "non_minimal_length"
	// wsProtocolViolationClosePayloadLength 表示关闭帧净荷恰好 1 字节。
	// RFC 6455 §5.5.1 规定「如果存在净荷，前两个字节必须是无符号整数」，
	// 因此 1 字节净荷既无法解析状态码也无法解析原因，属于结构性非法。
	wsProtocolViolationClosePayloadLength = "close_payload_length"
	// wsProtocolViolationCloseStatusCode 表示关闭帧携带了协议禁止出现在
	// 线路上的状态码。RFC 6455 §7.4 明确把 1004/1005/1006/1015 定义为
	// 「本端内部使用、不得发送」，1016-2999 为保留未分配区间。
	wsProtocolViolationCloseStatusCode = "close_status_code"
	// wsProtocolViolationCloseReasonNotUTF8 表示关闭原因不是合法 UTF-8。
	// RFC 6455 §5.5.1 要求原因部分「MUST be valid UTF-8」。
	wsProtocolViolationCloseReasonNotUTF8 = "close_reason_not_utf8"
	// wsProtocolViolationTextNotUTF8 表示文本消息净荷不是合法 UTF-8。
	//
	// RFC 6455 §8.1 要求端点把文本消息字节流按 UTF-8 解释，一旦发现非法
	// 序列「MUST Fail the WebSocket Connection」并回 1007。检测侧同样
	// 必须握住这条不变量：非法 UTF-8 意味着发送端的编码判定与规则匹配
	// 所依据的字节视图不一致，是最直接的规则绕过面（同一段字节在宽松
	// 实现里会被解码成不同的字符序列）。
	wsProtocolViolationTextNotUTF8 = "text_not_utf8"
)

/**
 * wsValidCloseCode 报告关闭状态码是否允许出现在线路上。
 *
 * RFC 6455 §7.4.1 定义 1000-1003、1007-1011 为协议已定义码；1012-1014
 * 是后续 IANA 注册码（Service Restart / Try Again Later / Bad Gateway），
 * 现实部署中被广泛使用，必须放行；3000-4999 可供库与应用自定义。其余
 * 区间（<1000、1004-1006、1015、1016-2999、>4999）均不得由对端发送。
 *
 * @param code 关闭帧净荷前两字节按大端解析出的状态码。
 * @return 允许出现在线路上时返回 true。
 */
func wsValidCloseCode(code uint16) bool {
	switch {
	case code >= 1000 && code <= 1003:
		return true
	case code >= 1007 && code <= 1014:
		return true
	case code >= 3000 && code <= 4999:
		return true
	}
	return false
}

/**
 * wsCloseFrameViolation 校验关闭帧净荷的语义合法性。
 *
 * 空净荷是完全合法的关闭帧（对端不提供状态码），因此只有非空净荷才进入
 * 长度、状态码与原因三重检查。调用方保证净荷完整（控制帧上限 125 字节
 * 已在超限检查中拦截）。
 *
 * @param payload 关闭帧净荷（已解掩码）。
 * @return 违规原因常量；合法时返回空串。
 */
func wsCloseFrameViolation(payload []byte) string {
	if len(payload) == 0 {
		return ""
	}
	if len(payload) == 1 {
		return wsProtocolViolationClosePayloadLength
	}
	if !wsValidCloseCode(binary.BigEndian.Uint16(payload[:2])) {
		return wsProtocolViolationCloseStatusCode
	}
	if !utf8.Valid(payload[2:]) {
		return wsProtocolViolationCloseReasonNotUTF8
	}
	return ""
}

/**
 * wsTextMessageViolation 校验文本消息净荷是否满足 UTF-8 约束。
 *
 * 只在完整、未被截断的消息上校验：TCP 分片与 WS 分片都可能把多字节序列
 * 切开，截断前缀天然不是合法 UTF-8，按前缀判定会产生误报。二进制消息
 * （opcode 0x2）字节任意，不参与校验。
 *
 * @param opcode    消息类型（首帧 opcode）。
 * @param payload   完整消息净荷（压缩消息为解压后的明文）。
 * @param truncated 净荷是否因上限或解压失败而不完整。
 * @return 违规原因常量；合法、截断或非文本消息返回空串。
 */
func wsTextMessageViolation(opcode byte, payload []byte, truncated bool) string {
	if opcode != 0x1 || truncated || len(payload) == 0 {
		return ""
	}
	if !utf8.Valid(payload) {
		return wsProtocolViolationTextNotUTF8
	}
	return ""
}

/**
 * wsNonMinimalLengthEncoding 报告净荷长度是否使用了非最小字节数编码。
 *
 * 入参是两个已解析出的量（长度前缀与解码后的长度），因此不依赖帧的缓冲
 * 形态：只缓冲前缀的帧与完整缓冲的帧判定结果一致。
 *
 * @param lengthCode 帧头低 7 位的长度码（7/16/64 位编码标记）。
 * @param payloadLen 由扩展长度字段解码出的净荷长度。
 * @return 使用了比必需更长的编码时为 true。
 */
func wsNonMinimalLengthEncoding(lengthCode byte, payloadLen uint64) bool {
	switch lengthCode {
	case 126:
		return payloadLen < 126
	case 127:
		return payloadLen < 1<<16
	}
	return false
}

/**
 * overflowReason 判定当前帧是否触发超限，并返回具体原因。
 *
 * 判定与 payloadLimitFor 的缓冲上限同源：净荷未被完整缓冲一定意味着
 * 某个上限已经命中，因此第三个条件只是兜底，正常不会单独出现。
 *
 * @param state 当前消息状态（fragments 已计入当前帧）。
 * @param frame 待检帧。
 * @return 超限原因；空串表示未超限。
 */
func (p *wsPump) overflowReason(state *wsMessageState, frame wsFrame) string {
	remaining := p.policy.MessageLimit - len(state.payload)
	if remaining < 0 {
		remaining = 0
	}
	switch {
	case p.policy.MaxFragments > 0 && state.fragments > p.policy.MaxFragments:
		return wsOverflowTooManyFragments
	case frame.PayloadLen > uint64(p.policy.FrameLimit):
		return wsOverflowFrameOverLimit
	case frame.PayloadLen > uint64(remaining):
		return wsOverflowMessageOverLimit
	case frame.PayloadLen != frame.BufferedPayloadLen:
		return wsOverflowPayloadUnbuffered
	default:
		return ""
	}
}

/**
 * handleOverflow 按策略处置超限帧。
 *
 * block 策略直接终止隧道；truncate 策略先检测已缓存的净荷前缀，命中
 * 终止动作时仍然阻断，否则释放缓存并进入本条消息剩余部分的透传状态。
 *
 * @param state  当前消息状态。
 * @param frame  触发超限的帧。
 * @param reason 超限原因，写入审计日志。
 * @return 检测终止时返回 errWebSocketInspectionBlocked。
 */
func (p *wsPump) handleOverflow(state *wsMessageState, frame wsFrame, reason string) error {
	p.recordTruncated()
	if p.policy.OverflowBlock {
		p.logOverflowBlock(state, frame, reason)
		return errWebSocketInspectionBlocked
	}
	if len(frame.Payload) > 0 {
		state.payload = appendWSPayload(state.payload, frame.Payload)
	}
	// 超限消息的送检净荷必然是前缀截断，审计字段需如实标注。
	p.msgTruncated = true
	if err := p.inspectBufferedMessage(state); err != nil {
		return err
	}
	if err := p.flushFrames(state); err != nil {
		return err
	}
	if err := p.forwardFrame(frame); err != nil {
		return err
	}
	state.payload = state.payload[:0]
	state.frames = state.frames[:0]
	// 触发超限的帧若已终结消息，本条消息不再有后续分片，立即复位状态。
	if frame.FIN {
		state.reset()
		return nil
	}
	state.passthrough = true
	return nil
}

// finishMessage 在 FIN 边界检测完整消息，通过后才转发缓存帧。
func (p *wsPump) finishMessage(state *wsMessageState) error {
	if err := p.inspectBufferedMessage(state); err != nil {
		return err
	}
	if err := p.flushFrames(state); err != nil {
		return err
	}
	state.reset()
	return nil
}

// inspectBufferedMessage 对当前消息净荷执行（可选的）解压与检测。
func (p *wsPump) inspectBufferedMessage(state *wsMessageState) error {
	payload := state.payload
	compressed := state.compressed
	// plain 表示 payload 可直接按文本解释：未压缩消息恒为 true，压缩消息
	// 仅在解压成功（含输出截断）时为 true。解压彻底失败会退回原始压缩
	// 字节扫描，此时不能做 UTF-8 判定。
	plain := true
	// truncated 承接调用方预置值：超限截断路径（handleOverflow）在调用前
	// 已置位，这里不能被压缩标志覆盖回 false。
	truncated := p.msgTruncated
	if compressed && len(payload) > 0 {
		decoded, decTruncated, decodedPlain := p.decompressMessage(payload)
		payload = decoded
		plain = decodedPlain
		if decTruncated {
			p.recordTruncated()
			truncated = true
		}
	}
	// 审计字段在检测与日志读取之前定格，保证命中/观察日志消费时已就绪。
	p.msgCompressed = compressed && len(payload) > 0
	p.msgTruncated = truncated
	// 文本消息必须是合法 UTF-8：RFC 6455 §8.1 把「解释字节流时发现非法
	// 序列」定义为必须失败连接的协议错误。截断净荷不做判定（多字节序列
	// 可能正好被切开），解压失败的压缩字节不做判定（字节任意）。
	//
	// 校验放在 messages_inspected 计数之前：协议违规不是「送检了一条消息
	// 且未命中」，与帧级违规同样不应计入检测量。
	if plain {
		if reason := wsTextMessageViolation(state.opcode, payload, truncated); reason != "" {
			p.logWSMessageProtocolViolation(state.opcode, len(payload), reason)
			return errWebSocketInspectionBlocked
		}
	}
	p.recordMessageInspected()
	if p.inspect == nil || len(payload) == 0 {
		return nil
	}
	res := p.inspect(p.direction, state.opcode, payload)
	p.applyObserveHits(res.ObserveHits, state.opcode, len(payload))
	return p.applyResult(res.Action, state.opcode, len(payload))
}

/**
 * applyObserveHits 记录同一消息内的仅观察命中。
 *
 * 管道对 observe 动作返回 Pass，命中只出现在 ObserveHits 里；若不在帧泵
 * 侧消费，站点的观察模式在 WebSocket 上会完全失去可见性。
 *
 * @param hits   仅观察命中列表。
 * @param opcode 消息类型。
 * @param size   实际送检的净荷字节数。
 */
func (p *wsPump) applyObserveHits(hits []action.Result, opcode byte, size int) {
	for _, hit := range hits {
		if !hit.Matched {
			continue
		}
		p.recordHit()
		p.recordObserve(hit)
		p.logObserve(hit, opcode, size)
		if p.direction == wsDirectionServerToClient {
			p.recordResponseObserve()
		}
	}
}

/**
 * applyResult 按方向与响应侧策略解释检测结果。
 *
 * 客户端方向的终止动作直接阻断；服务端方向默认仅审计与计数，除非
 * WebSocketResponseAction 显式配置为 intercept。
 *
 * @param result 检测结果。
 * @param opcode 触发命中的消息类型。
 * @param size   实际送检的净荷字节数。
 * @return 需要终止隧道时返回 errWebSocketInspectionBlocked。
 */
func (p *wsPump) applyResult(result action.Result, opcode byte, size int) error {
	if !result.Matched {
		return nil
	}
	p.recordHit()
	if !result.IsTerminal() {
		p.recordObserve(result)
		p.logObserve(result, opcode, size)
		if p.direction == wsDirectionServerToClient {
			p.recordResponseObserve()
		}
		return nil
	}
	if p.direction == wsDirectionServerToClient && !p.policy.ResponseIntercept {
		p.recordObserve(result)
		p.recordResponseObserve()
		p.logObserve(result, opcode, size)
		return nil
	}
	if p.direction == wsDirectionClientToServer {
		// 只有客户端方向计入通用 WAF 阻断：响应侧命中意味着上游内容
		// 被拦截，把它记成「客户端攻击并记录客户端 IP」会污染攻击源统计。
		p.recordBlock(result)
	}
	if p.onBlockEvent != nil {
		p.onBlockEvent(p.direction, opcode, size, result)
	}
	p.logBlock(result, opcode, size)
	return errWebSocketInspectionBlocked
}

// decompressMessage 解压 permessage-deflate 消息并维护上下文接管窗口。
//
// 第三个返回值 plain 表示 payload 是否可作为文本解释：解压彻底失败时
// 返回值是原始压缩字节，只能用于规则字节扫描，不能用于 UTF-8 判定——
// DEFLATE 码流天然可能包含任何字节，按文本校验会产生误报。
func (p *wsPump) decompressMessage(compressed []byte) ([]byte, bool, bool) {
	plain, truncated, err := p.deflate.inflate(compressed, p.policy.MessageLimit)
	if err != nil {
		p.recordDeflateFailure()
		p.deflate.dict = nil
		if len(plain) == 0 {
			// 解压彻底失败时退回原始压缩字节扫描，避免完全漏检。
			return compressed, false, false
		}
		return plain, true, false
	}
	if truncated {
		// 输出被截断时无法保证窗口与发送端一致，放弃上下文接管。
		p.deflate.dict = nil
		return plain, true, true
	}
	p.deflate.dict, p.deflate.window = wsDeflateWindowAppend(p.deflate.window, p.deflate.dict, plain)
	return plain, false, true
}

/**
 * wsInflateMessage 解压一条 permessage-deflate 消息。
 *
 * RFC 7692 要求每条消息去掉 DEFLATE 的同步刷新尾（00 00 ff ff），解压前
 * 补回即可得到完整流。dict 是上一批明文的最后 32 KiB，用于模拟上下文
 * 接管（context takeover）；no_context_takeover 场景下字典不会被引用，
 * 因此传入历史窗口同样正确。
 *
 * @param compressed 压缩净荷。
 * @param dict       上下文接管窗口。
 * @param maxOut     解压输出上限。
 * @return 明文、是否因上限截断、以及完全失败时的错误。
 */
func wsInflateMessage(compressed []byte, dict []byte, maxOut int) ([]byte, bool, error) {
	state := wsDeflateState{dict: dict}
	defer state.close()
	return state.inflate(compressed, maxOut)
}

/**
 * wsDeflateWindowAppend 计算上下文接管窗口并写入复用缓冲 window。
 *
 * 窗口语义与历史实现完全一致：prev 与 out 拼接后取最后 32 KiB。区别在于
 * 结果不再每次分配新切片，而是覆写调用方传入的 window 缓冲——窗口在
 * 32 KiB 处封顶，缓冲分配一次后每次消息零分配。copy 自带 memmove 语义，
 * 即使 prev 是 window 内部的子切片（dict 正是指向上一次的窗口）也安全：
 * 目标起点总是不晚于源起点。
 *
 * @param window 复用写缓冲（nil 或容量不足时重新分配）。
 * @param prev   上一批明文的窗口快照，可为 nil。
 * @param out    刚解压出的明文。
 * @return 新的窗口快照（供下次解压传入）与下次调用可继续使用的写缓冲。
 */
func wsDeflateWindowAppend(window, prev, out []byte) ([]byte, []byte) {
	if len(out) >= wsDeflateWindowBytes {
		if cap(window) < wsDeflateWindowBytes {
			window = make([]byte, wsDeflateWindowBytes)
		} else {
			window = window[:wsDeflateWindowBytes]
		}
		copy(window, out[len(out)-wsDeflateWindowBytes:])
		return window, window
	}
	keep := wsDeflateWindowBytes - len(out)
	start := len(prev) - keep
	if start < 0 {
		start = 0
	}
	need := len(prev) - start + len(out)
	if cap(window) < need {
		window = make([]byte, need)
	} else {
		window = window[:need]
	}
	prefix := copy(window, prev[start:])
	copy(window[prefix:], out)
	return window, window
}

// flushFrames 按读取顺序写出缓存帧（数据帧与控制帧混排）。
func (p *wsPump) flushFrames(state *wsMessageState) error {
	for _, raw := range state.frames {
		if err := wsWriteAll(p.dst, raw); err != nil {
			return err
		}
	}
	state.frames = state.frames[:0]
	return nil
}

// forwardFrame 原样转发一帧及其未缓冲的剩余净荷。
func (p *wsPump) forwardFrame(frame wsFrame) error {
	if err := wsWriteAll(p.dst, frame.Raw); err != nil {
		return err
	}
	remaining := int64(frame.PayloadLen) - int64(frame.BufferedPayloadLen)
	if remaining <= 0 {
		return nil
	}
	_, err := io.CopyN(p.dst, p.src, remaining)
	return err
}

// wsWriteAll 处理短写，保证整块字节落到对端。
func wsWriteAll(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if n > 0 {
			data = data[n:]
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}

func (p *wsPump) recordMessageInspected() {
	if p.metrics != nil {
		p.metrics.RecordWebSocketMessageInspected()
	}
}

func (p *wsPump) recordHit() {
	if p.metrics != nil {
		p.metrics.RecordWebSocketInspectHit()
	}
}

func (p *wsPump) recordTruncated() {
	if p.metrics != nil {
		p.metrics.RecordWebSocketTruncated()
	}
}

func (p *wsPump) recordDeflateFailure() {
	if p.metrics != nil {
		p.metrics.RecordWebSocketDeflateFailure()
	}
}

func (p *wsPump) recordResponseObserve() {
	if p.metrics != nil {
		p.metrics.RecordWebSocketResponseObserve()
	}
}

// recordBlock 把帧级阻断计入通用 WAF 指标。
func (p *wsPump) recordBlock(result action.Result) {
	if p.metrics == nil {
		return
	}
	p.metrics.RecordWAFBlock()
	if result.Phase == "owasp_default" || strings.HasPrefix(result.RuleIDStr, "owasp:") {
		p.metrics.RecordBuiltinHit()
	}
	if p.clientIP != nil {
		p.metrics.RecordAttackIP(p.clientIP.String())
	}
}

// recordObserve 把仅在观察模式下落地的命中计入通用 WAF 指标，
// 口径与 HTTP 请求路径的 ObserveHits 处理保持一致。
func (p *wsPump) recordObserve(result action.Result) {
	if p.metrics == nil {
		return
	}
	p.metrics.RecordWAFObserve()
	if result.Phase == "owasp_default" || strings.HasPrefix(result.RuleIDStr, "owasp:") {
		p.metrics.RecordBuiltinHit()
	}
}

// logObserve 记录响应侧或非终止动作的命中，不输出净荷内容。
func (p *wsPump) logObserve(result action.Result, opcode byte, size int) {
	if p.log == nil {
		return
	}
	p.log.Warn("websocket message match observed",
		p.logAttrs(result, opcode, size)...,
	)
}

// logBlock 记录帧级阻断。
func (p *wsPump) logBlock(result action.Result, opcode byte, size int) {
	if p.log == nil {
		return
	}
	p.log.Warn("websocket message blocked",
		p.logAttrs(result, opcode, size)...,
	)
}

/**
 * logOverflowBlock 记录超限阻断。
 *
 * 只输出长度、分片数与生效上限，不输出净荷内容；inspected_bytes 是实际
 * 已缓冲并送检的字节数，不是配置上限，便于区分「前缀检测命中」与
 * 「完全未检测」两种阻断原因。
 *
 * @param state  当前消息状态（含已缓冲前缀）。
 * @param frame  触发超限的帧。
 * @param reason 超限原因。
 */
func (p *wsPump) logOverflowBlock(state *wsMessageState, frame wsFrame, reason string) {
	if p.log == nil {
		return
	}
	p.log.Warn("websocket message blocked by inspection limit",
		slog.String("request_id", p.reqID),
		slog.String("direction", p.direction.String()),
		slog.String("reason", reason),
		slog.Uint64("opcode", uint64(frame.Opcode)),
		slog.Int("buffered_bytes", len(state.payload)),
		slog.Uint64("frame_bytes", frame.PayloadLen),
		slog.Int("fragments", state.fragments),
		slog.Int("frame_limit", p.policy.FrameLimit),
		slog.Int("message_limit", p.policy.MessageLimit),
		slog.Int("max_fragments", p.policy.MaxFragments),
	)
}

/**
 * frameProtocolViolation 判定帧是否违反 RFC 6455 的帧语法强制要求。
 *
 * 只检查 RFC 明确规定 MUST/MUST NOT 的项：RSV2/RSV3 必须为 0；RSV1 仅在
 * 握手未协商任何扩展时必须为 0（RFC 6455 §5.2），协商了 permessage-deflate
 * 时由解压路径消费；客户端帧必须掩码、服务端帧不得掩码；0x3-0x7 与
 * 0xB-0xF 是保留 opcode；控制帧不得分片且净荷不超过 125 字节。
 * 违规帧说明对端不是合规实现，关闭隧道是 RFC 6455 §10.3 要求的处置。
 *
 * @param frame 已完成帧头解析的帧，Raw 至少包含两字节帧头。
 * @return 违规原因；空串表示帧语法合规。
 */
func (p *wsPump) frameProtocolViolation(frame wsFrame) string {
	header := frame.Raw[0]
	masked := frame.Raw[1]&0x80 != 0
	switch {
	case header&0x30 != 0:
		return wsProtocolViolationReservedBits
	case frame.RSV1 && p.extensionsAbsent:
		// 握手响应没有 Sec-WebSocket-Extensions，RSV1 却置位：RFC 6455 §5.2
		// 要求该位在无扩展定义时恒为 0。控制帧与续帧同样适用（RFC 7692
		// §6.2 只定义数据帧首帧的 RSV1），因此这里不区分 opcode。
		return wsProtocolViolationUnexpectedRSV1
	case p.direction == wsDirectionClientToServer && !masked:
		return wsProtocolViolationUnmaskedClientFrame
	case p.direction == wsDirectionServerToClient && masked:
		return wsProtocolViolationMaskedServerFrame
	case len(frame.Raw) >= 2 && wsNonMinimalLengthEncoding(frame.Raw[1]&0x7F, frame.PayloadLen):
		return wsProtocolViolationNonMinimalLength
	case frame.Opcode >= 0x3 && frame.Opcode <= 0x7:
		return wsProtocolViolationReservedDataOpcode
	case frame.Opcode >= 0xB:
		return wsProtocolViolationReservedControlOpcode
	case frame.Opcode >= 0x8 && !frame.FIN:
		return wsProtocolViolationFragmentedControlFrame
	case frame.Opcode >= 0x8 && frame.PayloadLen > wsMaxControlPayloadBytes:
		// 控制帧净荷上限是 RFC 6455 的强制要求，不是可配策略：超限帧在
		// 分发之前即关闭隧道，不进入 handleControlFrame 的透传分支。
		return wsProtocolViolationOversizedControlFrame
	}
	// 关闭帧语义检查放在帧语法检查之后：此时已保证控制帧不分片且净荷
	// 完整缓冲（<=125 字节），可以直接按 §5.5.1 解析状态码与原因。
	if frame.Opcode == 0x8 {
		return wsCloseFrameViolation(frame.Payload)
	}
	return ""
}

/**
 * logWSProtocolViolation 记录帧级协议违规阻断。
 *
 * 只输出帧头字段（方向、原因、opcode、帧长），净荷永不进入日志。
 *
 * @param frame  触发违规的帧。
 * @param reason 违规原因常量。
 */
func (p *wsPump) logWSProtocolViolation(frame wsFrame, reason string) {
	if p.log == nil {
		return
	}
	p.log.Warn("websocket protocol violation blocked",
		slog.String("request_id", p.reqID),
		slog.String("direction", p.direction.String()),
		slog.String("reason", reason),
		slog.Uint64("opcode", uint64(frame.Opcode)),
		slog.Uint64("frame_bytes", frame.PayloadLen),
	)
}

/**
 * logWSMessageProtocolViolation 记录消息级协议违规阻断。
 *
 * 与帧级日志同构：只输出方向、原因、opcode 与送检字节数，净荷永不进入日志。
 *
 * @param opcode 消息类型（首帧 opcode）。
 * @param size   送检净荷字节数。
 * @param reason 违规原因常量。
 */
func (p *wsPump) logWSMessageProtocolViolation(opcode byte, size int, reason string) {
	if p.log == nil {
		return
	}
	p.log.Warn("websocket protocol violation blocked",
		slog.String("request_id", p.reqID),
		slog.String("direction", p.direction.String()),
		slog.String("reason", reason),
		slog.Uint64("opcode", uint64(opcode)),
		slog.Int("message_bytes", size),
	)
}

// logAttrs 构造不含净荷内容的审计字段。
func (p *wsPump) logAttrs(result action.Result, opcode byte, size int) []any {
	return []any{
		slog.String("request_id", p.reqID),
		slog.String("direction", p.direction.String()),
		slog.Uint64("opcode", uint64(opcode)),
		slog.Int("inspected_bytes", size),
		slog.Bool("compressed", p.msgCompressed),
		slog.Bool("truncated", p.msgTruncated),
		slog.String("action", string(action.Normalize(result.Type))),
		slog.String("phase", result.Phase),
		slog.Uint64("rule_id", uint64(result.RuleID)),
		slog.String("rule_id_str", result.RuleIDStr),
		slog.String("rule_name", result.RuleName),
	}
}

/**
 * runWSInspectionRelay 在入站流与上游流之间双向中继，并按需检测帧。
 *
 * @param ctx           请求上下文；取消时关闭两端。
 * @param policy        帧检测策略。
 * @param reqID         请求 ID。
 * @param clientIP      客户端 IP。
 * @param c             Hertz 请求上下文。
 * @param rt            站点运行时快照。
 * @param eng           WAF 引擎。
 * @param metrics       数据面指标。
 * @param detectState   主请求升级前确定的帧检测状态。
 * @param clientRead    入站字节流。
 * @param clientWrite   出站到客户端的字节流。
 * @param upstreamRead  上游字节流。
 * @param upstreamWrite 写出到上游的字节流。
 * @param closeUpstream 关闭上游的幂等函数。
 * @param closeClient   关闭客户端侧的幂等函数。
 * @return 首个非预期错误；检测终止返回 errWebSocketInspectionBlocked。
 */
func runWSInspectionRelay(
	ctx context.Context,
	policy wsInspectionPolicy,
	reqID string,
	clientIP net.IP,
	c *app.RequestContext,
	rt snapshot.SiteRuntime,
	eng *engine.Engine,
	metrics *dpmetrics.Metrics,
	detectState wsFrameDetectionState,
	clientRead io.Reader,
	clientWrite io.Writer,
	upstreamRead io.Reader,
	upstreamWrite io.Writer,
	closeUpstream func(),
	closeClient func(),
) error {
	if !policy.Enabled {
		return runWSRawRelay(clientRead, upstreamWrite, upstreamRead, clientWrite, closeUpstream, closeClient)
	}

	inspector := newWSMessageInspector(ctx, reqID, clientIP, c, rt, eng, policy, detectState)
	logger := slog.Default()
	clientPump := &wsPump{
		src:          bufio.NewReaderSize(clientRead, 32<<10),
		dst:          upstreamWrite,
		direction:    wsDirectionClientToServer,
		policy:       policy,
		inspect:      inspector,
		metrics:      metrics,
		log:          logger,
		reqID:        reqID,
		clientIP:     clientIP,
		onBlockEvent: detectState.onBlockEvent,

		extensionsAbsent: detectState.extensionsAbsent,
	}

	done := make(chan error, 2)
	go func() { done <- clientPump.run() }()
	if policy.ResponseEnabled {
		serverPump := &wsPump{
			src:          bufio.NewReaderSize(upstreamRead, 32<<10),
			dst:          clientWrite,
			direction:    wsDirectionServerToClient,
			policy:       policy,
			inspect:      inspector,
			metrics:      metrics,
			log:          logger,
			reqID:        reqID,
			clientIP:     clientIP,
			onBlockEvent: detectState.onBlockEvent,

			extensionsAbsent: detectState.extensionsAbsent,
		}
		go func() { done <- serverPump.run() }()
	} else {
		go func() {
			_, err := io.Copy(clientWrite, upstreamRead)
			done <- err
		}()
	}

	stop := context.AfterFunc(ctx, func() {
		closeUpstream()
		closeClient()
	})
	defer stop()

	first := <-done
	closeUpstream()
	closeClient()
	second := <-done
	return normalizeWSRelayResult(first, second)
}

// runWSRawRelay 是检测关闭时的逐字节透明中继。
func runWSRawRelay(clientRead io.Reader, upstreamWrite io.Writer, upstreamRead io.Reader, clientWrite io.Writer, closeUpstream, closeClient func()) error {
	done := make(chan error, 2)
	go func() {
		_, err := io.Copy(upstreamWrite, clientRead)
		done <- err
	}()
	go func() {
		_, err := io.Copy(clientWrite, upstreamRead)
		done <- err
	}()
	first := <-done
	closeUpstream()
	closeClient()
	second := <-done
	return normalizeWSRelayResult(first, second)
}

// normalizeWSRelayResult 优先返回检测终止，其次返回首个非 EOF/网络关闭错误。
func normalizeWSRelayResult(first, second error) error {
	if errors.Is(first, errWebSocketInspectionBlocked) || errors.Is(second, errWebSocketInspectionBlocked) {
		return errWebSocketInspectionBlocked
	}
	for _, err := range []error{first, second} {
		if err == nil || errors.Is(err, io.EOF) || isNetClosed(err) {
			continue
		}
		return err
	}
	return nil
}
