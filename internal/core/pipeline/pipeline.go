package pipeline

import (
	"context"
	"errors"
	"net"
	"net/url"
	"slices"
	"strings"

	"My-OpenWaf/internal/core/action"
	"My-OpenWaf/internal/pluginenv"
	"My-OpenWaf/internal/waf/bot/tlsfp"
)

// RequestCtx 携带全部已解码的请求数据流经管道。
type RequestCtx struct {
	// Context 是请求生命周期上下文；为 nil 时保持测试和外部调用方的兼容行为。
	Context   context.Context
	RequestID string
	Bind      string // 监听器绑定地址（如 ":443"）
	ClientIP  net.IP
	Method    string
	Path      string
	// OriginalPath 保留不可变的入站路径，供请求阶段插件改写 Path 之后仍能
	// 做阶段跳过匹配。
	OriginalPath string
	RawQuery     string
	Host         string
	UserAgent    string

	// ChallengeIdentity* 保留改写前的身份信息，用于在请求阶段插件改写请求视图
	// 之后仍能校验挑战通过 cookie。
	ChallengeIdentityCaptured  bool
	ChallengeIdentityUserAgent string
	ChallengeIdentityCookie    string
	SiteID                     uint
	Headers                    map[string]string
	// HeadersLowercase 表示 Headers 中的每个键都已小写。
	HeadersLowercase bool
	HeaderKeys       []string // 有序的请求头键名，供指纹使用
	Body             []byte
	ContentType      string
	TLS              tlsfp.TLSClientFingerprint
	// Protocol 是 WAF 视角的入站应用层协议名（"h1" / "h2" / "h3"），由数据面
	// 在构造请求上下文时填充；合成上下文与旧调用方保持空串（未知）。
	Protocol string
	// ZeroRTT 表示该请求来自 HTTP/3 0-RTT（early data）。
	//
	// 0-RTT 数据可被重放（RFC 9114 §8.1），数据面只放行安全方法并其余回 425；
	// 脚本判断「本次是否处于重放风险窗口」必须能读到这个信号，否则无法对
	// 幂等但副作用敏感的接口做额外防护。非 h3 或完整握手时为 false。
	ZeroRTT bool

	// PluginEnv 是注入脚本插件的统一环境快照（站点/防护开关/TLS/Geo/IP 声誉/
	// 运行时参数）。由引擎在解析站点后填充，脚本视图只读取副本。
	PluginEnv pluginenv.Env
	// SkipPhases 是请求阶段脚本声明的跳过阶段列表，已按 pluginenv 白名单
	// 归一化。空表示不跳过任何阶段，存量脚本行为不变。
	SkipPhases []string

	// AntiReplayTTL 是按站点的 nonce 窗口秒数（0 表示用引擎默认值）。
	AntiReplayTTL int
	// AntiReplayConsumedNonce 记录已被处理器校验过的 Cookie nonce。
	// 管道只跳过相同的 X-Nonce 值；值不同的请求头 nonce 仍会被校验。
	AntiReplayConsumedNonce string

	QueryParams map[string]string
	QueryValues map[string][]string

	// BodyTargets 缓存已抽取的请求体目标，避免多个阶段重复解析
	// （OWASP 与 CVE 需要同一批目标）。
	BodyTargets     []string
	BodyTargetsDone bool

	// matcherJSONBody / matcherQueryValues 是编译后规则匹配器的懒解析缓存：
	// bodyJSONPath 类规则复用同一份 JSON 对象解析，queryParam 类规则复用
	// 同一份 query values 解析。字段非导出，仅经 Cached*/Store* 访问，
	// 由 ReleaseCtx 与 ResetMutationCaches 清零。
	matcherJSONBody      map[string]any
	matcherJSONBodyDone  bool
	matcherQueryValues   url.Values
	matcherQueryValuesOK bool

	// matcherHeaders 缓存匹配器可见的请求头 map，由请求头叠加
	// Host/TLS/头顺序别名派生而来。
	matcherHeaders        map[string]string
	matcherHeadersReady   bool
	matcherHeadersAliased bool

	// BotScoreResult 保存 bot 检测评分，供数据面异步写日志。
	// 由 bot 检测阶段写入，在管道执行之后读取。
	BotScoreResult *BotScoreInfo

	// DetectionDegraded 记录本次请求因检测并发额度不足而 fail-open 的阶段名。
	//
	// 降级不改变判定结果，但会让检测强度下降；访问日志与指标必须能区分
	// 「完整检测」与「降级检测」，否则并发上限的副作用不可观测。
	DetectionDegraded []string

	// ObserveHits 是本次请求管道收集到的全部「仅观察命中」。
	//
	// 由 pipeline.Run 的返回结果在引擎内回填，供后置脚本（Lua post / JS post）
	// 以列表形式读取：一次请求可能命中多个阶段的观察规则，没有这个字段时
	// 脚本只能看到被内置终态覆盖的那一条，聚合判断无从实现。切片与
	// ProcessResult.ObserveHits 共享底层数组，都是只读；池化复用时整体清空。
	ObserveHits []action.Result

	// blockedReviewer 是拦截复核回调；nil 表示本站点未配置复核（零开销快返）。
	// 由引擎在阶段链执行前经 SetBlockedReviewer 注入，dataplane 无需感知。
	blockedReviewer BlockedReviewer
	// blockedReviewed 标记本次请求已经复核过拦截终态：每请求至多复核一次，
	// 复核脚本自身产出的终态不再触发复核（防环）。
	blockedReviewed bool

	// phaseObserveHits 暂存某阶段内部先产生的仅观察命中，该阶段随后又返回了
	// 更强的终止动作。
	phaseObserveHits []action.Result

	// observeHitsBuf 是 pipeline.Run 收集观察命中的可复用缓冲，
	// 避免每请求分配切片。
	observeHitsBuf []action.Result

	// requestMutation 是管道阶段产生的待应用请求改写，由数据面在 Run 返回后
	// 写回 Hertz 请求。指针为 nil 表示本次请求没有任何改写。
	requestMutation *RequestMutator

	// RequestMutationReadOnly 让请求改写通道退化为只读：脚本仍可给出裁决
	// （拦截/放行/观察），但其声明的请求改写不落地，既不进管道上下文也不写回
	// Hertz。WebSocket 帧检测使用该模式——帧不是可回放的 HTTP 请求，改写无法
	// 投递给上游，静默丢弃比让检测视图与转发视图分裂更安全（脚本把恶意净荷
	// 改写成安全值时，分裂等价于放行恶意载荷）。与 JS 帧路径的
	// executeJSRequestStageReadOnly 语义逐项对齐。
	RequestMutationReadOnly bool

	// responseMutations 是管道外阶段（Lua post）产生的待应用响应改写，
	// 由数据面转交给 proxy 的响应变换链。nil 表示没有改写。
	responseMutations []ResponseMutator

	// 派生请求头字符串缓存：每请求计算一次，跨阶段复用。
	derivedALPN         string
	derivedALPNDone     bool
	derivedHeaderOrder  string
	derivedHeaderDone   bool
	derivedCipherSuites string
	derivedCipherDone   bool
}

/**
 * ResetMutationCaches 清空管道前改写之后产生的全部请求派生值。
 */
func (ctx *RequestCtx) ResetMutationCaches() {
	if ctx == nil {
		return
	}
	ctx.BodyTargets = nil
	ctx.BodyTargetsDone = false
	ctx.matcherJSONBody = nil
	ctx.matcherJSONBodyDone = false
	ctx.matcherQueryValues = nil
	ctx.matcherQueryValuesOK = false
	ctx.matcherHeaders = nil
	ctx.matcherHeadersReady = false
	ctx.matcherHeadersAliased = false
	ctx.derivedHeaderOrder = ""
	ctx.derivedHeaderDone = false
}

// ContextOrBackground 返回请求上下文；对直接构造 RequestCtx 的调用方回退到 Background。
func (ctx *RequestCtx) ContextOrBackground() context.Context {
	if ctx == nil || ctx.Context == nil {
		return context.Background()
	}
	return ctx.Context
}

// CachedMatcherHeaders 在缓存就绪时返回每请求的匹配器请求头缓存。
func (ctx *RequestCtx) CachedMatcherHeaders() (map[string]string, bool) {
	if !ctx.matcherHeadersReady {
		return nil, false
	}
	return ctx.matcherHeaders, true
}

// CachedMatcherHeadersAliased 报告已缓存的匹配器请求头是否仍与实时请求头
// map 别名共享。
func (ctx *RequestCtx) CachedMatcherHeadersAliased() bool {
	return ctx.matcherHeadersReady && ctx.matcherHeadersAliased
}

// CachedJSONBodyObject 返回请求体懒解析出的 JSON 对象；由 bodyJSONPath 类
// 匹配器每请求计算并存储一次。解析失败也计入 Done，避免同一请求重复尝试。
func (ctx *RequestCtx) CachedJSONBodyObject() (map[string]any, bool) {
	return ctx.matcherJSONBody, ctx.matcherJSONBodyDone
}

// StoreJSONBodyObject 保存请求体解析出的 JSON 对象。
func (ctx *RequestCtx) StoreJSONBodyObject(obj map[string]any) {
	ctx.matcherJSONBody = obj
	ctx.matcherJSONBodyDone = true
}

// CachedMatcherQueryValues 返回 queryParam 类匹配器共享的懒解析查询值。
// ok 为 false 表示尚未解析。
func (ctx *RequestCtx) CachedMatcherQueryValues() (url.Values, bool) {
	return ctx.matcherQueryValues, ctx.matcherQueryValuesOK
}

// StoreMatcherQueryValues 保存 queryParam 类匹配器解析出的查询值。
// values 保持 nil-safe：nil 时以 Done 语义跳过重复解析。
func (ctx *RequestCtx) StoreMatcherQueryValues(values url.Values) {
	ctx.matcherQueryValues = values
	ctx.matcherQueryValuesOK = true
}

// StoreMatcherHeaders 保存每请求的匹配器请求头缓存。
func (ctx *RequestCtx) StoreMatcherHeaders(headers map[string]string) {
	ctx.matcherHeaders = headers
	ctx.matcherHeadersReady = true
	ctx.matcherHeadersAliased = false
}

// StoreAliasedMatcherHeaders 保存与实时请求头 map 别名共享的匹配器请求头
// 缓存，而非脱离的派生副本。
func (ctx *RequestCtx) StoreAliasedMatcherHeaders(headers map[string]string) {
	ctx.matcherHeaders = headers
	ctx.matcherHeadersReady = true
	ctx.matcherHeadersAliased = true
}

// ReusableMatcherHeadersBuffer 返回池化 RequestCtx 上保留的脱离式匹配器
// 请求头缓存，供跨请求复用。
func (ctx *RequestCtx) ReusableMatcherHeadersBuffer() map[string]string {
	if ctx.matcherHeadersAliased {
		return nil
	}
	return ctx.matcherHeaders
}

// ClearMatcherHeadersCache 丢弃每请求的匹配器请求头缓存。
func (ctx *RequestCtx) ClearMatcherHeadersCache() {
	if ctx.matcherHeadersAliased {
		ctx.matcherHeaders = nil
	}
	ctx.matcherHeadersReady = false
	ctx.matcherHeadersAliased = false
}

// AppendHeaderKey 记录请求头的原始键名。
func (ctx *RequestCtx) AppendHeaderKey(key string) {
	ctx.HeaderKeys = append(ctx.HeaderKeys, key)
}

// ClearHeaderKeys 释放已记录的请求头键名，同时保留容量以便复用。
func (ctx *RequestCtx) ClearHeaderKeys() {
	if ctx.HeaderKeys != nil {
		ctx.HeaderKeys = ctx.HeaderKeys[:0]
	}
}

// AppendPhaseObserveHits 缓冲某阶段内部产生的仅观察命中。
func (ctx *RequestCtx) AppendPhaseObserveHits(results []action.Result) {
	if len(results) == 0 {
		return
	}
	ctx.phaseObserveHits = append(ctx.phaseObserveHits, results...)
}

// DrainPhaseObserveHits 取出并清空缓冲的阶段内观察命中。
func (ctx *RequestCtx) DrainPhaseObserveHits() []action.Result {
	if len(ctx.phaseObserveHits) == 0 {
		return nil
	}
	hits := ctx.phaseObserveHits
	ctx.phaseObserveHits = ctx.phaseObserveHits[:0]
	return hits
}

/**
 * MarkDetectionDegraded 记录一次因并发额度不足而降级的检测阶段。
 *
 * 每个检测阶段在单次请求内最多执行一次，因此无需去重；调用方只应在
 * Acquire 失败时调用。
 *
 * @param phase 阶段名，取值与 phase.Name() 一致。
 */
func (ctx *RequestCtx) MarkDetectionDegraded(phase string) {
	if ctx == nil || phase == "" {
		return
	}
	ctx.DetectionDegraded = append(ctx.DetectionDegraded, phase)
}

// DerivedALPN 返回缓存的 ALPN 拼接串，首次调用时计算。
func (ctx *RequestCtx) DerivedALPN(compute func() string) string {
	if !ctx.derivedALPNDone {
		ctx.derivedALPN = compute()
		ctx.derivedALPNDone = true
	}
	return ctx.derivedALPN
}

// DerivedHeaderOrder 返回缓存的请求头顺序拼接串，首次调用时计算。
func (ctx *RequestCtx) DerivedHeaderOrder(compute func() string) string {
	if !ctx.derivedHeaderDone {
		ctx.derivedHeaderOrder = compute()
		ctx.derivedHeaderDone = true
	}
	return ctx.derivedHeaderOrder
}

// DerivedCipherSuites 返回缓存的密码套件格式化串，首次调用时计算。
func (ctx *RequestCtx) DerivedCipherSuites(compute func() string) string {
	if !ctx.derivedCipherDone {
		ctx.derivedCipherSuites = compute()
		ctx.derivedCipherDone = true
	}
	return ctx.derivedCipherSuites
}

type BotScoreInfo struct {
	TotalScore       int
	UAScore          int
	GeoIPScore       int
	FingerprintScore int
	BehaviorScore    int
	IPRepScore       int
	IsHighRisk       bool
	Action           string
	Details          map[string]string

	// Dangerous 表示 bot 判定已认定该请求构成「危险」——消费方必须终止，
	// 该决定不被加权总分稀释。DangerReasons 是危险来源，供日志归因。
	Dangerous     bool
	DangerReasons []string
}

// Phase 是 WAF 处理管道中的一个阶段。
type Phase interface {
	Name() string
	Execute(ctx *RequestCtx) (action.Result, bool)
}

/**
 * HookPhase 是脚本经顺序指令插入的自定义途经检查点。
 *
 * 它不产生任何判定：作用是让脚本声明的顺序中出现一个具名锚点，后续脚本
 * 可据此编排检测阶段（hook 是否出现、出现在哪两个阶段之间），或在观测
 * 轨迹中留下「执行到这里」的证据。保持无判决是刻意的——hook 是顺序结构，
 * 不是第二个策略执行位；需要执行策略请用 lua_pre / lua_post。
 */
type HookPhase struct{ name string }

// NewHookPhase 创建一个具名 hook 途经阶段。
func NewHookPhase(name string) *HookPhase { return &HookPhase{name: name} }

// Name 返回 hook 名。
func (p *HookPhase) Name() string {
	if p == nil {
		return ""
	}
	return p.name
}

// Execute 恒为无判定放行：hook 只表达顺序结构，不做检测。
func (p *HookPhase) Execute(*RequestCtx) (action.Result, bool) {
	return action.Result{}, false
}

/**
 * ApplyScriptOrder 把脚本顺序指令（可含 hook 名）应用到一条阶段链。
 *
 * 复用输入中的阶段对象，绝不就地改写：返回的新切片与输入无共享可变状态
 * （引擎缓存链因此安全）。hook 名不在链中时新建 HookPhase 占位实例。
 * 顺序无变化时返回输入切片本身，调用方可据此零成本判断是否需要替换。
 *
 * 阶段名必须唯一：重复名会让名字→阶段映射丢项，此时放弃重排并原样返回。
 *
 * @param phases 当前阶段链。
 * @param order  归一化后的顺序指令（含合法 hook 名）。
 * @return 应用后的阶段链；无需调整时原样返回。
 */
func ApplyScriptOrder(phases []Phase, order []string) []Phase {
	if len(order) == 0 || len(phases) == 0 {
		return phases
	}
	names := make([]string, 0, len(phases))
	byName := make(map[string]Phase, len(phases))
	for _, p := range phases {
		if p == nil {
			continue
		}
		if _, dup := byName[p.Name()]; dup {
			return phases
		}
		names = append(names, p.Name())
		byName[p.Name()] = p
	}
	if len(names) == 0 {
		return phases
	}
	spliced := pluginenv.SplicePhaseNames(names, order)
	if slices.Equal(spliced, names) {
		return phases
	}
	out := make([]Phase, 0, len(phases)+len(spliced)-len(names))
	for _, name := range spliced {
		if p, ok := byName[name]; ok {
			out = append(out, p)
			continue
		}
		out = append(out, NewHookPhase(name))
	}
	// 原链含 nil 占位时补回，保持返回切片长度不小于输入（占位不参与执行）。
	for len(out) < len(phases) {
		out = append(out, nil)
	}
	return out
}

/**
 * RequestMutator 是管道阶段可选的请求改写出口。
 *
 * 阶段在管道内运行，拿不到 Hertz 请求对象（pipeline 包不认识 hertz），
 * 因此改写意图先落在 RequestCtx 上，由数据面在管道返回后写回真实请求。
 * 字段与 jsplugin.MutationPlan 同构：method/path/raw_query/body 用指针区分
 * 「不改」与「显式置空」，头变更用增删两张表。
 */
type RequestMutator struct {
	Method        *string
	Path          *string
	RawQuery      *string
	Body          *string
	SetHeaders    map[string]string
	DeleteHeaders []string
}

// SetRequestMutation 记录阶段产生的请求改写；后写覆盖先写（按阶段顺序）。
func (ctx *RequestCtx) SetRequestMutation(mutation RequestMutator) {
	if ctx == nil || ctx.RequestMutationReadOnly {
		// 只读模式不挂改写：没有消费者，挂上只会让 Data 面误以为有改写待写回。
		return
	}
	stored := mutation
	ctx.requestMutation = &stored
}

/**
 * ApplyRequestMutation 校验改写并在管道上下文内就地生效。
 *
 * 阶段（Lua pre）在管道中途产生改写时立即调用：后续阶段因此看到改写后的
 * 请求，与「pre 在昂贵检测之前、可以改变检测对象」的定位一致。Hertz 请求
 * 的写回不在管道内做（pipeline 不认识 hertz），由数据面在管道返回后按
 * DrainRequestMutation 的意图完成。
 *
 * 先整体校验、再整体应用：任何一项非法都让整份改写失败且不留部分效果，
 * 静默生效一半会让脚本行为无法从源码推断。
 */
func (ctx *RequestCtx) ApplyRequestMutation(mutation RequestMutator) error {
	if ctx == nil {
		return nil
	}
	if ctx.RequestMutationReadOnly {
		// 只读模式：改写整体丢弃，但不改变判定语义（脚本仍可在后续给出动作）。
		// 与 JS 帧路径只读执行一致，避免改写污染帧检测视图造成绕过。
		return nil
	}
	if mutation.Method != nil && !isMutationToken(*mutation.Method) {
		return errors.New("pipeline: invalid method mutation")
	}
	if mutation.Path != nil && !isMutationPath(*mutation.Path) {
		return errors.New("pipeline: invalid path mutation")
	}
	if mutation.RawQuery != nil {
		if strings.ContainsAny(*mutation.RawQuery, "#\r\n") {
			return errors.New("pipeline: invalid raw query mutation")
		}
		if _, err := url.ParseQuery(*mutation.RawQuery); err != nil {
			return errors.New("pipeline: invalid raw query mutation")
		}
	}
	normalizedHeaders := make(map[string]string, len(mutation.SetHeaders))
	for name, value := range mutation.SetHeaders {
		lower, ok := mutationHeaderName(name)
		if !ok || strings.ContainsAny(value, "\r\n") {
			return errors.New("pipeline: invalid header mutation")
		}
		normalizedHeaders[lower] = value
	}
	normalizedDeletes := make([]string, 0, len(mutation.DeleteHeaders))
	for _, name := range mutation.DeleteHeaders {
		lower, ok := mutationHeaderName(name)
		if !ok {
			return errors.New("pipeline: invalid header deletion")
		}
		normalizedDeletes = append(normalizedDeletes, lower)
	}

	if mutation.Method != nil {
		ctx.Method = *mutation.Method
	}
	if mutation.Path != nil {
		ctx.Path = *mutation.Path
	}
	if mutation.RawQuery != nil {
		ctx.RawQuery = *mutation.RawQuery
	}
	if mutation.Body != nil {
		ctx.Body = []byte(*mutation.Body)
	}
	if len(normalizedHeaders) > 0 || len(normalizedDeletes) > 0 {
		if ctx.Headers == nil {
			ctx.Headers = make(map[string]string, len(normalizedHeaders))
		}
		for name, value := range normalizedHeaders {
			ctx.Headers[name] = value
		}
		for _, name := range normalizedDeletes {
			delete(ctx.Headers, name)
		}
		ctx.HeadersLowercase = true
		if value, ok := ctx.Headers["user-agent"]; ok {
			ctx.UserAgent = value
		}
		if value, ok := ctx.Headers["content-type"]; ok {
			ctx.ContentType = value
		}
	}
	ctx.QueryParams = nil
	ctx.QueryValues = nil
	ctx.ResetMutationCaches()
	return nil
}

/**
 * mutationHeaderName 归一化头名；非法或属于保留头时 ok=false。
 *
 * 保留头表与 jsplugin 的 isForbiddenJSHeader、luaplugin 的 allowedRequestHeader
 * 逐项一致：Host 决定路由与站点匹配，Content-Length 与 Transfer-Encoding 决定
 * 消息边界，逐跳头由传输层生成。管道阶段在改写生效前先挡住它们——这里写入的
 * Headers 会被后续阶段（规则匹配、指纹）直接读到。
 */
func mutationHeaderName(name string) (string, bool) {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" || !isMutationToken(trimmed) {
		return "", false
	}
	lower := strings.ToLower(trimmed)
	switch lower {
	case "host", "content-length", "transfer-encoding", "connection", "keep-alive",
		"te", "trailer", "upgrade", "proxy-authenticate", "proxy-authorization", "proxy-connection":
		return "", false
	}
	return lower, true
}

// isMutationToken 报告字符串是合法 HTTP token。
func isMutationToken(value string) bool {
	if value == "" {
		return false
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
			continue
		}
		switch c {
		case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
		default:
			return false
		}
	}
	return true
}

// isMutationPath 报告路径是合法的站内相对路径。
func isMutationPath(path string) bool {
	if path == "" || !strings.HasPrefix(path, "/") || strings.HasPrefix(path, "//") {
		return false
	}
	if strings.ContainsAny(path, "?#\r\n") {
		return false
	}
	for i := 0; i < len(path); i++ {
		if path[i] < 0x20 || path[i] == 0x7f {
			return false
		}
	}
	return true
}

// DrainRequestMutation 取出并清空待应用的请求改写。
func (ctx *RequestCtx) DrainRequestMutation() (RequestMutator, bool) {
	if ctx == nil || ctx.requestMutation == nil {
		return RequestMutator{}, false
	}
	mutation := *ctx.requestMutation
	ctx.requestMutation = nil
	return mutation, true
}

/**
 * ResponseMutator 是管道外阶段（Lua post / JS post）产生的响应改写意图。
 *
 * 与 RequestMutator 对称：post 阶段在代理之前算完，但响应体要等代理回来才有，
 * 因此意图先挂在 RequestCtx 上，由数据面转交给 proxy 的响应变换链消费。
 */
type ResponseMutator struct {
	// ScriptName 是产生改写的脚本，仅用于诊断与日志。
	ScriptName string
	// StatusCode 为 0 表示不改状态码。
	StatusCode int
	// Body 为 nil 表示不改响应体。
	Body *string
	// SetHeaders/DeleteHeaders 是响应头的增删。
	SetHeaders    map[string]string
	DeleteHeaders []string
}

// AppendResponseMutation 追加一条待应用的响应改写，保持脚本执行顺序。
func (ctx *RequestCtx) AppendResponseMutation(mutation ResponseMutator) {
	if ctx == nil {
		return
	}
	ctx.responseMutations = append(ctx.responseMutations, mutation)
}

// DrainResponseMutations 取出并清空全部待应用响应改写。
func (ctx *RequestCtx) DrainResponseMutations() []ResponseMutator {
	if ctx == nil || len(ctx.responseMutations) == 0 {
		return nil
	}
	mutations := ctx.responseMutations
	ctx.responseMutations = nil
	return mutations
}

// RunResult 打包最终判定与需记录的仅观察命中。
type RunResult struct {
	Action      action.Result
	ObserveHits []action.Result
	// ReviewAllowed 报告最终放行是否来自拦截复核（review 脚本显式 allow）。
	// 引擎据此跳过后续覆盖（post 策略），保证复核放行不被再次拦截。
	ReviewAllowed bool
}

/**
 * BlockedEvent 是拦截复核脚本可见的原始终态信息快照。
 *
 * 字段名与 dataplane 命中的既有事件命名对齐：复核脚本按 rule_id /
 * match_desc 等字段做正则匹配，判断该终态是否为已知误报形态。
 */
type BlockedEvent struct {
	// RuleID 是原规则的数字标识；内置规则通常为 0，自定义规则有值。
	RuleID uint
	// RuleIDStr 是原规则的可读标识（如 "owasp:endpoint:449"）。
	RuleIDStr string
	// RuleName / RuleDesc 是原规则的名称与说明，无注册表条目时为空。
	RuleName string
	RuleDesc string
	// Action 是原终态动作名（intercept/drop/challenge 等）。
	Action string
	// Phase 是原终态产生的阶段名。
	Phase string
	// Category 是原命中的规则类别。
	Category string
	// MatchDesc 是原命中的说明文案。
	MatchDesc string
	// MatchSnippet 是触发命中的内容片段，已由规则侧截断。
	MatchSnippet string
	// MatchScore 是 OWASP 命中时的累计风险分值；0 表示不适用。
	//
	// 复核与后置脚本按分值阈值做二次决策（例如「低于阈值放行、高于阈值
	// 升级为拦截」）时必须能看到它，否则只能按规则 ID 硬编码，规则调整后
	// 策略随之失真。
	MatchScore int
	// MatchPart 是命中部位（url/body/header/cookie/all），CVE 命中时填充。
	// 脚本识别「仅在 body 命中」这类已知误报形态时依赖该字段。
	MatchPart string
	// StatusCode 是原终态配置的状态码；0 表示用默认值。
	StatusCode int
	// RedirectTo 是原终态的跳转目标；仅重定向类动作非空。
	RedirectTo string
	// Tags 是原终态携带的审计标签；无标签时为 nil。
	Tags []string
	// Matched 恒为 true：只有拦截类终态才会进入复核。
	Matched bool
}

/**
 * BlockedReviewer 是一次拦截复核调用。
 *
 * 复核只发生在拦截类终态（IsTerminal）产生之后、管道返回之前；allow 为
 * true 时 result 是放行审计事件（由执行器构造），否则维持原终态。
 */
type BlockedReviewer func(ctx *RequestCtx, blocked BlockedEvent) (allow bool, result action.Result)

// SetBlockedReviewer 注册本次请求的拦截复核回调；nil 恢复无复核状态。
//
// 引擎在阶段链执行前统一注入，dataplane 与管道阶段无需感知复核的存在。
func (ctx *RequestCtx) SetBlockedReviewer(reviewer BlockedReviewer) {
	if ctx == nil {
		return
	}
	ctx.blockedReviewer = reviewer
	ctx.blockedReviewed = false
}

/**
 * maybeReviewTerminal 是拦截复核的单点实现，供全部终态返回路径复用。
 *
 * 复核条件：已注册 reviewer、本次请求尚未复核、结果确为拦截类终态。
 * 任一不满足立即原样返回——无复核站点的热路径因此只有一次 nil 判断，
 * 没有任何额外分配。
 *
 * 复核结果：
 *   - allow：丢弃原终态，返回 action.Pass() 与放行审计事件（非 nil）；
 *   - 其余：维持原终态，审计事件为 nil。
 *
 * 无论复核结果如何，blockedReviewed 都会置位，保证每请求至多复核一次。
 *
 * @param ctx    请求上下文。
 * @param result 当前待返回的判定。
 * @return 复核后的最终判定与放行审计事件（无放行时为 nil）。
 */
func maybeReviewTerminal(ctx *RequestCtx, result action.Result) (action.Result, *action.Result) {
	if ctx == nil || ctx.blockedReviewer == nil || ctx.blockedReviewed || !result.IsTerminal() {
		return result, nil
	}
	ctx.blockedReviewed = true
	event := BlockedEvent{
		RuleID:       result.RuleID,
		RuleIDStr:    result.RuleIDStr,
		RuleName:     result.RuleName,
		RuleDesc:     result.RuleDesc,
		Action:       string(result.Type),
		Phase:        result.Phase,
		Category:     result.Category,
		MatchDesc:    result.MatchDesc,
		MatchSnippet: result.MatchSnippet,
		MatchScore:   result.MatchScore,
		MatchPart:    result.MatchPart,
		StatusCode:   result.StatusCode,
		RedirectTo:   result.RedirectTo,
		Matched:      true,
	}
	// Tags 是宿主持有的可写切片，复核脚本只应读取；拷贝一份避免脚本侧
	// 生命周期与调用方共享导致数据竞争。
	if result.Tags != nil {
		event.Tags = append([]string(nil), (*result.Tags)...)
	}
	allow, reviewResult := ctx.blockedReviewer(ctx, event)
	if !allow {
		return result, nil
	}
	revised := action.Pass()
	return revised, &reviewResult
}

/**
 * finishRun 收口所有返回路径：复核拦截终态并把放行审计事件并入观察命中。
 *
 * @param ctx         请求上下文。
 * @param result      当前待返回的判定。
 * @param observeHits 已收集的观察命中。
 * @return 最终运行结果。
 */
func finishRun(ctx *RequestCtx, result action.Result, observeHits []action.Result) RunResult {
	revised, hit := maybeReviewTerminal(ctx, result)
	if hit != nil {
		observeHits = append(observeHits, *hit)
		return RunResult{Action: revised, ObserveHits: observeHits, ReviewAllowed: true}
	}
	return RunResult{Action: revised, ObserveHits: observeHits}
}

// Pipeline 是按顺序执行的阶段有序链。
type Pipeline struct {
	phases []Phase
}

func New(phases ...Phase) *Pipeline {
	return &Pipeline{phases: phases}
}

/**
 * Run 直接执行阶段切片，不额外分配 Pipeline 包装。
 * 热路径调用方优先使用本函数；Pipeline.Run 方法现已委托到这里。
 *
 * drop/intercept 结果立即短路（优先级最高）。
 * allow 结果立即短路：站点/全局白名单与 ACL 放白都是用户显式放行，语义与
 * 数据面脚本 allow 接管（dataplane 的 scriptTakesOver）一致，必须优先于后续
 * 检测；allow 不参与 challenge 延迟，直接返回并保留 Phase/RuleIDStr 等审计
 * 字段。action.Pass() 的 Type 同为 allow，但 Matched=false，不触发该短路。
 * challenge 结果延迟处理：管道继续运行，使后续阶段（OWASP、CVE 等）仍能执行；
 * 若之后出现更高优先级的终止动作，它将覆盖该 challenge；否则在末尾返回
 * 该 challenge。
 *
 * 脚本级阶段顺序在运行期同样生效：Lua pre 在管道内部才写入 order= / order!
 * 指令，调用方的预重排此时已经结束，因此在检测到指令列表变化时就地重排
 * 尚未执行的阶段。粘性计划（order!）先应用、瞬时指令（order=）后应用：
 * 同请求同时声明时瞬时指令表达的是「本次请求」的更具体要求。重排只作用于
 * 未执行后缀，已通过的访问控制闸门不会被跨过。
 */
func Run(phases []Phase, ctx *RequestCtx) RunResult {
	observeHits := ctx.observeHitsBuf[:0]
	var pendingChallenge *action.Result
	// skipLen 与 appliedOrder/appliedSticky 共同跟踪脚本是否在运行期改变了
	// 阶段指令（分瞬时与粘性两路）。
	//
	// 只比较长度不够：Lua pre 可以把 JS 已声明的 order=A,B 覆盖成 order=B,A，
	// 归一化后列表长度仍是 1，仅比长度会让后执行脚本的覆盖语义静默失效。
	// appliedOrder/appliedSticky 记录上一次已应用的指令原文，内容变化才重排；
	// 常规请求没有顺序指令，指令提取只做一次长度判断，不产生分配。
	skipLen := len(ctx.SkipPhases)
	appliedOrder := scriptPhaseOrderDirective(ctx.SkipPhases)
	appliedSticky := scriptStickyOrderDirective(ctx.SkipPhases)

	for i := 0; i < len(phases); i++ {
		currentOrder := scriptPhaseOrderDirective(ctx.SkipPhases)
		currentSticky := scriptStickyOrderDirective(ctx.SkipPhases)
		if len(ctx.SkipPhases) != skipLen || currentOrder != appliedOrder || currentSticky != appliedSticky {
			skipLen = len(ctx.SkipPhases)
			appliedOrder = currentOrder
			appliedSticky = currentSticky
			if sticky, ok := ctx.StickyPhaseOrder(); ok {
				phases = reorderRemainingPhases(phases, i, sticky)
			}
			phases = reorderRemainingPhases(phases, i, ctx.PhaseOrder())
		}
		ph := phases[i]
		if ph == nil {
			continue
		}
		// 脚本级跳过在运行期生效：Lua pre 只能在自己的阶段里声明后续阶段的
		// 跳过意图，管道构建期无从得知，因此在每个阶段入口再判断一次。
		if ctx.SkipPhase(ph.Name()) {
			continue
		}
		result, stop := ph.Execute(ctx)
		if result.Matched && result.ShouldLog() && !result.IsTerminal() {
			observeHits = append(observeHits, result)
		}
		if extra := ctx.DrainPhaseObserveHits(); len(extra) > 0 {
			observeHits = append(observeHits, extra...)
		}
		if stop {
			if !result.IsChallenge() {
				return finishRun(ctx, result, observeHits)
			}
			if pendingChallenge == nil || action.TerminalPriority(result.Type) > action.TerminalPriority(pendingChallenge.Type) {
				r := result
				pendingChallenge = &r
			}
			continue
		}
		// 显式放行短路：阶段给出 Matched 的 allow（站点/全局白名单、ACL 放白）
		// 即代表用户明确要求放行，优先于后续任何检测，不参与 challenge 延迟。
		// stop=true 的 allow（ip_reputation 白名单、lua_pre 脚本放行）已由上面
		// 分支直接返回；这里覆盖 stop=false 的路径（如 ACL 放白规则）。
		if result.Matched && result.Type == action.Allow {
			return finishRun(ctx, result, observeHits)
		}
		if result.Matched {
			if result.IsDrop() {
				return finishRun(ctx, result, observeHits)
			}
			if result.IsTerminal() {
				if result.IsChallenge() {
					if pendingChallenge == nil || action.TerminalPriority(result.Type) > action.TerminalPriority(pendingChallenge.Type) {
						r := result
						pendingChallenge = &r
					}
					continue
				}
				return finishRun(ctx, result, observeHits)
			}
		}
	}

	if pendingChallenge != nil {
		return finishRun(ctx, *pendingChallenge, observeHits)
	}
	return finishRun(ctx, action.Pass(), observeHits)
}

// Run 按顺序执行各阶段。为向后兼容保留。
func (p *Pipeline) Run(ctx *RequestCtx) RunResult {
	return Run(p.phases, ctx)
}

/**
 * scriptPhaseOrderPrefix 是脚本瞬时阶段顺序指令的固定前缀。
 *
 * 值必须与 pluginenv 内部常量保持一致：归一化由 pluginenv.NormalizeSkipPhases
 * 完成，pipeline 只读取原文判断内容是否变化，不再重复解析。契约由
 * TestScriptPhaseOrderPrefixMatchesPluginEnv 锁定，前缀漂移会立即暴露。
 */
const scriptPhaseOrderPrefix = "order="

/**
 * scriptPhaseOrderStickyPrefix 是脚本粘性阶段顺序指令的固定前缀。
 *
 * 与瞬时前缀只有最后一位之差（= vs !），前缀比较天然互斥；粘性指令表达
 * 「立即生效 + 持久到后续请求」，见 pluginenv.phaseOrderStickyPrefix。
 */
const scriptPhaseOrderStickyPrefix = "order!"

/**
 * scriptPhaseOrderDirective 返回归一化跳过列表中最后一条瞬时指令的原文。
 *
 * 归一化保证列表至多含一条瞬时指令；从尾部向前查找与「后执行脚本覆盖先前
 * 指令」的语义对齐。返回原文而不是解析结果，是因为调用方只需要判断内容是否
 * 变化，字符串比较无需额外分配，适合在每个阶段入口调用。
 *
 * @param skipPhases 归一化后的跳过阶段与顺序指令列表。
 * @return 最后一条瞬时指令原文；没有指令时返回空串。
 */
func scriptPhaseOrderDirective(skipPhases []string) string {
	return lastDirectiveWithPrefix(skipPhases, scriptPhaseOrderPrefix)
}

/**
 * scriptStickyOrderDirective 返回归一化跳过列表中最后一条粘性指令的原文。
 *
 * 粘性指令在归一化后被原样保留（含空内容），因此返回原文即可捕捉任何内容
 * 变化（含「连接到空指令」的清除信号）。语义与理由同 scriptPhaseOrderDirective。
 *
 * @param skipPhases 归一化后的跳过阶段与顺序指令列表。
 * @return 最后一条粘性指令原文；没有指令时返回空串。
 */
func scriptStickyOrderDirective(skipPhases []string) string {
	return lastDirectiveWithPrefix(skipPhases, scriptPhaseOrderStickyPrefix)
}

// lastDirectiveWithPrefix 返回列表中最后一条以给定前缀开头的条目原文。
func lastDirectiveWithPrefix(skipPhases []string, prefix string) string {
	for i := len(skipPhases) - 1; i >= 0; i-- {
		item := skipPhases[i]
		if len(item) < len(prefix) {
			continue
		}
		if strings.EqualFold(item[:len(prefix)], prefix) {
			return item
		}
	}
	return ""
}

/**
 * reorderRemainingPhases 在脚本于运行期声明阶段顺序后，重排尚未执行的阶段。
 *
 * 只有 next 之后的后缀会被重排，已执行前缀原样保留：这样脚本无法把检测
 * 阶段挪到已经通过的访问控制闸门之前，与构建期 reorderScriptedPhases 的
 * 槽位语义一致。支持 hook 名插入（ApplyScriptOrder）。返回新切片，调用方
 * 缓存的阶段链不会被就地改写。
 *
 * @param phases 当前阶段链
 * @param next   下一个待执行阶段的索引
 * @param order  脚本声明的归一化阶段顺序；无合法项时原样返回
 * @return 可能被重排的阶段链
 */
func reorderRemainingPhases(phases []Phase, next int, order []string) []Phase {
	if len(order) == 0 || next < 0 || next >= len(phases) {
		return phases
	}
	rest := phases[next:]
	applied := ApplyScriptOrder(rest, order)
	if len(applied) == len(rest) && (len(rest) == 0 || &applied[0] == &rest[0]) {
		return phases
	}
	out := make([]Phase, 0, next+len(applied))
	out = append(out, phases[:next]...)
	out = append(out, applied...)
	return out
}
