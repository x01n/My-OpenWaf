package jsplugin

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"My-OpenWaf/internal/core/action"
	"My-OpenWaf/internal/pluginenv"
	"My-OpenWaf/internal/store"
)

// EnvView 是注入 JavaScript fetch(request, env, ctx) 的统一环境类型。
//
// 与 Lua 侧共用 pluginenv.Env，字段名与 JSON 形状只有一处定义。
type EnvView = pluginenv.Env

var (
	// ErrCGODisabled 表示当前原型未启用 QuickJS cgo 执行后端。
	ErrCGODisabled = errors.New("jsplugin: cgo is required for QuickJS execution")
	// ErrEngineClosed 表示引擎已经关闭。
	ErrEngineClosed = errors.New("jsplugin: engine is closed")
	// ErrNoSlot 表示有界执行槽池无法再接受请求。
	ErrNoSlot = errors.New("jsplugin: execution slot unavailable")
	// ErrScriptTimeout 表示脚本执行超过了配置的挂钟上限。
	ErrScriptTimeout = errors.New("jsplugin: script execution timed out")
	// ErrAsyncPromise 表示脚本返回了尚未完成的 Promise。
	ErrAsyncPromise = errors.New("jsplugin: asynchronous Promise is not supported")
)

const (
	// BackendQuickJS 标识带原生 QuickJS 执行器的构建。
	BackendQuickJS = "quickjs"
	// BackendUnavailable 标识没有可执行 JavaScript 后端的构建。
	BackendUnavailable = "unavailable"
)

// StageReview 是拦截复核阶段的执行阶段名，与 Lua 侧 luaplugin.StageReview 对齐。
//
// 词汇表放在本包内：store 层不新增常量，装载/管理端校验统一经 ValidStage，
// 保证 JS 脚本阶段只有一个判定入口。post 阶段与 request 共用同一执行入口
// （store.JSStagePost 的脚本同样经 Evaluate/ExecuteWithEnv 运行），区别只在
// 数据面的调用时机与它读到的 verdict 字段。
const StageReview = "review"

// ValidStage 报告 JavaScript 脚本阶段取值是否受支持。
//
// request / post / response 是数据面三个执行入口（post 在全部内置检测之后
// 执行，用于对误报放行与响应改写），review 是拦截复核入口；阶段枚举只有
// 这一处定义，避免各调用点自行拼写白名单。
func ValidStage(stage string) bool {
	return stage == store.JSStageRequest || stage == store.JSStagePost ||
		stage == store.JSStageResponse || stage == StageReview
}

const (
	// DefaultPoolSize 是默认的并发 QuickJS 槽数量。
	//
	// 每个槽串行执行一个请求且在通道里额外缓冲一个，因此稳态可承载约两倍
	// 于槽数的并发脚本调用。取 16 是为了不与检测并发上限（可配到 4096）
	// 差出量级：旧值 4 在一般业务并发下就会让槽饱和，槽满即 fail-open
	// 跳过脚本，等于把脚本策略在高负载时段整体关掉。
	//
	// 内存按需分配：每个槽持有独立的 QuickJS 运行时，堆上限见
	// DefaultMemoryLimit（8MiB），空载时不实际占用。
	DefaultPoolSize = 16
	// DefaultCompiledCacheSize 是每个执行槽保留的已编译脚本数量上限。
	DefaultCompiledCacheSize = 256
	// DefaultMemoryLimit 是单个脚本运行时的默认 QuickJS 堆上限。
	DefaultMemoryLimit uint64 = 8 << 20
	// DefaultStackLimit 是单个脚本运行时的默认 QuickJS 栈上限。
	DefaultStackLimit uint64 = 512 << 10
	// DefaultTimeout 是单次脚本执行的默认挂钟上限。
	DefaultTimeout = 10 * time.Millisecond
	// DefaultValidationTimeout 是模块编译、顶层求值和导出校验的独立挂钟上限。
	DefaultValidationTimeout = time.Second
	// MaxScriptBytes 限制脚本源码体积。
	MaxScriptBytes = 256 << 10
	// MaxMutationStringBytes 限制单个请求变更字符串字段体积。
	MaxMutationStringBytes = pluginenv.MaxMutationStringBytes
	// MaxMutationHeaders 限制单次请求最多变更的请求头数量。
	MaxMutationHeaders = pluginenv.MaxMutationHeaders
	// MaxMutationHeaderNameBytes 限制单个变更头名体积。
	MaxMutationHeaderNameBytes = pluginenv.MaxMutationHeaderNameBytes
	// MaxMutationVerdictTags 限制裁决携带的标签数量。
	MaxMutationVerdictTags = pluginenv.MaxMutationVerdictTags
	// MaxMutationVerdictTagBytes 限制单个裁决标签体积。
	MaxMutationVerdictTagBytes = pluginenv.MaxMutationVerdictTagBytes
	// MaxMutationHeaderValueBytes 限制单个请求头值体积。
	MaxMutationHeaderValueBytes = pluginenv.MaxMutationHeaderValueBytes
	// MaxRequestSnapshotBodyBytes 限制传入脚本的请求体样本体积。
	MaxRequestSnapshotBodyBytes = 48 << 10
	// MaxRequestSnapshotStringBytes 限制快照中单个标量字段和 map 键值体积。
	MaxRequestSnapshotStringBytes = 16 << 10
	// MaxRequestSnapshotHeaders 限制传入脚本的请求头数量。
	MaxRequestSnapshotHeaders = 256
	// MaxRequestSnapshotQueryParams 限制传入脚本的查询参数数量。
	MaxRequestSnapshotQueryParams = 256
	// MaxRequestSnapshotBytes 限制 JSON 序列化后快照的体积，避免 Go/JS 双重放大。
	MaxRequestSnapshotBytes = 128 << 10
	// MaxResponseSnapshotBodyBytes 限制传入脚本的响应体样本体积，与数据面
	// 48 KiB 的 WAF 检查上限无关；控制面 dry-run 无需放大。
	MaxResponseSnapshotBodyBytes = 48 << 10
	// MaxResponseSnapshotStringBytes 限制响应快照中单个标量字段和 map 键值体积。
	MaxResponseSnapshotStringBytes = 16 << 10
	// MaxResponseSnapshotHeaders 限制传入脚本的响应头数量。
	MaxResponseSnapshotHeaders = 256
	// MaxResponseSnapshotBytes 限制 JSON 序列化后响应快照的体积。
	MaxResponseSnapshotBytes = 128 << 10
)

/**
 * ReviewVerdict 是复核与后置阶段脚本可见的原始终态信息。
 *
 * 字段与 Lua 侧 VerdictView 的 verdict 表键完全对齐（rule_id、action、
 * match_desc、redirect_to、tags 等），两套运行时因此可以共用同一份脚本
 * 匹配思路。review 阶段只有拦截类终态会进入复核，Matched 恒为 true；
 * post 阶段则会看到内置管道的全部判定，Matched 为 false 表示内置未命中，
 * 脚本可据此做补充判定。
 */
type ReviewVerdict struct {
	// Matched 报告内置管道是否给出命中判定。
	Matched bool `json:"matched"`
	// Phase 是原终态产生的阶段名。
	Phase string `json:"phase,omitempty"`
	// Action 是原终态动作名（intercept/drop/challenge 等）。
	Action string `json:"action,omitempty"`
	// Category 是原命中的规则类别。
	Category string `json:"category,omitempty"`
	// RuleID 是原规则的数字标识；内置规则通常为 0。
	RuleID uint `json:"rule_id,omitempty"`
	// RuleIDStr 是原规则的可读标识（如 "owasp:endpoint:449"）。
	RuleIDStr string `json:"rule_id_str,omitempty"`
	// RuleName / RuleDesc 是原规则的名称与说明，无注册表条目时为空。
	RuleName string `json:"rule_name,omitempty"`
	RuleDesc string `json:"rule_desc,omitempty"`
	// MatchDesc 是原命中的说明文案；review/post 脚本用它做误报形态匹配。
	MatchDesc string `json:"match_desc,omitempty"`
	// MatchSnippet 是触发命中的内容片段，已由规则侧截断。
	MatchSnippet string `json:"match_snippet,omitempty"`
	// MatchScore 是 OWASP 命中时的累计风险分值；0 表示不适用。脚本按分值
	// 阈值做二次决策（低分放行、高分升级）时依赖该字段。
	MatchScore int `json:"match_score,omitempty"`
	// MatchPart 是命中部位（url/body/header/cookie/all）。脚本识别「仅在 body
	// 命中」这类误报形态时依赖该字段。
	MatchPart string `json:"match_part,omitempty"`
	// StatusCode 是原终态配置的状态码；0 表示用默认值。
	StatusCode int `json:"status_code,omitempty"`
	// RedirectTo 是原终态的跳转目标；仅重定向类动作非空。
	RedirectTo string `json:"redirect_to,omitempty"`
	// Tags 是原终态携带的审计标签；无标签时缺省。
	Tags []string `json:"tags,omitempty"`
}

/**
 * RequestSnapshot 是传给 JavaScript 脚本的只读请求快照。
 *
 * 所有 map 在进入引擎前都会深拷贝并序列化，脚本无法直接修改调用方数据。
 */
type RequestSnapshot struct {
	RequestID   string            `json:"request_id,omitempty"`
	SiteID      uint              `json:"site_id"`
	Method      string            `json:"method"`
	Path        string            `json:"path"`
	RawQuery    string            `json:"raw_query,omitempty"`
	Host        string            `json:"host,omitempty"`
	ClientIP    string            `json:"client_ip,omitempty"`
	UserAgent   string            `json:"user_agent,omitempty"`
	ContentType string            `json:"content_type,omitempty"`
	Body        string            `json:"body,omitempty"`
	Headers     map[string]string `json:"headers,omitempty"`
	QueryParams map[string]string `json:"query_params,omitempty"`
	// QueryValues 保留重复查询键的全部取值，与 Lua 的 ctx.query_values 同形。
	//
	// 数据面未显式填充时由 RawQuery 派生；派生结果受 QueryParams 相同的
	// 条目数上限约束，避免重复键把快照放大。
	QueryValues map[string][]string `json:"query_values,omitempty"`
	// ContentLength 是请求体在传输层的声明长度；缺失时回退为已读取字节数。
	ContentLength int64 `json:"content_length"`
	// BodyTruncated 报告 Body 是否只是数据面截断后的样本。
	BodyTruncated bool `json:"truncated"`
	// RawHeaders 保留请求头的原始大小写键名；Headers 为小写归一化视图。
	RawHeaders map[string]string `json:"raw_headers,omitempty"`
	// OriginalPath 是请求阶段插件改写 Path 之前的不可变入站路径。
	//
	// 多个脚本依次改写 Path 时，Path 只反映当前形态；脚本做「原始目标」判断
	// （例如按入站路径决定是否跳过、是否复核）必须读这里。空串表示调用方
	// 未填充，语义上等于 Path。
	OriginalPath string `json:"original_path,omitempty"`
	// TLS/Geo 与响应快照同源同形：请求阶段脚本按客户端指纹与地域做上下文
	// 判断时不必绕道第二参数 env。数据面在构造快照时从统一环境拷贝。
	TLS pluginenv.TLS `json:"tls"`
	Geo pluginenv.Geo `json:"geo"`
	// Verdict 是复核与后置阶段可见的原始终态信息；仅这两个入口填充，
	// 其余阶段为 nil。
	Verdict *ReviewVerdict `json:"verdict,omitempty"`
	// ObserveHits 是本次请求全部「仅观察命中」的判定元数据；仅后置阶段
	// 填充。脚本据多阶段观察命中做聚合判断时必须一次看到全部，而不是
	// 只看到被内置终态覆盖的那一条。条数由 pluginenv.MaxObserveHitsForScript
	// 限制，避免快照体积随命中数线性放大。
	ObserveHits []ReviewVerdict `json:"observe_hits,omitempty"`
}

/**
 * CanonicalValidationRequest 返回确定性的验证请求，供持久化期与快照期的可执行契约检查共用。
 *
 * request_id 与 site_id 固定、其余字段取最小合法值，同一站点每次校验都得到逐字相同的输入；
 * 校验结论因此可比较、可复现，不受调用时刻或调用方数据影响。
 *
 * @param siteID 站点标识，写入快照的 site_id 字段。
 * @return 确定性的 RequestSnapshot。
 */
func CanonicalValidationRequest(siteID uint) RequestSnapshot {
	return RequestSnapshot{
		RequestID:   "js-plugin-validation",
		SiteID:      siteID,
		Method:      "GET",
		Path:        "/",
		Host:        "validation.invalid",
		ClientIP:    "192.0.2.1",
		Headers:     map[string]string{},
		QueryParams: map[string]string{},
	}
}

/**
 * CanonicalValidationResponse 返回持久化校验可执行契约使用的确定性响应。
 *
 * 与 CanonicalValidationRequest 对称：request_id/site_id 固定，path 与
 * content type 取全站最通用的示例形态，脚本可对其做有意义的可执行断言。
 */
func CanonicalValidationResponse(siteID uint) ResponseSnapshot {
	return ResponseSnapshot{
		RequestID:   "js-plugin-validation",
		SiteID:      siteID,
		Status:      http.StatusOK,
		Path:        "/",
		ContentType: "text/html; charset=utf-8",
		Body:        `<!doctype html><html><body>ok</body></html>`,
		Headers:     map[string]string{},
	}
}

/**
 * MutationPlan 是脚本返回的请求变更计划。
 *
 * 指针字段为 nil 表示不修改；非 nil（包括指向空字符串）表示显式替换。
 * SetHeaders 用于新增或覆盖请求头，DeleteHeaders 用于删除请求头。该计划
 * 只描述意图，不会在本包内直接修改 Hertz 或 net/http 请求。
 *
 * 计划同时可以携带裁决：Action 非空时请求不再走上游，而是按该动作终止。
 * 动作字符串经 internal/core/action 的 Normalize/IsValid 归一化与校验，
 * 与内置规则、Lua 插件共用同一套动作词汇，不另立第二套。
 */
type MutationPlan struct {
	Method        *string           `json:"method,omitempty"`
	Path          *string           `json:"path,omitempty"`
	RawQuery      *string           `json:"raw_query,omitempty"`
	Body          *string           `json:"body,omitempty"`
	SetHeaders    map[string]string `json:"set_headers,omitempty"`
	DeleteHeaders []string          `json:"delete_headers,omitempty"`
	// Action 是请求级裁决；空表示只改请求、继续后续阶段。
	Action *string `json:"action,omitempty"`
	// StatusCode 覆盖裁决响应的状态码；nil 表示用该动作的默认码。
	StatusCode *int `json:"status_code,omitempty"`
	// ResponseBody 是裁决响应的自定义内容；nil 表示用站点配置的拦截页。
	ResponseBody *string `json:"response_body,omitempty"`
	// ResponseHeaders 只作用于裁决响应（拦截页）的响应头，不修改上游请求头。
	//
	// SetHeaders 在请求阶段是「改发往上游的请求头」，同时又会被复制进裁决
	// 响应头（见 jsMutationVerdict 的注释）。这个双语义让脚本无法「只给拦截页
	// 加头而不动请求」。本字段提供独立通道：校验走响应侧禁止集（允许
	// Set-Cookie、Location 等响应语义头，仍禁 Content-Length、Transfer-Encoding
	// 与逐跳头），生效时与 SetHeaders 合并进 action.Result.SetHeaders，同名以
	// 本字段为准。
	ResponseHeaders map[string]string `json:"response_headers,omitempty"`
	// RedirectTo 仅在 Action 为 redirect 时有意义。
	RedirectTo *string `json:"redirect_to,omitempty"`
	// Message 是裁决的说明，进入安全事件与拦截页。
	Message *string `json:"message,omitempty"`
	// Tags 是裁决标签，仅用于日志与下游观测。
	Tags *[]string `json:"tags,omitempty"`
	// Response 是脚本对上游响应的改写意图；仅 post 阶段生效。
	//
	// 与 Lua post 的 response 子表语义一致：post 在全部内置检测之后、代理
	// 转发之前执行，改写意图先挂到请求上下文，等上游响应体到手后由 proxy 的
	// 响应变换链应用。request 阶段没有上游响应，该字段被忽略。
	//
	// 与 ResponseBody 的区别：ResponseBody 是裁决响应体（脚本给出终止动作时
	// 替换拦截页），Response 改写的是放行路径上的真实上游响应。两者是独立
	// 通道，可同时出现。
	Response *ResponseMutationPlan `json:"response,omitempty"`
	// SkipPhases 声明本请求可跳过的内置检测阶段；仅请求阶段生效。
	//
	// 取值由 pluginenv.NormalizeSkipPhases 按白名单归一化，未知项被丢弃而不是
	// 报错：跳过是性能优化而非安全边界，拼错的阶段名不应让整份计划失效。
	SkipPhases []string `json:"skip_phases,omitempty"`
	// PhaseOrder 声明可跳过检测阶段的相对执行顺序；仅请求阶段生效。
	//
	// 与 SkipPhases 走同一条运行时通道：执行器在返回前把它折叠为
	// skip_phases 里的 order=... 指令，数据面因此无需新增字段。未列出的
	// 阶段保持原位置，安全闸门不可重排。
	PhaseOrder []string `json:"phase_order,omitempty"`
	// PhasePlan 声明粘性（跨请求持久）的检测顺序计划；仅请求阶段生效。
	//
	// 折叠为 skip_phases 里的 order!... 指令：除本次请求立即生效外，引擎
	// 还会把它写入按站点/策略持久化的顺序计划，后续请求默认继承。nil 表示
	// 脚本未声明该字段（无动作）；空切片是「清除已持久计划」的显式信号。
	PhasePlan []string `json:"phase_plan,omitempty"`
}

/**
 * ResponseMutationPlan 是 response 阶段脚本返回的响应变更计划。
 *
 * 指针字段为 nil 表示不修改；非 nil（包括指向空字符串）表示显式替换。
 * SetHeaders 用于新增或覆盖响应头，DeleteHeaders 用于删除响应头。该计划
 * 与 MutationPlan 一样只描述意图，由 proxy 变换链消费。
 *
 * 状态码取值放宽到 100..999：脚本可以直接把上游响应改写成 4xx/5xx 的自定义
 * 错误页，这是用户实测最常用的形态。
 */
type ResponseMutationPlan struct {
	Status        *int              `json:"status,omitempty"`
	Body          *string           `json:"body,omitempty"`
	SetHeaders    map[string]string `json:"set_headers,omitempty"`
	DeleteHeaders []string          `json:"delete_headers,omitempty"`
	// Action 是响应阶段裁决；空/nil 表示只改写响应、不阻断。
	//
	// 支持 allow / intercept / block / drop：block 与 intercept 等价，都是
	// 用状态码与响应体替换上游响应；drop 在实现上同样替换为无内容响应。
	// 也支持 challenge 家族（challenge / captcha_challenge / shield_challenge
	// / chain_challenge）：proxy 只标记阻断并把挑战类型回传数据面，由持有
	// 挑战管理器的数据面按类型渲染挑战页，而不是用通用状态码页顶替。
	Action *string `json:"action,omitempty"`
	// Message 是裁决的说明，仅用于脚本失败日志与诊断。
	Message *string `json:"message,omitempty"`
}

/**
 * ResponseSnapshot 是传给 JavaScript 脚本的只读响应快照。
 *
 * 所有 map 在进入引擎前都会深拷贝并序列化，脚本无法直接修改调用方数据；
 * 除额外注入的 request 侧标量（method/raw_query/client_ip/request_headers）
 * 外，字段与 RequestSnapshot 的 key 风格一致。
 */
type ResponseSnapshot struct {
	RequestID      string            `json:"request_id,omitempty"`
	SiteID         uint              `json:"site_id"`
	Status         int               `json:"status"`
	Path           string            `json:"path"`
	ContentType    string            `json:"content_type,omitempty"`
	Body           string            `json:"body,omitempty"`
	Headers        map[string]string `json:"headers,omitempty"`
	Method         string            `json:"method,omitempty"`
	RawQuery       string            `json:"raw_query,omitempty"`
	ClientIP       string            `json:"client_ip,omitempty"`
	RequestHeaders map[string]string `json:"request_headers,omitempty"`
	// RequestHost/RequestUserAgent 是触发本次响应的请求侧标识。
	RequestHost      string `json:"request_host,omitempty"`
	RequestUserAgent string `json:"request_user_agent,omitempty"`
	// ContentLength 是上游声明的响应体长度；缺失时为 0。
	ContentLength int64 `json:"content_length"`
	// BodyTruncated 报告 Body 是否被截断。
	BodyTruncated bool `json:"truncated"`
	// RawHeaders 保留响应头的原始大小写键名；Headers 为小写归一化视图。
	RawHeaders map[string]string `json:"raw_headers,omitempty"`
	// TLS/Geo 与请求阶段同源，供响应阶段做上下文相关判断。
	TLS pluginenv.TLS `json:"tls"`
	Geo pluginenv.Geo `json:"geo"`
	// Verdict 是本次请求的内置判定；仅响应阶段填充。结构与 post / review
	// 阶段同形，脚本按检测结论改写响应（observe 命中加标记头、命中拦截页
	// 替换正文）时读取。nil 表示内置管道没有给出命中。
	Verdict *ReviewVerdict `json:"verdict,omitempty"`
	// ObserveHits 是本次请求全部「仅观察命中」；仅响应阶段填充。条数由
	// pluginenv.MaxObserveHitsForScript 限制，与请求快照同源同上限。
	ObserveHits []ReviewVerdict `json:"observe_hits,omitempty"`
}

// ScriptOptions 配置脚本元数据和资源限制。
type ScriptOptions struct {
	// Name 用于错误信息和诊断；为空时使用默认名称。
	Name string
	// SiteIDs 为 nil 或空切片时表示全局脚本，否则只匹配列出的站点。
	SiteIDs []uint
	// MemoryLimit、StackLimit、Timeout、ValidationTimeout 为零时分别使用默认值。
	MemoryLimit uint64
	StackLimit  uint64
	Timeout     time.Duration
	// ValidationTimeout 只限制编译校验，不改变生产请求执行超时。
	ValidationTimeout time.Duration
}

// EngineOptions 配置有界的 QuickJS 槽池。
type EngineOptions struct {
	PoolSize          int
	CompiledCacheSize int
	MemoryLimit       uint64
	StackLimit        uint64
	Timeout           time.Duration
	// KV 是脚本 ctx.kv 的跨请求存储后端，由进程装配层注入（与 Lua 引擎
	// 共用同一个 RedisKV 实例）。nil 表示未注入：脚本侧 kv.available()
	// 返回 false，读写降级为空值而不报错。
	KV KVStore
}

func (o ScriptOptions) normalized() (ScriptOptions, error) {
	if o.Name == "" {
		o.Name = "<js-plugin>"
	}
	if o.MemoryLimit == 0 {
		o.MemoryLimit = DefaultMemoryLimit
	}
	if o.StackLimit == 0 {
		o.StackLimit = DefaultStackLimit
	}
	if o.Timeout == 0 {
		o.Timeout = DefaultTimeout
	}
	if o.Timeout < 0 {
		return ScriptOptions{}, errors.New("jsplugin: timeout must not be negative")
	}
	if o.ValidationTimeout == 0 {
		o.ValidationTimeout = DefaultValidationTimeout
	}
	if o.ValidationTimeout < 0 {
		return ScriptOptions{}, errors.New("jsplugin: validation timeout must not be negative")
	}
	if len(o.SiteIDs) > 0 {
		ids := make([]uint, len(o.SiteIDs))
		copy(ids, o.SiteIDs)
		o.SiteIDs = ids
	}
	return o, nil
}

func (o EngineOptions) normalized() (EngineOptions, error) {
	if o.PoolSize == 0 {
		o.PoolSize = DefaultPoolSize
	}
	if o.PoolSize < 1 {
		return EngineOptions{}, errors.New("jsplugin: pool size must be positive")
	}
	if o.CompiledCacheSize == 0 {
		o.CompiledCacheSize = DefaultCompiledCacheSize
	}
	if o.CompiledCacheSize < 1 {
		return EngineOptions{}, errors.New("jsplugin: compiled cache size must be positive")
	}
	if o.MemoryLimit == 0 {
		o.MemoryLimit = DefaultMemoryLimit
	}
	if o.StackLimit == 0 {
		o.StackLimit = DefaultStackLimit
	}
	if o.Timeout == 0 {
		o.Timeout = DefaultTimeout
	}
	if o.Timeout < 0 {
		return EngineOptions{}, errors.New("jsplugin: timeout must not be negative")
	}
	return o, nil
}

// AppliesTo 报告脚本是否适用于指定站点。
func (s *Script) AppliesTo(siteID uint) bool {
	if s == nil || len(s.siteIDs) == 0 {
		return s != nil
	}
	return s.siteIDs[siteID]
}

func normalizeRequestSnapshot(snapshot RequestSnapshot) (RequestSnapshot, error) {
	snapshot = withDerivedQueryValues(snapshot)
	if _, err := encodeRequestSnapshot(snapshot); err != nil {
		return RequestSnapshot{}, err
	}

	normalized := snapshot
	if snapshot.Headers != nil {
		normalized.Headers = make(map[string]string, len(snapshot.Headers))
		for name, value := range snapshot.Headers {
			normalized.Headers[name] = value
		}
	}
	if snapshot.QueryParams != nil {
		normalized.QueryParams = make(map[string]string, len(snapshot.QueryParams))
		for name, value := range snapshot.QueryParams {
			normalized.QueryParams[name] = value
		}
	}
	if snapshot.QueryValues != nil {
		normalized.QueryValues = make(map[string][]string, len(snapshot.QueryValues))
		for name, values := range snapshot.QueryValues {
			normalized.QueryValues[name] = append([]string(nil), values...)
		}
	}
	if snapshot.RawHeaders != nil {
		normalized.RawHeaders = make(map[string]string, len(snapshot.RawHeaders))
		for name, value := range snapshot.RawHeaders {
			normalized.RawHeaders[name] = value
		}
	}
	return normalized, nil
}

/**
 * withDerivedQueryValues 在数据面未填充 QueryValues 时从 RawQuery 派生。
 *
 * 重复查询键的完整取值在 Lua 侧由 ctx.query_values 暴露；JavaScript 快照
 * 必须提供等价视图，否则同一段策略迁移到 JS 后只能看到首个值。数据面已
 * 显式填充时保持原值，派生逻辑只在 nil 时生效。
 *
 * @param snapshot 原始请求快照。
 * @return 补齐 QueryValues 的副本。
 */
func withDerivedQueryValues(snapshot RequestSnapshot) RequestSnapshot {
	if snapshot.QueryValues != nil || snapshot.RawQuery == "" {
		return snapshot
	}
	values, err := url.ParseQuery(snapshot.RawQuery)
	if err != nil {
		return snapshot
	}
	derived := make(map[string][]string, len(values))
	total := 0
	for name, list := range values {
		if total >= MaxRequestSnapshotQueryParams {
			break
		}
		copied := make([]string, 0, len(list))
		for _, value := range list {
			if total >= MaxRequestSnapshotQueryParams {
				break
			}
			copied = append(copied, value)
			total++
		}
		if len(copied) > 0 {
			derived[name] = copied
		}
	}
	if len(derived) == 0 {
		return snapshot
	}
	snapshot.QueryValues = derived
	return snapshot
}

// encodeRequestSnapshot 校验并将请求快照一次性编码为 QuickJS 输入。
func encodeRequestSnapshot(snapshot RequestSnapshot) (string, error) {
	snapshot = withDerivedQueryValues(snapshot)
	if err := validateRequestSnapshot(snapshot); err != nil {
		return "", err
	}
	encoded, err := json.Marshal(snapshot)
	if err != nil {
		return "", fmt.Errorf("jsplugin: request snapshot encoding failed: %w", err)
	}
	if len(encoded) > MaxRequestSnapshotBytes {
		return "", fmt.Errorf("jsplugin: request snapshot exceeds %d bytes", MaxRequestSnapshotBytes)
	}
	return string(encoded), nil
}

func validateRequestSnapshot(snapshot RequestSnapshot) error {
	for field, value := range map[string]string{
		"request_id":    snapshot.RequestID,
		"method":        snapshot.Method,
		"path":          snapshot.Path,
		"original_path": snapshot.OriginalPath,
		"raw_query":     snapshot.RawQuery,
		"host":          snapshot.Host,
		"client_ip":     snapshot.ClientIP,
		"user_agent":    snapshot.UserAgent,
		"content_type":  snapshot.ContentType,
	} {
		if len(value) > MaxRequestSnapshotStringBytes {
			return fmt.Errorf("jsplugin: request snapshot %s exceeds %d bytes", field, MaxRequestSnapshotStringBytes)
		}
	}
	if len(snapshot.Body) > MaxRequestSnapshotBodyBytes {
		return fmt.Errorf("jsplugin: request snapshot body exceeds %d bytes", MaxRequestSnapshotBodyBytes)
	}
	if len(snapshot.Headers) > MaxRequestSnapshotHeaders {
		return fmt.Errorf("jsplugin: request snapshot headers exceed %d entries", MaxRequestSnapshotHeaders)
	}
	if len(snapshot.QueryParams) > MaxRequestSnapshotQueryParams {
		return fmt.Errorf("jsplugin: request snapshot query params exceed %d entries", MaxRequestSnapshotQueryParams)
	}
	queryValueEntries := 0
	for name, values := range snapshot.QueryValues {
		if len(name) > MaxRequestSnapshotStringBytes {
			return errors.New("jsplugin: request snapshot query value key exceeds size limit")
		}
		for _, value := range values {
			if len(value) > MaxRequestSnapshotStringBytes {
				return errors.New("jsplugin: request snapshot query value exceeds size limit")
			}
			queryValueEntries++
		}
	}
	if queryValueEntries > MaxRequestSnapshotQueryParams {
		return fmt.Errorf("jsplugin: request snapshot query values exceed %d entries", MaxRequestSnapshotQueryParams)
	}
	if len(snapshot.ObserveHits) > pluginenv.MaxObserveHitsForScript {
		return fmt.Errorf("jsplugin: request snapshot observe hits exceed %d entries", pluginenv.MaxObserveHitsForScript)
	}
	for _, hit := range snapshot.ObserveHits {
		for field, value := range map[string]string{
			"observe_hits.phase":         hit.Phase,
			"observe_hits.action":        hit.Action,
			"observe_hits.category":      hit.Category,
			"observe_hits.rule_id_str":   hit.RuleIDStr,
			"observe_hits.rule_name":     hit.RuleName,
			"observe_hits.rule_desc":     hit.RuleDesc,
			"observe_hits.match_desc":    hit.MatchDesc,
			"observe_hits.match_snippet": hit.MatchSnippet,
			"observe_hits.match_part":    hit.MatchPart,
			"observe_hits.redirect_to":   hit.RedirectTo,
		} {
			if len(value) > MaxRequestSnapshotStringBytes {
				return fmt.Errorf("jsplugin: request snapshot %s exceeds %d bytes", field, MaxRequestSnapshotStringBytes)
			}
		}
		if len(hit.Tags) > pluginenv.MaxMutationVerdictTags {
			return fmt.Errorf("jsplugin: request snapshot observe_hits tags exceed %d entries", pluginenv.MaxMutationVerdictTags)
		}
	}
	for name, value := range snapshot.Headers {
		if len(name) > MaxRequestSnapshotStringBytes || len(value) > MaxRequestSnapshotStringBytes {
			return errors.New("jsplugin: request snapshot header exceeds size limit")
		}
	}
	for name, value := range snapshot.QueryParams {
		if len(name) > MaxRequestSnapshotStringBytes || len(value) > MaxRequestSnapshotStringBytes {
			return errors.New("jsplugin: request snapshot query parameter exceeds size limit")
		}
	}
	if len(snapshot.RawHeaders) > MaxRequestSnapshotHeaders {
		return fmt.Errorf("jsplugin: request snapshot raw headers exceed %d entries", MaxRequestSnapshotHeaders)
	}
	for name, value := range snapshot.RawHeaders {
		if len(name) > MaxRequestSnapshotStringBytes || len(value) > MaxRequestSnapshotStringBytes {
			return errors.New("jsplugin: request snapshot raw header exceeds size limit")
		}
	}
	return nil
}

// normalizeResponseSnapshot 校验并深拷贝响应快照的可变 map 视图。
func normalizeResponseSnapshot(snapshot ResponseSnapshot) (ResponseSnapshot, error) {
	if _, err := encodeResponseSnapshot(snapshot); err != nil {
		return ResponseSnapshot{}, err
	}

	normalized := snapshot
	if snapshot.Headers != nil {
		normalized.Headers = make(map[string]string, len(snapshot.Headers))
		for name, value := range snapshot.Headers {
			normalized.Headers[name] = value
		}
	}
	if snapshot.RequestHeaders != nil {
		normalized.RequestHeaders = make(map[string]string, len(snapshot.RequestHeaders))
		for name, value := range snapshot.RequestHeaders {
			normalized.RequestHeaders[name] = value
		}
	}
	if snapshot.RawHeaders != nil {
		normalized.RawHeaders = make(map[string]string, len(snapshot.RawHeaders))
		for name, value := range snapshot.RawHeaders {
			normalized.RawHeaders[name] = value
		}
	}
	return normalized, nil
}

// encodeResponseSnapshot 校验并将响应快照一次性编码为 QuickJS 输入。
// 与 encodeRequestSnapshot 的结构完全对称。
func encodeResponseSnapshot(snapshot ResponseSnapshot) (string, error) {
	if err := validateResponseSnapshot(snapshot); err != nil {
		return "", err
	}
	encoded, err := json.Marshal(snapshot)
	if err != nil {
		return "", fmt.Errorf("jsplugin: response snapshot encoding failed: %w", err)
	}
	if len(encoded) > MaxResponseSnapshotBytes {
		return "", fmt.Errorf("jsplugin: response snapshot exceeds %d bytes", MaxResponseSnapshotBytes)
	}
	return string(encoded), nil
}

func validateResponseSnapshot(snapshot ResponseSnapshot) error {
	for field, value := range map[string]string{
		"request_id":         snapshot.RequestID,
		"path":               snapshot.Path,
		"content_type":       snapshot.ContentType,
		"method":             snapshot.Method,
		"raw_query":          snapshot.RawQuery,
		"client_ip":          snapshot.ClientIP,
		"request_host":       snapshot.RequestHost,
		"request_user_agent": snapshot.RequestUserAgent,
		"tls.version":        snapshot.TLS.Version,
		"tls.ja3":            snapshot.TLS.JA3,
		"tls.ja4":            snapshot.TLS.JA4,
		"tls.sni":            snapshot.TLS.SNI,
		"tls.alpn":           snapshot.TLS.ALPN,
		"geo.country":        snapshot.Geo.Country,
		"geo.province":       snapshot.Geo.Province,
		"geo.city":           snapshot.Geo.City,
	} {
		if len(value) > MaxResponseSnapshotStringBytes {
			return fmt.Errorf("jsplugin: response snapshot %s exceeds %d bytes", field, MaxResponseSnapshotStringBytes)
		}
	}
	if len(snapshot.Body) > MaxResponseSnapshotBodyBytes {
		return fmt.Errorf("jsplugin: response snapshot body exceeds %d bytes", MaxResponseSnapshotBodyBytes)
	}
	if len(snapshot.Headers) > MaxResponseSnapshotHeaders {
		return fmt.Errorf("jsplugin: response snapshot headers exceed %d entries", MaxResponseSnapshotHeaders)
	}
	if len(snapshot.RequestHeaders) > MaxResponseSnapshotHeaders {
		return fmt.Errorf("jsplugin: response snapshot request headers exceed %d entries", MaxResponseSnapshotHeaders)
	}
	for name, value := range snapshot.Headers {
		if len(name) > MaxResponseSnapshotStringBytes || len(value) > MaxResponseSnapshotStringBytes {
			return errors.New("jsplugin: response snapshot header exceeds size limit")
		}
	}
	for name, value := range snapshot.RequestHeaders {
		if len(name) > MaxResponseSnapshotStringBytes || len(value) > MaxResponseSnapshotStringBytes {
			return errors.New("jsplugin: response snapshot request header exceeds size limit")
		}
	}
	if len(snapshot.RawHeaders) > MaxResponseSnapshotHeaders {
		return fmt.Errorf("jsplugin: response snapshot raw headers exceed %d entries", MaxResponseSnapshotHeaders)
	}
	for name, value := range snapshot.RawHeaders {
		if len(name) > MaxResponseSnapshotStringBytes || len(value) > MaxResponseSnapshotStringBytes {
			return errors.New("jsplugin: response snapshot raw header exceeds size limit")
		}
	}
	if err := validateResponseStageVerdict(snapshot.Verdict); err != nil {
		return err
	}
	if len(snapshot.ObserveHits) > pluginenv.MaxObserveHitsForScript {
		return fmt.Errorf("jsplugin: response snapshot observe_hits exceed %d entries", pluginenv.MaxObserveHitsForScript)
	}
	for i := range snapshot.ObserveHits {
		if err := validateResponseStageVerdict(&snapshot.ObserveHits[i]); err != nil {
			return err
		}
	}
	return nil
}

/**
 * validateResponseStageVerdict 校验判定视图的字段长度。
 *
 * 判定由宿主填充，但仍按同一套上限校验：宿主侧的规则说明来自可配置规则，
 * 长度不受快照预算约束，不校验会让快照体积不可预测。
 *
 * @param verdict 待校验判定，可为 nil。
 * @return 字段超限时返回错误。
 */
func validateResponseStageVerdict(verdict *ReviewVerdict) error {
	if verdict == nil {
		return nil
	}
	for field, value := range map[string]string{
		"verdict.phase":         verdict.Phase,
		"verdict.action":        verdict.Action,
		"verdict.category":      verdict.Category,
		"verdict.rule_id_str":   verdict.RuleIDStr,
		"verdict.rule_name":     verdict.RuleName,
		"verdict.rule_desc":     verdict.RuleDesc,
		"verdict.match_desc":    verdict.MatchDesc,
		"verdict.match_snippet": verdict.MatchSnippet,
		"verdict.match_part":    verdict.MatchPart,
		"verdict.redirect_to":   verdict.RedirectTo,
	} {
		if len(value) > MaxResponseSnapshotStringBytes {
			return fmt.Errorf("jsplugin: response snapshot %s exceeds %d bytes", field, MaxResponseSnapshotStringBytes)
		}
	}
	if len(verdict.Tags) > pluginenv.MaxMutationVerdictTags {
		return fmt.Errorf("jsplugin: response snapshot verdict tags exceed %d entries", pluginenv.MaxMutationVerdictTags)
	}
	for _, tag := range verdict.Tags {
		if len(tag) > MaxResponseSnapshotStringBytes {
			return errors.New("jsplugin: response snapshot verdict tag exceeds size limit")
		}
	}
	return nil
}

/**
 * ValidateMutationPlan 在 host 应用前校验请求变更计划。
 *
 * 此处承载 request-stage 的完整安全边界，dry-run 与数据面必须使用同一校验，
 * 防止已通过 dry-run 的计划在真实请求中被拒绝。
 *
 * @param plan 脚本产出的请求变更计划。
 * @return 任一字段越界或形状非法时返回错误。
 */
func ValidateMutationPlan(plan MutationPlan) error {
	if err := validateMutationPlan(plan); err != nil {
		return err
	}
	if plan.Method != nil && !pluginenv.IsHTTPToken(*plan.Method) {
		return errors.New("jsplugin: invalid method mutation")
	}
	if plan.Path != nil {
		if err := validateJSPath(*plan.Path); err != nil {
			return err
		}
	}
	if plan.RawQuery != nil {
		if !pluginenv.IsValidMutationQuery(*plan.RawQuery) {
			return errors.New("jsplugin: invalid raw query mutation")
		}
	}
	if err := validateMutationPlanHeaderEdits(plan.SetHeaders, plan.DeleteHeaders, false); err != nil {
		return err
	}
	// response_headers 走响应侧禁止集：它只写裁决响应，不经过上游请求头那条
	// 更严的路径（请求侧额外禁 host / proxy-authorization）。
	if err := validateMutationPlanHeaderEdits(plan.ResponseHeaders, nil, true); err != nil {
		return err
	}
	if err := validateMutationVerdict(plan); err != nil {
		return err
	}
	if err := validateSkipPhases(plan.SkipPhases); err != nil {
		return err
	}
	if err := validatePhaseOrder(plan.PhaseOrder); err != nil {
		return err
	}
	return validatePhasePlan(plan.PhasePlan)
}

/**
 * validatePhasePlan 限制脚本声明的粘性顺序计划体积。
 *
 * 体积限制与 validatePhaseOrder 一致；白名单与 hook 合法性过滤由
 * pluginenv.NormalizePhaseOrder 在折叠时完成，这里只挡住异常大列表。nil
 * 表示未声明（合法），空切片表达「清除已持久计划」，同为合法输入。
 *
 * @param plan 脚本声明的粘性顺序计划。
 * @return 列表过长或单项过长时返回错误。
 */
func validatePhasePlan(plan []string) error {
	if plan == nil {
		return nil
	}
	if len(plan) > len(pluginenv.SkipPhaseWhitelist()) {
		return fmt.Errorf("jsplugin: phase_plan exceeds %d entries", len(pluginenv.SkipPhaseWhitelist()))
	}
	for _, name := range plan {
		if len(name) > pluginenv.MaxPhaseOrderDirectiveBytes {
			return errors.New("jsplugin: phase_plan entry exceeds size limit")
		}
	}
	return nil
}

/**
 * validatePhaseOrder 限制脚本声明的阶段顺序列表体积。
 *
 * 白名单过滤由 pluginenv.NormalizePhaseOrder 在折叠时完成；这里只挡住明显
 * 异常的大列表。未知阶段名不报错——顺序调整是优化手段，拼错不应让整份
 * 请求计划失效，与 skip_phases 的宽松语义保持一致。
 *
 * @param order 脚本声明的阶段顺序。
 * @return 列表过长或单项过长时返回错误。
 */
func validatePhaseOrder(order []string) error {
	if len(order) > len(pluginenv.SkipPhaseWhitelist()) {
		return fmt.Errorf("jsplugin: phase_order exceeds %d entries", len(pluginenv.SkipPhaseWhitelist()))
	}
	for _, name := range order {
		if len(name) > pluginenv.MaxPhaseOrderDirectiveBytes {
			return errors.New("jsplugin: phase_order entry exceeds size limit")
		}
	}
	return nil
}

/**
 * ValidateDeclaredPhases 严格校验脚本声明的检测顺序词汇。
 *
 * 与 ValidateMutationPlan 的分工：后者是数据面与 dry-run 共用的宽松校验
 * （白名单过滤见 validateSkipPhases / validatePhaseOrder 的注释契约，拼错
 * 的项被丢弃而不是报错）；本函数只在管理端保存/校验链路调用，把未知阶段
 * 名与不合规的 hook 名显式报给用户，避免「保存成功但顺序声明永不生效」的
 * 静默失败。数据面调用方严禁改用本函数——严格语义会让线上脚本的笔误从
 * 「过滤」升级为「整份计划失效」。
 *
 * 校验规则（大小写不敏感，与 pluginenv 归一化一致）：
 *   - skip_phases：每项必须是白名单阶段名，或 order=/order! 指令且指令内
 *     每项合法（白名单阶段或 hook 名）。hook 名不允许直接出现在 skip_phases
 *     中——运行时归一化同样会丢弃它，先报错而不是制造死代码；
 *   - phase_order / phase_plan：每项必须是白名单阶段名或合法 hook 名。
 *
 * hook 名规则来自 pluginenv.IsHookName：hook_ 前缀、小写字母/数字/下划线、
 * 总长不超过 pluginenv.MaxHookNameBytes。
 *
 * @param plan 脚本产出的请求变更计划。
 * @return 含未知阶段或非法 hook 名时返回错误。
 */
func ValidateDeclaredPhases(plan MutationPlan) error {
	if err := validateDeclaredPhaseList("skip_phases", plan.SkipPhases, true); err != nil {
		return err
	}
	if err := validateDeclaredPhaseList("phase_order", plan.PhaseOrder, false); err != nil {
		return err
	}
	return validateDeclaredPhaseList("phase_plan", plan.PhasePlan, false)
}

/**
 * validateDeclaredPhaseList 校验声明列表中的每一员。
 *
 * @param field 字段名，仅用于错误信息。
 * @param items 声明列表；空列表合法（phase_plan 空切片是清除信号）。
 * @param allowDirectives 是否允许 order=/order! 指令作为成员。
 * @return 存在非法成员时返回错误。
 */
func validateDeclaredPhaseList(field string, items []string, allowDirectives bool) error {
	for _, raw := range items {
		name := strings.TrimSpace(raw)
		if name == "" {
			continue
		}
		if allowDirectives {
			if value, _, ok := pluginenv.SplitPhaseOrderDirective(name); ok {
				if err := validateDeclaredPhaseList(field+" order directive", strings.Split(value, ","), false); err != nil {
					return err
				}
				continue
			}
			if pluginenv.IsSkipPhase(name) {
				continue
			}
			return fmt.Errorf("jsplugin: %s contains unknown phase %q", field, name)
		}
		normalized := strings.ToLower(name)
		if pluginenv.IsSkipPhase(normalized) || pluginenv.IsHookName(normalized) || pluginenv.IsResponsePhase(normalized) {
			continue
		}
		if strings.HasPrefix(normalized, pluginenv.HookNamePrefix()) {
			return fmt.Errorf("jsplugin: %s contains invalid hook name %q", field, name)
		}
		return fmt.Errorf("jsplugin: %s contains unknown phase %q", field, name)
	}
	return nil
}

/**
 * validateSkipPhases 限制脚本声明的跳过阶段列表体积。
 *
 * 白名单过滤由 pluginenv.NormalizeSkipPhases 在消费点完成；这里只挡住明显
 * 异常的大列表，避免把用户笔误带进热路径。未知阶段名不报错——跳过是性能
 * 优化，拼错不应让整份请求计划失效。
 *
 * @param phases 脚本声明的阶段名列表。
 * @return 列表过长或单项过长时返回错误。
 */
func validateSkipPhases(phases []string) error {
	const maxSkipPhaseEntries = 32
	if len(phases) > maxSkipPhaseEntries {
		return fmt.Errorf("jsplugin: skip_phases exceeds %d entries", maxSkipPhaseEntries)
	}
	for _, phase := range phases {
		// 单项上限同时覆盖阶段名与 order=... 指令；指令随阶段数增长，不能用
		// 阶段名的长度上限。
		if len(phase) > pluginenv.MaxPhaseOrderDirectiveBytes {
			return errors.New("jsplugin: skip_phases entry exceeds size limit")
		}
	}
	return nil
}

/**
 * ValidateResponseMutationPlan 在 host 应用前校验响应变更计划。
 *
 * response 阶段不改变请求走向；此校验只履行状态码取值、体积上限、头名称
 * token、保留头与 set/delete 一致性检查，供 dry-run 与数据面复用。
 *
 * @param plan 脚本产出的响应变更计划。
 * @return 任一字段越界或形状非法时返回错误。
 */
func ValidateResponseMutationPlan(plan ResponseMutationPlan) error {
	if plan.Body != nil && len(*plan.Body) > pluginenv.MaxMutationBodyBytes {
		return fmt.Errorf("jsplugin: body exceeds %d bytes", pluginenv.MaxMutationBodyBytes)
	}
	if plan.Status != nil && (*plan.Status < 100 || *plan.Status > 999) {
		return errors.New("jsplugin: invalid status mutation")
	}
	if plan.Action != nil {
		normalized := action.Normalize(action.Type(*plan.Action))
		switch normalized {
		case "", action.Allow, action.Intercept, action.Drop,
			action.Challenge, action.CaptchaChallenge, action.ShieldChallenge, action.ChainChallenge:
			// block 经 Normalize 折叠为 intercept；空串表示只改写、不裁决。
			// challenge 家族由数据面的挑战管理器按类型渲染，proxy 只回传类型。
		default:
			return fmt.Errorf("jsplugin: action %q is not supported in response stage", *plan.Action)
		}
	}
	if plan.Message != nil && len(*plan.Message) > MaxMutationStringBytes {
		return fmt.Errorf("jsplugin: message exceeds %d bytes", MaxMutationStringBytes)
	}
	if err := validateMutationPlanHeaderEdits(plan.SetHeaders, plan.DeleteHeaders, true); err != nil {
		return err
	}
	return nil
}

// validateMutationPlanHeaderEdits 承载请求/响应两阶段共享的头变更校验。
func validateMutationPlanHeaderEdits(setHeaders map[string]string, deleteHeaders []string, isResponse bool) error {
	forbidden := pluginenv.IsForbiddenRequestHeader
	if isResponse {
		forbidden = pluginenv.IsForbiddenResponseHeader
	}
	set := make(map[string]struct{}, len(setHeaders))
	for name, value := range setHeaders {
		lower := strings.ToLower(name)
		if !pluginenv.IsHTTPToken(name) || forbidden(lower) || !pluginenv.IsValidHeaderValue(value) {
			return errors.New("jsplugin: forbidden or invalid header mutation")
		}
		if len(name) > MaxMutationHeaderNameBytes || len(value) > MaxMutationHeaderValueBytes {
			return errors.New("jsplugin: header mutation exceeds size limit")
		}
		if _, exists := set[lower]; exists {
			return errors.New("jsplugin: duplicate header mutation")
		}
		set[lower] = struct{}{}
	}
	for _, name := range deleteHeaders {
		lower := strings.ToLower(name)
		if !pluginenv.IsHTTPToken(name) || forbidden(lower) {
			return errors.New("jsplugin: forbidden or invalid header deletion")
		}
		if _, ok := set[lower]; ok {
			return errors.New("jsplugin: header cannot be set and deleted in one mutation")
		}
	}
	return nil
}

func validateJSPath(path string) error {
	if !pluginenv.IsValidMutationPath(path) {
		return errors.New("jsplugin: invalid path mutation")
	}
	return nil
}

func validateMutationPlan(plan MutationPlan) error {
	for field, value := range map[string]*string{
		"method":    plan.Method,
		"path":      plan.Path,
		"raw_query": plan.RawQuery,
	} {
		if value != nil && len(*value) > MaxMutationStringBytes {
			return fmt.Errorf("jsplugin: %s exceeds %d bytes", field, MaxMutationStringBytes)
		}
	}
	// body 与响应阶段共用 pluginenv.MaxMutationBodyBytes：脚本读到 48 KiB
	// 样本却只能写回 16 KiB 会让“接管响应体”名不副实。
	if plan.Body != nil && len(*plan.Body) > pluginenv.MaxMutationBodyBytes {
		return fmt.Errorf("jsplugin: body exceeds %d bytes", pluginenv.MaxMutationBodyBytes)
	}
	if len(plan.SetHeaders) > MaxMutationHeaders || len(plan.DeleteHeaders) > MaxMutationHeaders ||
		len(plan.ResponseHeaders) > MaxMutationHeaders {
		return fmt.Errorf("jsplugin: mutation headers exceed %d entries", MaxMutationHeaders)
	}
	for name, value := range plan.SetHeaders {
		if invalidMutationHeader(name, value) {
			return errors.New("jsplugin: invalid mutation header")
		}
	}
	for name, value := range plan.ResponseHeaders {
		if invalidMutationHeader(name, value) {
			return errors.New("jsplugin: invalid response header")
		}
	}
	for _, name := range plan.DeleteHeaders {
		if invalidMutationHeader(name, "") {
			return errors.New("jsplugin: invalid deleted header")
		}
	}
	if plan.Response != nil {
		// response 子表只承载上游响应改写；裁决动作走顶层 action，在此拒绝
		// 以避免同一语义出现两个入口，导致「脚本写了 action 却不生效」。
		if plan.Response.Action != nil || plan.Response.Message != nil {
			return errors.New("jsplugin: response sub-plan must not carry action or message")
		}
		if err := ValidateResponseMutationPlan(*plan.Response); err != nil {
			return err
		}
	}
	return nil
}

func Validate(stage, source string) error {
	return ValidateWithOptions(stage, source, ScriptOptions{Name: "<js-plugin-validate>"})
}

// ValidateWithOptions 使用指定的运行选项编译校验 JavaScript 插件。
// stage 允许 request、post、response 与 review；四者的编译路径完全一致，仅执行期入口不同。
func ValidateWithOptions(stage, source string, options ScriptOptions) error {
	if !ValidStage(stage) {
		return errors.New("stage must be request, post, response or review")
	}
	if options.Name == "" {
		options.Name = "<js-plugin-validate>"
	}
	_, err := Compile("<validate>", source, options)
	return err
}

func invalidMutationHeader(name, value string) bool {
	return name == "" || len(name) > MaxMutationHeaderNameBytes ||
		len(value) > MaxMutationHeaderValueBytes ||
		!pluginenv.IsHTTPToken(name) ||
		!pluginenv.IsValidHeaderValue(value)
}
