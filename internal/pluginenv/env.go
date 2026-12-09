/**
 * Package pluginenv 定义脚本插件可见的统一环境模型。
 *
 * 该包只承载纯数据结构与词汇表，不依赖 WAF 的任何运行时包：Lua、JavaScript
 * 两个插件引擎与管道上下文共用同一份结构，字段名与 JSON 标签因此只有一处
 * 定义，避免三套结构在演进中漂移。
 */
package pluginenv

import (
	"encoding/json"
	goruntime "runtime/debug"
	"strings"
	"sync"
)

// Site 是脚本可见的站点标识。
type Site struct {
	ID       uint   `json:"id"`
	Host     string `json:"host"`
	PolicyID uint   `json:"policy_id"`
}

// Protection 是脚本可见的生效防护开关与动作快照。
//
// 除开关外还带生效动作与限速参数：脚本判断「本次命中会不会真的被拦截」
// 必须能区分 observe 与 intercept，否则在观察模式下也会执行与内置检测
// 重复的封禁逻辑，或在拦截模式下误以为仍有下游兜底。字段全部来自数据面
// 已解析的 effectiveProtection，与内置检测读的是同一份配置。
type Protection struct {
	OWASPEnabled     bool   `json:"owasp_enabled"`
	CVEEnabled       bool   `json:"cve_enabled"`
	BotEnabled       bool   `json:"bot_enabled"`
	RateLimitEnabled bool   `json:"rate_limit_enabled"`
	OWASPSensitivity string `json:"owasp_sensitivity"`
	// OWASPAction/CVEAction/RateLimitAction 是对应检测命中后的生效动作
	// （intercept / observe / challenge 等），与 action.Normalize 后的词汇一致。
	OWASPAction     string `json:"owasp_action"`
	CVEAction       string `json:"cve_action"`
	RateLimitAction string `json:"rate_limit_action"`
	// RateLimitWindow/Max 是请求限速的窗口秒数与窗口内上限；未启用时为 0。
	RateLimitWindow int `json:"rate_limit_window"`
	RateLimitMax    int `json:"rate_limit_max"`
	// AutoBanAction 是自动封禁命中后的动作。
	AutoBanAction string `json:"auto_ban_action"`
	// ChallengeAction 是站点/全局的默认质询动作；空串表示按内置兜底 challenge。
	ChallengeAction string `json:"challenge_action"`
}

// TLS 是脚本可见的 TLS 客户端指纹。
//
// ALPN 使用逗号拼接的字符串而非数组：Lua 侧的表构造与 JavaScript 侧的 JSON
// 形状因此完全一致，脚本无需按运行时分支处理。
type TLS struct {
	Version string `json:"version"`
	JA3     string `json:"ja3"`
	JA4     string `json:"ja4"`
	SNI     string `json:"sni"`
	ALPN    string `json:"alpn"`
}

// Geo 是脚本可见的 GeoIP 结果。无数据时各字段为空字符串，而不是缺键。
type Geo struct {
	Country  string `json:"country"`
	Province string `json:"province"`
	City     string `json:"city"`
}

// IPReputation 是脚本可见的 IP 声誉结果。
//
// 仅在本地名单或自动封禁命中时填充；未命中时 Env.IPReputation 为 nil，
// 脚本侧因此能区分「评分 0」与「没有声誉数据」。
type IPReputation struct {
	Score int `json:"score"`
}

// Runtime 是宿主注入的只读运行时参数。
type Runtime struct {
	Stage         string `json:"stage"`
	Phase         string `json:"phase"`
	RequestID     string `json:"request_id"`
	ServerVersion string `json:"server_version"`
	// UnixTime 是请求进入管道时的 Unix 秒时间戳。Lua 侧沙箱禁用了 os.time，
	// 没有内建时钟，脚本做时间窗口判断必须读这里（请求/响应阶段同一请求不变）。
	UnixTime int64 `json:"unix_time"`
	// Protocol 是 WAF 视角的入站应用层协议："h1" / "h2" / "h3"。
	// 空串表示未知（未走数据面填充的合成上下文或旧调用方）。
	Protocol string `json:"protocol"`
	// ZeroRTT 表示该请求来自 HTTP/3 0-RTT（early data）。0-RTT 数据可被重放
	// （RFC 9114 §8.1），数据面只放行安全方法、其余回 425；脚本对幂等但副作用
	// 敏感的接口做额外防护时需要这个信号。非 h3 或完整握手时为 false。
	ZeroRTT bool `json:"zero_rtt"`
	// DegradedPhases 列出本次请求因检测并发额度不足而 fail-open 的阶段名。
	//
	// 降级不改变判定结果，但会让检测强度下降。脚本是唯一能在降级发生时补位
	// 的环节：读到本字段后可以做内置检测本应做的复核（例如对 body 再做一次
	// 自建特征匹配）。pre 阶段读到的是「此前已降级的阶段」，post / response /
	// review 阶段读到的是完整清单。
	DegradedPhases []string `json:"degraded_phases"`
}

/**
 * RuntimeProtocolValues 返回 Runtime.Protocol 的合法取值。
 *
 * 词汇与数据面 reqInboundProtocol（internal/dataplane/handler_support.go）
 * 的返回口径一致；管理端透出校验提示时引用本函数而非自行列举，保证三套
 * 协议词汇只有一处定义。
 *
 * @return 协议值副本，调用方可安全修改。
 */
func RuntimeProtocolValues() []string {
	return []string{"h1", "h2", "h3"}
}

// Upstream 是脚本可见的上游地址列表。
//
// URLs 保持站点配置的原始顺序，脚本可按需读取第一项或做多后端判断。
// 请求阶段由管道入口填充；响应阶段由 internal/proxy/plugin_env.go 的
// buildPluginEnv 从站点运行时快照补齐，无上游配置时是空数组而不是 nil。
type Upstream struct {
	URLs []string `json:"urls"`
}

/**
 * MarshalJSON 保证没有上游地址时输出空数组而不是 null。
 *
 * JavaScript 侧对 `env.upstream.urls.length` 的直接访问依赖数组类型；nil
 * slice 默认编码为 null，会让同一段脚本在无上游配置的站点上抛 TypeError。
 * Lua 侧的空表同样等价于空数组，两个引擎的形状因此一致。
 *
 * @return 规范化后的 JSON。
 */
func (u Upstream) MarshalJSON() ([]byte, error) {
	urls := u.URLs
	if urls == nil {
		urls = []string{}
	}
	return json.Marshal(struct {
		URLs []string `json:"urls"`
	}{URLs: urls})
}

// Env 是注入 Lua ctx.env、JavaScript fetch(request, env, ctx) 第二参数与
// ctx.env 的统一环境；两种脚本读到的字段名与 JSON 形状完全一致。
type Env struct {
	Site         Site          `json:"site"`
	Protection   Protection    `json:"protection"`
	TLS          TLS           `json:"tls"`
	Geo          Geo           `json:"geo"`
	IPReputation *IPReputation `json:"ip_reputation"`
	Runtime      Runtime       `json:"runtime"`
	Upstream     Upstream      `json:"upstream"`
}

/**
 * Merge 以 primary 为主、fallback 为补充合并两份环境。
 *
 * 只补空值，任何非空字段都不会被零值覆盖：响应阶段的 Geo、IP 声誉与上游
 * 地址只在请求期算得出，一旦被响应路径上的空环境覆盖就再也补不回来。
 * 空值判定按字段类型进行——空串、0、nil 指针与零值结构体都视为「没有
 * 数据」。因此 Protection 全关的结构体与「未填充」不可区分，调用方应把
 * 权威配置作为 primary 传入。
 *
 * @param primary 优先使用的环境。
 * @param fallback 仅用于补空值的环境。
 * @return 合并后的环境。
 */
func Merge(primary, fallback Env) Env {
	merged := primary
	if merged.Site.ID == 0 {
		merged.Site.ID = fallback.Site.ID
	}
	if merged.Site.Host == "" {
		merged.Site.Host = fallback.Site.Host
	}
	if merged.Site.PolicyID == 0 {
		merged.Site.PolicyID = fallback.Site.PolicyID
	}
	if merged.Protection == (Protection{}) {
		merged.Protection = fallback.Protection
	}
	if merged.TLS == (TLS{}) {
		merged.TLS = fallback.TLS
	}
	if merged.Geo == (Geo{}) {
		merged.Geo = fallback.Geo
	}
	if merged.IPReputation == nil {
		merged.IPReputation = fallback.IPReputation
	}
	if len(merged.Upstream.URLs) == 0 {
		merged.Upstream = fallback.Upstream
	}
	if merged.Runtime.Stage == "" {
		merged.Runtime.Stage = fallback.Runtime.Stage
	}
	if merged.Runtime.Phase == "" {
		merged.Runtime.Phase = fallback.Runtime.Phase
	}
	if merged.Runtime.RequestID == "" {
		merged.Runtime.RequestID = fallback.Runtime.RequestID
	}
	if merged.Runtime.ServerVersion == "" {
		merged.Runtime.ServerVersion = fallback.Runtime.ServerVersion
	}
	// UnixTime 与 Protocol 只在请求入口算得出，响应阶段无法重算：UnixTime
	// 是 Lua 沙箱唯一的时钟来源（os.time 被禁用），Protocol 决定脚本能否按
	// 协议分流。漏补这两项时脚本会读到 unix_time=0 与空协议，而不会有任何
	// 报错提示——因此必须与其它字段同口径补齐。
	if merged.Runtime.UnixTime == 0 {
		merged.Runtime.UnixTime = fallback.Runtime.UnixTime
	}
	if merged.Runtime.Protocol == "" {
		merged.Runtime.Protocol = fallback.Runtime.Protocol
	}
	if !merged.Runtime.ZeroRTT {
		merged.Runtime.ZeroRTT = fallback.Runtime.ZeroRTT
	}
	if len(merged.Runtime.DegradedPhases) == 0 {
		merged.Runtime.DegradedPhases = fallback.Runtime.DegradedPhases
	}
	return merged
}

/**
 * serverVersion 缓存进程的构建版本。
 *
 * 构建信息在进程生命周期内不变，读取一次即可；缺少版本注入时 ReadBuildInfo
 * 返回 ok=false 或空版本，此时回退 "(devel)"，保证脚本拿到的字段类型稳定。
 */
var serverVersion = sync.OnceValue(func() string {
	info, ok := goruntime.ReadBuildInfo()
	if !ok || info == nil {
		return "(devel)"
	}
	if version := strings.TrimSpace(info.Main.Version); version != "" {
		return version
	}
	return "(devel)"
})

// ServerVersion 返回当前进程的构建版本，未注入版本时返回 "(devel)"。
func ServerVersion() string {
	return serverVersion()
}
