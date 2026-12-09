package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"My-OpenWaf/internal/core/action"
)

// ProtectionConfig 是以 JSON 形式存放在 SystemSettings 中的全局防护配置。
type ProtectionConfig struct {
	RequestRateLimitEnabled bool   `json:"request_ratelimit_enabled"`
	RequestRateLimitWindow  int    `json:"request_ratelimit_window"`
	RequestRateLimitMax     int    `json:"request_ratelimit_max"`
	RequestRateLimitAction  string `json:"request_ratelimit_action"`

	ErrorRateLimitEnabled    bool   `json:"error_ratelimit_enabled"`
	ErrorRateLimitWindow     int    `json:"error_ratelimit_window"`
	ErrorRateLimitMax        int    `json:"error_ratelimit_max"`
	ErrorRateLimitCount4xx   bool   `json:"error_ratelimit_count_4xx"`
	ErrorRateLimitCount5xx   bool   `json:"error_ratelimit_count_5xx"`
	ErrorRateLimitCountBlock bool   `json:"error_ratelimit_count_block"`
	ErrorRateLimitAction     string `json:"error_ratelimit_action"`

	OWASPEnabled     bool   `json:"builtin_owasp_enabled"`
	OWASPSensitivity string `json:"builtin_owasp_sensitivity"`
	OWASPAction      string `json:"builtin_owasp_on_hit"`

	MaintenanceGlobalEnabled bool   `json:"maintenance_global_enabled"`
	MaintenanceGlobalHTML    string `json:"maintenance_global_html"`
	MaintenanceGlobalStatus  int    `json:"maintenance_global_status"`

	BotDetectionEnabled bool `json:"bot_detection_enabled"`

	AutoBanEnabled   bool `json:"auto_ban_enabled"`
	AutoBanThreshold int  `json:"auto_ban_threshold"`
	AutoBanWindow    int  `json:"auto_ban_window"`
	AutoBanDuration  int  `json:"auto_ban_duration"`

	WaitingRoomEnabled bool   `json:"waiting_room_enabled"`
	CCUseCustom        bool   `json:"cc_use_custom"`
	CCRules            string `json:"cc_rules,omitempty"`

	OWASPModules string `json:"owasp_modules,omitempty"`

	CVEEnabled          bool   `json:"cve_enabled"`
	CVEAction           string `json:"cve_action"`
	CVEAutoDropCritical bool   `json:"cve_auto_drop_critical"`
	CVEAutoDropHigh     bool   `json:"cve_auto_drop_high"`
	CVERulesConfig      string `json:"cve_rules_config"`

	AutoBanAction string `json:"auto_ban_action" gorm:"default:'intercept'"`

	// 以下两个 TEXT 字段不设 DB 默认值：MySQL 禁止 BLOB/TEXT 列带 DEFAULT
	// （Error 1101），带上会让 AutoMigrate 直接失败。空串与 "{}" 由
	// GetCategorySensitivity / GetOWASPRulesConfig 等价处理。
	CategorySensitivity string `json:"category_sensitivity,omitempty" gorm:"column:category_sensitivity;type:text"`

	OWASPRulesConfig string `json:"owasp_rules_config" gorm:"type:text"`

	// SkipPathByPhase 按 pipeline phase 名映射到跳过路径列表，以 JSON 文本存储。
	// 键必须是 phase 的 Name() 返回值，合法键集合见 SkipPathPhaseKeys。
	// 与上面两个 TEXT 字段同理不设 DB 默认值（MySQL Error 1101）。
	SkipPathByPhase string `json:"skip_path_by_phase,omitempty" gorm:"column:skip_path_by_phase;type:text"`

	// PhaseOrder 是检测阶段的执行顺序，取值必须是 phase 的 Name() 返回值。
	// 空/nil 表示按 DefaultPhaseOrder() 执行（acl 在 anti_replay 之前，用户
	// 放白/拉黑规则先于防重放生效；已持久化旧配置的 anti_replay 在前顺序
	// 同样合法，见 ValidatePhaseOrder 的兼容语义）；
	// 未知与重复项在读取时静默丢弃，未列出的阶段补到其默认前驱之后
	// （见 GetPhaseOrder），漏配不会让某道检测整体失效。
	PhaseOrder []string `json:"phase_order,omitempty"`

	LoginMinPasswordLength int `json:"login_min_password_length"`
	LoginMaxAttempts       int `json:"login_max_attempts"`
	LoginLockoutMinutes    int `json:"login_lockout_minutes"`

	CaptchaEnabled bool   `json:"captcha_enabled"`
	CaptchaType    string `json:"captcha_type"`
	CaptchaTimeout int    `json:"captcha_timeout"`
	CaptchaPassTTL int    `json:"captcha_pass_ttl"`

	// ChallengeAction 是全局默认质询动作（challenge / captcha_challenge /
	// shield_challenge / chain_challenge）。空串语义为「默认 challenge 动作」，
	// 由数据面渲染时回退到兜底 challenge 分支，避免旧配置缺字段时无动作可渲染。
	ChallengeAction string `json:"challenge_action"`

	AntiReplayEnabled bool `json:"anti_replay_enabled"`
	// AntiReplayCookieMode 全局默认 Cookie 校验模式（standard 单 Cookie / dual 双 Cookie）。
	// 非法或为空时按 standard 兜底（见 admin/shared.ValidateAntiReplayCookieMode）。
	AntiReplayCookieMode string `json:"anti_replay_cookie_mode"`

	ShieldEnabled           bool `json:"shield_enabled"`
	ShieldDifficulty        int  `json:"shield_difficulty"`
	ShieldTimeoutSecs       int  `json:"shield_timeout_secs"`        // 验证超时（秒）
	ShieldAutoStartDelay    int  `json:"shield_auto_start_delay"`    // 自动启动延迟（ms）
	ShieldMaxRetries        int  `json:"shield_max_retries"`         // 最大重试次数
	ShieldEnvStrictness     int  `json:"shield_env_strictness"`      // 环境检测严格度 (0/1/2)
	ShieldRequireHTTP2      bool `json:"shield_require_http2"`       // 要求 HTTP/2
	ShieldRequireHTTP3      bool `json:"shield_require_http3"`       // 要求 HTTP/3
	ShieldAllowHTTP1        bool `json:"shield_allow_http1"`         // 允许 HTTP/1.x
	ShieldEnableJSChallenge bool `json:"shield_enable_js_challenge"` // 启用 JS 挑战
	ShieldEnableEnvCheck    bool `json:"shield_enable_env_check"`    // 启用环境指纹
	ShieldEnableDevTools    bool `json:"shield_enable_devtools"`     // 启用 DevTools 检测

	ChainEnabled bool   `json:"chain_enabled"`
	ChainSteps   string `json:"chain_steps,omitempty"`

	EscalationEnabled    bool   `json:"escalation_enabled"`
	EscalationWindowSecs int    `json:"escalation_window_secs"`
	EscalationSteps      string `json:"escalation_steps,omitempty"`

	BasicAuthEnabled  bool   `json:"basic_auth_enabled"`
	BasicAuthUsername string `json:"basic_auth_username"`
	BasicAuthPassword string `json:"basic_auth_password"`

	// BrowserSignEnabled 启用站点 HTML 挂载混淆签名 JS，并对识别为 API 的请求校验请求头签名。
	BrowserSignEnabled bool `json:"browser_sign_enabled"`
	// BrowserSignTTL 签名票据有效期（秒）。
	BrowserSignTTL int `json:"browser_sign_ttl"`
	// BrowserSignAction 签名校验失败动作：observe / challenge / intercept。
	BrowserSignAction string `json:"browser_sign_action"`

	// DetectionMaxConcurrency 是单站点同时执行内置检测（当前接入 OWASP 阶段）
	// 的请求数上限。0 表示不限制，存量配置行为不变。
	//
	// 超限请求最多等待 DetectionConcurrencyWaitMs 毫秒，等不到额度就按
	// fail-open 放行检测，不会阻塞到客户端超时。取值超过
	// MaxDetectionConcurrency 时按上限截断（见 EffectiveDetectionConcurrency）。
	DetectionMaxConcurrency int `json:"detection_max_concurrency"`
	// DetectionConcurrencyWaitMs 是超限请求等待检测额度的最长时间（毫秒）。
	// 0 表示使用默认值 10ms；超过 MaxDetectionConcurrencyWaitMs 时按上限截断。
	DetectionConcurrencyWaitMs int `json:"detection_concurrency_wait_ms"`

	// WebSocketInspectionEnabled 启用 WebSocket 数据帧动态检测。
	// 握手请求始终按普通 HTTP 请求走完整管道，不受该开关影响。
	WebSocketInspectionEnabled bool `json:"websocket_inspection_enabled"`
	// WebSocketResponseInspectionEnabled 启用服务端→客户端方向的帧检测。
	WebSocketResponseInspectionEnabled bool `json:"websocket_response_inspection_enabled"`
	// WebSocketResponseAction 是响应侧命中的处置动作：
	// observe（默认，仅审计与计数，不中断连接）/ intercept。
	WebSocketResponseAction string `json:"websocket_response_action"`
	// WebSocketMaxFrameBytes 是单帧净荷的检测上限（字节）。
	// 超过时按 WebSocketOverflowAction 处置；<=0 表示使用默认值。
	WebSocketMaxFrameBytes int `json:"websocket_max_frame_bytes"`
	// WebSocketMaxMessageBytes 是分片重组后单条消息的检测上限（字节）。
	// 超过时按 WebSocketOverflowAction 处置；<=0 表示使用默认值。
	WebSocketMaxMessageBytes int `json:"websocket_max_message_bytes"`
	// WebSocketMaxFragments 是单条消息允许的最大分片数。
	// 超过时按 WebSocketOverflowAction 处置；<=0 表示使用默认值。
	WebSocketMaxFragments int `json:"websocket_max_fragments"`
	// WebSocketOverflowAction 是超限处置策略：truncate（默认，截断检测后继续转发）/ block。
	WebSocketOverflowAction string `json:"websocket_overflow_action"`
	// WebSocketOriginCheck 启用 WebSocket 握手的 Origin 白名单校验。
	//
	// 默认 false 保持存量行为不变；站点级 websocket_origin_check 为 nil 时
	// 继承本值（见 mergeProtection）。启用后，请求带 Origin 头且其 host
	// 既非本站同源、也不在 WebSocketAllowedOrigins 内时拒绝握手。
	WebSocketOriginCheck bool `json:"websocket_origin_check"`
	// WebSocketAllowedOrigins 是全局允许的 Origin 列表（scheme://host[:port]）。
	//
	// 空列表表示只允许同源，拒绝一切跨站 Origin。站点级
	// websocket_allowed_origins 为 nil 时继承本列表。
	WebSocketAllowedOrigins []string `json:"websocket_allowed_origins"`
}

// BasicAuthCredentialsConfigured 报告归一化后的 Basic Auth 凭据是否完整。
func (p ProtectionConfig) BasicAuthCredentialsConfigured() bool {
	return strings.TrimSpace(p.BasicAuthUsername) != "" && strings.TrimSpace(p.BasicAuthPassword) != ""
}

// ValidateBasicAuth 拒绝「已启用 Basic Auth 但归一化凭据不完整」的配置。
func (p ProtectionConfig) ValidateBasicAuth() error {
	if p.BasicAuthEnabled && !p.BasicAuthCredentialsConfigured() {
		return errors.New("basic auth requires non-empty username and password")
	}
	return nil
}

// ValidateRateLimits 拒绝「已启用限流但窗口或配额非正」的配置。
// 把这条不变式固化在持久化模型上，可避免任何运行时后端把零配额
// 解读成「拦截每一个请求」。
func (p ProtectionConfig) ValidateRateLimits() error {
	if p.RequestRateLimitEnabled && (p.RequestRateLimitWindow <= 0 || p.RequestRateLimitMax <= 0) {
		return errors.New("request rate limit requires a positive window and max")
	}
	if p.ErrorRateLimitEnabled && (p.ErrorRateLimitWindow <= 0 || p.ErrorRateLimitMax <= 0) {
		return errors.New("error rate limit requires a positive window and max")
	}
	return nil
}

// 检测并发闸门的取值边界。上限存在的意义是防止误配置把限额撑到
// 事实上不限制，同时保证等待时长不会接近常见的网关超时。
const (
	// MaxDetectionConcurrency 是检测并发上限的最大可配置值。
	MaxDetectionConcurrency = 4096
	// MaxDetectionConcurrencyWaitMs 是超限等待时长的上限（毫秒）。
	MaxDetectionConcurrencyWaitMs = 100
	// DefaultDetectionConcurrencyWaitMs 是未配置时的等待时长（毫秒）。
	DefaultDetectionConcurrencyWaitMs = 10
)

/**
 * EffectiveDetectionConcurrency 返回归一化后的检测并发与等待时长。
 *
 * 与 GetPhaseOrder 同级：读取即归一化，调用方无需重复校验。
 * limit 为 0 表示不限制，调用方应完全跳过闸门逻辑。
 *
 * @return limit 并发上限（0 表示不限制）；wait 超限请求的最长等待时长。
 */
func (p *ProtectionConfig) EffectiveDetectionConcurrency() (limit int, wait time.Duration) {
	if p == nil {
		return 0, 0
	}
	limit = p.DetectionMaxConcurrency
	if limit < 0 {
		limit = 0
	}
	if limit > MaxDetectionConcurrency {
		limit = MaxDetectionConcurrency
	}
	if limit == 0 {
		return 0, 0
	}
	ms := p.DetectionConcurrencyWaitMs
	if ms <= 0 {
		ms = DefaultDetectionConcurrencyWaitMs
	}
	if ms > MaxDetectionConcurrencyWaitMs {
		ms = MaxDetectionConcurrencyWaitMs
	}
	return limit, time.Duration(ms) * time.Millisecond
}

/**
 * ValidateDetectionConcurrency 校验检测并发闸门的取值是否在可配置范围内。
 *
 * 运行时 EffectiveDetectionConcurrency 会对越界值静默截断，管理端必须按
 * 同一组常量提前拒绝，否则 GET 回显值与实际生效值不一致。
 *
 * @return 越界时返回带字段名的错误；合法时返回 nil。
 */
func (p ProtectionConfig) ValidateDetectionConcurrency() error {
	if p.DetectionMaxConcurrency < 0 || p.DetectionMaxConcurrency > MaxDetectionConcurrency {
		return fmt.Errorf("detection_max_concurrency must be between 0 and %d", MaxDetectionConcurrency)
	}
	if p.DetectionConcurrencyWaitMs < 0 || p.DetectionConcurrencyWaitMs > MaxDetectionConcurrencyWaitMs {
		return fmt.Errorf("detection_concurrency_wait_ms must be between 0 and %d", MaxDetectionConcurrencyWaitMs)
	}
	return nil
}

// WebSocket 帧检测配置的硬顶。数值必须与 internal/dataplane/websocket_inspect.go
// 的 wsInspectionHardLimit / wsMaxFragmentsHardLimit 保持一致：数据面按这两个
// 硬顶截断，管理端按同一口径拒绝，避免「回显值 ≠ 生效值」。
const (
	// MaxWebSocketInspectionBytes 是单帧/单消息检测上限的最大可配置值（16 MiB）。
	MaxWebSocketInspectionBytes = 16 << 20
	// MaxWebSocketFragments 是单条消息最大分片数的最大可配置值。
	MaxWebSocketFragments = 1 << 16
)

/**
 * NormalizeWebSocketResponseAction 归一化 WebSocket 响应方向动作。
 *
 * 空串等价于 observe（数据面默认仅审计不中断）；大小写与首尾空白按
 * 数据面 wsInspectionPolicyForRuntime 的口径归一。
 *
 * @param value 配置的响应方向动作。
 * @return 归一化后的动作；第二个返回值表示取值是否合法。
 */
func NormalizeWebSocketResponseAction(value string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", "observe":
		return "observe", true
	case "block":
		return "block", true
	case "intercept":
		return "intercept", true
	case "drop":
		return "drop", true
	default:
		return "", false
	}
}

/**
 * NormalizeWebSocketOverflowAction 归一化 WebSocket 超限处置策略。
 *
 * 空串等价于 truncate（截断检测后继续转发）；大小写与首尾空白按数据面
 * wsInspectionPolicyForRuntime 的口径归一。
 *
 * @param value 配置的超限处置策略。
 * @return 归一化后的策略；第二个返回值表示取值是否合法。
 */
func NormalizeWebSocketOverflowAction(value string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", "truncate":
		return "truncate", true
	case "block":
		return "block", true
	case "intercept":
		return "intercept", true
	case "drop":
		return "drop", true
	default:
		return "", false
	}
}

// ValidateProtectionChallengeAction 校验全局质询动作白名单。
// 空串视为「继承默认 challenge 渲染」，返回合法（旧配置缺字段的兼容路径）。
func ValidateProtectionChallengeAction(value string) bool {
	if value == "" {
		return true
	}
	switch action.Normalize(action.Type(value)) {
	case action.Challenge, action.CaptchaChallenge, action.ShieldChallenge, action.ChainChallenge:
		return true
	default:
		return false
	}
}

func DefaultProtectionConfig() ProtectionConfig {
	return ProtectionConfig{
		RequestRateLimitWindow:  60,
		RequestRateLimitMax:     300,
		RequestRateLimitAction:  "rate_limit",
		ErrorRateLimitWindow:    300,
		ErrorRateLimitMax:       30,
		ErrorRateLimitAction:    "rate_limit",
		ErrorRateLimitCount4xx:  true,
		ErrorRateLimitCount5xx:  true,
		OWASPSensitivity:        "mid",
		OWASPAction:             "intercept",
		MaintenanceGlobalStatus: 503,
		BotDetectionEnabled:     false,
		AutoBanEnabled:          false,
		AutoBanThreshold:        10,
		AutoBanWindow:           60,
		AutoBanDuration:         3600,
		LoginMinPasswordLength:  8,
		LoginMaxAttempts:        5,
		LoginLockoutMinutes:     30,
		CVEAutoDropCritical:     true,
		CVEAutoDropHigh:         true,
		CaptchaType:             "math",
		CaptchaTimeout:          120,
		CaptchaPassTTL:          120,
		ShieldDifficulty:        4,
		ShieldTimeoutSecs:       30,
		ShieldAutoStartDelay:    800,
		ShieldMaxRetries:        3,
		ShieldEnvStrictness:     1,
		ShieldAllowHTTP1:        true,
		ShieldEnableJSChallenge: true,
		ShieldEnableEnvCheck:    true,
		ShieldEnableDevTools:    true,
		EscalationWindowSecs:    60,
		BrowserSignEnabled:      false,
		BrowserSignTTL:          300,
		BrowserSignAction:       "challenge",
		// 全局默认质询动作：连接旧配置（空串）时数据面回退到 challenge 兜底渲染。
		ChallengeAction: "challenge",
		// 反重放 Cookie 校验模式缺省为 standard：存量行为逐字节不变。
		AntiReplayCookieMode: "standard",
		// 检测并发闸门默认关闭（0 = 不限制）：请求并发由 Hertz 的连接模型
		// 自然承载，存量部署不应因新增闸门出现排队或降级。
		DetectionMaxConcurrency:    0,
		DetectionConcurrencyWaitMs: DefaultDetectionConcurrencyWaitMs,
		// WebSocket 数据帧检测默认开启：握手检测已覆盖 URL/头/Cookie，
		// 帧检测补上跨帧与压缩载荷的盲区。
		WebSocketInspectionEnabled:         true,
		WebSocketResponseInspectionEnabled: true,
		WebSocketResponseAction:            "observe",
		WebSocketMaxFrameBytes:             1 << 20,
		WebSocketMaxMessageBytes:           1 << 20,
		WebSocketMaxFragments:              128,
		WebSocketOverflowAction:            "truncate",
	}
}

// normalizeProtectionSensitivityLevel 归一化单个灵敏度等级取值。
func normalizeProtectionSensitivityLevel(level string) string {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "off", "none":
		return "off"
	case "low":
		return "low"
	case "medium", "mid":
		return "mid"
	case "high":
		return "high"
	case "very_high", "very-high", "veryhigh":
		return "very_high"
	case "strict":
		return "strict"
	default:
		return ""
	}
}

func normalizeProtectionSensitivityMap(m map[string]string) map[string]string {
	if len(m) == 0 {
		return nil
	}
	out := make(map[string]string, len(m))
	for key, level := range m {
		if normalized := normalizeProtectionSensitivityLevel(level); normalized != "" {
			out[key] = normalized
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// GetCategorySensitivity 把 CategorySensitivity JSON 字段解析成 map。
func (p *ProtectionConfig) GetCategorySensitivity() map[string]string {
	if p.CategorySensitivity == "" || p.CategorySensitivity == "{}" {
		return nil
	}
	var m map[string]string
	if err := json.Unmarshal([]byte(p.CategorySensitivity), &m); err != nil {
		return nil
	}
	return normalizeProtectionSensitivityMap(m)
}

// GetOWASPModules 把 OWASPModules JSON 字段解析成 map。
func (p *ProtectionConfig) GetOWASPModules() map[string]string {
	if p.OWASPModules == "" || p.OWASPModules == "{}" {
		return nil
	}
	var m map[string]string
	if err := json.Unmarshal([]byte(p.OWASPModules), &m); err != nil {
		return nil
	}
	return normalizeProtectionSensitivityMap(m)
}

// EffectiveCategorySensitivity 返回合并后的按类别覆盖，供运行时使用。
func (p *ProtectionConfig) EffectiveCategorySensitivity() map[string]string {
	base := p.GetCategorySensitivity()
	mods := p.GetOWASPModules()
	if len(base) == 0 && len(mods) == 0 {
		return nil
	}
	out := make(map[string]string, len(base)+len(mods))
	for key, level := range mods {
		out[key] = level
	}
	for key, level := range base {
		out[key] = level
	}
	return out
}

// SetCategorySensitivity 把 map 序列化进 CategorySensitivity JSON 字段。
func (p *ProtectionConfig) SetCategorySensitivity(m map[string]string) {
	m = normalizeProtectionSensitivityMap(m)
	if len(m) == 0 {
		p.CategorySensitivity = "{}"
		return
	}
	b, err := json.Marshal(m)
	if err != nil {
		p.CategorySensitivity = "{}"
		return
	}
	p.CategorySensitivity = string(b)
}

// CiscoASAModeOverride 返回站点生效配置里 `owasp:path:006` 的档位覆盖值。
//
// 返回空串表示「未配置」：语义与 internal/core/rules 的 NewOWASPPhase 一致，
// 调用方必须按 scoped 处理，不能按 legacy。显式配置时按配置值原样返回，档位
// 合法性由 owasp.NormalizeCiscoASAMode 在调用侧归一（未知值回落 legacy）。
//
// 数据面的内联 OWASP 护栏与引擎必须共用同一口径，否则同一请求会被其中一道
// 提前拦掉，端到端结论与单元语义相反。
func (p *ProtectionConfig) CiscoASAModeOverride() string {
	if p == nil || p.OWASPRulesConfig == "" || p.OWASPRulesConfig == "{}" {
		return ""
	}
	var m map[string]struct {
		CiscoASAMode string `json:"cisco_asa_mode"`
	}
	if err := json.Unmarshal([]byte(p.OWASPRulesConfig), &m); err != nil {
		return ""
	}
	if ov, ok := m["owasp:path:006"]; ok {
		return strings.TrimSpace(ov.CiscoASAMode)
	}
	return ""
}

// GetOWASPRulesConfig 把 OWASPRulesConfig JSON 字段解析成 map。
func (p *ProtectionConfig) GetOWASPRulesConfig() map[string]interface{} {
	if p.OWASPRulesConfig == "" || p.OWASPRulesConfig == "{}" {
		return nil
	}
	var m map[string]interface{}
	if err := json.Unmarshal([]byte(p.OWASPRulesConfig), &m); err != nil {
		return nil
	}
	return m
}

// SetOWASPRulesConfig 把 map 序列化进 OWASPRulesConfig JSON 字段。
func (p *ProtectionConfig) SetOWASPRulesConfig(config map[string]interface{}) {
	if len(config) == 0 {
		p.OWASPRulesConfig = "{}"
		return
	}
	b, err := json.Marshal(config)
	if err != nil {
		p.OWASPRulesConfig = "{}"
		return
	}
	p.OWASPRulesConfig = string(b)
}

// skipPathPhaseKeys 是允许配置路径跳过的 phase 名集合。
// 键一律引用阶段名常量，保证与 phase_order / 脚本白名单共用同一份词汇表；
// signature 与 custom 不在其中，因为它们是用户自建规则，直接停用规则本身即可，
// 无需再加一层跳过。
var skipPathPhaseKeys = map[string]struct{}{
	PhaseNameIPReputation: {},
	PhaseNameAntiReplay:   {},
	PhaseNameACL:          {},
	PhaseNameLuaPre:       {},
	PhaseNameOWASPDefault: {},
	PhaseNameCVEDetection: {},
	PhaseNameBotDetection: {},
	PhaseNameBrowserSign:  {},
	PhaseNameRateLimit:    {},
}

// SkipPathPhaseKeys 返回允许配置路径跳过的 phase 名，按字典序排列，供校验与前端枚举使用。
func SkipPathPhaseKeys() []string {
	out := make([]string, 0, len(skipPathPhaseKeys))
	for key := range skipPathPhaseKeys {
		out = append(out, key)
	}
	sort.Strings(out)
	return out
}

// IsSkipPathPhaseKey 报告给定 phase 名是否允许配置路径跳过。
func IsSkipPathPhaseKey(phase string) bool {
	_, ok := skipPathPhaseKeys[phase]
	return ok
}

/**
 * normalizeSkipPathByPhase 丢弃未知 phase 键与空路径条目。
 *
 * 未知键静默丢弃而非报错：跨版本降级时旧进程读到新版本写入的键不应整体失效。
 * 空条目必须剔除，否则会被 MatchPathList 忽略却仍占据键位，让 UI 误显示"已配置"。
 */
func normalizeSkipPathByPhase(m map[string][]string) map[string][]string {
	if len(m) == 0 {
		return nil
	}
	out := make(map[string][]string, len(m))
	for phase, paths := range m {
		if !IsSkipPathPhaseKey(phase) {
			continue
		}
		cleaned := make([]string, 0, len(paths))
		for _, p := range paths {
			if trimmed := strings.TrimSpace(p); trimmed != "" {
				cleaned = append(cleaned, trimmed)
			}
		}
		if len(cleaned) > 0 {
			out[phase] = cleaned
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// GetSkipPathByPhase 把 SkipPathByPhase JSON 字段解析成 map。
func (p *ProtectionConfig) GetSkipPathByPhase() map[string][]string {
	if p.SkipPathByPhase == "" || p.SkipPathByPhase == "{}" {
		return nil
	}
	var m map[string][]string
	if err := json.Unmarshal([]byte(p.SkipPathByPhase), &m); err != nil {
		return nil
	}
	return normalizeSkipPathByPhase(m)
}

// SetSkipPathByPhase 把 map 序列化进 SkipPathByPhase JSON 字段。
func (p *ProtectionConfig) SetSkipPathByPhase(m map[string][]string) {
	m = normalizeSkipPathByPhase(m)
	if len(m) == 0 {
		p.SkipPathByPhase = "{}"
		return
	}
	b, err := json.Marshal(m)
	if err != nil {
		p.SkipPathByPhase = "{}"
		return
	}
	p.SkipPathByPhase = string(b)
}

/**
 * GetPhaseOrder 返回归一化后的生效阶段顺序。
 *
 * 与 GetSkipPathByPhase 同级：读取即归一化，调用方拿到的顺序一定只含合法
 * 阶段名、无重复、且覆盖全部 11 个阶段。未配置（nil/空）时返回默认顺序，
 * 存量部署行为不变。
 *
 * @return 生效阶段顺序，长度恒为 11。
 */
func (p *ProtectionConfig) GetPhaseOrder() []string {
	if p == nil {
		return DefaultPhaseOrder()
	}
	return NormalizePhaseOrder(p.PhaseOrder)
}

// EscalationStepDef 是存放在 ProtectionConfig 中的 JSON 友好步骤定义。
type EscalationStepDef struct {
	Threshold int    `json:"threshold"`
	Action    string `json:"action"`
}

// GetEscalationSteps 解析 EscalationSteps JSON 字段。
func (p *ProtectionConfig) GetEscalationSteps() []EscalationStepDef {
	if p.EscalationSteps == "" || p.EscalationSteps == "[]" {
		return nil
	}
	var steps []EscalationStepDef
	if err := json.Unmarshal([]byte(p.EscalationSteps), &steps); err != nil {
		return nil
	}
	return steps
}

// SetEscalationSteps 把步骤序列化进 EscalationSteps JSON 字段。
func (p *ProtectionConfig) SetEscalationSteps(steps []EscalationStepDef) {
	if len(steps) == 0 {
		p.EscalationSteps = "[]"
		return
	}
	b, err := json.Marshal(steps)
	if err != nil {
		p.EscalationSteps = "[]"
		return
	}
	p.EscalationSteps = string(b)
}

// BotProtectionConfig 是站点级的 bot 防护覆盖。
type BotProtectionConfig struct {
	Enabled bool   `json:"enabled"`
	Level   string `json:"level"`  // "low", "medium", "high"
	Action  string `json:"action"` // "intercept", "observe"
}

func DefaultBotProtectionConfig() BotProtectionConfig {
	return BotProtectionConfig{
		Enabled: false,
		Level:   "medium",
		Action:  "intercept",
	}
}

// AttackProtectionConfig 是站点级的 OWASP/签名防护覆盖。
type AttackProtectionConfig struct {
	OWASPEnabled     bool   `json:"owasp_enabled"`
	OWASPSensitivity string `json:"owasp_sensitivity"`
	OWASPAction      string `json:"owasp_action"`
	SignatureEnabled bool   `json:"signature_enabled"`
	SignatureAction  string `json:"signature_action"`
}

func DefaultAttackProtectionConfig() AttackProtectionConfig {
	return AttackProtectionConfig{
		OWASPEnabled:     true,
		OWASPSensitivity: "mid",
		OWASPAction:      "intercept",
		SignatureEnabled: false,
		SignatureAction:  "intercept",
	}
}
