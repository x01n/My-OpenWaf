// Package netcfg 承载数据面网络参数配置（QUIC 传输参数与 TCP 套接字调优）及
// 其套接字级落地工具。配置模型存于 system_settings 表（键 network_params），
// 由 snapshot 构建期装配、随 reload 热发布。
package netcfg

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
)

// SettingKeyNetParams 是 system_settings 表中存储本配置的键名。
// 与既有的 network_config（协议开关/TLS 默认）区分，避免两类配置互相覆盖。
const SettingKeyNetParams = "network_params"

// 拥塞控制算法的合法取值。默认 cubic（与内核出厂默认一致）；
// bbr 需要内核 >= 4.9 且编译进 BBR，不支持时 setsockopt 会失败并降级为系统默认。
const (
	TCPCongestionCubic = "cubic"
	TCPCongestionReno  = "reno"
	TCPCongestionBBR   = "bbr"
)

// validTCPCongestions 是 tcp.congestion 字段的全部合法取值。
var validTCPCongestions = map[string]struct{}{
	TCPCongestionCubic: {},
	TCPCongestionReno:  {},
	TCPCongestionBBR:   {},
}

/**
 * MaxServerIncomingStreams 是入站 HTTP/3 并发流上限的最大可配置值，
 * 同时约束双向流（max_incoming_streams）与单向流
 * （max_incoming_uni_streams）。
 *
 * 双向流取值与 HTTP/2 的 MaxHTTP2ConcurrentStreams 相同（1000），保证「同一
 * 个站点换协议后并发能力不变」：h3 若允许远超 h2 的流数，攻击者可用 UDP
 * 绕开 TCP 侧的并发约束。单向流在 H3 中只用于 control / QPACK 编码器与
 * 解码器（RFC 9114 §6.2，共 3 条），quic-go 默认 100 已远高于实际需求，
 * 复用同一硬顶是为了挡住「配成百万级后单连接持续开流」的内存与流控占用。
 * 上限同时出现在配置归一化（截断）与校验（拒绝）两处，因此定义在本包而不是
 * snapshot 包；双向流上限与 snapshot 等值由 internal/app 的
 * TestQUICMaxIncomingStreamsCapMatchesHTTP2Cap 守卫（netcfg 不能反向依赖
 * snapshot）。
 */
const MaxServerIncomingStreams int64 = 1000

// ServerQUICConfig 是入站 HTTP/3 的 QUIC 传输参数（服务端组）。
//
// 默认值与配置化之前 http3.go 中的硬编码值逐一相同，保证「未配置时
// 零行为变化」。时间字段以秒存储，窗口字段以字节存储。
type ServerQUICConfig struct {
	// MaxIdleTimeoutSeconds 无活动连接超时（秒），超时回收空闲 QUIC 连接。
	MaxIdleTimeoutSeconds int `json:"max_idle_timeout_seconds"`
	// KeepAlivePeriodSeconds 保活周期（秒），须小于 MaxIdleTimeoutSeconds。
	KeepAlivePeriodSeconds int `json:"keep_alive_period_seconds"`
	// MaxIncomingUniStreams 单向流上限（H3 控制流等场景使用）。
	MaxIncomingUniStreams int64 `json:"max_incoming_uni_streams"`
	// MaxConnections 是单个 H3 监听的在飞入站 QUIC 连接上限。
	//
	// 0 表示不限制，与配置化之前的默认行为完全一致；>0 时超出上限的新连接
	// 会被立即以 H3_EXCESSIVE_LOAD（0x0107）关闭，不进入请求处理，用于在
	// QUIC 连接洪泛时保住内存与 goroutine。语义与 TCP 组的
	// max_incoming_connections 相同，但两者分别约束 UDP（QUIC）与 TCP，
	// 互不替代。
	MaxConnections int `json:"max_connections"`
	// MaxIncomingStreams 双向流上限；0 = 跟随 HTTP2Config.MaxConcurrentStreams
	// （再回退历史默认 256），(0, MaxServerIncomingStreams] 为显式覆盖。
	MaxIncomingStreams int64 `json:"max_incoming_streams"`
	// InitialStreamReceiveWindow 流接收窗口初值（字节）。
	InitialStreamReceiveWindow int64 `json:"initial_stream_receive_window"`
	// MaxStreamReceiveWindow 流接收窗口上限（字节）。
	MaxStreamReceiveWindow int64 `json:"max_stream_receive_window"`
	// InitialConnectionReceiveWindow 连接接收窗口初值（字节）。
	InitialConnectionReceiveWindow int64 `json:"initial_connection_receive_window"`
	// MaxConnectionReceiveWindow 连接接收窗口上限（字节）。
	MaxConnectionReceiveWindow int64 `json:"max_connection_receive_window"`
	// EnableDatagrams 开启 QUIC DATAGRAM 帧（RFC 9221）。
	EnableDatagrams bool `json:"enable_datagrams"`
	// InitialPacketSize 初始数据报大小；0 = quic-go 库默认。
	InitialPacketSize uint16 `json:"initial_packet_size"`
}

// UpstreamQUICConfig 是上游（WAF → 上游站点）HTTP/3 的 QUIC 传输参数。
type UpstreamQUICConfig struct {
	// MaxIdleTimeoutSeconds 无活动连接超时（秒）。
	MaxIdleTimeoutSeconds int `json:"max_idle_timeout_seconds"`
	// KeepAlivePeriodSeconds 保活周期（秒），须小于 MaxIdleTimeoutSeconds。
	KeepAlivePeriodSeconds int `json:"keep_alive_period_seconds"`
	// InitialStreamReceiveWindow 流接收窗口初值（字节）。
	InitialStreamReceiveWindow int64 `json:"initial_stream_receive_window"`
	// MaxStreamReceiveWindow 流接收窗口上限（字节）。
	MaxStreamReceiveWindow int64 `json:"max_stream_receive_window"`
	// InitialConnectionReceiveWindow 连接接收窗口初值（字节）。
	InitialConnectionReceiveWindow int64 `json:"initial_connection_receive_window"`
	// MaxConnectionReceiveWindow 连接接收窗口上限（字节）。
	MaxConnectionReceiveWindow int64 `json:"max_connection_receive_window"`
	// SessionCacheSize 上游 QUIC/TLS1.3 会话缓存条数（1-RTT 恢复握手）。
	SessionCacheSize int `json:"session_cache_size"`
}

// TCPConfig 是 TCP 套接字级调优参数，对监听侧与上游拨号侧同时生效。
//
// MaxIncomingConnections 约束的是入站侧，MaxUpstreamConnectionsPerHost 约束的是
// 出站侧，两者语义与默认值互不影响（前者 0 = 不限，后者 0 = 退回默认上限）。
type TCPConfig struct {
	// NoDelay 关闭 Nagle 聚合（TCP_NODELAY）。
	NoDelay bool `json:"no_delay"`
	// Congestion 拥塞控制算法：cubic / reno / bbr；非法取值被拒绝或归一为 cubic。
	// bbr 依赖内核支持，应用层 setsockopt 失败时降级为系统默认。
	Congestion string `json:"congestion"`
	// KeepAlive 启用 TCP keepalive（SO_KEEPALIVE，上游侧周期沿用既有 30s）。
	KeepAlive bool `json:"keep_alive"`
	// MaxIncomingConnections 是单个监听的在飞入站连接上限（明文与 TLS 共用）。
	// 0 表示不限制，与配置化之前的默认行为完全一致；超出上限的新连接会被立即
	// 关闭，不进入 TLS 握手与 HTTP 解析，用于在连接洪泛时保住内存与 goroutine。
	MaxIncomingConnections int `json:"max_incoming_connections"`
	// MaxUpstreamConnectionsPerHost 是出站到「单个上游 host」的并发连接上限。
	//
	// 默认 512，与配置化之前 transport.go 的硬编码 MaxConnsPerHost 完全一致；
	// 0 与负数一律归一为默认值 512 —— Go Transport 的 MaxConnsPerHost=0 语义是
	// 「不限制」，与本项目「默认必须有上限」的安全语义相反，因此不把 0 解释为不限。
	// 上限缺失时一次洪峰会让每个拿不到空闲连接的请求各拨一条上游连接，与入站连接
	// 争用同一个本机临时端口池：
	//
	//   - 本值同时驱动 transport 的 MaxConnsPerHost 与 MaxIdleConnsPerHost
	//     （两者恒相等，保证上限内的连接释放后一定能回池复用）；
	//   - 共享 transport 的空闲池容量按「上游 host 数 × 本值」推导，见
	//     internal/proxy/transport 的 upstreamPoolBounds 注释。
	MaxUpstreamConnectionsPerHost int `json:"max_upstream_conns_per_host"`
	// MaxWebSocketConnections 是进程内同时存活的 WebSocket 隧道上限。
	//
	// 0 表示不限制，与配置化之前的默认行为完全一致：超限时新建握手一律
	// 503 拒绝，已在隧道内的连接不受影响（不踢断既有会话）。
	//
	// 三条入口共用同一个进程级计数：h1 升级（ForwardWebSocket）、h2 扩展
	// CONNECT 桥（bridgeH2ExtendedConnectToWebSocket）、h2c 扩展 CONNECT 直通
	// （forwardH2ExtendedConnectDirect）。HTTP/3 客户端的扩展 CONNECT 经
	// 回环 h1 升级进入同一处闸门，因此不需要第二条计数。
	//
	// WebSocket 是无时长上限的长连接：入站请求并发闸门（max_handlers）与
	// 连接闸门（max_incoming_connections）都只约束握手瞬间，隧道建立之后
	// 不再占用名额，因此没有这一项时隧道数量无上界。
	MaxWebSocketConnections int `json:"max_websocket_connections"`
}

// Config 是全局网络参数配置，一份配置同时约束入站 H3、上游 H3 与 TCP 两侧。
type Config struct {
	ServerQUIC   ServerQUICConfig   `json:"server_quic"`
	UpstreamQUIC UpstreamQUICConfig `json:"upstream_quic"`
	TCP          TCPConfig          `json:"tcp"`
}

// DefaultConfig 返回与配置化之前各硬编码值完全一致的默认配置。
func DefaultConfig() Config {
	return Config{
		ServerQUIC: ServerQUICConfig{
			MaxIdleTimeoutSeconds:          30,
			KeepAlivePeriodSeconds:         15,
			MaxIncomingUniStreams:          100,
			MaxIncomingStreams:             0,
			MaxConnections:                 0,
			InitialStreamReceiveWindow:     2 << 20,
			MaxStreamReceiveWindow:         6 << 20,
			InitialConnectionReceiveWindow: 4 << 20,
			MaxConnectionReceiveWindow:     15 << 20,
			EnableDatagrams:                true,
			InitialPacketSize:              0,
		},
		UpstreamQUIC: UpstreamQUICConfig{
			MaxIdleTimeoutSeconds:          30,
			KeepAlivePeriodSeconds:         15,
			InitialStreamReceiveWindow:     2 << 20,
			MaxStreamReceiveWindow:         6 << 20,
			InitialConnectionReceiveWindow: 4 << 20,
			MaxConnectionReceiveWindow:     15 << 20,
			SessionCacheSize:               32,
		},
		TCP: TCPConfig{
			NoDelay:                       true,
			Congestion:                    TCPCongestionCubic,
			KeepAlive:                     true,
			MaxUpstreamConnectionsPerHost: 512,
			// 0 = 不限，与配置化之前的行为逐字节一致。
			MaxWebSocketConnections: 0,
		},
	}
}

// NormalizeConfig 把越界或非法字段钳回合法范围，保证任何手写配置都不会让
// quic-go 或内核接口收到无法处理的取值。与 ValidateConfig 的区别是它永不
// 返回错误（用于 snapshot 构建期的兜底归一）。
func NormalizeConfig(cfg Config) Config {
	defaults := DefaultConfig()
	p := &cfg

	if p.ServerQUIC.MaxIdleTimeoutSeconds <= 0 {
		p.ServerQUIC.MaxIdleTimeoutSeconds = defaults.ServerQUIC.MaxIdleTimeoutSeconds
	}
	if p.ServerQUIC.KeepAlivePeriodSeconds <= 0 || p.ServerQUIC.KeepAlivePeriodSeconds >= p.ServerQUIC.MaxIdleTimeoutSeconds {
		p.ServerQUIC.KeepAlivePeriodSeconds = defaults.ServerQUIC.KeepAlivePeriodSeconds
	}
	if p.ServerQUIC.MaxIncomingUniStreams < 0 {
		p.ServerQUIC.MaxIncomingUniStreams = defaults.ServerQUIC.MaxIncomingUniStreams
	}
	// 单向流与双向流共用硬顶：H3 客户端只需 3 条单向控制流，允许配成
	// 百万级只会放大单连接的内存与流控占用，且没有对应的 h2 侧容量对齐问题。
	if p.ServerQUIC.MaxIncomingUniStreams > MaxServerIncomingStreams {
		p.ServerQUIC.MaxIncomingUniStreams = MaxServerIncomingStreams
	}
	if p.ServerQUIC.MaxIncomingStreams < 0 {
		p.ServerQUIC.MaxIncomingStreams = 0
	}
	// 超过硬顶时按 h2 的同一上限截断：0 表示「跟随 HTTP/2」，其余取
	// [1, MaxServerIncomingStreams]。缺这一步时运维能把 h3 单连接并发流
	// 配成事实上的无上限，与 h2 的 SETTINGS_MAX_CONCURRENT_STREAMS 脱钩。
	if p.ServerQUIC.MaxIncomingStreams > MaxServerIncomingStreams {
		p.ServerQUIC.MaxIncomingStreams = MaxServerIncomingStreams
	}
	if p.ServerQUIC.MaxConnections < 0 {
		p.ServerQUIC.MaxConnections = 0
	}
	clampWindow(&p.ServerQUIC.InitialStreamReceiveWindow, defaults.ServerQUIC.InitialStreamReceiveWindow)
	clampWindow(&p.ServerQUIC.MaxStreamReceiveWindow, defaults.ServerQUIC.MaxStreamReceiveWindow)
	clampWindow(&p.ServerQUIC.InitialConnectionReceiveWindow, defaults.ServerQUIC.InitialConnectionReceiveWindow)
	clampWindow(&p.ServerQUIC.MaxConnectionReceiveWindow, defaults.ServerQUIC.MaxConnectionReceiveWindow)

	if p.UpstreamQUIC.MaxIdleTimeoutSeconds <= 0 {
		p.UpstreamQUIC.MaxIdleTimeoutSeconds = defaults.UpstreamQUIC.MaxIdleTimeoutSeconds
	}
	if p.UpstreamQUIC.KeepAlivePeriodSeconds <= 0 || p.UpstreamQUIC.KeepAlivePeriodSeconds >= p.UpstreamQUIC.MaxIdleTimeoutSeconds {
		p.UpstreamQUIC.KeepAlivePeriodSeconds = defaults.UpstreamQUIC.KeepAlivePeriodSeconds
	}
	clampWindow(&p.UpstreamQUIC.InitialStreamReceiveWindow, defaults.UpstreamQUIC.InitialStreamReceiveWindow)
	clampWindow(&p.UpstreamQUIC.MaxStreamReceiveWindow, defaults.UpstreamQUIC.MaxStreamReceiveWindow)
	clampWindow(&p.UpstreamQUIC.InitialConnectionReceiveWindow, defaults.UpstreamQUIC.InitialConnectionReceiveWindow)
	clampWindow(&p.UpstreamQUIC.MaxConnectionReceiveWindow, defaults.UpstreamQUIC.MaxConnectionReceiveWindow)
	if p.UpstreamQUIC.SessionCacheSize <= 0 {
		p.UpstreamQUIC.SessionCacheSize = defaults.UpstreamQUIC.SessionCacheSize
	}

	if !IsValidTCPCongestion(p.TCP.Congestion) {
		p.TCP.Congestion = defaults.TCP.Congestion
	}
	if p.TCP.MaxIncomingConnections < 0 {
		p.TCP.MaxIncomingConnections = 0
	}
	// 0 与负数都退回默认值：Go Transport 的 0 表示「不限」，与默认必须有上限相反。
	if p.TCP.MaxUpstreamConnectionsPerHost <= 0 {
		p.TCP.MaxUpstreamConnectionsPerHost = defaults.TCP.MaxUpstreamConnectionsPerHost
	}
	// 负数归零（= 不限），与 max_incoming_connections 同口径：WS 隧道上限
	// 的默认值必须保持历史上的「不限」，不能在升级后静默踢掉既有部署。
	if p.TCP.MaxWebSocketConnections < 0 {
		p.TCP.MaxWebSocketConnections = 0
	}
	return cfg
}

// clampWindow 把窗口字段钳回 >0；<=0 时退回给定默认值。
func clampWindow(v *int64, fallback int64) {
	if *v <= 0 {
		*v = fallback
	}
}

// LoadConfig 从 system_settings 行内容解析配置；空串或非法 JSON 返回默认值。
// 采用「默认值打底 + JSON 覆盖」的方式，让老配置（缺字段）自动补齐默认，
// 保证升级后运行期行为不漂移。
func LoadConfig(raw string) Config {
	cfg := DefaultConfig()
	if strings.TrimSpace(raw) == "" {
		return cfg
	}
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		return DefaultConfig()
	}
	return NormalizeConfig(cfg)
}

// IsValidTCPCongestion 判断取值是否为合法的拥塞控制算法。
func IsValidTCPCongestion(v string) bool {
	_, ok := validTCPCongestions[strings.ToLower(strings.TrimSpace(v))]
	return ok
}

// NormalizeTCPCongestion 把拥塞算法取值规一为小写；非法取值返回空串（由
// 调用方决定回退默认）。.
func NormalizeTCPCongestion(v string) string {
	lowered := strings.ToLower(strings.TrimSpace(v))
	if !IsValidTCPCongestion(lowered) {
		return ""
	}
	return lowered
}

// ValidateConfig 做管理接口侧的严格校验：任一处非法即返回错误，避免坏配置
// 落库后被快照静默归一（管理端应能直接看到原因）。与 NormalizeConfig 共用
// 同一套合法性定义。
func ValidateConfig(cfg Config) error {
	if cfg.ServerQUIC.MaxIdleTimeoutSeconds <= 0 {
		return fmt.Errorf("server_quic.max_idle_timeout_seconds must be > 0")
	}
	if cfg.ServerQUIC.KeepAlivePeriodSeconds <= 0 {
		return fmt.Errorf("server_quic.keep_alive_period_seconds must be > 0")
	}
	if cfg.ServerQUIC.KeepAlivePeriodSeconds >= cfg.ServerQUIC.MaxIdleTimeoutSeconds {
		return fmt.Errorf("server_quic.keep_alive_period_seconds must be < max_idle_timeout_seconds")
	}
	if cfg.ServerQUIC.MaxIncomingUniStreams < 0 {
		return fmt.Errorf("server_quic.max_incoming_uni_streams must be >= 0")
	}
	if cfg.ServerQUIC.MaxIncomingUniStreams > MaxServerIncomingStreams {
		return fmt.Errorf("server_quic.max_incoming_uni_streams must be <= %d (shared cap with max_incoming_streams)", MaxServerIncomingStreams)
	}
	if cfg.ServerQUIC.MaxIncomingStreams < 0 {
		return fmt.Errorf("server_quic.max_incoming_streams must be >= 0 (0 = follow HTTP/2 max concurrent streams)")
	}
	// 校验与 NormalizeConfig 的截断互为兜底：归一化保证运行期不越界，
	// 校验保证非法配置在保存入口就被拒绝，而不是静默改成上限值。
	// 该判定此前重复出现两次（文案不同），合并为一条避免只改一处时漏改。
	if cfg.ServerQUIC.MaxIncomingStreams > MaxServerIncomingStreams {
		return fmt.Errorf("server_quic.max_incoming_streams must be <= %d (same cap as HTTP/2 max_concurrent_streams)", MaxServerIncomingStreams)
	}
	if cfg.ServerQUIC.MaxConnections < 0 {
		return fmt.Errorf("server_quic.max_connections must be >= 0 (0 = unlimited)")
	}
	if err := validateQuicWindow("server_quic", cfg.ServerQUIC.MaxIdleTimeoutSeconds,
		cfg.ServerQUIC.InitialStreamReceiveWindow, cfg.ServerQUIC.MaxStreamReceiveWindow,
		cfg.ServerQUIC.InitialConnectionReceiveWindow, cfg.ServerQUIC.MaxConnectionReceiveWindow,
	); err != nil {
		return err
	}
	if cfg.UpstreamQUIC.MaxIdleTimeoutSeconds <= 0 {
		return fmt.Errorf("upstream_quic.max_idle_timeout_seconds must be > 0")
	}
	if cfg.UpstreamQUIC.KeepAlivePeriodSeconds <= 0 {
		return fmt.Errorf("upstream_quic.keep_alive_period_seconds must be > 0")
	}
	if cfg.UpstreamQUIC.KeepAlivePeriodSeconds >= cfg.UpstreamQUIC.MaxIdleTimeoutSeconds {
		return fmt.Errorf("upstream_quic.keep_alive_period_seconds must be < max_idle_timeout_seconds")
	}
	if err := validateQuicWindow("upstream_quic", cfg.UpstreamQUIC.MaxIdleTimeoutSeconds,
		cfg.UpstreamQUIC.InitialStreamReceiveWindow, cfg.UpstreamQUIC.MaxStreamReceiveWindow,
		cfg.UpstreamQUIC.InitialConnectionReceiveWindow, cfg.UpstreamQUIC.MaxConnectionReceiveWindow,
	); err != nil {
		return err
	}
	if cfg.UpstreamQUIC.SessionCacheSize <= 0 {
		return fmt.Errorf("upstream_quic.session_cache_size must be > 0")
	}
	if !IsValidTCPCongestion(cfg.TCP.Congestion) {
		return fmt.Errorf("tcp.congestion must be one of cubic|reno|bbr, got %q", cfg.TCP.Congestion)
	}
	if cfg.TCP.MaxIncomingConnections < 0 {
		return fmt.Errorf("tcp.max_incoming_connections must be >= 0 (0 = unlimited)")
	}
	if cfg.TCP.MaxUpstreamConnectionsPerHost < 0 {
		return fmt.Errorf("tcp.max_upstream_conns_per_host must be >= 0 (0 = default %d)", DefaultConfig().TCP.MaxUpstreamConnectionsPerHost)
	}
	if cfg.TCP.MaxWebSocketConnections < 0 {
		return fmt.Errorf("tcp.max_websocket_connections must be >= 0 (0 = unlimited)")
	}
	return nil
}

// validateQuicWindow 校验同一组内的四个接收窗口字段均为正。
func validateQuicWindow(group string, _ int, windows ...int64) error {
	for _, w := range windows {
		if w <= 0 {
			return fmt.Errorf("%s receive windows must be > 0", group)
		}
	}
	return nil
}

// Fingerprint 计算配置的 SHA-256 前 16 字节十六进制摘要，用作
// transport 池键与监听 tag 的组成部分：配置任一字段变化即产生新指纹，
// 旧 transport/监听随既有 reconcile 与 prune 流程退役。
func (c Config) Fingerprint() string {
	h := sha256.New()
	fmt.Fprintf(h, "quic_s_idle=%d keepalive=%d uni=%d streams=%d maxconn=%d",
		c.ServerQUIC.MaxIdleTimeoutSeconds, c.ServerQUIC.KeepAlivePeriodSeconds,
		c.ServerQUIC.MaxIncomingUniStreams, c.ServerQUIC.MaxIncomingStreams, c.ServerQUIC.MaxConnections)
	fmt.Fprintf(h, " s_windows=%d %d %d %d datagrams=%v pkt=%d",
		c.ServerQUIC.InitialStreamReceiveWindow, c.ServerQUIC.MaxStreamReceiveWindow,
		c.ServerQUIC.InitialConnectionReceiveWindow, c.ServerQUIC.MaxConnectionReceiveWindow,
		c.ServerQUIC.EnableDatagrams, c.ServerQUIC.InitialPacketSize)
	fmt.Fprintf(h, " quic_u_idle=%d keepalive=%d cache=%d",
		c.UpstreamQUIC.MaxIdleTimeoutSeconds, c.UpstreamQUIC.KeepAlivePeriodSeconds,
		c.UpstreamQUIC.SessionCacheSize)
	fmt.Fprintf(h, " u_windows=%d %d %d %d",
		c.UpstreamQUIC.InitialStreamReceiveWindow, c.UpstreamQUIC.MaxStreamReceiveWindow,
		c.UpstreamQUIC.InitialConnectionReceiveWindow, c.UpstreamQUIC.MaxConnectionReceiveWindow)
	fmt.Fprintf(h, " tcp_nodelay=%v congestion=%s keepalive=%v max_incoming=%d max_upstream_per_host=%d max_ws=%d",
		c.TCP.NoDelay, c.TCP.Congestion, c.TCP.KeepAlive, c.TCP.MaxIncomingConnections,
		c.TCP.MaxUpstreamConnectionsPerHost, c.TCP.MaxWebSocketConnections)
	return hex.EncodeToString(h.Sum(nil))[:16]
}
