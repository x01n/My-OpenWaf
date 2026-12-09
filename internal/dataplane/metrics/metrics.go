package metrics

import (
	"sync"
	"sync/atomic"
	"time"
)

/**
 * Metrics 跟踪数据平面计数器与去重后的解析客户端 IP（线程安全）。
 * IP 集合回填去重计数器，其作用域有意限定为本进程的生命周期。
 */
type Metrics struct {
	RequestsTotal atomic.Int64
	Status2xx     atomic.Int64
	Status4xx     atomic.Int64
	Status5xx     atomic.Int64
	WAFBlocks     atomic.Int64
	WAFObserves   atomic.Int64
	BuiltinHits   atomic.Int64
	// DetectionDegraded 统计因检测并发额度不足而降级的检测阶段次数。
	//
	// 每次降级对应一个「本应执行检测、实际 fail-open 放行」的阶段，是
	// 并发上限最直接的副作用指标。
	DetectionDegraded atomic.Int64

	// InboundConnectionsRejected 统计因入站在飞连接上限被立即关闭的连接数。
	//
	// 没有这个计数时，限流生效与「上游/内核故障」在运维视角完全同形：
	// 客户端都只看到连接被关。按连接计而不是按请求计，因为超限连接在
	// TLS 握手与 HTTP 解析之前就被关闭，从未成为请求。
	InboundConnectionsRejected atomic.Int64

	// HTTP2HandlersRejected 统计因 HTTP/2 handler 并发上限被直接拒绝（503）的请求数。
	//
	// 它对应 http2_config.max_handlers：上游 MaxHandlers 只有字段声明没有实现，
	// 实际限制由数据面 handler 闸门承担。按请求计而不是按连接计，因为拒绝发生在
	// 请求已经解析完成、尚未进入 WAF 处理的位置。
	HTTP2HandlersRejected atomic.Int64

	// Transport 是传输层（h2/h3/QUIC/0-RTT）连接与流生命周期计数，
	// 与上面的请求级计数器同属一份进程级指标，字段定义见 transport.go。
	Transport TransportMetrics

	// WebSocket 隧道指标。ConnectionsTotal 统计成功建立隧道的累计数，
	// ConnectionsActive 是当前活跃隧道数（gauge），用于发现连接泄漏。
	WebSocketConnectionsTotal  atomic.Int64
	WebSocketConnectionsActive atomic.Int64
	// WebSocketConnectionsRejected 统计因隧道并发上限被 503 拒绝的握手数。
	//
	// 与 ConnectionsTotal 分开计：拒绝发生在隧道建立之前，如果只靠
	// 4xx/5xx 分布判断，限流生效与上游故障在运维视角完全同形。
	WebSocketConnectionsRejected atomic.Int64
	// WebSocketMessagesInspected 统计完成检测的消息数（含未命中）。
	WebSocketMessagesInspected atomic.Int64
	// WebSocketInspectHits 统计帧检测命中数（request/response 两个方向合计）。
	WebSocketInspectHits atomic.Int64
	// WebSocketTruncated 统计因单帧/重组上限触发的截断次数。
	WebSocketTruncated atomic.Int64
	// WebSocketDeflateFailures 统计 permessage-deflate 解压失败次数。
	WebSocketDeflateFailures atomic.Int64
	// WebSocketResponseObserves 统计响应方向 observe 命中数。
	WebSocketResponseObserves atomic.Int64

	ringIdx   atomic.Int64
	ring      [qpsRingSize]ringEntry
	startTime time.Time

	uniqueIPCnt atomic.Int64
	attackIPCnt atomic.Int64
	ipMu        sync.Mutex
	clientIPs   map[string]struct{}
	attackIPs   map[string]struct{}
}

const qpsRingSize = 10 // 10 × 1s buckets

type ringEntry struct {
	ts    atomic.Int64
	count atomic.Int64
}

func NewMetrics() *Metrics {
	return &Metrics{
		startTime: time.Now(),
		clientIPs: make(map[string]struct{}),
		attackIPs: make(map[string]struct{}),
	}
}

func (m *Metrics) RecordRequest() {
	m.RequestsTotal.Add(1)
	now := time.Now().Unix()
	// 简单的环形缓冲：定位当前秒所在的槽位，找不到就前进一格。
	idx := int(m.ringIdx.Load()) % qpsRingSize
	if m.ring[idx].ts.Load() == now {
		m.ring[idx].count.Add(1)
	} else {
		// 前进到下一个槽位（良性竞态：最坏情况只是略微多计）。
		newIdx := (idx + 1) % qpsRingSize
		m.ringIdx.Store(int64(newIdx))
		m.ring[newIdx].ts.Store(now)
		m.ring[newIdx].count.Store(1)
	}
}

func (m *Metrics) RecordStatus(code int) {
	switch {
	case code >= 200 && code < 300:
		m.Status2xx.Add(1)
	case code >= 400 && code < 500:
		m.Status4xx.Add(1)
	case code >= 500:
		m.Status5xx.Add(1)
	}
}

func (m *Metrics) RecordWAFBlock()   { m.WAFBlocks.Add(1) }
func (m *Metrics) RecordWAFObserve() { m.WAFObserves.Add(1) }
func (m *Metrics) RecordBuiltinHit() { m.BuiltinHits.Add(1) }

// RecordDetectionDegraded 记录一次检测阶段降级：顺数为阶段数，不是请求数。
func (m *Metrics) RecordDetectionDegraded() { m.DetectionDegraded.Add(1) }

// RecordInboundConnectionRejected 记录一条因入站在飞连接上限被关闭的连接。
func (m *Metrics) RecordInboundConnectionRejected() { m.InboundConnectionsRejected.Add(1) }

/**
 * RecordHTTP2HandlerRejected 记录一个因 HTTP/2 handler 并发上限被拒绝的请求。
 *
 * 接收者为 nil 时直接返回：调用点来自可选的指标注入，nil 表示指标未启用，
 * 不应让一个观测开关变成数据面的 panic 源。
 */
func (m *Metrics) RecordHTTP2HandlerRejected() {
	if m == nil {
		return
	}
	m.HTTP2HandlersRejected.Add(1)
}

// RecordWebSocketConnectionStart 记录一条 WebSocket 隧道建立并占用活跃配额。
func (m *Metrics) RecordWebSocketConnectionStart() {
	m.WebSocketConnectionsTotal.Add(1)
	m.WebSocketConnectionsActive.Add(1)
}

// RecordWebSocketConnectionEnd 归还一条 WebSocket 隧道的活跃配额。
func (m *Metrics) RecordWebSocketConnectionEnd() {
	m.WebSocketConnectionsActive.Add(-1)
}

/**
 * RecordWebSocketConnectionRejected 记录一次因隧道并发上限被拒绝的握手。
 *
 * 接收者为 nil 时直接返回：调用点来自可选的指标注入，nil 表示指标未启用。
 */
func (m *Metrics) RecordWebSocketConnectionRejected() {
	if m == nil {
		return
	}
	m.WebSocketConnectionsRejected.Add(1)
}

// RecordWebSocketMessageInspected 记录一条完成检测的 WebSocket 消息。
func (m *Metrics) RecordWebSocketMessageInspected() { m.WebSocketMessagesInspected.Add(1) }

// RecordWebSocketInspectHit 记录一次 WebSocket 帧检测命中。
func (m *Metrics) RecordWebSocketInspectHit() { m.WebSocketInspectHits.Add(1) }

// RecordWebSocketTruncated 记录一次因长度或分片上限触发的截断检测。
func (m *Metrics) RecordWebSocketTruncated() { m.WebSocketTruncated.Add(1) }

// RecordWebSocketDeflateFailure 记录一次 permessage-deflate 解压失败。
func (m *Metrics) RecordWebSocketDeflateFailure() { m.WebSocketDeflateFailures.Add(1) }

// RecordWebSocketResponseObserve 记录一次响应方向仅观察的命中。
func (m *Metrics) RecordWebSocketResponseObserve() { m.WebSocketResponseObserves.Add(1) }

// RecordClientIP 记录一个去重后的已解析客户端 IP。
func (m *Metrics) RecordClientIP(ip string) {
	if ip == "" {
		return
	}
	m.ipMu.Lock()
	if m.clientIPs == nil {
		m.clientIPs = make(map[string]struct{})
	}
	if _, exists := m.clientIPs[ip]; !exists {
		m.clientIPs[ip] = struct{}{}
		m.uniqueIPCnt.Add(1)
	}
	m.ipMu.Unlock()
}

// RecordAttackIP 记录一个去重后的、触发了 WAF 动作的已解析客户端 IP。
func (m *Metrics) RecordAttackIP(ip string) {
	if ip == "" {
		return
	}
	m.ipMu.Lock()
	if m.attackIPs == nil {
		m.attackIPs = make(map[string]struct{})
	}
	if _, exists := m.attackIPs[ip]; !exists {
		m.attackIPs[ip] = struct{}{}
		m.attackIPCnt.Add(1)
	}
	m.ipMu.Unlock()
}

// QPS 返回最近 windowSec 秒内的近似每秒查询数。
func (m *Metrics) QPS(windowSec int) float64 {
	if windowSec <= 0 {
		windowSec = 1
	}
	now := time.Now().Unix()
	var total int64
	for i := 0; i < qpsRingSize; i++ {
		ts := m.ring[i].ts.Load()
		if ts > 0 && now-ts < int64(windowSec) {
			total += m.ring[i].count.Load()
		}
	}
	return float64(total) / float64(windowSec)
}

func (m *Metrics) UptimeSeconds() int64 {
	return int64(time.Since(m.startTime).Seconds())
}

type Summary struct {
	QPS1s       float64 `json:"qps_1s"`
	QPS5s       float64 `json:"qps_5s"`
	ReqTotal    int64   `json:"requests_total"`
	Status2xx   int64   `json:"status_2xx"`
	Status4xx   int64   `json:"errors_upstream_4xx"`
	Status5xx   int64   `json:"errors_upstream_5xx"`
	WAFBlocks   int64   `json:"waf_blocks"`
	WAFObserves int64   `json:"waf_observes"`
	BuiltinHits int64   `json:"builtin_hits"`
	// DetectionDegraded 是因检测并发额度不足而降级的阶段次数（按阶段计）。
	DetectionDegraded int64 `json:"detection_degraded"`
	// InboundConnectionsRejected 是因入站在飞连接上限被关闭的连接数。
	InboundConnectionsRejected int64 `json:"inbound_connections_rejected"`
	// HTTP2HandlersRejected 是因 HTTP/2 handler 并发上限被拒绝的请求数。
	HTTP2HandlersRejected int64 `json:"http2_handlers_rejected"`
	UptimeSec             int64 `json:"uptime_sec"`
	UniqueIPs             int64 `json:"unique_ips"`
	AttackIPs             int64 `json:"attack_ips"`

	WebSocketConnectionsTotal  int64 `json:"websocket_connections_total"`
	WebSocketConnectionsActive int64 `json:"websocket_connections_active"`
	// WebSocketConnectionsRejected 是因隧道并发上限被 503 拒绝的握手数。
	WebSocketConnectionsRejected int64 `json:"websocket_connections_rejected"`
	WebSocketMessagesInspected   int64 `json:"websocket_messages_inspected"`
	WebSocketInspectHits         int64 `json:"websocket_inspect_hits"`
	WebSocketTruncated           int64 `json:"websocket_inspect_truncated"`
	WebSocketDeflateFailures     int64 `json:"websocket_deflate_failures"`
	WebSocketResponseObserves    int64 `json:"websocket_response_observes"`
}

func (m *Metrics) Summary() Summary {
	return Summary{
		QPS1s:                      m.QPS(1),
		QPS5s:                      m.QPS(5),
		ReqTotal:                   m.RequestsTotal.Load(),
		Status2xx:                  m.Status2xx.Load(),
		Status4xx:                  m.Status4xx.Load(),
		Status5xx:                  m.Status5xx.Load(),
		WAFBlocks:                  m.WAFBlocks.Load(),
		WAFObserves:                m.WAFObserves.Load(),
		BuiltinHits:                m.BuiltinHits.Load(),
		DetectionDegraded:          m.DetectionDegraded.Load(),
		InboundConnectionsRejected: m.InboundConnectionsRejected.Load(),
		HTTP2HandlersRejected:      m.HTTP2HandlersRejected.Load(),
		UptimeSec:                  m.UptimeSeconds(),
		UniqueIPs:                  m.uniqueIPCnt.Load(),
		AttackIPs:                  m.attackIPCnt.Load(),

		WebSocketConnectionsTotal:  m.WebSocketConnectionsTotal.Load(),
		WebSocketConnectionsActive: m.WebSocketConnectionsActive.Load(),
		// 隧道闸门拒绝数与活跃数并列，便于区分「容量已满」与「连接泄漏」。
		WebSocketConnectionsRejected: m.WebSocketConnectionsRejected.Load(),
		WebSocketMessagesInspected:   m.WebSocketMessagesInspected.Load(),
		WebSocketInspectHits:         m.WebSocketInspectHits.Load(),
		WebSocketTruncated:           m.WebSocketTruncated.Load(),
		WebSocketDeflateFailures:     m.WebSocketDeflateFailures.Load(),
		WebSocketResponseObserves:    m.WebSocketResponseObserves.Load(),
	}
}
