package metrics

import (
	"fmt"
	"sync/atomic"
)

/**
 * TransportMetrics 汇总传输层（HTTP/2、HTTP/3、QUIC、0-RTT）的生命周期计数。
 *
 * 它与请求级计数器刻意分开：这些值描述连接建立、流复用与协议协商结果，
 * 与 WAF 判定无关。排障时用来区分「客户端连不上 / 协议协商失败」和
 * 「请求被 WAF 拦截」——两者在 openwaf_dataplane_requests_total 上看起来
 * 完全一样，只有连接与流计数能拆开。
 *
 * 字段全部是原子计数，可在监听关闭后继续累加，不随连接释放回退；
 * 只有 Active 后缀是 gauge（Add(+1) / Add(-1) 配对）。
 */
type TransportMetrics struct {
	// H2ConnectionsOpened 是协商出 h2 ALPN 的入站 TLS 连接总数。
	H2ConnectionsOpened atomic.Int64
	// H2ConnectionsActive 是当前仍处于服务中的 h2 连接数。
	H2ConnectionsActive atomic.Int64
	// H2Streams 是进入 WAF 主流程的 HTTP/2 请求总数。
	// 计数点在静态资源与挑战端点之后，与 h3 监听侧的「进入 handler 即计数」
	// 口径不同；两者都只用于流量画像，不参与 WAF 判定。
	H2Streams atomic.Int64
	// H2StreamResets 是 WAF 侧发出的 RST_STREAM(CANCEL) 次数。
	H2StreamResets atomic.Int64
	// H3ConnectionsOpened 是已建立的 HTTP/3（QUIC）连接总数。
	H3ConnectionsOpened atomic.Int64
	// H3ConnectionsActive 是当前仍处于服务中的 HTTP/3 连接数。
	H3ConnectionsActive atomic.Int64
	// H3Streams 是进入 h3 监听的请求（每条请求占用一条双向流）总数。
	H3Streams atomic.Int64
	// H3StreamResets 是 WAF 侧对 QUIC 流执行 CancelWrite(H3_REQUEST_CANCELED) 的次数。
	H3StreamResets atomic.Int64
	// H3ZeroRTTAccepted 是被直接处理的 0-RTT（early data）请求数。
	H3ZeroRTTAccepted atomic.Int64
	// H3ZeroRTTRejected 是被 425 Too Early 打回、要求握手中继后重发的 0-RTT 请求数。
	H3ZeroRTTRejected atomic.Int64
}

// RecordH2ConnectionOpened 记录一条 h2 入站连接开始服务。
func (m *Metrics) RecordH2ConnectionOpened() {
	if m == nil {
		return
	}
	m.Transport.H2ConnectionsOpened.Add(1)
	m.Transport.H2ConnectionsActive.Add(1)
}

// RecordH2ConnectionClosed 记录一条 h2 入站连接结束服务。
func (m *Metrics) RecordH2ConnectionClosed() {
	if m == nil {
		return
	}
	m.Transport.H2ConnectionsActive.Add(-1)
}

// RecordH2Stream 记录一个进入数据面处理的 HTTP/2 请求。
func (m *Metrics) RecordH2Stream() {
	if m == nil {
		return
	}
	m.Transport.H2Streams.Add(1)
}

// RecordH2StreamReset 记录一次 WAF 发起的 h2 流级重置（RST_STREAM）。
func (m *Metrics) RecordH2StreamReset() {
	if m == nil {
		return
	}
	m.Transport.H2StreamResets.Add(1)
}

// RecordH3ConnectionOpened 记录一条 HTTP/3 连接开始服务。
func (m *Metrics) RecordH3ConnectionOpened() {
	if m == nil {
		return
	}
	m.Transport.H3ConnectionsOpened.Add(1)
	m.Transport.H3ConnectionsActive.Add(1)
}

// RecordH3ConnectionClosed 记录一条 HTTP/3 连接结束服务。
func (m *Metrics) RecordH3ConnectionClosed() {
	if m == nil {
		return
	}
	m.Transport.H3ConnectionsActive.Add(-1)
}

// RecordH3Stream 记录一个进入 h3 监听的请求（对应一条双向流）。
func (m *Metrics) RecordH3Stream() {
	if m == nil {
		return
	}
	m.Transport.H3Streams.Add(1)
}

// RecordH3StreamReset 记录一次 WAF 发起的 h3 流级取消。
func (m *Metrics) RecordH3StreamReset() {
	if m == nil {
		return
	}
	m.Transport.H3StreamResets.Add(1)
}

// RecordH3ZeroRTTAccepted 记录一个被直接处理的 0-RTT 请求。
func (m *Metrics) RecordH3ZeroRTTAccepted() {
	if m == nil {
		return
	}
	m.Transport.H3ZeroRTTAccepted.Add(1)
}

// RecordH3ZeroRTTRejected 记录一个以 425 Too Early 打回的 0-RTT 请求。
func (m *Metrics) RecordH3ZeroRTTRejected() {
	if m == nil {
		return
	}
	m.Transport.H3ZeroRTTRejected.Add(1)
}

/**
 * TransportSnapshot 是 TransportMetrics 的一致性时点视图。
 *
 * Active 是 gauge，其余是自进程启动以来的累计 counter；同一快照内的
 * counter 与 gauge 来自不同原子读，存在跨字段微小漂移，这是指标抓取的
 * 正常语义，不需要为此加锁。
 */
type TransportSnapshot struct {
	H2ConnectionsOpened int64
	H2ConnectionsActive int64
	H2Streams           int64
	H2StreamResets      int64
	H3ConnectionsOpened int64
	H3ConnectionsActive int64
	H3Streams           int64
	H3StreamResets      int64
	H3ZeroRTTAccepted   int64
	H3ZeroRTTRejected   int64
}

// TransportSnapshot 返回传输层计数的当前值。
func (m *Metrics) TransportSnapshot() TransportSnapshot {
	if m == nil {
		return TransportSnapshot{}
	}
	return TransportSnapshot{
		H2ConnectionsOpened: m.Transport.H2ConnectionsOpened.Load(),
		H2ConnectionsActive: m.Transport.H2ConnectionsActive.Load(),
		H2Streams:           m.Transport.H2Streams.Load(),
		H2StreamResets:      m.Transport.H2StreamResets.Load(),
		H3ConnectionsOpened: m.Transport.H3ConnectionsOpened.Load(),
		H3ConnectionsActive: m.Transport.H3ConnectionsActive.Load(),
		H3Streams:           m.Transport.H3Streams.Load(),
		H3StreamResets:      m.Transport.H3StreamResets.Load(),
		H3ZeroRTTAccepted:   m.Transport.H3ZeroRTTAccepted.Load(),
		H3ZeroRTTRejected:   m.Transport.H3ZeroRTTRejected.Load(),
	}
}

/**
 * PrometheusTransportBody 把传输层计数渲染成 Prometheus 文本片段。
 *
 * 命名沿用数据面既有的 openwaf_dataplane_* 前缀，与 openwaf_dataplane_requests_total
 * 同源同后缀风格：运维侧不需要为新指标建立第二套命名规则。
 *
 * @return 以空行开头的 Prometheus 文本，可直接拼接在既有响应体之后。
 */
func (m *Metrics) PrometheusTransportBody() string {
	s := m.TransportSnapshot()
	return fmt.Sprintf(`
# HELP openwaf_dataplane_h2_connections_total HTTP/2 connections accepted by data-plane listeners
# TYPE openwaf_dataplane_h2_connections_total counter
openwaf_dataplane_h2_connections_total %d

# HELP openwaf_dataplane_h2_connections_active HTTP/2 connections currently being served
# TYPE openwaf_dataplane_h2_connections_active gauge
openwaf_dataplane_h2_connections_active %d

# HELP openwaf_dataplane_h2_streams_total HTTP/2 requests admitted into the WAF pipeline
# TYPE openwaf_dataplane_h2_streams_total counter
openwaf_dataplane_h2_streams_total %d

# HELP openwaf_dataplane_h2_stream_resets_total HTTP/2 streams reset by the WAF (RST_STREAM with CANCEL)
# TYPE openwaf_dataplane_h2_stream_resets_total counter
openwaf_dataplane_h2_stream_resets_total{reason="waf_drop"} %d

# HELP openwaf_dataplane_h3_connections_total HTTP/3 connections accepted by data-plane listeners
# TYPE openwaf_dataplane_h3_connections_total counter
openwaf_dataplane_h3_connections_total %d

# HELP openwaf_dataplane_h3_connections_active HTTP/3 connections currently being served
# TYPE openwaf_dataplane_h3_connections_active gauge
openwaf_dataplane_h3_connections_active %d

# HELP openwaf_dataplane_h3_streams_total HTTP/3 requests (bidirectional streams) handled by data-plane listeners
# TYPE openwaf_dataplane_h3_streams_total counter
openwaf_dataplane_h3_streams_total %d

# HELP openwaf_dataplane_h3_stream_resets_total HTTP/3 streams reset by the WAF (CancelWrite with H3_REQUEST_CANCELED)
# TYPE openwaf_dataplane_h3_stream_resets_total counter
openwaf_dataplane_h3_stream_resets_total{reason="waf_drop"} %d

# HELP openwaf_dataplane_h3_0rtt_requests_total HTTP/3 0-RTT requests by outcome; rejected ones were answered with 425 Too Early
# TYPE openwaf_dataplane_h3_0rtt_requests_total counter
openwaf_dataplane_h3_0rtt_requests_total{result="accepted"} %d
openwaf_dataplane_h3_0rtt_requests_total{result="rejected"} %d
`,
		s.H2ConnectionsOpened,
		s.H2ConnectionsActive,
		s.H2Streams,
		s.H2StreamResets,
		s.H3ConnectionsOpened,
		s.H3ConnectionsActive,
		s.H3Streams,
		s.H3StreamResets,
		s.H3ZeroRTTAccepted,
		s.H3ZeroRTTRejected,
	)
}
