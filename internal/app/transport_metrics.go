package app

import (
	"context"
	"net/http"

	"github.com/cloudwego/hertz/pkg/app"

	"My-OpenWaf/internal/dataplane"
	dpmetrics "My-OpenWaf/internal/dataplane/metrics"
	"My-OpenWaf/internal/observability"
)

/**
 * transportMetricsObserver 返回入站 TLS 连接的生命周期观察者，只统计 h2。
 *
 * 观察点在数据面传输层（dataplane.NewFixURITLSTransporterWithObserver）：那里
 * 是唯一能同时看到「ALPN 协商结果」和「连接服务结束」的位置。h1 连接不进指标，
 * 因为 HTTP/1.1 路径的行为与计数不在本次改造范围内。
 *
 * @param m 进程级数据面指标；nil 时返回 nil，表示不注册观察者。
 * @return 连接生命周期观察者，或 nil。
 */
func transportMetricsObserver(m *dpmetrics.Metrics) dataplane.InboundConnObserver {
	if m == nil {
		return nil
	}
	return func(protocol string, open bool) {
		if protocol != "h2" {
			return
		}
		if open {
			m.RecordH2ConnectionOpened()
			return
		}
		m.RecordH2ConnectionClosed()
	}
}

/**
 * dataPlanePrometheusHandler 渲染 /metrics，把传输层计数并入同一份响应体。
 *
 * 进程级与既有数据面指标仍由 observability.PrometheusBody 生成；h2/h3
 * 连接、流与 0-RTT 计数来自 dataplane/metrics 的同一个 Metrics 实例，
 * 以 openwaf_dataplane_* 前缀追加在末尾。刻意不新开端点、不新建 registry：
 * 一个进程只有一份数据面指标真相，抓取方也只需要配置一个 URL。
 *
 * @param prom 进程级指标收集器，可为 nil（observability 会退化为默认实例）。
 * @param dp   数据面指标收集器，可为 nil（此时不输出传输层片段）。
 * @return Hertz 处理函数。
 */
func dataPlanePrometheusHandler(prom *observability.Metrics, dp *dpmetrics.Metrics) app.HandlerFunc {
	return func(ctx context.Context, c *app.RequestContext) {
		body := observability.PrometheusBody(prom)
		if dp != nil {
			body += dp.PrometheusTransportBody()
		}
		c.SetContentType("text/plain; version=0.0.4; charset=utf-8")
		c.SetStatusCode(http.StatusOK)
		c.SetBodyString(body)
	}
}
