package dataplane

import "sync/atomic"

/**
 * wsTunnelInFlight 是进程内当前存活的 WebSocket 隧道数。
 *
 * WebSocket 是没有时长上限的长连接：入站请求并发闸门（max_handlers）与
 * 入站连接闸门（max_incoming_connections）都只约束握手瞬间，隧道建立之后
 * 不再占用任何名额。没有独立计数时隧道数量无上界，单进程可以被持续建立
 * 的新握手耗尽内存与 goroutine。
 *
 * 计数放在进程级而不是站点级：h1 升级、h2 扩展 CONNECT 桥、h2c 扩展
 * CONNECT 直通三条入口最终都落在同一个进程的资源池上；HTTP/3 客户端经
 * 回环 h1 升级进入同一处，不需要第二条计数。
 */
var wsTunnelInFlight atomic.Int64

/**
 * acquireWebSocketTunnel 尝试占用一个隧道名额。
 *
 * 用 CAS 循环而不是「先读后加」：多个握手 goroutine 并发进入时先读后加
 * 会突破上限。上限由调用方按站点运行时快照传入，因此同一进程内不同站点
 * 配置各自生效，不需要缓存限流器实例。
 *
 * @param max 同时存活的隧道上限；<= 0 表示不限制（与配置化之前的行为一致）。
 * @return 成功占用返回 true（调用方必须 defer 配对 releaseWebSocketTunnel）；
 *         已达上限返回 false，此时不占用任何名额。
 */
func acquireWebSocketTunnel(max int) bool {
	if max <= 0 {
		wsTunnelInFlight.Add(1)
		return true
	}
	limit := int64(max)
	for {
		cur := wsTunnelInFlight.Load()
		if cur >= limit {
			return false
		}
		if wsTunnelInFlight.CompareAndSwap(cur, cur+1) {
			return true
		}
	}
}

/**
 * releaseWebSocketTunnel 归还一个隧道名额。
 *
 * 只在 acquireWebSocketTunnel 成功后调用一次；由 handler 的 defer 保证
 * 隧道异常断开（客户端 RST、上游 EOF、帧级阻断）也会释放，不泄漏配额。
 */
func releaseWebSocketTunnel() {
	wsTunnelInFlight.Add(-1)
}

/**
 * WebSocketTunnelInFlight 返回当前存活的隧道数，仅供观测与同包测试断言。
 *
 * @return 已占用的隧道名额数。
 */
func WebSocketTunnelInFlight() int64 {
	return wsTunnelInFlight.Load()
}
