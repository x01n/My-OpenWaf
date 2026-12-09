package app

import "sync/atomic"

/**
 * quicConnLimiter 是单个 H3 监听的在飞 QUIC 连接数信号量。
 *
 * QUIC 没有 accept 队列，连接由 quic-go 在握手阶段直接建立；因此限流点只能
 * 放在 http3.Server 的 ConnContext 回调里 —— 该回调对每条新建连接恰好调用
 * 一次，超限时立即以 CONNECTION_REFUSED 关闭，连接不会进入请求处理。
 *
 * 计数用 CAS 循环而不是「先读后加」：ConnContext 由 quic-go 为每条连接各起
 * 一个 goroutine 调用，并发下先读后加会突破上限。连接关闭时由
 * context.AfterFunc 释放槽位，保证异常断开也不会泄漏配额。
 *
 * nil 表示不限制（配置 0），调用方据此跳过全部记账。
 */
type quicConnLimiter struct {
	max int64
	cur atomic.Int64
}

/**
 * newQUICConnLimiter 按配置上限构造限流器。
 *
 * @param max 在飞连接上限；<=0 表示不限制。
 * @return 上限为正时返回可用限流器，否则返回 nil。
 */
func newQUICConnLimiter(max int) *quicConnLimiter {
	if max <= 0 {
		return nil
	}
	return &quicConnLimiter{max: int64(max)}
}

/**
 * tryAcquire 尝试占用一个连接槽位。
 *
 * @return 成功占用返回 true；已达上限返回 false。
 */
func (l *quicConnLimiter) tryAcquire() bool {
	for {
		cur := l.cur.Load()
		if cur >= l.max {
			return false
		}
		if l.cur.CompareAndSwap(cur, cur+1) {
			return true
		}
	}
}

/**
 * release 归还一个连接槽位。
 *
 * 只在 tryAcquire 成功后调用一次；快照 metrics 的活跃连接 gauge 独立记账，
 * 两者互不影响。
 */
func (l *quicConnLimiter) release() {
	if l == nil {
		return
	}
	l.cur.Add(-1)
}

/**
 * inFlight 返回当前在飞连接数，供测试与诊断读取。
 *
 * @return 已占用的槽位数。
 */
func (l *quicConnLimiter) inFlight() int64 {
	if l == nil {
		return 0
	}
	return l.cur.Load()
}
