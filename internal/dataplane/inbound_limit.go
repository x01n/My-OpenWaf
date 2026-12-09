package dataplane

import (
	"net"
	"sync"
)

/**
 * maxConnListener 限制单个监听的在飞连接数，超限的新连接直接关闭。
 *
 * 它包裹在最内层监听之上（明文与 TLS 都经过这里），因此超限连接不会进入
 * TLS 握手、HTTP 解析或任何 WAF 处理，连接洪泛时能先保住内存与 goroutine。
 * 上限为 0 表示不限制，与配置化之前的行为完全一致。
 */
type maxConnListener struct {
	net.Listener
	sem      chan struct{}
	onReject func()
}

/**
 * NewMaxConnListener 用信号量限制监听的在飞连接数。
 *
 * @param ln       底层监听；nil 或 max <= 0 时原样返回，不改变既有行为。
 * @param max      允许同时服务的连接数上限。
 * @param onReject 超限拒绝回调，可为 nil；由调用方接到指标计数，使限流与
 *                 「上游/内核故障」在运维视角可区分（两者都表现为连接被关）。
 * @return 限流监听器；未启用限流时返回原监听。
 */
func NewMaxConnListener(ln net.Listener, max int, onReject func()) net.Listener {
	if ln == nil || max <= 0 {
		return ln
	}
	return &maxConnListener{Listener: ln, sem: make(chan struct{}, max), onReject: onReject}
}

/**
 * Accept 接受一条连接并抢占一个连接槽；槽位耗尽时关闭该连接并继续接受。
 *
 * 关闭而不是阻塞 Accept 是关键：阻塞会让内核 accept 队列堆积，满队后
 * 新连接被静默丢弃，排障时既看不到拒绝计数也无法区分「限流」与「故障」；
 * 逐个关闭则保持 accept 循环前进，且拒绝可计数。
 *
 * @return 已持有槽位的连接；监听关闭时返回底层错误。
 */
func (l *maxConnListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		select {
		case l.sem <- struct{}{}:
			return &maxConn{Conn: c, release: func() { <-l.sem }}, nil
		default:
			_ = c.Close()
			if l.onReject != nil {
				l.onReject()
			}
		}
	}
}

// maxConn 把槽位释放绑定到连接关闭上：Hertz 的 Serve 退出时必然 Close，
// 槽位因此不会随连接生命周期泄漏。
type maxConn struct {
	net.Conn
	release func()
	once    sync.Once
}

func (c *maxConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.release)
	return err
}
