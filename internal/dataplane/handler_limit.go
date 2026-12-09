package dataplane

import (
	"context"
	"errors"
	"net/http"
	"sync"

	"github.com/cloudwego/hertz/pkg/app"
)

// errHandlerLimitReached 表示等待队列已满，请求不可能在合理时间内拿到并发名额。
var errHandlerLimitReached = errors.New("http2 handler concurrency limit reached")

/**
 * handlerLimiter 限制单个数据面监听同时运行的请求处理数量。
 *
 * 上游 github.com/x01n/http2@v0.3.0 的 MaxHandlers 只有字段声明（config/option.go
 * 标注 TODO: implement），全库没有任何消费点，因此这里在 Hertz handler 最外层
 * 外挂一道闸门，实现等价语义：限制同时在运行的 ServeHTTP goroutine 数。
 *
 * 等待策略刻意是「有界等待」而不是两种极端：
 *   - 直接拒绝：突发流量一律 503，抖动会打到正常用户；
 *   - 无限排队：等待者数量随连接数无上限增长，内存不可控。
 * 等待名额与运行名额同值（都取自 MaxHandlers），因此单个监听的最坏在飞请求数
 * 是 2×MaxHandlers，完全由这一个配置项界定，不引入新配置。
 *
 * 排队不会跨客户端放大影响：上游 h2 实现在接收 DATA 时同时扣减流级与连接级
 * 流量窗口（server.go 中 st.inflow.conn = &sc.inflow），被阻塞的 handler 不读
 * 请求体只会让同一条连接上的其他流一起停等，属于同一客户端自伤，不会波及其他
 * 连接；连接数本身另有 max_incoming_connections 闸门。
 */
type handlerLimiter struct {
	next     app.HandlerFunc
	max      int
	onReject func()

	mu      sync.Mutex
	running int
	waiting int
	// wake 是「关闭即广播」的唤醒通道，每次释放名额时替换一个新通道，
	// 与 internal/proxy/transport 的 hertzH2CGate 同一模式：容量固定，
	// 不需要按轮次保存等待者列表。
	wake chan struct{}
}

/**
 * newHandlerLimiter 创建闸门；未启用限流时返回 nil。
 *
 * @param next     下游 handler，nil 表示无处理逻辑。
 * @param max      同时运行的 handler 上限，<= 0 表示不限制。
 * @param onReject 超限拒绝回调，可为 nil；由调用方接到指标计数。
 * @return 闸门实例；未启用限流时返回 nil。
 */
func newHandlerLimiter(next app.HandlerFunc, max int, onReject func()) *handlerLimiter {
	if next == nil || max <= 0 {
		return nil
	}
	return &handlerLimiter{next: next, max: max, onReject: onReject, wake: make(chan struct{})}
}

/**
 * NewMaxHandlerLimiter 用有界并发闸门包装数据面 handler。
 *
 * @param next     下游 handler；nil 或 max <= 0 时原样返回，不增加任何开销。
 * @param max      同时运行的 handler 上限。
 * @param onReject 超限拒绝回调，可为 nil；用于区分「闸门生效」与「上游故障」，
 *                 两者对客户端都表现为 503。
 * @return 包装后的 handler；未启用限流时返回原 handler。
 */
func NewMaxHandlerLimiter(next app.HandlerFunc, max int, onReject func()) app.HandlerFunc {
	l := newHandlerLimiter(next, max, onReject)
	if l == nil {
		return next
	}
	return l.serve
}

func (l *handlerLimiter) serve(ctx context.Context, c *app.RequestContext) {
	release, err := l.acquire(ctx)
	if err != nil {
		if !errors.Is(err, errHandlerLimitReached) {
			// 等待期间请求已被取消（客户端断开或上下文超时）：不占名额，
			// 也不必再写响应。
			return
		}
		if l.onReject != nil {
			l.onReject()
		}
		// 闸门拒绝发生在 RecordRequest/RecordStatus 与访问日志之前，因此这部分
		// 503 不计入 requests_total / status_total，只由专用计数器体现：否则
		// 「未进入 WAF 的请求」会污染请求量与 4xx/5xx 分布的口径。
		c.String(http.StatusServiceUnavailable, "too many concurrent requests")
		return
	}
	defer release()
	l.next(ctx, c)
}

/**
 * acquire 占用一个运行名额，或有限等待，或返回错误。
 *
 * 语义优先级：先看上下文是否已取消，再试运行名额，最后看等待队列是否已满并
 * 阻塞等待。所有返回错误的路径都不会占用运行名额或等待名额。
 *
 * @param ctx 请求上下文，等待期间可取消。
 * @return 幂等的释放函数；失败时返回 errHandlerLimitReached 或 ctx 的错误。
 */
func (l *handlerLimiter) acquire(ctx context.Context) (func(), error) {
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		l.mu.Lock()
		if l.running < l.max {
			l.running++
			l.mu.Unlock()
			var once sync.Once
			return func() { once.Do(l.release) }, nil
		}
		if l.waiting >= l.max {
			l.mu.Unlock()
			return nil, errHandlerLimitReached
		}
		l.waiting++
		wake := l.wake
		l.mu.Unlock()

		select {
		case <-wake:
		case <-ctx.Done():
			// 必须归还等待名额：否则取消的请求会永久占一个排队位，
			// 让后续请求被误判为「队列已满」而拒绝。
		}
		l.mu.Lock()
		l.waiting--
		l.mu.Unlock()
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
}

func (l *handlerLimiter) release() {
	l.mu.Lock()
	l.running--
	close(l.wake)
	l.wake = make(chan struct{})
	l.mu.Unlock()
}

/**
 * inFlight 返回当前占用的运行名额数，仅供观测与同包测试断言。
 *
 * @return 正在运行的 handler 数。
 */
func (l *handlerLimiter) inFlight() int {
	if l == nil {
		return 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.running
}

/**
 * waiters 返回当前阻塞等待名额的请求数，仅供观测与同包测试断言。
 *
 * @return 等待中的请求数。
 */
func (l *handlerLimiter) waiters() int {
	if l == nil {
		return 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.waiting
}
