package pipeline

import (
	"context"
	"time"

	"My-OpenWaf/internal/core/action"
)

// defaultConcurrencyWait 是超限请求等待检测额度的默认上限。
//
// 取值刻意保持很小：它只是让突发流量在毫秒级窗口内自然错峰，
// 不是让请求排队等前一批检测跑完。等不到就放行。
const defaultConcurrencyWait = 10 * time.Millisecond

/**
 * ConcurrencyLimiter 是检测阶段的软并发闸门。
 *
 * 语义选择「短暂等待 + fail-open」而不是「阻塞排队」：
 *   - 阻塞排队会把请求线程钉在 CPU 密集路径上，放大尾延迟；客户端
 *     已经断开时还会继续占用额度；
 *   - WAF 的可用性优先于检测完整性，等不到额度时应放行请求，
 *     由访问日志体现这次的检测降级，而不是把正常流量打成超时或 5xx。
 *
 * 额度 <= 0 时构造返回 nil，调用方据此跳过整段逻辑，热路径零开销。
 */
type ConcurrencyLimiter struct {
	slots chan struct{}
	wait  time.Duration
}

/**
 * NewConcurrencyLimiter 创建并发闸门。
 *
 * @param limit 同时执行的检测数上限，<=0 表示不限制。
 * @param wait  超限请求等待额度的最长时间，<=0 时使用默认 10ms。
 * @return 闸门实例；limit <= 0 时返回 nil。
 */
func NewConcurrencyLimiter(limit int, wait time.Duration) *ConcurrencyLimiter {
	if limit <= 0 {
		return nil
	}
	if wait <= 0 {
		wait = defaultConcurrencyWait
	}
	return &ConcurrencyLimiter{slots: make(chan struct{}, limit), wait: wait}
}

/**
 * Acquire 尝试占用一个检测额度。
 *
 * 先做一次非阻塞尝试，避免空闲时也创建定时器；未取得额度时最多等待
 * wait 指定的时长，期间响应请求上下文的取消。
 *
 * @param ctx 请求上下文，允许为 nil。
 * @return release 释放函数（ok 为 true 时非 nil）；ok 为 false 表示未取得
 *         额度，调用方应按 fail-open 继续执行检测。
 */
func (l *ConcurrencyLimiter) Acquire(ctx context.Context) (release func(), ok bool) {
	if l == nil {
		return nil, false
	}
	select {
	case l.slots <- struct{}{}:
		return l.Release, true
	default:
	}

	timer := time.NewTimer(l.wait)
	defer timer.Stop()
	select {
	case l.slots <- struct{}{}:
		return l.Release, true
	case <-timer.C:
		return nil, false
	case <-contextDone(ctx):
		return nil, false
	}
}

/**
 * Release 归还一个检测额度。
 *
 * 只应由 Acquire 返回的 release 调用；重复调用是空操作，不会 panic。
 */
func (l *ConcurrencyLimiter) Release() {
	if l == nil {
		return
	}
	select {
	case <-l.slots:
	default:
	}
}

// contextDone 安全取出 ctx.Done()：nil 上下文返回 nil channel，
// 使 select 分支永久阻塞，语义等价于「不响应取消」。
func contextDone(ctx context.Context) <-chan struct{} {
	if ctx == nil {
		return nil
	}
	return ctx.Done()
}

/**
 * detectionGatePhase 为检测阶段套上站点级共享并发闸门。
 *
 * 四个检测阶段共享同一份额度，而不是各自持有一个 limiter：后者会让实际
 * 并发上限随阶段数成倍放大，配置项「同时执行的检测数」也就失去意义。
 *
 * 闸门只覆盖计算密集的检测阶段（OWASP/CVE/Bot/Signature）。限流、浏览器
 * 签名与访问控制要么本身就是在做限流，要么开销极低，套闸门只会引入额外
 * 的无谓等待。
 */
type detectionGatePhase struct {
	inner Phase
	gate  *ConcurrencyLimiter
}

/**
 * NewDetectionGatePhase 包装检测阶段；inner 或 gate 为空时按原阶段返回。
 *
 * @param inner 被包装的检测阶段。
 * @param gate  站点级共享闸门，nil 表示不限制。
 * @return 包装后的阶段；无需包装时返回 inner。
 */
func NewDetectionGatePhase(inner Phase, gate *ConcurrencyLimiter) Phase {
	if inner == nil || gate == nil {
		return inner
	}
	return &detectionGatePhase{inner: inner, gate: gate}
}

// Name 透传被包装阶段的名称，阶段链与跳过判定依赖该名称。
func (p *detectionGatePhase) Name() string { return p.inner.Name() }

/**
 * Execute 先取额度再执行检测；取不到额度时 fail-open 并记录降级阶段。
 *
 * 降级不改变判定结果，但必须留痕：并发上限是第一类可观测指标，不能
 * 只在计数器里沉默地生效。
 */
func (p *detectionGatePhase) Execute(ctx *RequestCtx) (action.Result, bool) {
	if release, ok := p.gate.Acquire(ctx.Context); ok {
		defer release()
	} else {
		ctx.MarkDetectionDegraded(p.inner.Name())
	}
	return p.inner.Execute(ctx)
}
