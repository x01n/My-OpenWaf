package pipeline

import (
	"sync"

	"My-OpenWaf/internal/core/action"
	"My-OpenWaf/internal/pluginenv"
	"My-OpenWaf/internal/waf/bot/tlsfp"
)

// 池对象容量上限：超过则在 Release 时重建，避免高并发偶发超大请求
// 把 map/slice 永久抬高，造成峰值后 RSS 不回落。
const (
	maxPooledHeaderMapLen   = 128
	maxPooledHeaderKeysCap  = 64
	maxPooledObserveHitsCap = 32
	pooledHeaderKeysBaseCap = 24
)

// ctxPool 复用 RequestCtx 分配，降低热路径上的 GC 压力。
var ctxPool = sync.Pool{
	New: func() any {
		return &RequestCtx{
			Headers:        make(map[string]string, 32),
			HeaderKeys:     make([]string, 0, pooledHeaderKeysBaseCap),
			observeHitsBuf: make([]action.Result, 0, 4),
		}
	},
}

// AcquireCtx 从池中取出一个 RequestCtx，已预分配请求头 map。
func AcquireCtx() *RequestCtx {
	ctx := ctxPool.Get().(*RequestCtx)
	return ctx
}

// ReleaseCtx 清空字段后把 RequestCtx 归还池中。
func ReleaseCtx(ctx *RequestCtx) {
	ctx.Context = nil
	ctx.RequestID = ""
	ctx.Bind = ""
	ctx.ClientIP = nil
	ctx.Method = ""
	ctx.Path = ""
	ctx.OriginalPath = ""
	ctx.RawQuery = ""
	ctx.Host = ""
	ctx.UserAgent = ""
	ctx.ChallengeIdentityCaptured = false
	ctx.ChallengeIdentityUserAgent = ""
	ctx.ChallengeIdentityCookie = ""
	ctx.SiteID = 0
	ctx.HeadersLowercase = false
	ctx.Body = nil
	ctx.ContentType = ""
	ctx.TLS = tlsfp.TLSClientFingerprint{}
	ctx.Protocol = ""
	ctx.PluginEnv = pluginenv.Env{}
	ctx.SkipPhases = nil
	ctx.AntiReplayTTL = 0
	ctx.AntiReplayConsumedNonce = ""
	ctx.QueryParams = nil
	ctx.QueryValues = nil
	ctx.BodyTargets = nil
	ctx.BodyTargetsDone = false
	ctx.matcherJSONBody = nil
	ctx.matcherJSONBodyDone = false
	ctx.matcherQueryValues = nil
	ctx.matcherQueryValuesOK = false
	ctx.ClearMatcherHeadersCache()
	// 非 alias 的 matcherHeaders 若曾装入大量键，直接丢弃，避免 map bucket 残留。
	if ctx.matcherHeaders != nil && !ctx.matcherHeadersAliased && len(ctx.matcherHeaders) > maxPooledHeaderMapLen {
		ctx.matcherHeaders = nil
	}
	ctx.BotScoreResult = nil
	// 降级阶段名保留底层数组复用；异常增长时整体丢弃，避免大切片常驻池中。
	if ctx.DetectionDegraded != nil {
		if cap(ctx.DetectionDegraded) > maxPooledObserveHitsCap {
			ctx.DetectionDegraded = nil
		} else {
			ctx.DetectionDegraded = ctx.DetectionDegraded[:0]
		}
	}
	ctx.requestMutation = nil
	ctx.RequestMutationReadOnly = false
	ctx.responseMutations = nil
	// 观察命中由引擎每请求回填，归还前必须清空：与 ProcessResult 共享底层
	// 数组只是同一请求内的只读共享，跨请求复用会让下一个请求读到旧命中。
	ctx.ObserveHits = nil
	// 复核回调由引擎每请求注入，归还池前必须清空，避免跨请求泄漏。
	ctx.blockedReviewer = nil
	ctx.blockedReviewed = false
	if ctx.phaseObserveHits != nil {
		if cap(ctx.phaseObserveHits) > maxPooledObserveHitsCap {
			ctx.phaseObserveHits = nil
		} else {
			ctx.phaseObserveHits = ctx.phaseObserveHits[:0]
		}
	}
	if ctx.observeHitsBuf != nil {
		if cap(ctx.observeHitsBuf) > maxPooledObserveHitsCap {
			ctx.observeHitsBuf = make([]action.Result, 0, 4)
		} else {
			ctx.observeHitsBuf = ctx.observeHitsBuf[:0]
		}
	}
	ctx.derivedALPN = ""
	ctx.derivedALPNDone = false
	ctx.derivedHeaderOrder = ""
	ctx.derivedHeaderDone = false
	ctx.derivedCipherSuites = ""
	ctx.derivedCipherDone = false

	// Headers：先看 clear 前的 len，过多则重建；否则 clear 后复用。
	if ctx.Headers != nil && len(ctx.Headers) > maxPooledHeaderMapLen {
		ctx.Headers = make(map[string]string, 32)
	} else if ctx.Headers != nil {
		if len(ctx.Headers) > 0 {
			clear(ctx.Headers)
		}
	} else {
		ctx.Headers = make(map[string]string, 32)
	}

	// HeaderKeys：超限缩回默认 cap，否则只截断长度。
	if ctx.HeaderKeys != nil && cap(ctx.HeaderKeys) > maxPooledHeaderKeysCap {
		ctx.HeaderKeys = make([]string, 0, pooledHeaderKeysBaseCap)
	} else {
		ctx.ClearHeaderKeys()
	}
	ctxPool.Put(ctx)
}
