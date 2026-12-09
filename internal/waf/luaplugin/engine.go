package luaplugin

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"My-OpenWaf/internal/pluginenv"
)

/**
 * scriptSet 是按 stage 分桶后的脚本集合，一经发布即不可变。
 *
 * 整体替换而非原地改写，读侧才能无锁取用：Reload 构造全新集合再原子换指针，
 * 正在执行的调用继续持有旧集合跑完。
 */
type scriptSet struct {
	revision uint64
	pre      []*Script
	post     []*Script
	response []*Script
	review   []*Script
}

/**
 * kvHolder 包一层以便用 atomic.Pointer 持有 interface 值。
 *
 * KVBackend 是 interface，atomic.Pointer[KVBackend] 需要 **KVBackend 才能表达
 * 「可为 nil 的后端」，多一层间接反而更绕；包成结构体读写都只有一次解引用。
 */
type kvHolder struct {
	kv KVBackend
}

/**
 * Engine 持有已加载的脚本与共享状态机池，是外部唯一入口。
 *
 * 读路径（HasScripts/Evaluate）全程无锁：脚本集合与 KV 后端都用 atomic.Pointer
 * 持有，与项目 snapshot.Holder 的做法一致。这一点对数据面是必要的——管道里的
 * lua 阶段对每个请求都要问一次 HasScripts，未配置脚本时也要问，读侧若含互斥
 * 原语就会在多核高 QPS 下于同一 cache line 上产生跨核争抢（实测 RWMutex 读路径
 * 50.7 ns/op、并发重载时 95.2 ns/op，换成 atomic 后分别为 0.46 与 0.60 ns/op）。
 */
type Engine struct {
	scripts atomic.Pointer[scriptSet]
	kv      atomic.Pointer[kvHolder]

	// generation 串行标记每次 Reload，随脚本集合快照一起发布。
	generation atomic.Uint64
	reloadMu   sync.Mutex

	pool *vmPool
	log  *slog.Logger
	// saturatedOnce 保证状态机饱和的告警进程内只写一次，与 jsplugin 的
	// recordSaturation 口径一致：饱和是容量问题而非脚本缺陷，逐请求告警
	// 只会把数据面日志和脚本失败记录一起污染。
	saturatedOnce sync.Once
}

// NewEngine 创建插件引擎。kv 可为 nil，此时脚本侧 kv.available() 返回 false。
func NewEngine(kv KVBackend, log *slog.Logger) *Engine {
	if log == nil {
		log = slog.Default()
	}
	e := &Engine{pool: newVMPool(), log: log}
	e.scripts.Store(&scriptSet{})
	e.kv.Store(&kvHolder{kv: kv})
	return e
}

// SetKV 热替换 KV 后端，用于 Redis 运行时重连。
func (e *Engine) SetKV(kv KVBackend) {
	if e == nil {
		return
	}
	e.kv.Store(&kvHolder{kv: kv})
}

/**
 * SetExecutionConcurrency 设置同时存活的脚本状态机上限。
 *
 * 状态机不可复用（标准库与 _G 是可变对象，无法可靠复原），因此这里限制的
 * 不是复用池大小，而是「同时创建的状态机数」。达到上限时调用方会软等待
 * 一个脚本执行窗口，等不到则该次脚本不判定并放行——与 JavaScript 执行槽
 * 的饱和语义一致。
 *
 * 排队预算的优先级与 jsplugin 槽池一致：slotWait > 调用方脚本超时 > 内置
 * 兜底。线上装配传 0，即「排队不超过该脚本一次执行窗口」。
 *
 * 必须在请求开始前调用（装配期）；运行期热替换会与在途请求的额度计数
 * 竞争，故内部用 reloadMu 串行化，且只在池未被使用时才有意义。
 *
 * @param capacity 同时存活的状态机上限；<=0 表示不限制（历史行为）。
 * @param slotWait 饱和时的软等待预算；<=0 时按脚本超时与内置兜底取值。
 */
func (e *Engine) SetExecutionConcurrency(capacity int, slotWait time.Duration) {
	if e == nil {
		return
	}
	e.reloadMu.Lock()
	defer e.reloadMu.Unlock()
	e.pool = newLimitedVMPool(capacity, slotWait)
}

/**
 * ExecutionConcurrency 返回当前状态机并发上限；0 表示不限流。
 *
 * 供管理端自检与测试断言，不参与热路径。
 */
func (e *Engine) ExecutionConcurrency() int {
	if e == nil || e.pool == nil {
		return 0
	}
	return e.pool.capacity
}

/**
 * Reload 用新的脚本集合整体替换现有集合。
 *
 * 按 stage 预先分桶，避免每请求都过滤一遍。
 */
func (e *Engine) Reload(scripts []*Script) {
	if e == nil {
		return
	}
	var pre, post, response, review []*Script
	for _, s := range scripts {
		if s == nil {
			continue
		}
		// 观测回调随脚本集合一起发布：脚本名与阶段固定，回调也固定，
		// 不必在每请求路径上重复派生子 logger。
		//
		// 这里无条件重设：脚本级回调归引擎所有，脚本装载是唯一的发布点。
		// 需要按调用屏蔽日志的场景走视图注入（RequestView.SetRuntimeHooks），
		// 那条路径优先级更高，不受此处影响。
		s.SetRuntimeHooks(loggerToRuntimeHooks(e.scriptLogger(s)))
		switch s.stage {
		case StagePre:
			pre = append(pre, s)
		case StagePost:
			post = append(post, s)
		case StageResponse:
			response = append(response, s)
		case StageReview:
			review = append(review, s)
		}
	}
	e.reloadMu.Lock()
	revision := e.generation.Add(1)
	e.scripts.Store(&scriptSet{revision: revision, pre: pre, post: post, response: response, review: review})
	e.reloadMu.Unlock()
}

/**
 * Revision 返回当前脚本集合的代际编号。
 *
 * 每次 Reload 都会递增，即使脚本内容没有变化也会产生新的代际，调用方
 * 可据此让依赖脚本集合的缓存立即失效。返回值与 scripts 快照来自同一次
 * 原子读取，因此不会把旧脚本与新代际拼在一起。
 */
func (e *Engine) Revision() uint64 {
	if e == nil {
		return 0
	}
	set := e.scripts.Load()
	if set == nil {
		return 0
	}
	return set.revision
}

/**
 * KVContextual 报告当前 KV 后端是否支持请求级 context 语义。
 *
 * 为 false 时请求路径上的脚本不会执行（Evaluate 静默 fail-open，典型场景
 * 是 Redis 未启用），管理端借此向用户提示「Lua 策略当前不生效」。
 */
func (e *Engine) KVContextual() bool {
	if e == nil {
		return false
	}
	h := e.kv.Load()
	if h == nil || h.kv == nil {
		return false
	}
	contextual, ok := h.kv.(ContextKVBackend)
	return ok && contextual.AvailableContext(context.Background())
}

/**
 * scriptsFor 返回指定阶段的脚本快照。
 *
 * 返回的 slice 属于已发布的不可变集合，调用方可安全遍历而无需持锁。
 */
func (e *Engine) scriptsFor(stage Stage) []*Script {
	set := e.scripts.Load()
	if set == nil {
		return nil
	}
	switch stage {
	case StagePre:
		return set.pre
	case StagePost:
		return set.post
	case StageResponse:
		return set.response
	case StageReview:
		return set.review
	default:
		return nil
	}
}

/**
 * HasScripts 报告指定阶段是否有脚本。
 *
 * 数据面据此跳过整个阶段。这是每请求都会走的判断，故直接取长度而不经
 * scriptsFor 返回 slice。零值 Engine（未经 NewEngine）此时 Load 得到 nil，
 * 报告无脚本而非 panic。
 */
func (e *Engine) HasScripts(stage Stage) bool {
	if e == nil {
		return false
	}
	set := e.scripts.Load()
	if set == nil {
		return false
	}
	switch stage {
	case StagePre:
		return len(set.pre) > 0
	case StagePost:
		return len(set.post) > 0
	case StageResponse:
		return len(set.response) > 0
	case StageReview:
		return len(set.review) > 0
	default:
		return false
	}
}

/**
 * Evaluate 依次执行指定阶段的脚本，返回首个「有内容」的结果。
 *
 * 「有内容」= 给出了判定，或给出了请求/响应改写。改写必须能被带出沙箱，
 * 否则「只改请求不判定」的脚本等于被静默丢弃——它没有动作，却也不是
 * 「什么都没做」。
 *
 * 失败即跳过：单个脚本报错、超时或 panic 都只记日志并继续下一个，
 * 绝不因自定义策略故障导致请求判定失败——这是数据面的可用性底线。
 *
 * pre/post 阶段要求 KV 后端可用（历史语义：脚本允许跨请求存储，不可用
 * 时整阶段 fail-open）。响应阶段不走这条门禁，见 EvaluateResponse。
 *
 * @param ctx   请求 context，取消会中断脚本。
 * @param stage 执行阶段。
 * @param req   请求视图。
 * @return 首个非空的判定/改写；无脚本产出时返回零值。
 */
func (e *Engine) Evaluate(ctx context.Context, stage Stage, req RequestView) Decision {
	return e.evaluate(ctx, stage, req, true)
}

/**
 * EvaluateResponse 执行响应阶段脚本并返回首个「有内容」的结果。
 *
 * 与 Evaluate 的差异只有一处：不要求 KV 可用。响应阶段的核心用途是阻断
 * 与改写响应，若因 Redis 故障整段不执行，脚本级响应策略会随缓存一起失效，
 * 这与其「最后一道防线」的定位冲突。KV 不可用时 ctx.kv.available() 为
 * false、读写返回 nil/false，脚本仍可完成判定。
 *
 * @param ctx 请求 context，取消会中断脚本。
 * @param req 响应阶段请求视图（Response 字段必须是真实上游响应）。
 * @return 首个非空的判定/改写；无脚本产出时返回零值。
 */
func (e *Engine) EvaluateResponse(ctx context.Context, req RequestView) Decision {
	if e == nil {
		return Decision{}
	}
	return e.evaluate(ctx, StageResponse, req, false)
}

/**
 * EvaluateReview 执行复核阶段脚本并返回首个「有内容」的结果。
 *
 * 与 EvaluateResponse 同理不要求 KV 可用：复核发生在请求已被拦截之后，
 * Redis 故障不应让已知误报继续被拦截。脚本通常按视图里的 Verdict
 * （原终态信息）做正则匹配，返回 {action="allow"} 表示放行。
 *
 * @param ctx 请求 context，取消会中断脚本。
 * @param req 复核阶段请求视图（Verdict 必须是原终态信息）。
 * @return 首个非空的判定/改写；无脚本产出时返回零值。
 */
func (e *Engine) EvaluateReview(ctx context.Context, req RequestView) Decision {
	if e == nil {
		return Decision{}
	}
	return e.evaluate(ctx, StageReview, req, false)
}

// evaluate 是 pre/post/response 三个阶段的公共执行体。
func (e *Engine) evaluate(ctx context.Context, stage Stage, req RequestView, requireKV bool) Decision {
	if e == nil {
		return Decision{}
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		return Decision{}
	}
	scripts := e.scriptsFor(stage)
	if len(scripts) == 0 {
		return Decision{}
	}

	var kv KVBackend
	if h := e.kv.Load(); h != nil {
		kv = h.kv
	}
	// 只有支持 context 的 KV 后端才能安全参与请求级 Lua 执行。
	// legacy 同步接口无法响应取消或脚本超时，按不可用处理并保持 fail-open。
	contextual, supportsContext := kv.(ContextKVBackend)
	if requireKV && (!supportsContext || !contextual.AvailableContext(ctx)) {
		return Decision{}
	}

	log := e.log
	if log == nil {
		log = slog.Default()
	}
	if e.pool == nil {
		log.Warn("lua plugin engine is not initialized, skipping scripts", slog.String("stage", string(stage)))
		return Decision{}
	}

	var (
		// accumulated 保存「只给出改写或跳过声明」的脚本结果：继续执行后续脚本，
		// 若最终没有任何脚本给出判定，就把这些意图返回给宿主。
		accumulated    Decision
		hasAccumulated bool
		// skipPhases 汇总本批次脚本声明的跳过阶段，多个脚本取并集。
		skipPhases []string
	)

	for _, s := range scripts {
		if ctx.Err() != nil {
			return Decision{}
		}
		if s == nil || (s.siteID != nil && *s.siteID != req.SiteID) {
			continue
		}
		dec, err := s.Run(ctx, e.pool, req, kv)
		if ctx.Err() != nil {
			return Decision{}
		}
		// ContextKVBackend 的实现必须在 I/O 失败时维护自身健康状态；
		// 这里再次读取 context 感知的可用性，避免采纳故障期间的判定。
		if requireKV && supportsContext && !contextual.AvailableContext(ctx) {
			return Decision{}
		}
		if err != nil {
			// 饱和与脚本失败分流：饱和是容量问题，按 jsplugin 的口径只在进程内
			// 告警一次；脚本失败仍逐条记录，不能被容量告警吞掉。
			if errors.Is(err, ErrVMSaturated) {
				e.recordSaturation(s, stage)
				continue
			}
			log.Warn("lua plugin failed, skipping",
				slog.String("script", s.name),
				slog.String("stage", string(stage)),
				slog.Any("err", err))
			continue
		}
		// 跳过声明与判定/改写是第三条独立通道：即使后续脚本给出判定，
		// 先前脚本声明的跳过阶段仍然有效。
		if len(dec.SkipPhases) > 0 {
			skipPhases = appendSkipPhases(skipPhases, dec.SkipPhases)
		}
		if dec.HasAction() {
			dec.ScriptID = s.id
			dec.ScriptName = s.name
			dec.SkipPhases = skipPhases
			return dec
		}
		// 只改请求/响应、不做判定的脚本：继续跑后续脚本，把改写累积下来。
		// 后者若给出判定，其判定优先，但改写仍然保留——判定与改写是两条
		// 独立通道，脚本不该因为同批次里有另一个脚本拦了请求就丢失改写。
		if dec.RequestMutation != nil || dec.ResponseMutation != nil {
			accumulated.RequestMutation = dec.RequestMutation
			accumulated.ResponseMutation = dec.ResponseMutation
			hasAccumulated = true
		}
	}
	if hasAccumulated || len(skipPhases) > 0 {
		accumulated.SkipPhases = skipPhases
		return accumulated
	}
	return Decision{}
}

/**
 * appendSkipPhases 把 src 中尚未出现的阶段名追加到 dst。
 *
 * 入参列表均已由 pluginenv.NormalizeSkipPhases 归一化，因此只需按值去重；
 * 白名单长度上限为 6，线性比较比建 map 更省分配。
 *
 * @param dst 已汇总的跳过列表。
 * @param src 新脚本声明的跳过列表。
 * @return 并集列表，复用 dst 的底层数组。
 */
func appendSkipPhases(dst, src []string) []string {
	for _, name := range src {
		if !pluginenv.IsSkipped(dst, name) {
			dst = append(dst, name)
		}
	}
	return dst
}

/**
 * recordSaturation 记录一次状态机额度饱和，且进程内只落一条日志。
 *
 * 与 jsplugin 的 recordSaturation 保持同一口径：饱和是容量问题而不是脚本
 * 缺陷，交给逐请求的脚本失败日志只会造成日志放大，并把运维注意力引到
 * 脚本代码上，而实际要做的是提高 config.LuaPluginPoolSize。日志带首次触发
 * 时的脚本、阶段与池容量，足以定标；脚本名与阶段取自首次触发点，不代表
 * 后续只有该脚本被跳过。
 *
 * @param script 首次触发饱和的脚本。
 * @param stage  脚本阶段。
 */
func (e *Engine) recordSaturation(script *Script, stage Stage) {
	e.saturatedOnce.Do(func() {
		log := e.log
		if log == nil {
			log = slog.Default()
		}
		attributes := []any{
			slog.String("stage", string(stage)),
			slog.Int("pool_size", e.ExecutionConcurrency()),
			slog.String("hint", "raise MY_OPENWAF_LUA_PLUGIN_POOL_SIZE (0 = unlimited); saturated requests wait one queue budget, then skip"),
		}
		if script != nil {
			attributes = append(attributes,
				slog.String("script", script.Name()),
				slog.Uint64("script_id", uint64(script.ID())))
		}
		log.Warn("lua plugin skipped: execution state pool saturated", attributes...)
	})
}

// Stats 汇总各脚本的运行统计，供 /metrics 与管理端展示。
type Stats struct {
	ID       uint
	Name     string
	Stage    string
	Runs     int64
	Failures int64
	Timeouts int64
	AvgTime  time.Duration
}

// Stats 返回全部脚本的统计快照。
func (e *Engine) Stats() []Stats {
	if e == nil {
		return nil
	}
	set := e.scripts.Load()
	if set == nil {
		return nil
	}
	all := make([]*Script, 0, len(set.pre)+len(set.post)+len(set.response)+len(set.review))
	all = append(all, set.pre...)
	all = append(all, set.post...)
	all = append(all, set.response...)
	all = append(all, set.review...)

	out := make([]Stats, 0, len(all))
	for _, s := range all {
		runs, failures, timeouts, avg := s.Stats()
		out = append(out, Stats{
			ID:       s.id,
			Name:     s.name,
			Stage:    string(s.stage),
			Runs:     runs,
			Failures: failures,
			Timeouts: timeouts,
			AvgTime:  avg,
		})
	}
	return out
}
