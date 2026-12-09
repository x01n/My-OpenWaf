package observability

import (
	"fmt"
	"strings"
	"sync/atomic"
	"time"
)

/**
 * PhaseIndex 标识一个检测阶段在固定统计表中的位置。
 *
 * 热路径传下标而不是阶段名字符串：查表退化为数组索引，没有哈希与字符串比较；
 * 阶段名只在导出与 /metrics 渲染时使用。
 */
type PhaseIndex int

const (
	// PhaseACL 是访问控制（allow/deny）阶段。
	PhaseACL PhaseIndex = iota
	// PhaseSignature 是签名规则阶段。
	PhaseSignature
	// PhaseCustom 是自定义规则阶段。
	PhaseCustom
	// PhaseIPReputation 是 IP 声誉阶段。
	PhaseIPReputation
	// PhaseAntiReplay 是防重放阶段。
	PhaseAntiReplay
	// PhaseLuaPre 是前置 Lua 策略阶段。
	PhaseLuaPre
	// PhaseOWASPDefault 是 OWASP 内置检测阶段。
	PhaseOWASPDefault
	// PhaseCVEDetection 是 CVE 专项检测阶段。
	PhaseCVEDetection
	// PhaseBotDetection 是 Bot 检测阶段。
	PhaseBotDetection
	// PhaseBrowserSign 是浏览器请求签名阶段。
	PhaseBrowserSign
	// PhaseRateLimit 是请求限流阶段。
	PhaseRateLimit
)

// phaseCount 是阶段总数，同时作为统计表长度与遍历上界。
const phaseCount = int(PhaseRateLimit) + 1

const (
	// phaseExactSamples 是每个阶段前若干次调用逐次精确计时的次数。
	//
	// 低流量阶段（例如只有一两个命中场景的 lua_pre）调用次数少，纯抽样会
	// 拿不到任何样本；前几次逐次计时让它们在 /metrics 上仍有真实耗时，而
	// 这点调用量本身也决定了开销可以忽略。
	phaseExactSamples = 4

	// phaseSampleEvery 是热阶段的耗时采样步长：每第 N 次调用计时一次，累加
	// 时按 N 倍放大。Calls 与 Hits 始终逐次精确计数，只有 Nanoseconds 是
	// 抽样估计值。
	//
	// 逐次计时的实测成本是每阶段约 65~120ns（一次 time.Now + 一次 time.Since，
	// 其中时钟读取占 90% 以上）。三个阶段就接近 1% 的 GET 预算、超过 2% 的
	// 整条管道预算，逐次计时会把一个纯测量设施变成被测量对象。步长 17 把这项
	// 成本压到每阶段约 15ns，同时保留统计上足够稳定的耗时画像。
	//
	// 取质数而不是 16：固定周期抽样会与「调用序号对周期取模」的请求模式共振，
	// 2 的幂周期在批量大小、分片数、连接池容量里最常见；17 与这类周期互质，
	// 能把确定性偏差摊到更多相位上。代价是一次常量取模，仍远低于时钟读取。
	//
	// 设为 1 即退化为逐次精确计时（不再放大），供需要逐次真值的场景切换。
	phaseSampleEvery = 17
)

/**
 * PhaseStat 是单个检测阶段的累计统计。
 *
 * Calls 与 Hits 的比值即阶段命中率；Nanoseconds 与 Calls 的比值是平均耗时
 * （经由采样估计）。三个字段都按阶段名聚合，不区分站点与规则——站点级拆分
 * 会把标签基数交给配置决定，不适合作为进程级指标。
 */
type PhaseStat struct {
	// Calls 是阶段 Execute 被调用的次数，逐次精确。
	Calls int64
	// Hits 是阶段返回终止判定（stop=true）或带 Matched 动作的次数，逐次精确。
	Hits int64
	// Nanoseconds 是阶段累计执行耗时的估计值（纳秒）：逐次样本精确累加，
	// 抽样样本按采样步长放大。
	Nanoseconds int64
}

/**
 * phaseCounters 是单个阶段的原子计数器。
 *
 * 用固定数组而不是 sync.Map：阶段集合在编译期封闭，数组下标寻址没有哈希、
 * 没有接口装箱，读取时顺序可预测；sync.Map 只有在键集合动态时才值得引入。
 *
 * 每个条目填充到 64 字节，覆盖主流 32/64 字节缓存行：同一阶段的三个计数器
 * 必然同线，相邻阶段不会因字段交错而互相升级缓存行。边界要如实说明——
 * 数组首地址没有 64 字节对齐保证（Go 没有可移植的 alignas，除非引入 unsafe
 * 手工对齐），所以相邻条目在行边界处仍可能共用一条缓存行；这是无 unsafe
 * 前提下能做到的上限。
 *
 * 32 位平台：字段类型是 sync/atomic.Int64，其内部 align64 标记保证每个字段
 * 在 32 位架构上仍是 8 字节对齐，不会出现跨字原子操作。
 */
type phaseCounters struct {
	calls atomic.Int64
	hits  atomic.Int64
	nanos atomic.Int64
	// pad 把条目补齐到 64 字节：24 字节计数器 + 40 字节填充。
	pad [40]byte
}

// phaseNames 是阶段名表，下标与 PhaseIndex 一一对应。
var phaseNames = [phaseCount]string{
	PhaseACL:          "acl",
	PhaseSignature:    "signature",
	PhaseCustom:       "custom",
	PhaseIPReputation: "ip_reputation",
	PhaseAntiReplay:   "anti_replay",
	PhaseLuaPre:       "lua_pre",
	PhaseOWASPDefault: "owasp_default",
	PhaseCVEDetection: "cve_detection",
	PhaseBotDetection: "bot_detection",
	PhaseBrowserSign:  "browser_sign",
	PhaseRateLimit:    "rate_limit",
}

// phaseCountersTable 是进程级阶段统计表；下标由 PhaseIndex 固定。
var phaseCountersTable [phaseCount]phaseCounters

/**
 * phaseSampleScale 返回第 n 次调用（从 1 开始）的耗时累加放大倍数。
 *
 * 纯函数，便于单测穷举采样边界；BeginPhase 在原子自增后调用它。
 *
 * @param n 阶段累计调用序号。
 * @return 1 表示逐次精确计时，phaseSampleEvery 表示抽样后按步长放大，0 表示本次不计时。
 */
func phaseSampleScale(n int64) int64 {
	switch {
	case n <= phaseExactSamples:
		return 1
	case n%phaseSampleEvery == 0:
		return phaseSampleEvery
	default:
		return 0
	}
}

/**
 * BeginPhase 记录一次阶段调用，并决定本次是否需要计时。
 *
 * Calls 在进入检测主体前就 +1：即使阶段内部提前返回，这次调用也已经发生。
 * 只有前 phaseExactSamples 次调用与之后每 phaseSampleEvery 次调用返回计时
 * 起点；其余调用返回 scale=0，热路径只剩一次原子加与一次取模判断。
 *
 * @param idx 阶段下标。
 * @return start 计时起点；scale 为累计耗时的放大倍数，0 表示本次不计时。
 */
func BeginPhase(idx PhaseIndex) (start time.Time, scale int64) {
	if idx < 0 || int(idx) >= phaseCount {
		return time.Time{}, 0
	}
	n := phaseCountersTable[idx].calls.Add(1)
	scale = phaseSampleScale(n)
	if scale == 0 {
		return time.Time{}, 0
	}
	return time.Now(), scale
}

/**
 * EndPhase 结束一次阶段执行，累加耗时与命中。
 *
 * 每次调用只做一到两次原子加：Hits 仅在命中时加，Nanoseconds 仅在采样命中时
 * 加（并按 scale 放大）。不做字符串拼接、日志或内存分配。
 *
 * @param idx   阶段下标。
 * @param start BeginPhase 返回的计时起点。
 * @param scale BeginPhase 返回的放大倍数；0 表示本次未采样。
 * @param hit   阶段是否返回终止判定或命中动作。
 */
func EndPhase(idx PhaseIndex, start time.Time, scale int64, hit bool) {
	if idx < 0 || int(idx) >= phaseCount {
		return
	}
	if scale > 0 {
		recordPhaseTiming(idx, time.Since(start), scale, hit)
		return
	}
	if hit {
		phaseCountersTable[idx].hits.Add(1)
	}
}

/**
 * recordPhaseTiming 按已测得的耗时累加一次阶段执行。
 *
 * 与 EndPhase 分离是为了让单测能传入确定耗时与放大倍数，避免断言依赖真实
 * 时钟；生产路径只经 EndPhase 调用。
 *
 * @param idx     阶段下标。
 * @param elapsed 本次采样测得的耗时。
 * @param scale   放大倍数，必须大于 0。
 * @param hit     阶段是否返回终止判定或命中动作。
 */
func recordPhaseTiming(idx PhaseIndex, elapsed time.Duration, scale int64, hit bool) {
	c := &phaseCountersTable[idx]
	if scale > 0 {
		c.nanos.Add(int64(elapsed) * scale)
	}
	if hit {
		c.hits.Add(1)
	}
}

/**
 * SnapshotAndReset 返回按阶段名聚合的累计统计并把计数器清零。
 *
 * 供测试与回归脚本读取：调用方拿到的是「自上次调用以来」的增量。返回的 map
 * 始终包含全部阶段（未执行过的阶段三个字段为 0），调用方不必判断键是否存在。
 *
 * 边界必须如实说明：每个字段各做一次独立的 atomic Swap(0)，只有单个字段的
 * 「读取 + 清零」是原子的，不存在跨字段、跨阶段的原子快照。并发流量下调用本
 * 函数时：
 *  - 同一阶段的 Calls / Hits / Nanoseconds 可能取自不同瞬间，比值有轻微错位；
 *  - 跨窗口的调用会错位——某次调用在清零前已计入 Calls，其 EndPhase 落在清零
 *    之后，于是这次调用的 Hits 与耗时记到下一个窗口，单看某个窗口可能出现
 *    Hits 大于 Calls，或耗时样本数与 Calls 不匹配。
 * 需要无错位窗口时，只能在无并发流量（测试、维护窗口）下调用。
 *
 * @return 阶段名到累计统计的映射。
 */
func SnapshotAndReset() map[string]PhaseStat {
	out := make(map[string]PhaseStat, phaseCount)
	for idx := PhaseIndex(0); int(idx) < phaseCount; idx++ {
		c := &phaseCountersTable[idx]
		out[phaseNames[idx]] = PhaseStat{
			Calls:       c.calls.Swap(0),
			Hits:        c.hits.Swap(0),
			Nanoseconds: c.nanos.Swap(0),
		}
	}
	return out
}

/**
 * prometheusPhaseMetrics 渲染检测阶段的调用、命中与累计耗时。
 *
 * 三组指标恒定输出全部已知阶段，即使该阶段从未执行：系列从进程启动就存在，
 * 仪表盘与告警不必等首个命中才出现，也能区分「阶段确实没跑」与「指标未采集」。
 * 阶段名是代码内常量，不含用户输入，无需 label 转义。
 *
 * @return Prometheus 文本片段，以空行开头以便直接拼接。
 */
func prometheusPhaseMetrics() string {
	var b strings.Builder

	b.WriteString("\n# HELP openwaf_phase_calls_total Detection phase executions by phase\n")
	b.WriteString("# TYPE openwaf_phase_calls_total counter\n")
	for idx := PhaseIndex(0); int(idx) < phaseCount; idx++ {
		fmt.Fprintf(&b, "openwaf_phase_calls_total{phase=\"%s\"} %d\n", phaseNames[idx], phaseCountersTable[idx].calls.Load())
	}

	b.WriteString("\n# HELP openwaf_phase_hits_total Detection phase executions that returned a terminal decision or matched action by phase\n")
	b.WriteString("# TYPE openwaf_phase_hits_total counter\n")
	for idx := PhaseIndex(0); int(idx) < phaseCount; idx++ {
		fmt.Fprintf(&b, "openwaf_phase_hits_total{phase=\"%s\"} %d\n", phaseNames[idx], phaseCountersTable[idx].hits.Load())
	}

	b.WriteString(fmt.Sprintf(
		"\n# HELP openwaf_phase_duration_seconds_total Cumulative detection phase execution time in seconds by phase; each phase times its first %d calls exactly, then times every %dth call and scales it by %d, so the value is a sampled estimate and not exact\n",
		phaseExactSamples, phaseSampleEvery, phaseSampleEvery,
	))
	b.WriteString("# TYPE openwaf_phase_duration_seconds_total counter\n")
	for idx := PhaseIndex(0); int(idx) < phaseCount; idx++ {
		seconds := float64(phaseCountersTable[idx].nanos.Load()) / float64(time.Second)
		fmt.Fprintf(&b, "openwaf_phase_duration_seconds_total{phase=\"%s\"} %.9f\n", phaseNames[idx], seconds)
	}

	return b.String()
}
