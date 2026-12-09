package engine

import (
	"context"
	"maps"
	"net"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"

	"My-OpenWaf/internal/core/action"
	"My-OpenWaf/internal/core/pipeline"
	"My-OpenWaf/internal/core/rules"
	"My-OpenWaf/internal/core/sites"
	"My-OpenWaf/internal/pluginenv"
	"My-OpenWaf/internal/snapshot"
	"My-OpenWaf/internal/store"
	"My-OpenWaf/internal/waf/antireplay"
	"My-OpenWaf/internal/waf/bot/geoip"
	"My-OpenWaf/internal/waf/cve"
	"My-OpenWaf/internal/waf/drop"
	"My-OpenWaf/internal/waf/escalation"
	"My-OpenWaf/internal/waf/iprep"
	"My-OpenWaf/internal/waf/jsplugin"
	"My-OpenWaf/internal/waf/luaplugin"
	"My-OpenWaf/internal/waf/ratelimit"
)

// compiledRules 保存某站点预编译、预分区的规则。
type compiledRules struct {
	ACL       []rules.Compiled
	Signature []rules.Compiled
	Custom    []rules.Compiled
}

// compiledSnapshot 是编译规则缓存的不可变快照。
// 经 atomic.Pointer 访问，热路径上实现无锁读取。
type compiledRulesKey struct {
	siteID   uint
	policyID uint
}

type compiledSnapshot struct {
	revision uint64
	cache    map[compiledRulesKey]*compiledRules
}

/**
 * phasesEntry 保存预构建的阶段链，以及构建它时所依据的防护配置指针与
 * Lua 脚本代次。
 *
 * 之所以用「代次」而不是只比 revision：ProtectionConfig 在单个快照内
 * 不可变，指针相等即可判定防护配置部分是否仍需重建；但脚本被增删改时
 * 快照 revision 可能不变，此时必须靠 Lua 代次让缓存的阶段链失效。
 *
 * order 是构建时生效顺序的独立副本：归一化是确定性的，配置顺序不变则最终
 * 顺序必不变，因此用「副本 + 逐项比较」即可作为顺序指纹。防护配置指针被
 * 原地改写顺序时指针仍相等，只比指针会返回过期链条。
 */
type phasesEntry struct {
	prot        *store.ProtectionConfig
	lua         *luaplugin.Engine
	luaRevision uint64
	deps        *phaseRuntimeConfig
	order       []string
	phases      []pipeline.Phase
}

type phasesCacheKey struct {
	policyID          uint
	siteID            uint
	antiReplayEnabled bool
}

// phasesSnapshot 是阶段链缓存的不可变快照。
// 经 atomic.Pointer 访问，热路径上实现无锁读取。
type phasesSnapshot struct {
	revision uint64
	cache    map[phasesCacheKey]*phasesEntry
}

/**
 * scriptPlanKey 是脚本顺序计划的存储键（策略 + 站点）。
 *
 * 顺序计划由脚本在运行时声明（order! 指令，见 pluginenv 粘性指令），
 * 按「策略 + 站点」隔离：policyID 决定生效防护配置，siteID 决定脚本
 * 作用范围；两者都不同时计划的继承关系不成立。
 */
type scriptPlanKey struct {
	policyID uint
	siteID   uint
}

/**
 * scriptPlanSnapshot 是脚本顺序计划的不可变快照。
 *
 * 经 atomic.Pointer 访问，热路径无锁读取；写入走写时复制 + 串行化。
 * 值为归一化后的顺序列表（白名单阶段 + 合法 hook 名），读取方无需重复
 * 校验。空切片在写入时即被淘汰，读取侧不存在「存在但为空」的歧义。
 */
type scriptPlanSnapshot struct {
	plans map[scriptPlanKey][]string
}

// phaseRuntimeConfig 是阶段链依赖的不可变打包体。
// 运行时 setter 变更时整体原子替换，使请求路径读到的始终是一致快照。
type phaseRuntimeConfig struct {
	reqRateLimiter ratelimit.RateLimiterBackend
	antiReplay     *antireplay.AntiReplayManager
	geoResolver    *geoip.MaxMindResolver
	botThreshold   int
}

// Engine 编排每个请求的完整 WAF 处理管道。
type Engine struct {
	resolver       *sites.Resolver
	errRateLimiter ratelimit.RateLimiterBackend
	ipRep          *iprep.IPReputation

	// phaseDeps 是折叠进阶段链构建的运行时依赖不可变打包体。setter 原子替换它，
	// 使请求路径读到的始终是一致快照。
	phaseDeps atomic.Pointer[phaseRuntimeConfig]

	cveDetector  *cve.CVEDetector              // CVE 专项漏洞检测
	dropExecutor *drop.DropExecutor            // TCP 丢包执行器
	escalation   *escalation.EscalationManager // 分级响应升级

	// 无锁的编译规则缓存。热路径读取只用一次 atomic.Pointer.Load()，不触发
	// 缓存行争用；写入由 compiledWriteMu 串行化，并通过 Store() 发布新的不可变快照。
	compiledPtr     atomic.Pointer[compiledSnapshot]
	compiledWriteMu sync.Mutex

	// 无锁的阶段链缓存，模式与 compiledPtr 相同。
	phasesPtr     atomic.Pointer[phasesSnapshot]
	phasesWriteMu sync.Mutex

	// 无锁的脚本顺序计划缓存，模式与 phasesPtr 相同。写入路径
	// （SetScriptPlan）量级远低于请求热路径，一次性复制整表可接受。
	scriptPlansPtr atomic.Pointer[scriptPlanSnapshot]
	scriptPlansMu  sync.Mutex

	// luaPlugins 为自定义 Lua 策略引擎，可为 nil（未启用）。
	// 请求路径并发读、reload 路径写，故用 atomic.Pointer 而非裸指针：后者在此处
	// 会构成数据竞争。引擎内部的脚本集合替换有自己的锁。
	luaPlugins atomic.Pointer[luaplugin.Engine]
	// jsPlugins 为自定义 JavaScript 策略引擎，可为 nil（未启用）。
	// 请求路径并发读、reload 路径写，故用 atomic.Pointer 而非裸指针：后者在此处
	// 会构成数据竞争。引擎内部的脚本集合替换有自己的锁。
	jsPlugins atomic.Pointer[jsplugin.Engine]

	// reviewFn 是拦截复核回调，由 New 一次性绑定到本引擎。
	// 有复核配置的请求才注入管道上下文，无配置站点保持零开销快返。
	reviewFn pipeline.BlockedReviewer
}

// New 创建由给定快照 holder 与限流后端支撑的 WAF 引擎。
func New(holder *snapshot.Holder, reqRL, errRL ratelimit.RateLimiterBackend, ipRep *iprep.IPReputation) *Engine {
	e := &Engine{
		resolver:       sites.NewResolver(holder),
		errRateLimiter: errRL,
		ipRep:          ipRep,
		cveDetector:    cve.NewCVEDetector(),
	}
	e.compiledPtr.Store(&compiledSnapshot{cache: make(map[compiledRulesKey]*compiledRules)})
	e.phasesPtr.Store(&phasesSnapshot{cache: make(map[phasesCacheKey]*phasesEntry)})
	e.scriptPlansPtr.Store(&scriptPlanSnapshot{plans: make(map[scriptPlanKey][]string)})
	e.phaseDeps.Store(&phaseRuntimeConfig{reqRateLimiter: reqRL, botThreshold: 80})
	e.reviewFn = e.reviewBlocked
	return e
}

func (e *Engine) loadPhaseDeps() *phaseRuntimeConfig {
	if e == nil {
		return nil
	}
	if deps := e.phaseDeps.Load(); deps != nil {
		return deps
	}
	deps := &phaseRuntimeConfig{botThreshold: 80}
	if e.phaseDeps.CompareAndSwap(nil, deps) {
		return deps
	}
	if current := e.phaseDeps.Load(); current != nil {
		return current
	}
	return deps
}

func (e *Engine) updatePhaseDeps(mutator func(*phaseRuntimeConfig)) {
	if e == nil || mutator == nil {
		return
	}
	for {
		current := e.loadPhaseDeps()
		next := *current
		mutator(&next)
		if e.phaseDeps.CompareAndSwap(current, &next) {
			return
		}
	}
}

// SetGeoResolver 挂载 MaxMind GeoIP 解析器，供 bot 两阶段评分使用。
func (e *Engine) SetGeoResolver(geo *geoip.MaxMindResolver, threshold int) {
	if e == nil {
		return
	}
	e.updatePhaseDeps(func(deps *phaseRuntimeConfig) {
		deps.geoResolver = geo
		if threshold > 0 {
			deps.botThreshold = threshold
		}
	})
}

func (e *Engine) SetBotThreshold(threshold int) {
	if e == nil || threshold <= 0 {
		return
	}
	e.updatePhaseDeps(func(deps *phaseRuntimeConfig) {
		deps.botThreshold = threshold
	})
}

// IPReputation 返回底层的 IP 声誉系统。
func (e *Engine) IPReputation() *iprep.IPReputation { return e.ipRep }

// SetLuaPlugins 设置或热替换自定义 Lua 策略引擎。传 nil 即停用插件。
func (e *Engine) SetLuaPlugins(lp *luaplugin.Engine) {
	if e == nil {
		return
	}
	e.luaPlugins.Store(lp)
}

// LuaPlugins 返回当前的 Lua 策略引擎，可能为 nil。
func (e *Engine) LuaPlugins() *luaplugin.Engine {
	if e == nil {
		return nil
	}
	return e.luaPlugins.Load()
}

// SetJSPlugins 设置或热替换自定义 JavaScript 策略引擎。传 nil 即停用插件。
func (e *Engine) SetJSPlugins(jp *jsplugin.Engine) {
	if e == nil {
		return
	}
	e.jsPlugins.Store(jp)
}

// JSPlugins 返回当前的 JavaScript 策略引擎，可能为 nil。
func (e *Engine) JSPlugins() *jsplugin.Engine {
	if e == nil {
		return nil
	}
	return e.jsPlugins.Load()
}

/**
 * SetScriptPlan 写入或清除某站点/策略的脚本顺序计划。
 *
 * order 经 NormalizePhaseOrder 归一化（白名单阶段 + 合法 hook 名）后落库；
 * nil 或归一化为空时删除计划，后续请求回到配置顺序。写路径走写时复制 +
 * 串行化，读路径（ScriptPlan）无锁。
 *
 * 幂等短路：与存储现状一致（同键同内容；或键不存在且要写入空归一化）
 * 时直接返回，不做快照的写时复制与指针交换。存有粘性计划的常见流量形态
 * 是脚本持续声明同一份顺序，每次落库都在重建整个 map，短路后只剩一次
 * 无锁读取。预检查与锁内确认双重判断：预检查挡掉绝大多数一致写入，锁内
 * 再确认一次保证并发写入下的正确性。
 *
 * @param policyID 策略 ID。
 * @param siteID   站点 ID。
 * @param order    脚本声明的顺序；nil/空表示清除。
 */
func (e *Engine) SetScriptPlan(policyID, siteID uint, order []string) {
	if e == nil {
		return
	}
	normalized := pluginenv.NormalizePhaseOrder(order)
	key := scriptPlanKey{policyID: policyID, siteID: siteID}

	if snap := e.scriptPlansPtr.Load(); snap != nil {
		if existing, ok := snap.plans[key]; ok {
			if slices.Equal(existing, normalized) {
				return
			}
		} else if len(normalized) == 0 {
			return
		}
	}

	e.scriptPlansMu.Lock()
	defer e.scriptPlansMu.Unlock()
	current := e.scriptPlansPtr.Load()
	if existing, ok := current.plans[key]; ok {
		if slices.Equal(existing, normalized) {
			return
		}
	} else if len(normalized) == 0 {
		return
	}
	next := make(map[scriptPlanKey][]string, len(current.plans)+1)
	for k, v := range current.plans {
		next[k] = v
	}
	if len(normalized) == 0 {
		delete(next, key)
	} else {
		next[key] = normalized
	}
	e.scriptPlansPtr.Store(&scriptPlanSnapshot{plans: next})
}

/**
 * ScriptPlan 返回某站点/策略的脚本顺序计划。
 *
 * @param policyID 策略 ID。
 * @param siteID   站点 ID。
 * @return 归一化后的顺序与是否存在计划。
 */
func (e *Engine) ScriptPlan(policyID, siteID uint) ([]string, bool) {
	if e == nil {
		return nil, false
	}
	snap := e.scriptPlansPtr.Load()
	if snap == nil {
		return nil, false
	}
	plan, ok := snap.plans[scriptPlanKey{policyID: policyID, siteID: siteID}]
	if !ok || len(plan) == 0 {
		return nil, false
	}
	return plan, true
}

/**
 * syncScriptPlan 同步本请求声明的粘性顺序计划并返回生效计划。
 *
 * 请求携带粘性指令（order!）时先写入计划存储（空指令表达「清除」，即
 * 删除存储条目），再返回它供本请求应用；未声明时返回已存储的计划。
 * JS 请求阶段在引擎之前执行，其声明经此进入存储；Lua pre 在管道中途
 * 声明，管道返回后再调用一次以持久化（Run 已按运行期指令完成本次重排）。
 *
 * @param rt     站点运行时，提供 PolicyID 与 Site ID。
 * @param reqCtx 请求上下文。
 * @return 生效的粘性顺序与是否存在。
 */
func (e *Engine) syncScriptPlan(rt *snapshot.SiteRuntime, reqCtx *pipeline.RequestCtx) ([]string, bool) {
	if reqCtx == nil {
		if rt == nil {
			return nil, false
		}
		return e.ScriptPlan(rt.PolicyID, rt.Site.ID)
	}
	if sticky, declared := reqCtx.StickyPhaseOrder(); declared {
		e.SetScriptPlan(rt.PolicyID, rt.Site.ID, sticky)
		if len(sticky) > 0 {
			return sticky, true
		}
		return nil, false
	}
	return e.ScriptPlan(rt.PolicyID, rt.Site.ID)
}

/**
 * SyncScriptPlan 把请求携带的粘性顺序声明同步到脚本计划存储。
 *
 * 数据面在请求阶段脚本执行后、内置管道可能被短路之前调用：脚本的终止
 * 裁决会整体跳过引擎管道，若不提前同步，同一次返回中的 phase_plan 会随
 * 短路丢失，与「粘性声明独立于裁决」的语义不符。没有粘性声明时本方法
 * 只做一次无副作用的存储读取；调用方可用 StickyPhaseOrder 先行判断，
 * 让常规请求保持零读取。
 *
 * @param rt     站点运行时，提供 PolicyID 与 Site ID。
 * @param reqCtx 请求上下文。
 */
func (e *Engine) SyncScriptPlan(rt *snapshot.SiteRuntime, reqCtx *pipeline.RequestCtx) {
	if e == nil || rt == nil {
		return
	}
	e.syncScriptPlan(rt, reqCtx)
}

/**
 * luaVerdictViews 把内置管道收集的观察命中转换为 Lua 侧的判定视图列表。
 *
 * 条数上限取 pluginenv.MaxObserveHitsForScript：命中数随请求放大，脚本视图
 * 必须有界。Tags 是宿主持有的切片，拷贝后交给脚本视图，避免调用方后续改写
 * 影响到已经交给脚本的数据。
 *
 * @param hits 管道收集的仅观察命中。
 * @return 判定视图列表；无命中时返回 nil。
 */
func luaVerdictViews(hits []action.Result) []luaplugin.VerdictView {
	if len(hits) == 0 {
		return nil
	}
	n := len(hits)
	if n > pluginenv.MaxObserveHitsForScript {
		n = pluginenv.MaxObserveHitsForScript
	}
	views := make([]luaplugin.VerdictView, 0, n)
	for _, hit := range hits[:n] {
		view := luaplugin.VerdictView{
			Matched:      hit.Matched,
			Phase:        hit.Phase,
			Action:       string(hit.Type),
			Category:     hit.Category,
			RuleID:       hit.RuleID,
			RuleIDStr:    hit.RuleIDStr,
			RuleName:     hit.RuleName,
			RuleDesc:     hit.RuleDesc,
			MatchDesc:    hit.MatchDesc,
			MatchSnippet: hit.MatchSnippet,
			MatchScore:   hit.MatchScore,
			MatchPart:    hit.MatchPart,
			StatusCode:   hit.StatusCode,
			RedirectTo:   hit.RedirectTo,
		}
		if hit.Tags != nil {
			view.Tags = append([]string(nil), (*hit.Tags)...)
		}
		views = append(views, view)
	}
	return views
}

/**
 * applyPostLuaDecision 让后置脚本在拿到内置判定后决定是否覆盖它。
 *
 * 后置策略不能作为普通管道阶段实现：管道遇终止动作即 return，链尾阶段
 * 永远读不到「已被拦截」的判定，也就无法实现「对误报放行」这一核心用例。
 *
 * 覆盖规则刻意收紧：
 *   - 只有 allow 能推翻内置的终止判定
 *   - 其余动作仅在内置未给出终止判定时生效，避免脚本绕过内置的终止优先级
 *     语义（drop > intercept > rate_limit > challenge > redirect）
 *   - 无法识别的动作一律忽略：自定义策略的笔误不应升级为误封
 *
 * @param lp      Lua 引擎。
 * @param reqCtx  请求上下文。
 * @param builtin 内置管道给出的判定。
 * @return 最终判定。
 */
func applyPostLuaDecision(lp *luaplugin.Engine, reqCtx *pipeline.RequestCtx, builtin action.Result) action.Result {
	view := rules.BuildLuaRequestView(reqCtx)
	view.Runtime = rules.BuildLuaPostRuntimeView(reqCtx)
	view.Env = rules.WithPluginEnvStage(reqCtx.PluginEnv, "post", "lua_post")
	view.Phase = builtin.Phase
	if builtin.Matched {
		view.Action = string(builtin.Type)
	}
	view.Verdict = luaplugin.VerdictView{
		Matched:    builtin.Matched,
		Phase:      builtin.Phase,
		Action:     view.Action,
		Category:   builtin.Category,
		RuleID:     builtin.RuleID,
		RuleIDStr:  builtin.RuleIDStr,
		StatusCode: builtin.StatusCode,
		RedirectTo: builtin.RedirectTo,
		// 规则名称、说明与命中片段必须与 review 阶段同源：脚本识别「已知误报
		// 形态」时最可靠的特征就是这三项（内置规则 ID 稳定，但说明文案能让
		// 脚本不必把每个 ID 写死）。早期遗漏导致 ctx.verdict.rule_name 等在
		// post 阶段恒为空，与 review 阶段行为不一致。
		RuleName:     builtin.RuleName,
		RuleDesc:     builtin.RuleDesc,
		MatchSnippet: builtin.MatchSnippet,
		MatchScore:   builtin.MatchScore,
		MatchPart:    builtin.MatchPart,
		MatchDesc:    builtin.MatchDesc,
	}
	if builtin.Tags != nil {
		view.Verdict.Tags = append([]string(nil), (*builtin.Tags)...)
	}
	// 仅观察命中此前只在数据面的 ObserveHits 里可见，后置脚本完全读不到：
	// 「同类观察命中累计后升级拦截」这类聚合策略因此无法实现。这里把管道
	// 收集到的观察命中换算成与 verdict 同形的列表，脚本用同一段字段读取
	// 代码即可遍历。内置终态仍只在 ctx.verdict 里，不与观察命中混在一起。
	view.ObserveHits = luaVerdictViews(reqCtx.ObserveHits)

	runCtx := reqCtx.ContextOrBackground()
	if runCtx.Err() != nil {
		return builtin
	}

	dec := lp.Evaluate(runCtx, luaplugin.StagePost, view)
	if runCtx.Err() != nil {
		return builtin
	}
	if dec.ResponseMutation != nil {
		reqCtx.AppendResponseMutation(pipeline.ResponseMutator{
			ScriptName:    dec.ScriptName,
			StatusCode:    dec.ResponseMutation.StatusCode,
			Body:          dec.ResponseMutation.Body,
			SetHeaders:    dec.ResponseMutation.SetHeaders,
			DeleteHeaders: dec.ResponseMutation.DeleteHeaders,
		})
	}
	if !dec.HasAction() {
		return builtin
	}
	act := action.Normalize(action.Type(dec.Action))
	if !action.IsValid(act) {
		return builtin
	}

	makeResult := func(result action.Result) action.Result {
		if len(dec.SetHeaders) > 0 {
			headers := dec.SetHeaders
			result.SetHeaders = &headers
		}
		if dec.ResponseBody != "" {
			body := dec.ResponseBody
			result.ResponseBody = &body
		}
		if len(dec.Tags) > 0 {
			tags := dec.Tags
			result.Tags = &tags
		}
		return result
	}

	if act == action.Allow {
		// 放行：清空内置判定，请求继续走向上游。
		return makeResult(action.Result{RuleID: dec.ScriptID, RuleIDStr: dec.ScriptName, Phase: "lua_post", Category: "lua_plugin", MatchDesc: dec.Message})
	}
	if builtin.IsTerminal() {
		// 内置已判终止且脚本未要求放行：保留内置判定。
		return builtin
	}

	res := makeResult(action.Result{
		Type:      act,
		RuleID:    dec.ScriptID,
		RuleIDStr: dec.ScriptName,
		Matched:   true,
		Phase:     "lua_post",
		Category:  "lua_plugin",
		MatchDesc: dec.Message,
	})
	if dec.RedirectTo != "" {
		res.RedirectTo = dec.RedirectTo
	}
	if dec.StatusCode > 0 {
		res.StatusCode = dec.StatusCode
	}
	return res
}

/**
 * applyPostJSDecision 让 JS 后置脚本在拿到内置判定后决定是否覆盖它。
 *
 * 与 applyPostLuaDecision 同构：post 阶段在全部内置检测之后执行，因此能读到
 * 「已被拦截」的判定并实现「对误报放行」；作为普通管道阶段无法做到这一点
 * （管道遇终止动作即 return）。
 *
 * 覆盖规则与 Lua 侧逐项一致：
 *   - 只有 allow 能推翻内置的终止判定；
 *   - 其余动作仅在内置未给出终止判定时生效；
 *   - 无法识别的动作一律忽略，笔误不应升级为误封；
 *   - 响应改写（状态码/体/头）无论是否给出动作都挂到请求上下文，由代理的
 *     响应变换链在响应体到手后应用。
 *
 * 与 Lua 侧的差别：JS 侧快照解析出的 MutationPlan 已由执行器完成形态校验，
 * 此处只需再做一次动作归一化；头变更走 SetHeaders（与请求阶段一致），由代理
 * 侧统一写入响应。
 *
 * @param jp      JS 插件引擎，可为 nil。
 * @param sn      当前快照（脚本列表来源）。
 * @param reqCtx  请求上下文。
 * @param builtin 内置管道给出的判定。
 * @return 最终判定。
 */
func applyPostJSDecision(jp *jsplugin.Engine, sn *snapshot.Snapshot, reqCtx *pipeline.RequestCtx, builtin action.Result) action.Result {
	return applyPostJSDecisionWith(postExecutorFrom(jp), sn, reqCtx, builtin)
}

/**
 * postExecutorFrom 把具体引擎收敛为后置执行接口，nil 引擎得到 nil 接口。
 *
 * 抽出这一层是为了让 applyPostJSDecisionWith 依赖接口而非具体引擎：测试可
 * 注入假执行器覆盖覆盖矩阵，生产路径传入的仍是同一份 *jsplugin.Engine。
 *
 * @param jp JS 插件引擎，可为 nil。
 * @return 后置执行器，nil 引擎返回 nil。
 */
func postExecutorFrom(jp *jsplugin.Engine) jsplugin.EnvPostExecutor {
	if jp == nil {
		return nil
	}
	return jp
}

func applyPostJSDecisionWith(jp jsplugin.EnvPostExecutor, sn *snapshot.Snapshot, reqCtx *pipeline.RequestCtx, builtin action.Result) action.Result {
	if sn == nil || reqCtx == nil || jp == nil {
		return builtin
	}
	runCtx := reqCtx.ContextOrBackground()
	if runCtx.Err() != nil {
		return builtin
	}
	env := rules.WithPluginEnvStage(reqCtx.PluginEnv, "post", "js_post")
	var snapshot jsplugin.RequestSnapshot
	prepared := false
	builtinVerdict := postJSVerdict(builtin)
	for _, script := range sn.JSPlugins {
		if script == nil || script.Stage() != store.JSStagePost || !script.AppliesTo(reqCtx.SiteID) {
			continue
		}
		if !prepared {
			snapshot = buildJSPostSnapshot(reqCtx, builtinVerdict, postReviewVerdicts(reqCtx.ObserveHits))
			prepared = true
		}
		plan, err := jp.ExecutePostWithEnv(runCtx, script, snapshot, env)
		if err != nil {
			// 后置脚本执行失败维持内置判定：与复核一致，脚本故障不应改变
			// 已经成立的检测结论。
			continue
		}
		builtin = applyJSPostPlan(reqCtx, script, plan, builtin)
		if runCtx.Err() != nil {
			return builtin
		}
	}
	return builtin
}

/**
 * postJSVerdict 把内置判定折叠为 JS 后置脚本可见的 verdict 视图。
 *
 * 与 Lua 侧 applyPostLuaDecision 填充的字段一致，只是结构体不同；未命中时
 * Matched 为 false，脚本据此做补充判定。
 */
func postJSVerdict(builtin action.Result) jsplugin.ReviewVerdict {
	verdict := jsplugin.ReviewVerdict{
		Matched:    builtin.Matched,
		Phase:      builtin.Phase,
		Category:   builtin.Category,
		RuleID:     builtin.RuleID,
		RuleIDStr:  builtin.RuleIDStr,
		MatchDesc:  builtin.MatchDesc,
		StatusCode: builtin.StatusCode,
		RedirectTo: builtin.RedirectTo,
		// 与 Lua 侧 applyPostLuaDecision 和复核快照同源：脚本识别「已知误报
		// 形态」时最可靠的特征是规则名称、说明与命中片段。早期遗漏导致
		// post 阶段的 verdict 缺少这三项，与 review 阶段行为不一致。
		RuleName:     builtin.RuleName,
		RuleDesc:     builtin.RuleDesc,
		MatchSnippet: builtin.MatchSnippet,
		MatchScore:   builtin.MatchScore,
		MatchPart:    builtin.MatchPart,
	}
	// Tags 是宿主持有的切片，脚本只读；拷贝后交给快照，避免与调用方共享。
	if builtin.Tags != nil {
		verdict.Tags = append([]string(nil), (*builtin.Tags)...)
	}
	if builtin.Matched {
		verdict.Action = string(builtin.Type)
	}
	if builtin.RedirectTo != "" {
		verdict.Action = string(action.Redirect)
	}
	return verdict
}

/**
 * postReviewVerdicts 把内置管道收集的观察命中转换为 JS 侧判定视图列表。
 *
 * 复用 postJSVerdict 的字段折叠逻辑，保证单条 verdict 与列表项形状一致。
 * 条数上限取 pluginenv.MaxObserveHitsForScript，避免快照体积随命中数放大。
 *
 * @param hits 管道收集的仅观察命中。
 * @return 判定视图列表；无命中时返回 nil。
 */
func postReviewVerdicts(hits []action.Result) []jsplugin.ReviewVerdict {
	if len(hits) == 0 {
		return nil
	}
	n := len(hits)
	if n > pluginenv.MaxObserveHitsForScript {
		n = pluginenv.MaxObserveHitsForScript
	}
	views := make([]jsplugin.ReviewVerdict, 0, n)
	for _, hit := range hits[:n] {
		views = append(views, postJSVerdict(hit))
	}
	return views
}

/**
 * buildJSPostSnapshot 构造 JS 后置脚本可见的请求快照。
 *
 * 字段与复核快照（buildJSReviewSnapshot）保持一致，只有 verdict 来源不同：
 * 后置阶段看到的是内置管道的完整判定，而不是拦截终态。
 */
func buildJSPostSnapshot(reqCtx *pipeline.RequestCtx, verdict jsplugin.ReviewVerdict, observeHits []jsplugin.ReviewVerdict) jsplugin.RequestSnapshot {
	if reqCtx.QueryParams == nil && reqCtx.QueryValues == nil {
		rules.PopulateLuaQueryParams(reqCtx)
	}
	clientIP := ""
	if reqCtx.ClientIP != nil {
		clientIP = reqCtx.ClientIP.String()
	}
	view := verdict
	return jsplugin.RequestSnapshot{
		RequestID:     reqCtx.RequestID,
		SiteID:        reqCtx.SiteID,
		Method:        reqCtx.Method,
		Path:          reqCtx.Path,
		RawQuery:      reqCtx.RawQuery,
		Host:          reqCtx.Host,
		ClientIP:      clientIP,
		UserAgent:     reqCtx.UserAgent,
		ContentType:   reqCtx.ContentType,
		Body:          string(reqCtx.Body),
		Headers:       maps.Clone(reqCtx.Headers),
		QueryParams:   maps.Clone(reqCtx.QueryParams),
		ContentLength: rules.BuildContentLength(reqCtx.Headers, len(reqCtx.Body)),
		BodyTruncated: len(reqCtx.Body) >= jsplugin.MaxRequestSnapshotBodyBytes,
		RawHeaders:    rules.BuildRawHeaders(reqCtx.Headers, reqCtx.HeaderKeys),
		OriginalPath:  rules.OriginalRequestPath(reqCtx),
		TLS:           reqCtx.PluginEnv.TLS,
		Geo:           reqCtx.PluginEnv.Geo,
		Verdict:       &view,
		ObserveHits:   observeHits,
	}
}

/**
 * applyJSPostPlan 把 JS 后置脚本的变更计划合入内置判定。
 *
 * 两条通道刻意分开，与 Lua post 逐项对称：
 *   - plan.Response 是上游响应改写（对应 Lua 的 response 子表），无论脚本是否
 *     给出动作都先挂到请求上下文，由 proxy 在响应体到手后应用；
 *   - plan.StatusCode / ResponseBody / SetHeaders 是裁决响应（对应 Lua 的顶层
 *     status_code / response_body / headers），只在脚本给出动作时进入判定结果。
 *
 * 若把裁决响应也当作上游响应改写挂载，只给 allow 的脚本会意外改写放行路径上
 * 的真实响应，属于把两条独立通道混为一谈。
 */
func applyJSPostPlan(reqCtx *pipeline.RequestCtx, script *jsplugin.Script, plan jsplugin.MutationPlan, builtin action.Result) action.Result {
	if plan.Response != nil {
		mutation := pipeline.ResponseMutator{ScriptName: script.Name()}
		if plan.Response.Status != nil {
			mutation.StatusCode = *plan.Response.Status
		}
		mutation.Body = plan.Response.Body
		mutation.SetHeaders = plan.Response.SetHeaders
		mutation.DeleteHeaders = plan.Response.DeleteHeaders
		reqCtx.AppendResponseMutation(mutation)
	}
	if plan.Action == nil {
		return builtin
	}
	act := action.Normalize(action.Type(*plan.Action))
	if !action.IsValid(act) {
		return builtin
	}

	makeResult := func(result action.Result) action.Result {
		if len(plan.SetHeaders) > 0 {
			headers := make(map[string]string, len(plan.SetHeaders))
			for name, value := range plan.SetHeaders {
				headers[name] = value
			}
			result.SetHeaders = &headers
		}
		if plan.ResponseBody != nil {
			body := *plan.ResponseBody
			result.ResponseBody = &body
		}
		if plan.Tags != nil {
			tags := append([]string(nil), (*plan.Tags)...)
			result.Tags = &tags
		}
		return result
	}

	message := ""
	if plan.Message != nil {
		message = *plan.Message
	}
	if act == action.Allow {
		// 放行：清空内置判定，请求继续走向上游。
		return makeResult(action.Result{RuleID: script.ID(), RuleIDStr: script.Name(), Phase: "js_post", Category: "js_plugin", MatchDesc: message})
	}
	if builtin.IsTerminal() {
		// 内置已判终止且脚本未要求放行：保留内置判定。
		return builtin
	}

	res := makeResult(action.Result{
		Type:      act,
		RuleID:    script.ID(),
		RuleIDStr: script.Name(),
		Matched:   true,
		Phase:     "js_post",
		Category:  "js_plugin",
		MatchDesc: message,
	})
	if plan.RedirectTo != nil {
		res.RedirectTo = *plan.RedirectTo
	}
	if plan.StatusCode != nil {
		res.StatusCode = *plan.StatusCode
	}
	return res
}

// 复核审计事件的阶段名，随观察命中落入数据面落库循环，数据面据此把动作
// 输出为 review_allow（而非 observe）。
const (
	// PhaseLuaReview 是 Lua 复核放行事件的阶段名。
	PhaseLuaReview = "lua_review"
	// PhaseJSReview 是 JS 复核放行事件的阶段名。
	PhaseJSReview = "js_review"
)

/**
 * reviewConfigured 报告本站点是否存在可用的拦截复核脚本。
 *
 * Lua 侧看引擎脚本集合（O(1) 原子读，不遍历）；JS 侧脚本挂在快照上，
 * 按 stage 与站点作用域逐条检查。返回 true 才会向请求注入复核回调。
 *
 * @param sn     当前快照。
 * @param siteID 请求站点。
 * @return 是否有复核脚本适用。
 */
func (e *Engine) reviewConfigured(sn *snapshot.Snapshot, siteID uint) bool {
	if e == nil {
		return false
	}
	if lp := e.luaPlugins.Load(); lp != nil && lp.HasScripts(luaplugin.StageReview) {
		return true
	}
	if sn == nil {
		return false
	}
	for _, s := range sn.JSPlugins {
		if s != nil && s.Stage() == jsplugin.StageReview && s.AppliesTo(siteID) {
			return true
		}
	}
	return false
}

/**
 * reviewBlocked 复核一次拦截终态：先 Lua 后 JS，任一脚本返回 allow 即放行。
 *
 * 复核只发生在拦截类终态产生之后、管道返回之前；脚本执行失败一律跳过并
 * 维持原终态，复核调用本身不得反过来让请求通过。执行顺序与数据面脚本的
 * 常规顺序一致：Lua 在前、JS 在后。
 *
 * @param reqCtx  请求上下文。
 * @param blocked 原始终态信息。
 * @return allow 为 true 时第二个返回值是放行审计事件。
 */
func (e *Engine) reviewBlocked(reqCtx *pipeline.RequestCtx, blocked pipeline.BlockedEvent) (bool, action.Result) {
	if e == nil || reqCtx == nil {
		return false, action.Result{}
	}
	runCtx := reqCtx.ContextOrBackground()
	if runCtx.Err() != nil {
		return false, action.Result{}
	}
	if allow, result := e.reviewLua(runCtx, reqCtx, blocked); allow {
		return true, result
	}
	return e.reviewJS(runCtx, reqCtx, blocked)
}

/**
 * reviewLua 执行 Lua 复核脚本。
 *
 * 视图复用请求阶段的构造（BuildLuaRequestView），只额外注入复核阶段词汇
 * 与原终态信息（view.verdict）。不要求 KV 可用：Redis 故障不应让已知误报
 * 继续被拦截，理由与响应阶段一致。
 */
func (e *Engine) reviewLua(runCtx context.Context, reqCtx *pipeline.RequestCtx, blocked pipeline.BlockedEvent) (bool, action.Result) {
	lp := e.luaPlugins.Load()
	if lp == nil || !lp.HasScripts(luaplugin.StageReview) {
		return false, action.Result{}
	}
	view := rules.BuildLuaRequestView(reqCtx)
	// 运行时视图与 rules 包内 buildLuaRuntimeView 同形：阶段词表、管道阶段
	// 名、请求 ID 与构建版本四项，契约由 pluginenv 侧测试锁定。
	view.Runtime = map[string]string{
		"stage":          string(luaplugin.StageReview),
		"phase":          PhaseLuaReview,
		"request_id":     reqCtx.RequestID,
		"server_version": pluginenv.ServerVersion(),
	}
	view.Env = rules.WithPluginEnvStage(reqCtx.PluginEnv, "review", PhaseLuaReview)
	view.Phase = blocked.Phase
	view.Action = blocked.Action
	view.Verdict = luaplugin.VerdictView{
		Matched:      blocked.Matched,
		Phase:        blocked.Phase,
		Action:       blocked.Action,
		Category:     blocked.Category,
		RuleID:       blocked.RuleID,
		RuleIDStr:    blocked.RuleIDStr,
		RuleName:     blocked.RuleName,
		RuleDesc:     blocked.RuleDesc,
		MatchDesc:    blocked.MatchDesc,
		MatchSnippet: blocked.MatchSnippet,
		MatchScore:   blocked.MatchScore,
		MatchPart:    blocked.MatchPart,
		StatusCode:   blocked.StatusCode,
	}
	dec := lp.EvaluateReview(runCtx, view)
	if !dec.HasAction() || action.Normalize(action.Type(dec.Action)) != action.Allow {
		return false, action.Result{}
	}
	return true, reviewAllowResult(PhaseLuaReview, dec.ScriptID, dec.ScriptName, dec.Message, blocked)
}

/**
 * reviewJS 按快照顺序执行 JS 复核脚本。
 *
 * 脚本列表来自 resolver 的当前发布版本，与数据面其他 JS 执行点同源；
 * 请求快照只在确实存在可用脚本时才构造。脚本执行失败一律跳过（维持原
 * 终态）：复核的默认结论是「不放行」，failure_mode 不改变这一点。
 */
func (e *Engine) reviewJS(runCtx context.Context, reqCtx *pipeline.RequestCtx, blocked pipeline.BlockedEvent) (bool, action.Result) {
	jp := e.jsPlugins.Load()
	if jp == nil {
		return false, action.Result{}
	}
	sn := e.resolver.Snapshot()
	if sn == nil {
		return false, action.Result{}
	}
	env := rules.WithPluginEnvStage(reqCtx.PluginEnv, "review", PhaseJSReview)
	var snapshot jsplugin.RequestSnapshot
	prepared := false
	for _, script := range sn.JSPlugins {
		if script == nil || script.Stage() != jsplugin.StageReview || !script.AppliesTo(reqCtx.SiteID) {
			continue
		}
		if !prepared {
			snapshot = buildJSReviewSnapshot(reqCtx, blocked)
			prepared = true
		}
		plan, err := jp.ExecuteReviewWithEnv(runCtx, script, snapshot, env)
		if err != nil {
			continue
		}
		if plan.Action == nil || action.Normalize(action.Type(*plan.Action)) != action.Allow {
			continue
		}
		message := ""
		if plan.Message != nil {
			message = *plan.Message
		}
		return true, reviewAllowResult(PhaseJSReview, script.ID(), script.Name(), message, blocked)
	}
	return false, action.Result{}
}

/**
 * buildJSReviewSnapshot 构造复核脚本可见的请求快照。
 *
 * 字段与数据面请求阶段的快照构造保持一致（同截断上限、同大小写头视图、
 * 同查询参数派生），并额外填充 verdict 原终态信息。
 */
func buildJSReviewSnapshot(reqCtx *pipeline.RequestCtx, blocked pipeline.BlockedEvent) jsplugin.RequestSnapshot {
	if reqCtx.QueryParams == nil && reqCtx.QueryValues == nil {
		rules.PopulateLuaQueryParams(reqCtx)
	}
	clientIP := ""
	if reqCtx.ClientIP != nil {
		clientIP = reqCtx.ClientIP.String()
	}
	return jsplugin.RequestSnapshot{
		RequestID:     reqCtx.RequestID,
		SiteID:        reqCtx.SiteID,
		Method:        reqCtx.Method,
		Path:          reqCtx.Path,
		RawQuery:      reqCtx.RawQuery,
		Host:          reqCtx.Host,
		ClientIP:      clientIP,
		UserAgent:     reqCtx.UserAgent,
		ContentType:   reqCtx.ContentType,
		Body:          string(reqCtx.Body),
		Headers:       maps.Clone(reqCtx.Headers),
		QueryParams:   maps.Clone(reqCtx.QueryParams),
		ContentLength: rules.BuildContentLength(reqCtx.Headers, len(reqCtx.Body)),
		BodyTruncated: len(reqCtx.Body) >= jsplugin.MaxRequestSnapshotBodyBytes,
		RawHeaders:    rules.BuildRawHeaders(reqCtx.Headers, reqCtx.HeaderKeys),
		OriginalPath:  rules.OriginalRequestPath(reqCtx),
		TLS:           reqCtx.PluginEnv.TLS,
		Geo:           reqCtx.PluginEnv.Geo,
		Verdict: &jsplugin.ReviewVerdict{
			Matched:      blocked.Matched,
			Phase:        blocked.Phase,
			Action:       blocked.Action,
			Category:     blocked.Category,
			RuleID:       blocked.RuleID,
			RuleIDStr:    blocked.RuleIDStr,
			RuleName:     blocked.RuleName,
			RuleDesc:     blocked.RuleDesc,
			MatchDesc:    blocked.MatchDesc,
			MatchSnippet: blocked.MatchSnippet,
			MatchScore:   blocked.MatchScore,
			MatchPart:    blocked.MatchPart,
			StatusCode:   blocked.StatusCode,
			RedirectTo:   blocked.RedirectTo,
			Tags:         append([]string(nil), blocked.Tags...),
		},
	}
}

/**
 * reviewAllowResult 构造复核放行的审计事件。
 *
 * 事件与既有命中事件同构：Phase 标记复核来源（lua_review/js_review），
 * RuleID/RuleIDStr 指向复核脚本，MatchDesc 同时保留原规则标识、原动作、
 * 脚本 id 与脚本 message，满足「审计可完整还原放行决策」的要求。
 */
func reviewAllowResult(phase string, scriptID uint, scriptName, message string, blocked pipeline.BlockedEvent) action.Result {
	ruleLabel := blocked.RuleIDStr
	if ruleLabel == "" && blocked.RuleID != 0 {
		ruleLabel = strconv.FormatUint(uint64(blocked.RuleID), 10)
	}
	if ruleLabel == "" {
		ruleLabel = "unknown"
	}
	detail := "review allow: original rule " + ruleLabel + " action " + blocked.Action +
		" by script #" + strconv.FormatUint(uint64(scriptID), 10)
	if message != "" {
		detail += ": " + message
	}
	return action.Result{
		Phase:     phase,
		RuleID:    scriptID,
		RuleIDStr: scriptName,
		Matched:   true,
		Category:  "plugin_review",
		MatchDesc: detail,
	}
}

type ProcessResult struct {
	Action      action.Result
	Site        *snapshot.SiteRuntime
	ObserveHits []action.Result
	Maintenance bool
}

func (e *Engine) processResolved(sn *snapshot.Snapshot, rt *snapshot.SiteRuntime, reqCtx *pipeline.RequestCtx) ProcessResult {
	if sn == nil || rt == nil {
		return ProcessResult{}
	}

	// 维护模式闸门：全局或按站点。
	if sn.Protection.MaintenanceGlobalEnabled || rt.MaintenanceEnabled {
		return ProcessResult{
			Action: action.Result{
				Type:      action.Intercept,
				Phase:     "maintenance",
				MatchDesc: "maintenance mode active",
				Matched:   true,
			},
			Site:        rt,
			Maintenance: true,
		}
	}

	// 使用预编译、预分区的规则（每个快照 revision、每个策略只编译一次）。
	cr := e.getCompiledRules(sn, rt)

	// 使用按站点生效的防护配置（全局与站点覆盖合并后的结果）。
	prot := &sn.Protection
	if rt.EffectiveProtection != nil {
		prot = rt.EffectiveProtection
	}

	// 预分配容量：最多 11 个阶段（IPReputation、AntiReplay、ACL、LuaPre、OWASP、
	// CVE、Bot、BrowserSign、RateLimit、Signature、Custom，按启用情况入链）。
	phases := e.getOrBuildPhases(sn, rt, cr, prot)

	// 脚本环境在阶段链执行前一次性填充：Geo 与 IP 声誉查询都有成本，不能
	// 让每个读取 env 的阶段各查一次。请求阶段 JS 在引擎之前执行，其环境由
	// 数据面单独构造。
	deps := e.loadPhaseDeps()
	reqCtx.PluginEnv = rules.BuildPluginEnv(reqCtx, rt, prot, deps.geoResolver, e.ipRep)
	// 脚本级 skip_phases 只过滤已构建的阶段链，不改变默认顺序表与启用条件；
	// 顺序指令随后在可跳过阶段的槽位上重排，安全闸门的位置不受影响。
	// 粘性顺序计划（order!）先落库——JS 请求阶段在引擎之前执行，其声明在
	// 这里进入计划存储；应用顺序为粘性计划 → 瞬时指令，瞬时表达本次请求
	// 的更具体要求，覆盖同名的粘性声明。
	phases = filterSkippedPhases(phases, reqCtx.SkipPhases)
	// 记录管道执行前的粘性声明指纹。第二次同步只在声明状态或内容变化时
	// 才有必要：未变化时重复调用要么是幂等重写（声明请求），要么是无
	// 副作用的读取（未声明请求）。绝大多数请求不带粘性指令，指纹提取
	// 对空指令列表是 O(0) 的尾部扫描。
	prevSticky, prevDeclared := reqCtx.StickyPhaseOrder()
	if plan, ok := e.syncScriptPlan(rt, reqCtx); ok {
		phases = pipeline.ApplyScriptOrder(phases, plan)
	}
	// 顺序指令统一走 pipeline.ApplyScriptOrder：瞬时 order= 与粘性 order! 在
	// hook 插入上必须同语义。此前的 reorderScriptedPhases 只在「已存在的阶段」
	// 之间做槽位重排，同一条 order=custom,hook_x,owasp 由 JS 请求阶段声明时
	// hook_x 被静默丢弃、由 Lua pre 中途声明时却被物化执行，形成「谁声明、
	// 何时声明决定 hook 是否生效」的分裂。ApplyScriptOrder 复用同一套
	// SplicePhaseNames + NewHookPhase，两条路径产出同一条链。
	phases = pipeline.ApplyScriptOrder(phases, reqCtx.PhaseOrder())

	// 拦截复核：仅当本站点存在启用的 review 脚本时才注入回调。无复核配置
	// 的站点在此只付出一次判断，管道内的复核挂在 nil 上快返，零额外分配。
	if e.reviewConfigured(sn, reqCtx.SiteID) {
		reqCtx.SetBlockedReviewer(e.reviewFn)
	}

	runResult := pipeline.Run(phases, reqCtx)
	res := runResult.Action
	// 观察命中回填到请求上下文：后置脚本（Lua post / JS post）要读全部观察
	// 命中做聚合判断，而管道返回的结果只在这一层可见。切片是只读共享。
	reqCtx.ObserveHits = runResult.ObserveHits

	// 检测降级清单在管道执行完才完整：写回脚本环境，供 post / review /
	// response 阶段脚本判断「内置检测是否被并发额度降级」，从而决定补位复核。
	// 请求阶段 JS 在引擎之前执行，读不到本次降级，这是「预检」的必然结果。
	reqCtx.PluginEnv = rules.WithDegradedPhases(reqCtx.PluginEnv, reqCtx.DetectionDegraded)

	// Lua pre 在管道中途声明粘性顺序时，Run 已按运行期指令重排本次请求；
	// 这里再同步一次是为了把声明持久化到后续请求。指纹（声明存在性与归一
	// 化内容）与管道执行前一致时跳过：未变化时重复调用要么是幂等重写
	// （声明请求，SetScriptPlan 自身也幂等），要么是无副作用读取（未声明
	// 请求）。声明的归一化产物由 NormalizePhaseOrder 新建，存储的快照按
	// 写时复制维护，两侧切片均不可变，指纹比较安全。绝大多数请求不带
	// 粘性指令，此处只剩一次对归一化指令列表的 O(0) 尾部扫描。
	if sticky, declared := reqCtx.StickyPhaseOrder(); declared != prevDeclared || !slices.Equal(sticky, prevSticky) {
		e.syncScriptPlan(rt, reqCtx)
	}

	// 后置策略（Lua post / JS post）在此执行而非作为管道阶段：管道遇终止
	// 动作即 return，挂在链尾的阶段永远读不到「已被拦截」的判定，也就无法
	// 实现「对特定误报放行」这一核心用例。放在这里才能拿到完整结果并覆盖它。
	//
	// 顺序固定为 Lua → JS：与复核、响应侧脚本的执行顺序一致（Lua 在前），
	// 且 JS 后置脚本能读到 Lua 后置脚本修正后的判定，与「后置脚本串行叠加」
	// 的语义一致。
	//
	// 复核放行后跳过 post 覆盖：review allow 表达「丢弃原终态直接走上游」，
	// 与内置 allow 短路同义，不能被自动策略再次拦回。
	if !runResult.ReviewAllowed {
		if lp := e.luaPlugins.Load(); lp != nil && lp.HasScripts(luaplugin.StagePost) {
			res = applyPostLuaDecision(lp, reqCtx, res)
		}
		res = applyPostJSDecision(e.jsPlugins.Load(), sn, reqCtx, res)
	}

	return ProcessResult{
		Action:      res,
		Site:        rt,
		ObserveHits: runResult.ObserveHits,
	}
}

/**
 * getCompiledRules 返回某站点预编译、预分区的规则，每个快照 revision、
 * 每个策略只编译一次。
 *
 * 热路径读取：单次 atomic.Pointer.Load()，不加锁、无争用。
 */
func (e *Engine) getCompiledRules(sn *snapshot.Snapshot, rt *snapshot.SiteRuntime) *compiledRules {
	rev := sn.Revision
	key := compiledRulesKey{siteID: rt.Site.ID, policyID: rt.PolicyID}

	// 无锁快路径：加载不可变快照并查缓存。
	snap := e.compiledPtr.Load()
	if snap.revision == rev {
		if cr, ok := snap.cache[key]; ok {
			return cr
		}
	}

	// 缓存未命中——编译规则（开销较大，但每个站点每个 revision 至多发生一次）。
	all := convertAndCompile(rt.Rules)
	cr := &compiledRules{}
	for i := range all {
		switch all[i].Phase {
		case "acl":
			cr.ACL = append(cr.ACL, all[i])
		case "signature":
			cr.Signature = append(cr.Signature, all[i])
		case "custom":
			cr.Custom = append(cr.Custom, all[i])
		}
	}

	// 串行化写入：先对不可变 map 做写时复制，再原子 Store。
	e.compiledWriteMu.Lock()
	current := e.compiledPtr.Load()
	var newCache map[compiledRulesKey]*compiledRules
	if current.revision != rev {
		// revision 已变化——从头重建。
		newCache = make(map[compiledRulesKey]*compiledRules)
	} else {
		// revision 相同——复制现有条目并加入新条目。
		newCache = make(map[compiledRulesKey]*compiledRules, len(current.cache)+1)
		for k, v := range current.cache {
			newCache[k] = v
		}
	}
	newCache[key] = cr
	e.compiledPtr.Store(&compiledSnapshot{revision: rev, cache: newCache})
	e.compiledWriteMu.Unlock()

	return cr
}

/**
 * getOrBuildPhases 返回给定站点的缓存阶段链，没有则构建一条。
 *
 * 执行顺序取生效防护配置的 phase_order；未配置时由 GetPhaseOrder 回退
 * DefaultPhaseOrder，未启用的阶段由构建表返回 nil 跳过。缓存键由按站点的
 * 阶段输入构成，并额外记录顺序指纹：只要快照 revision、生效防护配置指针、
 * 站点级阶段开关、Lua 代次与配置顺序不变，链就持续有效。
 *
 * 热路径读取：单次 atomic.Pointer.Load()，不加锁、无缓存行争用。
 */
func (e *Engine) getOrBuildPhases(sn *snapshot.Snapshot, rt *snapshot.SiteRuntime, cr *compiledRules, prot *store.ProtectionConfig) []pipeline.Phase {
	if e == nil {
		return nil
	}
	rev := sn.Revision
	key := phasesCacheKey{
		policyID:          rt.PolicyID,
		siteID:            rt.Site.ID,
		antiReplayEnabled: rt.AntiReplayEnabled,
	}
	lp := e.luaPlugins.Load()
	var luaRevision uint64
	if lp != nil {
		luaRevision = lp.Revision()
	}
	deps := e.loadPhaseDeps()

	// 无锁快路径。顺序指纹用配置顺序副本逐项比较：不分配、不归一化，
	// 又能发现「指针未变但顺序被原地改写」的过期缓存。
	snap := e.phasesPtr.Load()
	if snap.revision == rev {
		if entry, ok := snap.cache[key]; ok && entry.prot == prot && entry.lua == lp &&
			entry.luaRevision == luaRevision && entry.deps == deps && slices.Equal(entry.order, prot.PhaseOrder) {
			return entry.phases
		}
	}

	order := prot.GetPhaseOrder()
	phases := e.buildPhases(order, prot, rt, cr, deps, lp)

	// 串行化写入：先对不可变 map 做写时复制，再原子 Store。
	e.phasesWriteMu.Lock()
	current := e.phasesPtr.Load()
	var newCache map[phasesCacheKey]*phasesEntry
	if current.revision != rev {
		newCache = make(map[phasesCacheKey]*phasesEntry)
	} else {
		newCache = make(map[phasesCacheKey]*phasesEntry, len(current.cache)+1)
		for k, v := range current.cache {
			newCache[k] = v
		}
	}
	newCache[key] = &phasesEntry{
		prot:        prot,
		lua:         lp,
		luaRevision: luaRevision,
		deps:        deps,
		order:       append([]string(nil), prot.PhaseOrder...),
		phases:      phases,
	}
	e.phasesPtr.Store(&phasesSnapshot{revision: rev, cache: newCache})
	e.phasesWriteMu.Unlock()

	return phases
}

/**
 * filterSkippedPhases 过滤脚本声明跳过的阶段。
 *
 * 只做「按已构建阶段链的名字过滤」：不参与阶段构建、不改变默认顺序，也不
 * 影响启用条件。返回新切片，绝不就地修改缓存中的阶段链——同一站点的所有
 * 请求共享那条链，就地过滤会让跳过泄漏到其他请求。
 *
 * @param phases 已构建的阶段链。
 * @param skip 归一化后的跳过阶段列表。
 * @return 过滤后的阶段链；无需过滤时原样返回。
 */
func filterSkippedPhases(phases []pipeline.Phase, skip []string) []pipeline.Phase {
	if len(skip) == 0 || len(phases) == 0 {
		return phases
	}
	filtered := make([]pipeline.Phase, 0, len(phases))
	for _, phase := range phases {
		if phase == nil || pluginenv.IsSkipped(skip, phase.Name()) {
			continue
		}
		filtered = append(filtered, phase)
	}
	return filtered
}

/**
 * buildPhases 按给定顺序构建阶段链。
 *
 * 只做「按顺序取构建器 → 跳过未启用 → 按 phase 包跳过装饰器」，顺序本身
 * 完全由 order 决定，不再硬编码在这里。signature/custom 是用户自建规则，
 * 不参与按 phase 跳过（停用规则本身即可），故用 IsSkipPathPhaseKey 判定，
 * 与配置侧的白名单共用同一份定义。
 *
 * @param order 归一化后的阶段顺序。
 * @return 构建完成的阶段链。
 */
func (e *Engine) buildPhases(order []string, prot *store.ProtectionConfig, rt *snapshot.SiteRuntime, cr *compiledRules, deps *phaseRuntimeConfig, lp *luaplugin.Engine) []pipeline.Phase {
	builders := e.phaseBuilders(prot, rt, cr, deps, lp)
	skipMap := prot.GetSkipPathByPhase()
	// 四个检测阶段共享一份并发额度：每个阶段各建一个 limiter 会让实际
	// 并发上限随阶段数成倍放大，配置值就形同虚设。
	gate := detectionGateForConfig(prot)
	phases := make([]pipeline.Phase, 0, len(order))
	for _, name := range order {
		build, ok := builders[name]
		if !ok {
			continue
		}
		ph := build()
		if ph == nil {
			continue
		}
		if isDetectionGatedPhase(name) {
			ph = pipeline.NewDetectionGatePhase(ph, gate)
		}
		// 路径跳过装饰器必须在闸门外层：命中跳过时不应先抢额度再丢弃。
		if len(skipMap) > 0 && store.IsSkipPathPhaseKey(name) {
			ph = rules.NewSkipByPathPhase(ph, skipMap[name])
		}
		phases = append(phases, ph)
	}
	return phases
}

/**
 * detectionGatedPhaseNames 是共享检测并发闸门覆盖的阶段。
 *
 * 只收计算密集的检测阶段。限流阶段本身就在做配额控制，浏览器签名与访问
 * 控制开销极低，套闸门只会增加无谓等待。
 */
var detectionGatedPhaseNames = map[string]struct{}{
	rules.PhaseNameOWASPDefault: {},
	rules.PhaseNameCVEDetection: {},
	rules.PhaseNameBotDetection: {},
	rules.PhaseNameSignature:    {},
}

/**
 * isDetectionGatedPhase 报告阶段是否受检测并发闸门约束。
 *
 * @param name 阶段名。
 * @return 需要套闸门时为 true。
 */
func isDetectionGatedPhase(name string) bool {
	_, ok := detectionGatedPhaseNames[name]
	return ok
}

/**
 * detectionGateForConfig 按站点配置构造共享检测闸门。
 *
 * @param prot 生效保护配置。
 * @return 闸门实例；未启用或配置非法时为 nil，调用方据此零开销跳过。
 */
func detectionGateForConfig(prot *store.ProtectionConfig) *pipeline.ConcurrencyLimiter {
	if prot == nil {
		return nil
	}
	limit, wait := prot.EffectiveDetectionConcurrency()
	return pipeline.NewConcurrencyLimiter(limit, wait)
}

/**
 * phaseBuilders 返回「阶段名 → 构造闭包」的构建表。
 *
 * 闭包返回 nil 表示该阶段在当前配置下未启用（开关关闭或缺运行时依赖），
 * 由 buildPhases 跳过。本表只负责构造，不含任何顺序信息：启用条件与可配置
 * 顺序因此彼此独立，新增阶段只需在此登记并加入 DefaultPhaseOrder。
 *
 * @return 阶段名到构造闭包的映射。
 */
func (e *Engine) phaseBuilders(prot *store.ProtectionConfig, rt *snapshot.SiteRuntime, cr *compiledRules, deps *phaseRuntimeConfig, lp *luaplugin.Engine) map[string]func() pipeline.Phase {
	return map[string]func() pipeline.Phase{
		rules.PhaseNameIPReputation: func() pipeline.Phase {
			if e.ipRep == nil {
				return nil
			}
			return rules.NewIPReputationPhase(e.ipRep, rt.SiteIPWhitelist, rt.SiteIPBlacklist)
		},
		rules.PhaseNameAntiReplay: func() pipeline.Phase {
			if deps.antiReplay == nil || !rt.AntiReplayEnabled {
				return nil
			}
			return rules.NewAntiReplayPhase(deps.antiReplay)
		},
		rules.PhaseNameACL: func() pipeline.Phase {
			if len(cr.ACL) == 0 {
				return nil
			}
			return rules.NewACLPhasePrecompiled(cr.ACL)
		},
		// 前置 Lua 策略：默认位于 ACL 之后、OWASP 之前，可在昂贵检测前提早判定。
		// 后置策略不在此处——它需读到内置判定，见 applyPostLuaDecision。
		rules.PhaseNameLuaPre: func() pipeline.Phase {
			if lp == nil || !lp.HasScripts(luaplugin.StagePre) {
				return nil
			}
			return rules.NewLuaPhase(lp, luaplugin.StagePre)
		},
		rules.PhaseNameOWASPDefault: func() pipeline.Phase {
			if !prot.OWASPEnabled {
				return nil
			}
			return rules.NewOWASPPhase(prot)
		},
		rules.PhaseNameCVEDetection: func() pipeline.Phase {
			if !prot.CVEEnabled || e.cveDetector == nil {
				return nil
			}
			return rules.NewCVEPhase(prot, e.cveDetector)
		},
		rules.PhaseNameBotDetection: func() pipeline.Phase {
			if !prot.BotDetectionEnabled {
				return nil
			}
			// 行为模块需要限流窗口的请求计数；未启用限流时传 nil，行为分恒 0。
			var botLimiter ratelimit.RateLimiterBackend
			if deps.reqRateLimiter != nil && deps.reqRateLimiter.Enabled() {
				botLimiter = deps.reqRateLimiter
			}
			return rules.NewBotPhaseWithGeoAndLimiter(e.ipRep, deps.geoResolver, deps.botThreshold, botLimiter, prot.RequestRateLimitMax)
		},
		// 浏览器签名校验：对 API 特征请求校验页面挂载 JS 写入的短时效签名头。
		rules.PhaseNameBrowserSign: func() pipeline.Phase {
			if !prot.BrowserSignEnabled {
				return nil
			}
			return rules.NewBrowserSignPhase(prot)
		},
		rules.PhaseNameRateLimit: func() pipeline.Phase {
			if !prot.RequestRateLimitEnabled || deps.reqRateLimiter == nil {
				return nil
			}
			act := action.Type(prot.RequestRateLimitAction)
			return rules.NewReqRateLimitPhaseWithQuota(deps.reqRateLimiter, act, prot.RequestRateLimitWindow, prot.RequestRateLimitMax)
		},
		rules.PhaseNameSignature: func() pipeline.Phase {
			if len(cr.Signature) == 0 {
				return nil
			}
			return rules.NewSignaturePhasePrecompiled(cr.Signature)
		},
		rules.PhaseNameCustom: func() pipeline.Phase {
			if len(cr.Custom) == 0 {
				return nil
			}
			return rules.NewCustomPhasePrecompiled(cr.Custom)
		},
	}
}

// Process 让请求依次经过维护检查、站点解析与 WAF 管道。
func (e *Engine) Process(reqCtx *pipeline.RequestCtx) ProcessResult {
	sn := e.resolver.Snapshot()
	if sn == nil {
		return ProcessResult{}
	}

	rt, ok := sn.MatchSitePtr(reqCtx.Bind, reqCtx.Host)
	if !ok {
		return ProcessResult{}
	}
	return e.processResolved(sn, rt, reqCtx)
}

/**
 * ProcessResolved 为已完成站点解析的请求运行 WAF 管道。
 *
 * 数据面在预检查之前已解析过 bind+host，复用该结果可避免第二次 MatchSite
 * 查找及其附带的每请求拷贝。
 */
func (e *Engine) ProcessResolved(sn *snapshot.Snapshot, rt *snapshot.SiteRuntime, reqCtx *pipeline.RequestCtx) ProcessResult {
	return e.processResolved(sn, rt, reqCtx)
}

// Evaluate 只对已完成站点解析的请求运行 WAF 规则链（测试辅助方法）。
func (e *Engine) Evaluate(clientIP net.IP, path, rawQuery string, siteRules []snapshot.CompiledRule) action.Result {
	compiled := convertAndCompile(siteRules)
	ctx := &pipeline.RequestCtx{
		ClientIP: clientIP,
		Path:     path,
		RawQuery: rawQuery,
	}
	pipe := pipeline.New(
		rules.NewACLPhase(compiled),
		rules.NewSignaturePhase(compiled),
		rules.NewCustomPhase(compiled),
	)
	return pipe.Run(ctx).Action
}

func (e *Engine) Resolver() *sites.Resolver                    { return e.resolver }
func (e *Engine) ErrRateLimiter() ratelimit.RateLimiterBackend { return e.errRateLimiter }
func (e *Engine) CVEDetector() *cve.CVEDetector                { return e.cveDetector }
func (e *Engine) DropExecutor() *drop.DropExecutor             { return e.dropExecutor }
func (e *Engine) AntiReplay() *antireplay.AntiReplayManager {
	deps := e.loadPhaseDeps()
	if deps == nil {
		return nil
	}
	return deps.antiReplay
}
func (e *Engine) Escalation() *escalation.EscalationManager { return e.escalation }

// SetDropExecutor 为引擎挂载丢包执行器。
func (e *Engine) SetDropExecutor(d *drop.DropExecutor) {
	e.dropExecutor = d
}

// SetAntiReplayManager 为引擎挂载防重放管理器。
func (e *Engine) SetAntiReplayManager(m *antireplay.AntiReplayManager) {
	if e == nil {
		return
	}
	e.updatePhaseDeps(func(deps *phaseRuntimeConfig) {
		deps.antiReplay = m
	})
}

// SetEscalationManager 为引擎挂载分级升级管理器。
func (e *Engine) SetEscalationManager(m *escalation.EscalationManager) {
	e.escalation = m
}

// convertAndCompile 把快照里的 CompiledRule 转为引擎可直接使用的 rules.Compiled。
// 供 Evaluate（测试辅助）与 getCompiledRules（按快照缓存）共用。
func convertAndCompile(sr []snapshot.CompiledRule) []rules.Compiled {
	storeRules := make([]store.Rule, len(sr))
	for i, r := range sr {
		// 复合规则把原始 JSON 存进 arg，此处还原为原始 pattern。
		pattern := r.Kind + ":" + r.Arg
		if r.Kind == "compound" {
			pattern = r.Arg // 复合规则的 pattern 是原始 JSON，以 "{" 开头
		}
		storeRules[i] = store.Rule{
			Phase:       r.Phase,
			Pattern:     pattern,
			Action:      r.Action,
			Priority:    r.Priority,
			Enabled:     true,
			StatusCode:  r.StatusCode,
			RedirectTo:  r.RedirectTo,
			CaptchaType: r.CaptchaType,
		}
		storeRules[i].ID = r.ID
	}
	return rules.Compile(storeRules)
}
