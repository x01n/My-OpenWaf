package pluginenv

import (
	"slices"
	"strings"
)

/**
 * 脚本可跳过的阶段名。取值与各 phase 的 Name() 逐字一致。
 *
 * 白名单只开放内置检测阶段：ip_reputation / anti_replay / acl 属于访问控制
 * 前置闸门，lua_pre / lua_post / lua_response 是脚本自身，browser_sign 是
 * 浏览器完整性校验。跳过它们会让「脚本级跳过」变成绕过安全边界。
 *
 * 本包保持零依赖，因此这里仍以字面量声明；与 store 侧运营白名单
 * （phaseOrderSkippablePhases）的逐项一致性由 store 包内守卫测试
 * TestPhaseOrderSkippableMatchesScriptWhitelist 锁定，任一侧变更而另一侧
 * 未跟进都会让测试失败。
 */
const (
	SkipPhaseOWASPDefault = "owasp_default"
	SkipPhaseCVEDetection = "cve_detection"
	SkipPhaseBotDetection = "bot_detection"
	SkipPhaseRateLimit    = "rate_limit"
	SkipPhaseSignature    = "signature"
	SkipPhaseCustom       = "custom"
)

/**
 * 响应侧脚本阶段名。取值与 internal/proxy 的 responseStage* 常量逐字一致。
 *
 * 响应管道里的三个阶段由脚本控制相对顺序：默认 js_plugin_response →
 * lua_post → lua_response，脚本可用 order= / order! 指令声明重排。动态保护
 * 与 HTML→Markdown 是表示转换，固定在管道两端，不参与重排。
 *
 * 本包保持零依赖，因此这里以字面量声明；与 proxy 常量的一致性由 proxy
 * 包内的守卫测试锁定，任一侧变更而另一侧未跟进都会让测试失败。
 */
const (
	ResponsePhaseJSPluginResponse = "js_plugin_response"
	ResponsePhaseLuaPost          = "lua_post"
	ResponsePhaseLuaResponse      = "lua_response"
)

/**
 * phaseOrderDirectivePrefix 是阶段顺序指令的固定前缀。
 *
 * 顺序调整必须复用既有的 skip_phases 通道：数据面的脚本调用点与 Lua 阶段
 * 适配层只负责把 []string 交给 pipeline.RequestCtx.SetSkipPhases，新增独立
 * 字段会扩散到不可修改的数据面文件。指令因此编码为列表中的一项。
 */
const phaseOrderDirectivePrefix = "order="

/**
 * phaseOrderStickyPrefix 是粘性顺序指令的固定前缀。
 *
 * 粘性指令与瞬时指令走同一条 skip_phases 通道，差别只在语义：order= 只对
 * 当前请求生效，order! 在本次请求立即生效之外还会被引擎写入按站点/策略
 * 持久化的脚本顺序计划，后续请求继承。空内容（"order!"）表示清除
 * 已持久化的计划、恢复默认顺序——清除也需要一个显式信号，不能依赖
 * 「没有指令」来区分「未声明」与「想恢复默认」。
 */
const phaseOrderStickyPrefix = "order!"

/**
 * hookNamePrefix 是脚本声明的自定义 hook 点名前缀。
 *
 * hook 是脚本可插入检测区段的具名途经检查点：它不产生判决（pipeline
 * 以 HookPhase 物化），作用是给「脚本驱动的检测顺序」一个可引用的锚点，
 * 后续脚本可以把阶段排到 hook 前后，或让 hook 出现/消失以表达策略状态。
 * hook 名必须小写字母数字下划线，长度受限，避免脚本拿任意长字符串污染
 * 阶段链与日志。
 */
const hookNamePrefix = "hook_"

// MaxHookNameBytes 是单个 hook 名的长度上限（含前缀）。
const MaxHookNameBytes = 32

/**
 * HookNamePrefix 返回 hook 点名的固定前缀。
 *
 * 导出给管理端校验复用；运行时判定请直接用 IsHookName，避免在两处重复
 * 书写前缀字面量。
 *
 * @return hook 名前缀 "hook_"。
 */
func HookNamePrefix() string {
	return hookNamePrefix
}

// MaxPhaseOrderDirectiveBytes 是单条顺序指令的体积上限。
//
// 六個白名单阶段名加上前缀与分隔符约 75 字节，留出余量后取 256：足够容纳
// 未来更长的阶段名，又能挡住异常大列表进入热路径。
const MaxPhaseOrderDirectiveBytes = 256

/**
 * SkipPhaseWhitelist 返回脚本可跳过的阶段名白名单，按检测成本从高到低排列。
 *
 * @return 白名单副本，调用方可安全修改。
 */
func SkipPhaseWhitelist() []string {
	return []string{
		SkipPhaseOWASPDefault,
		SkipPhaseCVEDetection,
		SkipPhaseBotDetection,
		SkipPhaseRateLimit,
		SkipPhaseSignature,
		SkipPhaseCustom,
	}
}

/**
 * IsSkipPhase 报告阶段名是否在白名单内。
 *
 * @param name 阶段名，大小写不敏感。
 * @return 可跳过时为 true。
 */
func IsSkipPhase(name string) bool {
	name = strings.ToLower(strings.TrimSpace(name))
	for _, allowed := range SkipPhaseWhitelist() {
		if name == allowed {
			return true
		}
	}
	return false
}

/**
 * ResponsePhaseWhitelist 返回脚本可重排的响应阶段名，按默认执行顺序排列。
 *
 * @return 白名单副本，调用方可安全修改。
 */
func ResponsePhaseWhitelist() []string {
	return []string{
		ResponsePhaseJSPluginResponse,
		ResponsePhaseLuaPost,
		ResponsePhaseLuaResponse,
	}
}

/**
 * IsResponsePhase 报告名字是否为响应侧脚本阶段名。
 *
 * @param name 阶段名，大小写不敏感。
 * @return 可重排时为 true。
 */
func IsResponsePhase(name string) bool {
	name = strings.ToLower(strings.TrimSpace(name))
	for _, allowed := range ResponsePhaseWhitelist() {
		if name == allowed {
			return true
		}
	}
	return false
}

/**
 * NormalizeResponsePhaseOrder 从顺序指令中提取响应阶段子集。
 *
 * 与 NormalizePhaseOrder 平行：只保留响应阶段名，去空白、小写归一、去重并
 * 保持首次出现的顺序。指令里混入的请求阶段名与 hook 名被忽略，不会污染
 * 响应管道；反之响应阶段名出现在请求阶段顺序里对请求侧也无影响（槽位重排
 * 只收集阶段链里实际存在的名字）。
 *
 * @param order 脚本声明的阶段顺序。
 * @return 归一化后的响应阶段顺序；没有合法项时返回 nil。
 */
func NormalizeResponsePhaseOrder(order []string) []string {
	if len(order) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(order))
	out := make([]string, 0, len(order))
	for _, raw := range order {
		name := strings.ToLower(strings.TrimSpace(raw))
		if !IsResponsePhase(name) {
			continue
		}
		if _, dup := seen[name]; dup {
			continue
		}
		seen[name] = struct{}{}
		out = append(out, name)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

/**
 * NormalizeSkipPhases 归一化脚本声明的跳过阶段与顺序指令。
 *
 * 处理规则：
 *   - 去空白、小写归一、过滤白名单外的值与重复项，保持首次出现的顺序；
 *   - order=... 形式的条目解析为阶段顺序，只保留白名单内或合法 hook 名
 *     且不重复的项；
 *   - order!... 形式的条目是粘性顺序指令：内容与瞬时常量同样归一化，但
 *     指令原文本身被保留（含空内容——空粘性指令是「清除持久计划」的显式
 *     信号，不能被当作非法值丢弃）；有内容但归一化后无合法项时整条忽略，
 *     避免脚本笔误把已有计划误清空；
 *   - 多条同型顺序指令以最后一条为准，与「后执行的脚本覆盖先前脚本」一致；
 *   - 瞬时指令中的阶段不足两个时丢弃，单项顺序没有调整意义；粘性指令
 *     允许单项（顺序计划可以只声明一个 hook 位置调整）。
 *
 * 空输入返回 nil——默认不跳过、不重排，存量脚本行为不变。
 *
 * @param phases 脚本声明的阶段名与顺序指令列表。
 * @return 归一化后的列表；没有合法项时返回 nil。
 */
func NormalizeSkipPhases(phases []string) []string {
	if len(phases) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(phases))
	out := make([]string, 0, len(phases))
	var order []string
	var sticky string
	for _, raw := range phases {
		item := strings.TrimSpace(raw)
		if item == "" {
			continue
		}
		if rest, ok := cutStickyOrderDirective(item); ok {
			normalized := NormalizePhaseOrder(strings.Split(rest, ","))
			if strings.TrimSpace(rest) != "" && len(normalized) == 0 {
				// 有内容但归一化后无合法项：整条忽略，避免脚本笔误把已有
				// 计划误清空。只有原始内容为空（或纯空白）的 order! 才是
				// 「清除持久计划」的显式信号。
				continue
			}
			// 只保留归一化后的规范形态；内容为空是合法的「清除」信号。
			sticky = FormatStickyPhaseOrder(normalized)
			continue
		}
		if rest, ok := cutPhaseOrderDirective(item); ok {
			if normalized := NormalizePhaseOrder(strings.Split(rest, ",")); len(normalized) > 1 {
				order = normalized
			}
			continue
		}
		name := strings.ToLower(item)
		if !IsSkipPhase(name) {
			continue
		}
		if _, dup := seen[name]; dup {
			continue
		}
		seen[name] = struct{}{}
		out = append(out, name)
	}
	if len(order) > 1 {
		out = append(out, FormatPhaseOrder(order))
	}
	if sticky != "" {
		out = append(out, sticky)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

/**
 * IsSkipped 报告给定阶段名是否在跳过列表中。
 *
 * 列表中的顺序指令不会被误判为阶段名；本函数为热路径提供零分配的线性
 * 判断，列表长度上限为白名单长度加一条指令，不值得建 map。
 *
 * @param phases 归一化后的跳过列表。
 * @param name 待判断的阶段名。
 * @return 命中跳过列表时为 true。
 */
func IsSkipped(phases []string, name string) bool {
	for _, phase := range phases {
		if phase == name {
			return true
		}
	}
	return false
}

/**
 * NormalizePhaseOrder 归一化阶段顺序列表。
 *
 * 只保留白名单内的阶段名与合法 hook 名，去空白、小写归一、去重并保持首次
 * 出现的顺序。白名单外阶段不报错：顺序调整是性能优化，拼错的阶段名不应让
 * 整份脚本输出失效。
 *
 * @param order 脚本声明的阶段顺序。
 * @return 归一化后的顺序；没有合法项时返回 nil。
 */
func NormalizePhaseOrder(order []string) []string {
	if len(order) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(order))
	out := make([]string, 0, len(order))
	for _, raw := range order {
		name := strings.ToLower(strings.TrimSpace(raw))
		// 响应阶段名与请求阶段名共用同一条 order= / order! 通道：请求侧消费
		// 点按槽位重排只收集阶段链里实际存在的名字，响应阶段名对请求链无影响；
		// 响应侧消费点用 NormalizeResponsePhaseOrder 取出自己关心的子集。
		if !IsSkipPhase(name) && !IsHookName(name) && !IsResponsePhase(name) {
			continue
		}
		if _, dup := seen[name]; dup {
			continue
		}
		seen[name] = struct{}{}
		out = append(out, name)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

/**
 * IsHookName 报告名字是否为合法 hook 点。
 *
 * hook 名以 hook_ 前缀开头，只含小写字母、数字与下划线，总长不超过
 * MaxHookNameBytes。合法 hook 名在顺序指令中与白名单阶段地位相同。
 *
 * @param name 待判定名字。
 * @return 合法 hook 名为 true。
 */
func IsHookName(name string) bool {
	if len(name) <= len(hookNamePrefix) || len(name) > MaxHookNameBytes {
		return false
	}
	if !strings.HasPrefix(name, hookNamePrefix) {
		return false
	}
	for i := len(hookNamePrefix); i < len(name); i++ {
		c := name[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '_':
		default:
			return false
		}
	}
	return true
}

/**
 * FormatPhaseOrder 把阶段顺序编码为一条可直接放入 skip_phases 的指令。
 *
 * 调用方应保证 order 已经过 NormalizePhaseOrder；本函数只负责拼接，不再
 * 过滤，以免在热路径上重复校验。
 *
 * @param order 归一化后的阶段顺序。
 * @return order=a,b,c 形式的指令；空输入返回空串。
 */
func FormatPhaseOrder(order []string) string {
	if len(order) == 0 {
		return ""
	}
	return phaseOrderDirectivePrefix + strings.Join(order, ",")
}

/**
 * FormatStickyPhaseOrder 把阶段顺序编码为粘性指令。
 *
 * 与 FormatPhaseOrder 的唯一差异：空顺序也产出 "order!" 而不是空串——
 * 空内容在粘性通道里是「清除持久计划」的显式信号，需要能表达。
 *
 * @param order 归一化后的阶段顺序（可为空/ nil）。
 * @return order!=a,b,c 形式的指令；空顺序返回 "order!"。
 */
func FormatStickyPhaseOrder(order []string) string {
	if len(order) == 0 {
		return phaseOrderStickyPrefix
	}
	return phaseOrderStickyPrefix + strings.Join(order, ",")
}

/**
 * SplitPhaseOrderDirective 解析条目是否为阶段顺序指令。
 *
 * 供管理端校验复用：数据面热路径仍走内部 cut* 助手，本函数只暴露「条目
 * 是否为指令、指令值、是否粘性」的判定，避免调用方重复书写 order=/
 * order! 字面量而形成第二份词汇表。
 *
 * @param item 待解析条目，可含首尾空白。
 * @return value 指令值（可为空，空粘性指令是合法的清除信号）、
 *         sticky 是否为粘性指令、ok 是否命中指令前缀（大小写不敏感）。
 */
func SplitPhaseOrderDirective(item string) (value string, sticky bool, ok bool) {
	trimmed := strings.TrimSpace(item)
	if rest, hit := cutStickyOrderDirective(trimmed); hit {
		return rest, true, true
	}
	if rest, hit := cutPhaseOrderDirective(trimmed); hit {
		return rest, false, true
	}
	return "", false, false
}

/**
 * PhaseOrderFromDirectives 从归一化后的跳过列表中提取最后一条瞬时指令。
 *
 * 多条指令以最后一条为准：`SetSkipPhases` 合并多个脚本的输出时，后执行
 * 脚本的指令排在列表末尾，天然形成覆盖语义。
 *
 * @param phases 归一化后的跳过列表。
 * @return 顺序指令中的阶段名；没有有效指令时返回 nil。
 */
func PhaseOrderFromDirectives(phases []string) []string {
	var order []string
	for _, raw := range phases {
		rest, ok := cutPhaseOrderDirective(strings.TrimSpace(raw))
		if !ok {
			continue
		}
		if normalized := NormalizePhaseOrder(strings.Split(rest, ",")); len(normalized) > 1 {
			order = normalized
		}
	}
	return order
}

/**
 * StickyPhaseOrderFromDirectives 从归一化后的跳过列表中提取最后一条粘性
 * 指令（order!...）。
 *
 * 与 PhaseOrderFromDirectives 相对：粘性指令是脚本对「后续请求也生效」的
 * 顺序计划的声明。返回的 ok 为 true 表示存在粘性指令——即使其内容为空
 * （"order!"），因为空内容表达「清除已持久化计划」的意图，与「未声明」
 * 必须可区分。
 *
 * @param phases 归一化后的跳过列表。
 * @return 归一化后的粘性顺序与是否存在粘性指令。
 */
func StickyPhaseOrderFromDirectives(phases []string) ([]string, bool) {
	var order []string
	found := false
	for _, raw := range phases {
		rest, ok := cutStickyOrderDirective(strings.TrimSpace(raw))
		if !ok {
			continue
		}
		found = true
		order = NormalizePhaseOrder(strings.Split(rest, ","))
	}
	return order, found
}

/**
 * cutStickyOrderDirective 判断条目是否为粘性顺序指令并返回其值部分。
 *
 * 前缀匹配对内容不做约束：空值与非法项统一交给 NormalizePhaseOrder 过滤，
 * 这里只需要与瞬时前缀（order=）严格区分。
 *
 * @param item 去除首尾空白后的条目。
 * @return 指令值与是否命中；前缀大小写不敏感。
 */
func cutStickyOrderDirective(item string) (string, bool) {
	if len(item) < len(phaseOrderStickyPrefix) {
		return "", false
	}
	if !strings.EqualFold(item[:len(phaseOrderStickyPrefix)], phaseOrderStickyPrefix) {
		return "", false
	}
	return item[len(phaseOrderStickyPrefix):], true
}

/**
 * ReorderPhaseNames 按顺序指令调整阶段名的相对顺序。
 *
 * 语义是「槽位重排」：只收集指令中实际存在于阶段链里的阶段，把它们当前
 * 占据的位置按指令顺序重新填充。未列出的阶段保持原位置，因此重排不会把
 * 检测阶段挪到访问控制闸门之前，也不会改变未声明阶段的相对顺序。
 *
 * 例：[owasp, cve, bot, custom] + order=custom,owasp
 *     → [custom, cve, bot, owasp]（位置 0 与 3 被重新填充）
 *
 * @param names 当前阶段链的名称序列。
 * @param order 归一化后的阶段顺序。
 * @return 重排后的名称序列；无需调整时原样返回。
 */
func ReorderPhaseNames(names []string, order []string) []string {
	if len(order) < 2 || len(names) == 0 {
		return names
	}
	wanted := make(map[string]struct{}, len(order))
	for _, name := range order {
		wanted[name] = struct{}{}
	}
	positions := make([]int, 0, len(order))
	present := make(map[string]struct{}, len(order))
	for i, name := range names {
		if _, ok := wanted[name]; !ok {
			continue
		}
		positions = append(positions, i)
		present[name] = struct{}{}
	}
	if len(positions) < 2 {
		return names
	}
	ordered := make([]string, 0, len(positions))
	for _, name := range order {
		if _, ok := present[name]; !ok {
			continue
		}
		ordered = append(ordered, name)
		delete(present, name)
	}
	if len(ordered) != len(positions) {
		return names
	}
	out := append([]string(nil), names...)
	for i, position := range positions {
		out[position] = ordered[i]
	}
	return out
}

/**
 * SplicePhaseNames 应用脚本顺序指令（可能含 hook 名）到阶段名序列。
 *
 * 两段式语义：
 *  1. 白名单阶段部分沿用 ReorderPhaseNames 的槽位重排，未列出的阶段与
 *     安全闸门位置不变；
 *  2. hook 点按指令中的相对位置插入：紧随其前一个已列出的名字（阶段名或
 *     hook 名）之后；没有前置已列出名字时插入链首。同名 hook 去重，以
 *     指令中出现位置为准。
 *
 * hook 名本身可以不在 names 中出现——这正是一处"插入"。返回新切片，
 * 调用方缓存的阶段链不会被就地改写；顺序未变化时原样返回输入以避免分配。
 *
 * 例：[owasp, cve, bot, custom] + order=custom,hook_check,owasp
 *     → reorder 后 [custom, cve, bot, owasp]，hook_check 紧随 custom
 *     → [custom, hook_check, cve, bot, owasp]
 *
 * @param names 当前阶段链的名称序列。
 * @param order 归一化后的顺序（含合法 hook 名）。
 * @return 应用后的名称序列。
 */
func SplicePhaseNames(names []string, order []string) []string {
	if len(order) == 0 || len(names) == 0 {
		return names
	}
	var known []string
	hasHooks := false
	for _, name := range order {
		if IsHookName(name) {
			hasHooks = true
			continue
		}
		known = append(known, name)
	}
	if !hasHooks {
		// 无 hook 时语义与槽位重排完全一致；无变化时原样返回输入，
		// 兑现「顺序未变化时原样返回以避免分配」的契约。
		reordered := ReorderPhaseNames(names, known)
		if slices.Equal(reordered, names) {
			return names
		}
		return reordered
	}

	// 有 hook 时需要增删元素，先把结果脱离调用方切片，避免写穿共享底数组。
	out := append([]string(nil), ReorderPhaseNames(names, known)...)

	// 按指令出现顺序逐个放置 hook：先移除旧的同名项，再插到锚点之后。
	for i, name := range order {
		if !IsHookName(name) {
			continue
		}
		out = removeName(out, name)
		anchor := anchorForName(order, i)
		switch {
		case anchor != "" && nameIndex(out, anchor) >= 0:
			out = insertNameAfter(out, nameIndex(out, anchor), name)
		default:
			out = insertNameAt(out, 0, name)
		}
	}
	if slices.Equal(out, names) {
		return names
	}
	return out
}

// anchorForName 返回顺序指令中给定位置 hook 的前置锚点名；没有前置名时
// 返回空串（此时 hook 插到链首）。
func anchorForName(order []string, index int) string {
	if index <= 0 {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(order[index-1]))
}

// nameIndex 返回名字在序列中的下标；不存在时返回 -1。
func nameIndex(names []string, name string) int {
	for i, n := range names {
		if n == name {
			return i
		}
	}
	return -1
}

// removeName 移除序列中指定名字的所有出现。
func removeName(names []string, name string) []string {
	kept := names[:0]
	for _, n := range names {
		if n != name {
			kept = append(kept, n)
		}
	}
	return kept
}

// insertNameAfter 把名字插入到给定下标之后。
func insertNameAfter(names []string, at int, name string) []string {
	names = append(names, "")
	copy(names[at+2:], names[at+1:])
	names[at+1] = name
	return names
}

// insertNameAt 把名字插入到给定下标处。
func insertNameAt(names []string, at int, name string) []string {
	names = append(names, "")
	copy(names[at+1:], names[at:])
	names[at] = name
	return names
}

/**
 * cutPhaseOrderDirective 判断条目是否为顺序指令并返回其值部分。
 *
 * @param item 去除首尾空白后的条目。
 * @return 指令值与是否命中；前缀大小写不敏感。
 */
func cutPhaseOrderDirective(item string) (string, bool) {
	if len(item) < len(phaseOrderDirectivePrefix) {
		return "", false
	}
	if !strings.EqualFold(item[:len(phaseOrderDirectivePrefix)], phaseOrderDirectivePrefix) {
		return "", false
	}
	return item[len(phaseOrderDirectivePrefix):], true
}
