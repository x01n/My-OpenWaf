package store

import (
	"fmt"
	"strings"
)

// 阶段名常量。取值逐字符取自各 phase 的 Name() 返回值。
//
// 定义在 store 而不是 internal/core/rules，是因为配置校验（phase_order /
// skip_path_by_phase）与运行时阶段构造必须共用同一份词汇表，而 rules 已依赖
// store，反向引用会成环；rules 侧以常量别名转出，不重复写字面量。
const (
	PhaseNameIPReputation = "ip_reputation"
	PhaseNameAntiReplay   = "anti_replay"
	PhaseNameACL          = "acl"
	PhaseNameLuaPre       = "lua_pre"
	PhaseNameOWASPDefault = "owasp_default"
	PhaseNameCVEDetection = "cve_detection"
	PhaseNameBotDetection = "bot_detection"
	PhaseNameBrowserSign  = "browser_sign"
	PhaseNameRateLimit    = "rate_limit"
	PhaseNameSignature    = "signature"
	PhaseNameCustom       = "custom"
)

/**
 * DefaultPhaseOrder 返回默认的检测阶段执行顺序。
 *
 * acl 排在 anti_replay 之前：用户放白/拉黑规则是最高优先级，必须在防重放
 * 等检测之前短路。其余阶段的相对次序与可配置顺序引入之前的硬编码顺序
 * 逐项一致，保证未配置 phase_order 的存量部署除「acl 提前」外行为不变。
 * 每次调用返回新切片，调用方可安全修改返回值而不影响后续调用。
 *
 * @return 默认阶段顺序。
 */
func DefaultPhaseOrder() []string {
	return []string{
		PhaseNameIPReputation,
		PhaseNameACL,
		PhaseNameAntiReplay,
		PhaseNameLuaPre,
		PhaseNameOWASPDefault,
		PhaseNameCVEDetection,
		PhaseNameBotDetection,
		PhaseNameBrowserSign,
		PhaseNameRateLimit,
		PhaseNameSignature,
		PhaseNameCustom,
	}
}

/**
 * NormalizePhaseOrder 归一化阶段执行顺序。
 *
 * 处理规则：
 *   - 过滤未知阶段名、空白项与重复项（首个出现的位置生效）；
 *   - custom 中未出现的阶段插入到「其默认前驱之后」，前驱同样缺失时先补前驱；
 *   - custom 为空或全部为非法项时返回 DefaultPhaseOrder()。
 *
 * 缺省补齐而非直接丢弃，是为了避免漏配一个阶段就让某道检测整体失效：归一化
 * 结果永远包含全部 11 个阶段，未启用的阶段由构建表在运行时跳过。
 *
 * @param custom 用户配置的阶段顺序，可为 nil。
 * @return 归一化后的顺序，长度恒为 11。
 */
func NormalizePhaseOrder(custom []string) []string {
	defaults := DefaultPhaseOrder()
	if len(custom) == 0 {
		return defaults
	}

	known := make(map[string]struct{}, len(defaults))
	for _, name := range defaults {
		known[name] = struct{}{}
	}

	seen := make(map[string]struct{}, len(defaults))
	out := make([]string, 0, len(defaults))
	for _, raw := range custom {
		name := strings.TrimSpace(raw)
		if _, ok := known[name]; !ok {
			continue
		}
		if _, dup := seen[name]; dup {
			continue
		}
		seen[name] = struct{}{}
		out = append(out, name)
	}
	if len(out) == 0 {
		return defaults
	}

	for i, name := range defaults {
		if _, ok := seen[name]; ok {
			continue
		}
		// 插入到最近的、已在结果中的默认前驱之后；没有前驱时放在最前。
		at := 0
		for j := i - 1; j >= 0; j-- {
			if pos := indexPhaseName(out, defaults[j]); pos >= 0 {
				at = pos + 1
				break
			}
		}
		out = append(out, "")
		copy(out[at+1:], out[at:])
		out[at] = name
	}
	return out
}

// phaseOrderSecurityGates 是必须保持默认相对次序的安全闸门阶段。
// 这些阶段负责准入判定，顺序被打乱会让可跳过的检测阶段绕到它们前面。
// 列表本身按新默认次序排列（acl 在 anti_replay 之前）；二者之间的先后
// 另由 phaseOrderStrictGatePairs 做兼容处理，不在此强制。
var phaseOrderSecurityGates = []string{
	PhaseNameIPReputation,
	PhaseNameACL,
	PhaseNameAntiReplay,
	PhaseNameBrowserSign,
}

// phaseOrderStrictGatePairs 是必须严格保持「前者在后者之前」的闸门对。
//
// acl 与 anti_replay 刻意不列入：新默认顺序 acl 在前（用户放白/拉黑规则
// 先于防重放生效），存量已持久化配置可能仍是 anti_replay 在前，两种相对
// 次序均合法，不做强制迁移。二者都被 ip_reputation 与 browser_sign 夹在
// 中间，闸门不越位的性质不受影响。
var phaseOrderStrictGatePairs = [][2]string{
	{PhaseNameIPReputation, PhaseNameACL},
	{PhaseNameIPReputation, PhaseNameAntiReplay},
	{PhaseNameACL, PhaseNameBrowserSign},
	{PhaseNameAntiReplay, PhaseNameBrowserSign},
}

// phaseOrderSkippablePhases 是允许运营跳过的检测阶段。
var phaseOrderSkippablePhases = []string{
	PhaseNameOWASPDefault,
	PhaseNameCVEDetection,
	PhaseNameBotDetection,
	PhaseNameRateLimit,
	PhaseNameSignature,
	PhaseNameCustom,
}

/**
 * ValidatePhaseOrder 校验管理端提交的阶段顺序，并返回归一化结果。
 *
 * 与 NormalizePhaseOrder 的分工：本函数把「未知成员」「重复成员」和
 * 「安全闸门换位」视为硬错误，供管理端写入路径返回 400；运行时读取仍然
 * 走 NormalizePhaseOrder 的容错语义，既有部署行为不变。
 *
 * 安全闸门以默认顺序为基线校验：
 *   - 除 acl 与 anti_replay 外，闸门之间的相对次序必须与默认顺序一致；
 *   - acl 与 anti_replay 的相对次序兼容新旧两种合法顺序：新默认 acl 在前
 *     （用户放白/拉黑规则先于防重放生效），已持久化旧配置的 anti_replay
 *     在前同样接受，不做强制迁移；
 *   - 任意闸门不得被移动到「默认排在其后」的可跳过检测阶段之后。
 *
 * 默认顺序天然满足这些规则，因此空配置与默认配置不会被误拒。
 *
 * @param custom 管理端提交的阶段顺序。
 * @return 归一化后的顺序；校验失败时返回 nil 与具体错误。
 */
func ValidatePhaseOrder(custom []string) ([]string, error) {
	if len(custom) == 0 {
		return DefaultPhaseOrder(), nil
	}

	defaults := DefaultPhaseOrder()
	known := make(map[string]struct{}, len(defaults))
	for _, name := range defaults {
		known[name] = struct{}{}
	}
	seen := make(map[string]struct{}, len(custom))
	for _, raw := range custom {
		name := strings.TrimSpace(raw)
		if _, ok := known[name]; !ok {
			return nil, fmt.Errorf("phase_order contains unknown phase %q", name)
		}
		if _, dup := seen[name]; dup {
			return nil, fmt.Errorf("phase_order contains duplicate phase %q", name)
		}
		seen[name] = struct{}{}
	}

	order := NormalizePhaseOrder(custom)
	if err := validatePhaseOrderGates(order); err != nil {
		return nil, err
	}
	return order, nil
}

// validatePhaseOrderGates 校验安全闸门在归一化顺序中的位置。
// order 必须包含全部 11 个阶段（ValidatePhaseOrder 的调用前提）。
func validatePhaseOrderGates(order []string) error {
	defaults := DefaultPhaseOrder()
	for _, pair := range phaseOrderStrictGatePairs {
		prev, cur := pair[0], pair[1]
		if indexPhaseName(order, prev) > indexPhaseName(order, cur) {
			return fmt.Errorf("phase_order must keep %s before %s", prev, cur)
		}
	}
	for _, gate := range phaseOrderSecurityGates {
		gateDefault := indexPhaseName(defaults, gate)
		for _, phase := range phaseOrderSkippablePhases {
			// 默认就排在闸门之前的阶段允许保持原位或继续提前。
			if indexPhaseName(defaults, phase) < gateDefault {
				continue
			}
			if indexPhaseName(order, phase) < indexPhaseName(order, gate) {
				return fmt.Errorf("phase_order must keep %s before %s", gate, phase)
			}
		}
	}
	return nil
}

// indexPhaseName 返回 name 在 order 中的下标，不存在时返回 -1。
func indexPhaseName(order []string, name string) int {
	for i := range order {
		if order[i] == name {
			return i
		}
	}
	return -1
}
