package rules

import "My-OpenWaf/internal/store"

// 阶段名常量：取值与各 phase 的 Name() 完全一致。
//
// 权威定义在 store（配置校验与运行时构造共用同一份词汇表），此处仅转出别名，
// 使阶段构造代码与测试不必混用两个包的命名；同时 order.go 只做数据转发，
// 不含任何构造逻辑，避免与 engine 形成循环依赖。
const (
	PhaseNameIPReputation = store.PhaseNameIPReputation
	PhaseNameAntiReplay   = store.PhaseNameAntiReplay
	PhaseNameACL          = store.PhaseNameACL
	PhaseNameLuaPre       = store.PhaseNameLuaPre
	PhaseNameOWASPDefault = store.PhaseNameOWASPDefault
	PhaseNameCVEDetection = store.PhaseNameCVEDetection
	PhaseNameBotDetection = store.PhaseNameBotDetection
	PhaseNameBrowserSign  = store.PhaseNameBrowserSign
	PhaseNameRateLimit    = store.PhaseNameRateLimit
	PhaseNameSignature    = store.PhaseNameSignature
	PhaseNameCustom       = store.PhaseNameCustom
)

/**
 * DefaultPhaseOrder 返回默认的阶段执行顺序。
 *
 * acl 在 anti_replay 之前：用户放白/拉黑规则先于防重放生效（权威定义见
 * store.DefaultPhaseOrder）；每次调用返回新切片。
 *
 * @return 默认阶段顺序。
 */
func DefaultPhaseOrder() []string {
	return store.DefaultPhaseOrder()
}

/**
 * NormalizePhaseOrder 归一化阶段执行顺序：过滤未知/空白/重复项，把未列出的
 * 阶段补到其默认前驱之后，保证所有阶段仍然参与执行。
 *
 * 实现位于 store（见 store.NormalizePhaseOrder）：配置模型与运行时构建必须
 * 共用同一份规则，否则「存进去的顺序」与「跑起来的顺序」会不一致。
 *
 * @param custom 用户配置的阶段顺序，可为 nil。
 * @return 归一化后的顺序。
 */
func NormalizePhaseOrder(custom []string) []string {
	return store.NormalizePhaseOrder(custom)
}
