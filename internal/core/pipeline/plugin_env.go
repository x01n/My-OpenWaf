package pipeline

import "My-OpenWaf/internal/pluginenv"

/**
 * SetSkipPhases 归一化并保存脚本声明的跳过阶段与顺序指令。
 *
 * 归一化在入口完成，下游消费点（engine 过滤与重排阶段链）因此可以假定
 * 列表只含白名单内的合法阶段名与至多一条规范顺序指令，无需重复校验。
 * 空列表等价于「不跳过、不重排」。
 *
 * @param phases 脚本声明的阶段名与 order=... 指令列表。
 */
func (ctx *RequestCtx) SetSkipPhases(phases []string) {
	if ctx == nil {
		return
	}
	ctx.SkipPhases = pluginenv.NormalizeSkipPhases(phases)
}

/**
 * PhaseOrder 返回脚本声明的阶段重排顺序（瞬时通道）。
 *
 * 多条指令以最后一条为准：合并多个脚本输出时，后执行脚本的指令排在列表
 * 末尾。没有有效指令时返回 nil，调用方无需重排。
 *
 * @return 归一化后的阶段顺序。
 */
func (ctx *RequestCtx) PhaseOrder() []string {
	if ctx == nil {
		return nil
	}
	return pluginenv.PhaseOrderFromDirectives(ctx.SkipPhases)
}

/**
 * StickyPhaseOrder 返回脚本声明的粘性阶段顺序（order! 指令）。
 *
 * 第二个返回值报告是否存在粘性指令：存在但内容为空表示脚本要求清除
 * 已持久化的顺序计划、恢复默认顺序。调用方据此区分「未声明」与「清除」。
 *
 * @return 归一化后的粘性顺序与是否存在粘性指令。
 */
func (ctx *RequestCtx) StickyPhaseOrder() ([]string, bool) {
	if ctx == nil {
		return nil, false
	}
	return pluginenv.StickyPhaseOrderFromDirectives(ctx.SkipPhases)
}

/**
 * SkipPhase 报告给定阶段是否被本次请求的脚本跳过。
 *
 * @param name 阶段名，取值与 phase.Name() 一致。
 * @return 命中跳过列表时为 true。
 */
func (ctx *RequestCtx) SkipPhase(name string) bool {
	if ctx == nil {
		return false
	}
	return pluginenv.IsSkipped(ctx.SkipPhases, name)
}
