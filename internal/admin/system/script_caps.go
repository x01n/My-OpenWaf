package system

import (
	"context"

	"github.com/cloudwego/hertz/pkg/app"

	"My-OpenWaf/internal/pluginenv"
)

/**
 * ScriptCapabilitiesResponse 是脚本插件共享词汇的只读响应。
 *
 * 词汇唯一来源是 internal/pluginenv：管理端只做透出，前端据此渲染说明与
 * 校验提示，不在客户端再硬编码一份白名单或 hook 规则，避免两处词汇随
 * 运行时演进漂移。
 */
type ScriptCapabilitiesResponse struct {
	// Phases 是脚本可跳过的检测阶段白名单，按检测成本从高到低排列。
	Phases []string `json:"phases"`
	// HookPrefix 是自定义 hook 点名的固定前缀。
	HookPrefix string `json:"hook_prefix"`
	// HookMaxBytes 是 hook 名总长上限（含前缀）。
	HookMaxBytes int `json:"hook_max_bytes"`
	// MaxDirectiveBytes 是单条顺序指令（order=/order!）的体积上限。
	MaxDirectiveBytes int `json:"max_directive_bytes"`
	// MaxPhasePlanEntries 是 phase_order / phase_plan 的条目数上限。
	MaxPhasePlanEntries int `json:"max_phase_plan_entries"`
	// RuntimeEnvFields 是脚本 env.runtime 承载的宿主字段名（unix_time/protocol）。
	RuntimeEnvFields []string `json:"runtime_env_fields"`
	// ProtocolValues 是 env.runtime.protocol 的合法取值。
	ProtocolValues []string `json:"protocol_values"`
}

/**
 * GetScriptCapabilities 返回脚本插件共享词汇。
 *
 * 供 Lua / JavaScript 插件编辑器在保存前展示阶段白名单、hook 命名规则与
 * runtime 环境字段。端点只读、无数据库访问、无运行时状态，可安全放入只读
 * 路由组。
 *
 * @return Hertz handler。
 */
func GetScriptCapabilities() app.HandlerFunc {
	return func(ctx context.Context, c *app.RequestContext) {
		phases := pluginenv.SkipPhaseWhitelist()
		c.JSON(200, ScriptCapabilitiesResponse{
			Phases:              phases,
			HookPrefix:          pluginenv.HookNamePrefix(),
			HookMaxBytes:        pluginenv.MaxHookNameBytes,
			MaxDirectiveBytes:   pluginenv.MaxPhaseOrderDirectiveBytes,
			MaxPhasePlanEntries: len(phases),
			RuntimeEnvFields:    []string{"unix_time", "protocol"},
			ProtocolValues:      pluginenv.RuntimeProtocolValues(),
		})
	}
}
