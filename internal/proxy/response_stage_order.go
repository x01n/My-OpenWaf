package proxy

import (
	"github.com/cloudwego/hertz/pkg/app"

	"My-OpenWaf/internal/pluginenv"
)

/**
 * responsePhaseOrderLookup 由数据面注入：返回本次请求声明的响应阶段顺序。
 *
 * proxy 无法导入 dataplane（会成环），脚本声明的顺序计划由数据面在请求期
 * 解析并挂到 hertz 上下文，再用这个查找函数交回 proxy。未注入或返回空时
 * 保持默认顺序（js_plugin_response → lua_post → lua_response），存量脚本
 * 行为不变。
 */
var responsePhaseOrderLookup func(c *app.RequestContext) []string

/**
 * SetResponsePhaseOrderLookup 注册数据面的响应阶段顺序查找函数。
 *
 * @param lookup 从请求上下文读取响应阶段顺序的函数；nil 表示不启用重排。
 */
func SetResponsePhaseOrderLookup(lookup func(c *app.RequestContext) []string) {
	responsePhaseOrderLookup = lookup
}

/**
 * responsePhaseOrderFor 读取本次请求声明的响应阶段顺序。
 *
 * @param c Hertz 请求上下文，可为 nil。
 * @return 归一化后的响应阶段顺序；未声明时返回 nil。
 */
func responsePhaseOrderFor(c *app.RequestContext) []string {
	if responsePhaseOrderLookup == nil || c == nil {
		return nil
	}
	return responsePhaseOrderLookup(c)
}

/**
 * reorderResponseScriptStages 按脚本声明重排响应管道里的脚本阶段。
 *
 * 只重排三个脚本阶段的槽位：dynamic_protection 固定在链首（图像转换必须先于
 * 混淆拿到上游原图）、html_to_markdown 固定在链尾（表示转换排在全部安全裁决
 * 之后）。指令里未列出的脚本阶段保持原位置，因此只声明两项也能得到确定的
 * 相对顺序，不会把未声明阶段挤到意外位置。
 *
 * @param pipeline 已按默认顺序组装的响应管道（原地修改）。
 * @param order 脚本声明的阶段顺序（可混入请求阶段名与 hook 名）。
 */
func reorderResponseScriptStages(pipeline responsePipeline, order []string) {
	normalized := pluginenv.NormalizeResponsePhaseOrder(order)
	if len(normalized) < 2 {
		return
	}
	names := []string{
		responseStageJSPluginResponse,
		responseStageLuaPost,
		responseStageLuaResponse,
	}
	reordered := pluginenv.ReorderPhaseNames(names, normalized)
	changed := false
	for i, name := range reordered {
		if name != names[i] {
			changed = true
			break
		}
	}
	if !changed {
		return
	}
	// 脚本阶段的槽位固定为 1..3：链首动态保护与链尾 Markdown 转换不参与重排。
	transforms := map[string]identityResponseTransformer{
		responseStageJSPluginResponse: pipeline[1].transform,
		responseStageLuaPost:          pipeline[2].transform,
		responseStageLuaResponse:      pipeline[3].transform,
	}
	for i, name := range reordered {
		pipeline[i+1] = responseStage{name: name, transform: transforms[name]}
	}
}
