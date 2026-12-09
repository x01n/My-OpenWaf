package proxy

import (
	"github.com/cloudwego/hertz/pkg/app"

	"My-OpenWaf/internal/pluginenv"
	"My-OpenWaf/internal/waf/jsplugin"
)

/**
 * ResponseStageVerdict 是响应阶段脚本可见的「本次请求内置判定」。
 *
 * 响应阶段在代理之后执行：此时内置管道已经对请求给出结论（可能是放行、
 * 也可能是仅观察命中），但此前脚本只能看到环境与响应，看不到结论本身，
 * 因此「按检测结论改写响应」这类策略无法实现——例如 observe 命中时给响应
 * 追加标记头、命中拦截页时替换为自定义正文。
 *
 * 字段与 post / review 阶段的 verdict 逐一相同，脚本在阶段之间迁移时读取
 * 逻辑不变。响应阶段的当前阶段名仍由 Env.Runtime.Phase 表达，与此处的
 * Phase（判定来源阶段）是两个不同概念。
 */
type ResponseStageVerdict struct {
	// Matched 报告内置管道是否给出命中判定。
	Matched bool
	// Phase 是判定产生的阶段名（如 owasp_default），不是当前脚本阶段。
	Phase string
	// Action 是判定动作名（intercept/observe/challenge 等）。
	Action string
	// Category 是命中的规则类别。
	Category string
	// RuleID/RuleIDStr 是规则的数字标识与可读标识。
	RuleID    uint
	RuleIDStr string
	// RuleName/RuleDesc 是规则的名称与说明。
	RuleName string
	RuleDesc string
	// MatchDesc/MatchSnippet 是命中的说明与触发片段。
	MatchDesc    string
	MatchSnippet string
	// MatchScore 是 OWASP 累计风险分值；0 表示不适用。
	MatchScore int
	// MatchPart 是命中部位（url/body/header/cookie/all）。
	MatchPart string
	// StatusCode 是判定配置的状态码；0 表示用默认值。
	StatusCode int
	// RedirectTo 是重定向目标；仅重定向类动作非空。
	RedirectTo string
	// Tags 是判定携带的审计标签。
	Tags []string
}

/**
 * ResponseStageVerdictView 是挂在请求上下文上的完整判定视图。
 *
 * Verdict 是最终判定（可能为 nil，表示内置管道没有给出命中）；
 * ObserveHits 是全部「仅观察命中」，条数已按
 * pluginenv.MaxObserveHitsForScript 截断。
 */
type ResponseStageVerdictView struct {
	Verdict     *ResponseStageVerdict
	ObserveHits []ResponseStageVerdict
}

// responseStageVerdictLookup 由数据面注入：从 hertz 请求上下文取回判定视图。
//
// proxy 无法导入 dataplane（会成环），而判定结果只由数据面持有；未注入或
// 未挂载时返回零值，响应阶段脚本照常执行，只是看不到内置结论。
var responseStageVerdictLookup func(c *app.RequestContext, siteID uint) ResponseStageVerdictView

// SetResponseStageVerdictLookup 注册数据面的判定视图查找函数。
func SetResponseStageVerdictLookup(lookup func(c *app.RequestContext, siteID uint) ResponseStageVerdictView) {
	responseStageVerdictLookup = lookup
}

/**
 * lookupResponseStageVerdict 取回本次请求的判定视图。
 *
 * @param c      Hertz 请求上下文，可为 nil。
 * @param siteID 站点标识。
 * @return 判定视图；无挂载时为全零值。
 */
func lookupResponseStageVerdict(c *app.RequestContext, siteID uint) ResponseStageVerdictView {
	if responseStageVerdictLookup == nil {
		return ResponseStageVerdictView{}
	}
	return responseStageVerdictLookup(c, siteID)
}

/**
 * toJSReviewVerdict 把中立判定转换为 JavaScript 快照使用的判定结构。
 *
 * 两者字段逐一对应，转换只做类型映射；Tags 拷贝一份，避免把挂载视图的
 * 切片交给脚本侧后与调用方共享底层数组。
 *
 * @param v 中立判定。
 * @return JavaScript 判定视图。
 */
func toJSReviewVerdict(v ResponseStageVerdict) jsplugin.ReviewVerdict {
	out := jsplugin.ReviewVerdict{
		Matched:      v.Matched,
		Phase:        v.Phase,
		Action:       v.Action,
		Category:     v.Category,
		RuleID:       v.RuleID,
		RuleIDStr:    v.RuleIDStr,
		RuleName:     v.RuleName,
		RuleDesc:     v.RuleDesc,
		MatchDesc:    v.MatchDesc,
		MatchSnippet: v.MatchSnippet,
		MatchScore:   v.MatchScore,
		MatchPart:    v.MatchPart,
		StatusCode:   v.StatusCode,
		RedirectTo:   v.RedirectTo,
	}
	if len(v.Tags) > 0 {
		out.Tags = append([]string(nil), v.Tags...)
	}
	return out
}

/**
 * toJSReviewVerdicts 批量转换观察命中列表，并保证条数上限。
 *
 * 上限与 JS 请求快照、Lua 脚本侧同名同值，脚本在阶段之间迁移时得到的
 * 命中条数一致。
 *
 * @param hits 中立观察命中。
 * @return JavaScript 判定列表；无命中时返回 nil。
 */
func toJSReviewVerdicts(hits []ResponseStageVerdict) []jsplugin.ReviewVerdict {
	if len(hits) == 0 {
		return nil
	}
	n := len(hits)
	if n > pluginenv.MaxObserveHitsForScript {
		n = pluginenv.MaxObserveHitsForScript
	}
	out := make([]jsplugin.ReviewVerdict, 0, n)
	for _, hit := range hits[:n] {
		out = append(out, toJSReviewVerdict(hit))
	}
	return out
}

/**
 * toJSReviewVerdictPtr 转换可选判定；nil 表示内置管道没有给出命中。
 *
 * @param v 中立判定指针。
 * @return JavaScript 判定指针；入参为 nil 时返回 nil。
 */
func toJSReviewVerdictPtr(v *ResponseStageVerdict) *jsplugin.ReviewVerdict {
	if v == nil {
		return nil
	}
	out := toJSReviewVerdict(*v)
	return &out
}

/**
 * JSReviewVerdictPtr 是 toJSReviewVerdictPtr 的导出形式，供数据面构造
 * WebSocket 帧消息的伪响应快照时复用同一份判定转换。
 *
 * @param v 中立判定指针，可为 nil。
 * @return JavaScript 判定指针；入参为 nil 时返回 nil。
 */
func JSReviewVerdictPtr(v *ResponseStageVerdict) *jsplugin.ReviewVerdict {
	return toJSReviewVerdictPtr(v)
}

/**
 * JSReviewVerdicts 是 toJSReviewVerdicts 的导出形式，供数据面构造
 * WebSocket 帧消息的伪响应快照时复用同一份判定转换。
 *
 * @param hits 中立观察命中。
 * @return JavaScript 判定列表；无命中时返回 nil。
 */
func JSReviewVerdicts(hits []ResponseStageVerdict) []jsplugin.ReviewVerdict {
	return toJSReviewVerdicts(hits)
}
