package proxy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"

	"github.com/cloudwego/hertz/pkg/app"

	"My-OpenWaf/internal/core/action"
	"My-OpenWaf/internal/pluginenv"
	"My-OpenWaf/internal/snapshot"
	"My-OpenWaf/internal/store"
	"My-OpenWaf/internal/waf/jsplugin"
	"My-OpenWaf/internal/waf/pages"
)

// jsResponseRuntimeLookup 由数据面启动时注入：从 hertz 请求上下文取回
// 响应阶段执行器与脚本。proxy 无法导入 dataplane（反向会成环），注入一个
// 查找函数打破依赖方向，未注入时响应阶段按 fail-open 跳过。
var jsResponseRuntimeLookup func(c *app.RequestContext) (jsplugin.ResponseExecutor, []*jsplugin.Script)

// SetJSResponseRuntimeLookup 注册数据面的响应阶段运行时查找函数。
func SetJSResponseRuntimeLookup(lookup func(c *app.RequestContext) (jsplugin.ResponseExecutor, []*jsplugin.Script)) {
	jsResponseRuntimeLookup = lookup
}

// LuaResponseRewrite 描述 Lua post 脚本对上游响应的改写意图。
//
// 定义在 proxy 侧而不是复用 luaplugin 的类型：数据面把 Decision 里的
// ResponseMutation 拆成这些字段交给 proxy，proxy 不需要认识 luaplugin
// （那会引入 waf/luaplugin → ... → proxy 的潜在环）。
type LuaResponseRewrite struct {
	StatusCode    int
	Body          *string
	SetHeaders    map[string]string
	DeleteHeaders []string
}

// luaResponseRewriteLookup 由数据面注入：按站点取回 Lua post 脚本的响应改写。
// 返回 nil 表示该站点本次请求没有可用的改写。
var luaResponseRewriteLookup func(c *app.RequestContext, siteID uint) []LuaResponseRewrite

// SetLuaResponseRewriteLookup 注册 Lua post 响应改写的查找函数。
func SetLuaResponseRewriteLookup(lookup func(c *app.RequestContext, siteID uint) []LuaResponseRewrite) {
	luaResponseRewriteLookup = lookup
}

// jsPluginResponseTransformer 实现 identityResponseTransformer，把
// response 阶段脚本并入动态保护/browser sign 同一条身份响应变换链。
//
// 变换顺序说明：本变换器排在 dynamic 变换之后（见
// responseEntityTransformerForSiteWithClient 的组合方式），原因是响应脚本
// 需要看到接近最终形态的 body/headers，且它只追加修改不反向编码。流式
// (SSE/WS) 路径不使用 identity 响应实体，不受此变换影响，属可接受边界。
//
// response 阶段支持裁决：action 为 intercept/block 时用状态码与响应体替换
// 上游响应，drop 时清空响应体；challenge 家族则只标记阻断并回传挑战类型，
// 由数据面渲染具体挑战页。以上都会在实体上打 Blocked 标记，由
// transformIdentityResponseBody 负责失效上游实体头并强制走改写路径。allow
// 与空 action 只应用改写、不阻断。
type jsPluginResponseTransformer struct {
	siteID   uint
	scripts  []*jsplugin.Script
	executor jsplugin.ResponseExecutor
	env      pluginenv.Env
}

func (t *jsPluginResponseTransformer) Transform(entity identityResponseEntity) (identityResponseEntity, error) {
	if t == nil || t.executor == nil || len(t.scripts) == 0 {
		return entity, nil
	}
	envExecutor, _ := t.executor.(jsplugin.EnvResponseExecutor)
	request := entity.Request
	// 变换器通常由数据面在响应路径上构造，此时 t.env 已含请求期环境；这里
	// 再按请求上下文合并一次，只补空值，保证任何构造时序下都不会用空环境
	// 覆盖数据面挂载的上游地址、Geo 与 IP 声誉。
	env := t.env
	if pluginEnvLookup != nil {
		env = pluginenv.Merge(env, pluginEnvLookup(request))
	}
	// 内置判定在请求期已经算完，响应阶段只读一次：脚本据此按检测结论改写
	// 响应。整条循环共用同一份判定，脚本之间不重新计算。
	verdictView := lookupResponseStageVerdict(request, t.siteID)
	body := entity.Body
	statusCode := currentResponseStatus(request)
	// 快照里的请求侧字段在整个循环内稳定，只有响应体、状态码与响应头会被
	// 脚本改写：请求 ID/方法/query/请求头/客户端标识在任何响应阶段改写后都
	// 不会变化。因此在循环外构建一次、循环内按需刷新，避免脚本条数 N 把同一
	// 份 48 KiB 响应体拷贝、请求头小写化视图与响应头 map 重复构建 N 次。
	//
	// 刷新条件取「上一个脚本的变更计划校验通过且确实改过 body 或头」，与逐轮
	// 重建观察到的是同一份数据；校验失败的计划不会写入，因此不触发刷新。
	snapshot := jsplugin.ResponseSnapshot{
		RequestID:        responseRequestID(request),
		SiteID:           t.siteID,
		Path:             entity.Path,
		Method:           jsPluginRequestMethod(request),
		RawQuery:         requestRawQuery(request),
		ClientIP:         clientIPLabel(entity.ClientIP),
		RequestHeaders:   requestHeadersLower(request),
		RequestHost:      requestHostLabel(request),
		RequestUserAgent: requestUserAgentLabel(request),
		TLS:              env.TLS,
		Geo:              env.Geo,
		Verdict:          toJSReviewVerdictPtr(verdictView.Verdict),
		ObserveHits:      toJSReviewVerdicts(verdictView.ObserveHits),
	}
	refreshSnapshot := true
	for _, script := range t.scripts {
		if script == nil {
			continue
		}
		if refreshSnapshot {
			snapshotBody, truncated := responseSnapshotBody(body)
			snapshot.Body = string(snapshotBody)
			snapshot.BodyTruncated = truncated
			snapshot.ContentLength = responseContentLength(request, body)
			snapshot.Headers = responseHeadersLower(request)
			snapshot.RawHeaders = responseHeadersRaw(request)
			refreshSnapshot = false
		}
		// 状态码与内容类型每轮都可能被上一个脚本改写，属廉价字段赋值，
		// 与快照体的重建分开处理。
		snapshot.Status = statusCode
		snapshot.ContentType = entity.ContentType
		var (
			plan jsplugin.ResponseMutationPlan
			err  error
		)
		if envExecutor != nil {
			plan, err = envExecutor.ExecuteResponseWithEnv(context.Background(), script, snapshot, env)
		} else {
			plan, err = t.executor.ExecuteResponse(context.Background(), script, snapshot)
		}
		if err != nil {
			jsplugin.ObserveScriptFault(t.executor, script, store.JSStageResponse, err)
			if script.FailureMode() == store.JSFailureModeClosed {
				return entity, err
			}
			continue
		}
		nextStatus, nextBody, err := applyJSResponsePlan(request, statusCode, body, plan)
		if err != nil {
			jsplugin.ObserveScriptFault(t.executor, script, store.JSStageResponse, err)
			if script.FailureMode() == store.JSFailureModeClosed {
				return entity, err
			}
			continue
		}
		statusCode = nextStatus
		body = nextBody
		entity.Body = body
		entity.ContentType = responseContentTypeAfterHeaderChange(request, entity.ContentType, plan.SetHeaders, plan.DeleteHeaders)
		// 校验通过的变更计划此时已经写入响应头。只要它改过响应体或头，
		// 后续脚本看到的快照视图就必须重建，否则会读到上一轮的旧值。
		refreshSnapshot = plan.Body != nil || len(plan.SetHeaders) > 0 || len(plan.DeleteHeaders) > 0
		// 阻断是终局：脚本已经给出响应阶段裁决，后续脚本与 Lua 阶段都不应
		// 再改写这份已经定稿的响应。
		if applyJSResponseAction(&entity, statusCode, plan, script) {
			body = entity.Body
			break
		}
	}
	if request != nil && statusCode != request.Response.StatusCode() {
		request.Response.SetStatusCode(statusCode)
	}
	entity.Body = body
	return entity, nil
}

/**
 * responseContentTypeAfterHeaderChange 按脚本的头变更更新实体内容类型。
 *
 * Hertz 在 Content-Type 缺失时让 ContentType() 返回默认 text/plain，无法
 * 据此区分「脚本删除」与「上游未声明」。因此以计划的显式头变更为准：
 * set 时用脚本值，delete 时置空并关闭默认值，否则保留当前值。
 *
 * @param c Hertz 请求上下文，可为 nil。
 * @param current 当前实体内容类型。
 * @param setHeaders 脚本设置的头。
 * @param deleteHeaders 脚本删除的头。
 * @return 更新后的内容类型。
 */
func responseContentTypeAfterHeaderChange(c *app.RequestContext, current string, setHeaders map[string]string, deleteHeaders []string) string {
	for name, value := range setHeaders {
		if strings.EqualFold(name, "Content-Type") {
			return value
		}
	}
	for _, name := range deleteHeaders {
		if strings.EqualFold(name, "Content-Type") {
			if c != nil {
				c.Response.Header.SetNoDefaultContentType(true)
			}
			return ""
		}
	}
	return current
}

/**
 * applyJSResponseAction 把响应阶段裁决落到实体上。
 *
 * 状态码优先级：脚本显式 status > 上游原状态码；阻断动作在上游已是错误码
 * 时沿用原码，避免把 500 改写成 403 而掩盖上游故障。drop 与 intercept 都
 * 会标记 Blocked，两者的差异只在响应体：drop 为空体，intercept 用脚本体或
 * 内置错误页。challenge 家族同样短路，但不生成任何页面，只把规范化后的
 * 挑战类型写入实体，交给数据面的挑战管理器渲染。
 *
 * @param entity 当前响应实体，就地修改。
 * @param statusCode 应用改写计划后的状态码。
 * @param plan 脚本返回的响应计划。
 * @param script 产生计划的脚本，用于阻断来源标识。
 * @return 是否已阻断响应。
 */
func applyJSResponseAction(entity *identityResponseEntity, statusCode int, plan jsplugin.ResponseMutationPlan, script *jsplugin.Script) bool {
	if entity == nil || plan.Action == nil {
		return false
	}
	switch action.Normalize(action.Type(*plan.Action)) {
	case action.Drop:
		entity.Body = []byte{}
		entity.Blocked = true
		entity.BlockDrop = true
		entity.BlockStatusCode = responseBlockStatus(statusCode)
		entity.BlockedBy = jsScriptLabel(script)
		return true
	case action.Intercept:
		if plan.Body == nil {
			entity.Body = pages.RenderErrorPage(responseBlockStatus(statusCode), nil)
			setRenderedErrorPageContentType(entity, entity.Request, plan.SetHeaders)
		}
		entity.Blocked = true
		entity.BlockStatusCode = responseBlockStatus(statusCode)
		entity.BlockedBy = jsScriptLabel(script)
		return true
	case action.Challenge, action.CaptchaChallenge, action.ShieldChallenge, action.ChainChallenge:
		// challenge 家族同样在 proxy 短路，但不渲染通用状态码页：只回传
		// 规范化后的挑战类型，由数据面按类型渲染挑战页。
		entity.Body = []byte{}
		entity.Blocked = true
		entity.BlockChallenge = string(action.Normalize(action.Type(*plan.Action)))
		entity.BlockStatusCode = responseBlockStatus(statusCode)
		entity.BlockedBy = jsScriptLabel(script)
		return true
	default:
		// allow 与未知动作都不阻断：未知动作已由计划校验拒绝，走到这里只可能
		// 是 allow，语义就是「保留改写、继续响应链」。
		return false
	}
}

/**
 * setRenderedErrorPageContentType 给内置错误页声明 HTML 内容类型。
 *
 * intercept 未提供自定义响应体时，变换器用内置错误页替换上游响应；如果沿用
 * 上游的 Content-Type（例如 application/json），浏览器不会把拦截页当页面
 * 渲染。脚本显式声明的 Content-Type 优先，辅助函数只补默认值。
 *
 * @param entity 当前响应实体，就地修改。
 * @param c Hertz 请求上下文，可为 nil。
 * @param setHeaders 脚本显式设置的头。
 */
func setRenderedErrorPageContentType(entity *identityResponseEntity, c *app.RequestContext, setHeaders map[string]string) {
	if entity == nil {
		return
	}
	for name := range setHeaders {
		if strings.EqualFold(name, "Content-Type") {
			return
		}
	}
	entity.ContentType = "text/html; charset=utf-8"
	if c != nil {
		c.Response.Header.SetContentType(entity.ContentType)
	}
}

/**
 * responseBlockStatus 返回阻断响应的最终状态码。
 *
 * 上游状态码落在 4xx/5xx 时沿用原码：脚本只说「阻断」而没有指定状态码，
 * 把上游的 502 改写成 403 会让客户端误以为是 WAF 主动拒绝。其余情况统一
 * 用 403，与内置拦截的默认语义一致。
 *
 * @param statusCode 当前响应状态码。
 * @return 阻断响应状态码。
 */
func responseBlockStatus(statusCode int) int {
	if statusCode >= 400 && statusCode <= 599 {
		return statusCode
	}
	return http.StatusForbidden
}

// jsScriptLabel 返回脚本的阻断来源标识；script 为 nil 时给空串。
func jsScriptLabel(script *jsplugin.Script) string {
	if script == nil {
		return ""
	}
	return script.Name()
}

/**
 * responseSnapshotBody 按响应快照上限截断响应体样本。
 *
 * 截断只影响脚本看到的样本，不改写作用于完整 body：脚本基于前 48 KiB
 * 做判断，改写结果仍然替换整个响应体。
 *
 * @param body 完整响应体。
 * @return 快照样本与是否发生截断。
 */
func responseSnapshotBody(body []byte) ([]byte, bool) {
	if len(body) <= jsplugin.MaxResponseSnapshotBodyBytes {
		return body, false
	}
	return body[:jsplugin.MaxResponseSnapshotBodyBytes], true
}

/**
 * responseContentLength 读取上游声明的响应体长度。
 *
 * Content-Length 缺失（分块传输或已解压响应）时回退为当前缓冲的字节数：
 * 脚本拿到的 0 只应表示「确实没有响应体」。
 *
 * @param c Hertz 请求上下文，可为 nil。
 * @param body 已缓冲的响应体。
 * @return 声明长度或回退值。
 */
func responseContentLength(c *app.RequestContext, body []byte) int64 {
	if c != nil {
		if raw := c.Response.Header.Peek("Content-Length"); len(raw) > 0 {
			if value, err := strconv.ParseInt(strings.TrimSpace(string(raw)), 10, 64); err == nil && value >= 0 {
				return value
			}
		}
	}
	return int64(len(body))
}

// requestHostLabel 读取请求 Host；request 为 nil 时给空串。
func requestHostLabel(c *app.RequestContext) string {
	if c == nil {
		return ""
	}
	return string(c.Host())
}

// requestUserAgentLabel 读取请求 User-Agent；request 为 nil 时给空串。
func requestUserAgentLabel(c *app.RequestContext) string {
	if c == nil {
		return ""
	}
	return string(c.Request.Header.UserAgent())
}

// responseHeadersRaw 返回响应头的键名原样视图；Hertz 已按规范大小写存储。
// responseHeadersRaw 返回保留原始大小写键名的响应头映射。
//
// 与 responseHeadersLower 同样对凭据类头脱敏：raw 视图只是键名大小写不同，
// 若在这里漏掉脱敏，脚本改用 raw_headers 读取即可绕过。
func responseHeadersRaw(c *app.RequestContext) map[string]string {
	if c == nil {
		return nil
	}
	headers := make(map[string]string)
	c.Response.Header.VisitAll(func(key, value []byte) {
		if pluginenv.SensitiveHeader(string(key)) {
			headers[string(key)] = redactedHeaderValue
			return
		}
		headers[string(key)] = string(value)
	})
	return headers
}

// transformLuaResponseRewrites 在 JS 响应脚本之后应用 Lua post 脚本的响应改写。
//
// 顺序：Lua post 在管道之后、代理之前就已经算出了改写意图，但真正的写入必须
// 等到响应体到手；放在链尾可以让它看到 JS 脚本改写后的最终形态，与「post 是
// 最后一道策略」的语义一致。
//
// 失败语义为 fail-safe：单条改写非法时跳过该条并继续，其余改写照常生效——
// 自定义策略的笔误不应把上游正常响应变成错误页。
func transformLuaResponseRewrites(c *app.RequestContext, siteID uint, entity identityResponseEntity) identityResponseEntity {
	if c == nil || luaResponseRewriteLookup == nil {
		return entity
	}
	rewrites := luaResponseRewriteLookup(c, siteID)
	if len(rewrites) == 0 {
		return entity
	}
	statusCode := currentResponseStatus(c)
	body := entity.Body
	for _, rewrite := range rewrites {
		nextStatus, nextBody, headers, deleted, ok := sanitizeLuaResponseRewrite(rewrite)
		if !ok {
			continue
		}
		for name, value := range headers {
			c.Response.Header.Set(name, value)
		}
		for _, name := range deleted {
			c.Response.Header.Del(name)
		}
		entity.ContentType = responseContentTypeAfterHeaderChange(c, entity.ContentType, headers, deleted)
		// StatusCode=0 是「本脚本不改状态码」的约定（见 sanitizeLuaResponseRewrite
		// 的 0 值豁免）。若无条件赋值，只改响应体的 Lua post 脚本会把上游
		// 状态码写成 0，Hertz 输出 "Invalid StatusCode code 0" 并丢失原状态。
		if nextStatus != 0 {
			statusCode = nextStatus
		}
		if nextBody != nil {
			body = []byte(*nextBody)
		}
	}
	if statusCode != c.Response.StatusCode() {
		c.Response.SetStatusCode(statusCode)
	}
	entity.Body = body
	return entity
}

// sanitizeLuaResponseRewrite 校验单条 Lua 响应改写。
//
// 返回 ok=false 表示该条改写不可用（状态码越界、头名非法等），调用方跳过它。
// 校验与 luaplugin 的解析层重复一次是有意的：proxy 是最后一道写入方，不能
// 假设上游数据面已经过滤干净。
func sanitizeLuaResponseRewrite(rewrite LuaResponseRewrite) (int, *string, map[string]string, []string, bool) {
	statusCode := rewrite.StatusCode
	if statusCode != 0 && (statusCode < 100 || statusCode > 999) {
		return 0, nil, nil, nil, false
	}
	headers := make(map[string]string, len(rewrite.SetHeaders))
	for name, value := range rewrite.SetHeaders {
		if !validRewriteHeaderName(name) || strings.ContainsAny(value, "\r\n") {
			return 0, nil, nil, nil, false
		}
		headers[name] = value
	}
	deleted := make([]string, 0, len(rewrite.DeleteHeaders))
	for _, name := range rewrite.DeleteHeaders {
		if !validRewriteHeaderName(name) {
			return 0, nil, nil, nil, false
		}
		deleted = append(deleted, name)
	}
	return statusCode, rewrite.Body, headers, deleted, true
}

// validRewriteHeaderName 校验响应头名是 HTTP token。
func validRewriteHeaderName(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
			continue
		}
		switch c {
		case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
		default:
			return false
		}
	}
	return true
}

// applyJSResponsePlan 校验并应用单个脚本的响应变更计划；body/status 以
// 返回值继续累积，头变更直接落在 hertz 响应视图。
func applyJSResponsePlan(c *app.RequestContext, statusCode int, body []byte, plan jsplugin.ResponseMutationPlan) (int, []byte, error) {
	if err := jsplugin.ValidateResponseMutationPlan(plan); err != nil {
		return statusCode, body, err
	}
	if c != nil {
		for _, name := range plan.DeleteHeaders {
			c.Response.Header.Del(name)
		}
		for name, value := range plan.SetHeaders {
			c.Response.Header.Set(name, value)
		}
	}
	nextStatus := statusCode
	if plan.Status != nil {
		nextStatus = *plan.Status
	}
	nextBody := body
	if plan.Body != nil {
		nextBody = []byte(*plan.Body)
	}
	return nextStatus, nextBody, nil
}

// jsPluginResponseTransformerFor 为站点构建响应阶段 JS 变换器；没有响应
// 脚本、运行时不可用或请求上下文缺失时返回 nil，不引入任何请求开销。
func jsPluginResponseTransformerFor(c *app.RequestContext, rt snapshot.SiteRuntime) identityResponseTransformer {
	if c == nil || jsResponseRuntimeLookup == nil {
		return nil
	}
	executor, scripts := jsResponseRuntimeLookup(c)
	if executor == nil || len(scripts) == 0 {
		return nil
	}
	filtered := make([]*jsplugin.Script, 0, len(scripts))
	for _, script := range scripts {
		if script == nil || script.Stage() != store.JSStageResponse || !script.AppliesTo(rt.Site.ID) {
			continue
		}
		filtered = append(filtered, script)
	}
	if len(filtered) == 0 {
		return nil
	}
	return &jsPluginResponseTransformer{siteID: rt.Site.ID, scripts: filtered, executor: executor, env: buildPluginEnv(rt, c)}
}

/**
 * LuaResponseStageView 是响应阶段 Lua 脚本可见的只读视图。
 *
 * 定义在 proxy 侧而非复用 luaplugin.RequestView：proxy 不认识 luaplugin
 * （那会引入 waf/luaplugin → ... → proxy 的潜在环），数据面适配器负责把
 * 这份中立视图翻译成脚本引擎的视图类型。
 *
 * Body 已按 MaxResponseStageBodyBytes 截断，BodyTruncated 报告是否截断；
 * 请求体不进入响应阶段视图——脚本要判断请求内容应在 pre 阶段完成。
 */
type LuaResponseStageView struct {
	RequestID            string
	SiteID               uint
	ClientIP             string
	Method               string
	Path                 string
	RawQuery             string
	Host                 string
	UserAgent            string
	ContentType          string
	RequestHeaders       map[string]string
	RequestRawHeaders    map[string]string
	RequestContentLength int64

	Status                int
	ResponseContentType   string
	ResponseHeaders       map[string]string
	ResponseRawHeaders    map[string]string
	Body                  string
	ResponseContentLength int64
	BodyTruncated         bool

	// Verdict 是本次请求的内置判定；nil 表示内置管道没有给出命中。响应
	// 阶段在代理之后执行，脚本按检测结论改写响应时需要它。结构与 post /
	// review 阶段同形，阶段之间迁移时读取逻辑不变。
	Verdict *ResponseStageVerdict
	// ObserveHits 是全部「仅观察命中」，条数已按上限截断。
	ObserveHits []ResponseStageVerdict

	Env pluginenv.Env
}

/**
 * LuaResponseStageDecision 是响应阶段 Lua 脚本给出的改写与裁决。
 *
 * Action 为空表示只改写响应；StatusCode 为 0 表示不改状态码；Body 为 nil
 * 表示不改响应体。BlockedBy 由数据面填入脚本名，仅用于日志与诊断。
 */
type LuaResponseStageDecision struct {
	Action        string
	Message       string
	StatusCode    int
	Body          *string
	SetHeaders    map[string]string
	DeleteHeaders []string
	BlockedBy     string
}

/**
 * LuaResponseStageRunner 执行本次请求的响应阶段 Lua 脚本。
 *
 * 返回零值表示没有脚本给出改写或裁决；错误与超时由数据面按 fail-open
 * 处理，runner 本身不返回 error，proxy 侧因此不需要区分失败类型。
 */
type LuaResponseStageRunner func(ctx context.Context, view LuaResponseStageView) LuaResponseStageDecision

// luaResponseStageLookup 由数据面注入：按站点取回响应阶段 Lua 执行器。
var luaResponseStageLookup func(c *app.RequestContext, siteID uint) LuaResponseStageRunner

// SetLuaResponseStageLookup 注册响应阶段 Lua 执行器的查找函数。
func SetLuaResponseStageLookup(lookup func(c *app.RequestContext, siteID uint) LuaResponseStageRunner) {
	luaResponseStageLookup = lookup
}

/**
 * luaResponseStageTransformer 把响应阶段 Lua 脚本并入响应变换链。
 *
 * 与 Lua post 改写（transformLuaResponseRewrites）的区别：post 改写是管道
 * 阶段算出的意图，response 阶段脚本则在拿到真实上游响应之后执行，能基于
 * 响应体与响应头做裁决。两者顺序固定为 post → response。
 */
type luaResponseStageTransformer struct {
	c      *app.RequestContext
	siteID uint
	runner LuaResponseStageRunner
	env    pluginenv.Env
}

func (t *luaResponseStageTransformer) Transform(entity identityResponseEntity) (identityResponseEntity, error) {
	if t == nil || t.runner == nil {
		return entity, nil
	}
	request := entity.Request
	snapshotBody, truncated := responseSnapshotBody(entity.Body)
	statusCode := currentResponseStatus(request)
	view := LuaResponseStageView{
		RequestID:             responseRequestID(request),
		SiteID:                t.siteID,
		ClientIP:              clientIPLabel(entity.ClientIP),
		Method:                jsPluginRequestMethod(request),
		Path:                  entity.Path,
		RawQuery:              requestRawQuery(request),
		Host:                  requestHostLabel(request),
		UserAgent:             requestUserAgentLabel(request),
		ContentType:           requestContentTypeLabel(request),
		RequestHeaders:        requestHeadersLower(request),
		RequestRawHeaders:     requestHeadersRaw(request),
		RequestContentLength:  requestContentLength(request),
		Status:                statusCode,
		ResponseContentType:   entity.ContentType,
		ResponseHeaders:       responseHeadersLower(request),
		ResponseRawHeaders:    responseHeadersRaw(request),
		Body:                  string(snapshotBody),
		ResponseContentLength: responseContentLength(request, entity.Body),
		BodyTruncated:         truncated,
		Env:                   t.env,
	}
	view.Env.Runtime.Stage = "response"
	view.Env.Runtime.Phase = "lua_response"
	// 内置判定在请求期已经算完：响应阶段脚本按检测结论改写响应时必须能读到。
	// 与 JS 侧同一份查找函数，两条链看到的是同一结论。
	verdictView := lookupResponseStageVerdict(request, t.siteID)
	view.Verdict = verdictView.Verdict
	view.ObserveHits = verdictView.ObserveHits
	decision := t.runner(context.Background(), view)
	return applyLuaResponseStageDecision(t.c, entity, decision)
}

/**
 * applyLuaResponseStageDecision 校验并应用响应阶段 Lua 决策。
 *
 * 校验在 proxy 侧重复一次是有意的：proxy 是最后一道写入方，不能假设数据面
 * 已经过滤干净。非法决策返回错误而不是部分应用——半份改写比不生效更难排查。
 * challenge 家族不在 proxy 渲染：只标记阻断并回传挑战类型，由数据面按类型
 * 渲染挑战页。
 *
 * @param c Hertz 请求上下文。
 * @param entity 当前响应实体。
 * @param decision 脚本决策。
 * @return 应用后的实体；决策非法时返回错误。
 */
func applyLuaResponseStageDecision(c *app.RequestContext, entity identityResponseEntity, decision LuaResponseStageDecision) (identityResponseEntity, error) {
	headers := make(map[string]string, len(decision.SetHeaders))
	for name, value := range decision.SetHeaders {
		if !validRewriteHeaderName(name) || strings.ContainsAny(value, "\r\n") {
			return entity, fmt.Errorf("proxy: invalid lua response header %q", name)
		}
		headers[name] = value
	}
	for _, name := range decision.DeleteHeaders {
		if !validRewriteHeaderName(name) {
			return entity, fmt.Errorf("proxy: invalid lua response header %q", name)
		}
	}
	if decision.StatusCode != 0 && (decision.StatusCode < 100 || decision.StatusCode > 999) {
		return entity, errors.New("proxy: invalid lua response status")
	}

	if c != nil {
		for _, name := range decision.DeleteHeaders {
			c.Response.Header.Del(name)
		}
		for name, value := range headers {
			c.Response.Header.Set(name, value)
		}
	}
	entity.ContentType = responseContentTypeAfterHeaderChange(c, entity.ContentType, headers, decision.DeleteHeaders)
	statusCode := currentResponseStatus(c)
	if decision.StatusCode != 0 {
		statusCode = decision.StatusCode
	}
	body := entity.Body
	if decision.Body != nil {
		body = []byte(*decision.Body)
	}

	switch action.Normalize(action.Type(decision.Action)) {
	case "":
		// 纯改写：状态码与响应体已在上面累积。
	case action.Allow:
		// 显式放行：保留改写，不阻断。
	case action.Drop:
		body = []byte{}
		if decision.StatusCode == 0 {
			statusCode = responseBlockStatus(statusCode)
		}
		entity.Blocked = true
		entity.BlockDrop = true
		entity.BlockedBy = decision.BlockedBy
	case action.Intercept:
		if decision.StatusCode == 0 {
			statusCode = responseBlockStatus(statusCode)
		}
		if decision.Body == nil {
			body = pages.RenderErrorPage(statusCode, nil)
			setRenderedErrorPageContentType(&entity, c, headers)
		}
		entity.Blocked = true
		entity.BlockedBy = decision.BlockedBy
	case action.Challenge, action.CaptchaChallenge, action.ShieldChallenge, action.ChainChallenge:
		// challenge 家族不在 proxy 渲染：这里只标记阻断并回传类型，由持有
		// 挑战管理器的数据面按具体类型渲染挑战页。statusCode 缺省时用该动作
		// 的规范状态码（403），与内置挑战动作保持一致。
		if decision.StatusCode == 0 {
			statusCode = action.Result{Type: action.Type(decision.Action)}.ResponseStatusCode()
		}
		entity.Blocked = true
		entity.BlockedBy = decision.BlockedBy
		entity.BlockChallenge = string(action.Normalize(action.Type(decision.Action)))
	default:
		return entity, fmt.Errorf("proxy: lua response action %q is not supported", decision.Action)
	}
	if entity.Blocked {
		entity.BlockStatusCode = statusCode
	}
	if c != nil && statusCode != c.Response.StatusCode() {
		c.Response.SetStatusCode(statusCode)
	}
	entity.Body = body
	return entity, nil
}

/**
 * luaResponseStageTransformerFor 为站点构建响应阶段 Lua 变换器。
 *
 * 没有脚本、运行时未注入或查找不到执行器时返回 nil，不引入请求开销。
 *
 * @param c Hertz 请求上下文。
 * @param rt 站点运行时。
 * @return 响应阶段 Lua 变换器或 nil。
 */
func luaResponseStageTransformerFor(c *app.RequestContext, rt snapshot.SiteRuntime) identityResponseTransformer {
	if c == nil || luaResponseStageLookup == nil {
		return nil
	}
	runner := luaResponseStageLookup(c, rt.Site.ID)
	if runner == nil {
		return nil
	}
	return &luaResponseStageTransformer{
		c:      c,
		siteID: rt.Site.ID,
		runner: runner,
		env:    buildPluginEnv(rt, c),
	}
}

// requestContentTypeLabel 读取请求 Content-Type；request 为 nil 时给空串。
func requestContentTypeLabel(c *app.RequestContext) string {
	if c == nil {
		return ""
	}
	return string(c.Request.Header.ContentType())
}

/**
 * requestContentLength 读取请求体声明长度；缺失时回退为已读取字节数。
 *
 * @param c Hertz 请求上下文，可为 nil。
 * @return 声明长度或回退值。
 */
func requestContentLength(c *app.RequestContext) int64 {
	if c == nil {
		return 0
	}
	if value := c.Request.Header.ContentLength(); value >= 0 {
		return int64(value)
	}
	return int64(len(c.Request.Body()))
}

// requestHeadersRaw 返回请求头的键名原样视图；Hertz 已按规范大小写存储。
func requestHeadersRaw(c *app.RequestContext) map[string]string {
	if c == nil {
		return nil
	}
	headers := make(map[string]string)
	c.Request.Header.VisitAll(func(key, value []byte) {
		headers[string(key)] = string(value)
	})
	return headers
}

// currentResponseStatus 读取变换链开始时的 hertz 响应状态码。
func currentResponseStatus(c *app.RequestContext) int {
	if c == nil {
		return 0
	}
	return c.Response.StatusCode()
}

// jsPluginRequestMethod 读取请求方法；request 为 nil 时给空串。
func jsPluginRequestMethod(c *app.RequestContext) string {
	if c == nil {
		return ""
	}
	return string(c.Method())
}

// responseRequestID 取数据面在请求入口写入的 X-Request-ID 响应头；
// 该头在 proxy 路径已由 handler 预先设置。
func responseRequestID(c *app.RequestContext) string {
	if c == nil {
		return ""
	}
	return string(c.Response.Header.Peek("X-Request-ID"))
}

// requestRawQuery 从 RequestURI 剥出 query 部分；无 query 时返回空串。
func requestRawQuery(c *app.RequestContext) string {
	if c == nil {
		return ""
	}
	uri := string(c.Request.RequestURI())
	if index := strings.IndexByte(uri, '?'); index >= 0 {
		return uri[index+1:]
	}
	return ""
}

// clientIPLabel 把变换实体上的客户端 IP 转成快照字段；nil 时给空串。
func clientIPLabel(ip net.IP) string {
	if ip == nil {
		return ""
	}
	return ip.String()
}

// redactedHeaderValue 是凭据类响应头在脚本视图里的替代值。
//
// 与 Lua 侧 stringMapToTable 的 redact 分支保持同一字面量，两边脚本看到
// 相同形态，误报判定脚本可以共用同一套比较逻辑。
const redactedHeaderValue = "[redacted]"

// responseHeadersLower 返回小写键的响应头单值映射（map[string]string 契约）。
//
// 凭据类头（Authorization、Set-Cookie 等）替换为 [redacted]：脚本视图会被
// ctx.log 写进日志，明文 Set-Cookie 等于把会话凭据落盘。请求头不走本函数，
// 脚本仍可按需读取 Cookie 做判定。
func responseHeadersLower(c *app.RequestContext) map[string]string {
	if c == nil {
		return nil
	}
	headers := make(map[string]string)
	c.Response.Header.VisitAll(func(key, value []byte) {
		name := strings.ToLower(string(key))
		if pluginenv.SensitiveHeader(name) {
			headers[name] = redactedHeaderValue
			return
		}
		headers[name] = string(value)
	})
	return headers
}

// requestHeadersLower 返回小写键的请求头单值映射。
func requestHeadersLower(c *app.RequestContext) map[string]string {
	if c == nil {
		return nil
	}
	headers := make(map[string]string)
	c.Request.Header.VisitAll(func(key, value []byte) {
		headers[strings.ToLower(string(key))] = string(value)
	})
	return headers
}
