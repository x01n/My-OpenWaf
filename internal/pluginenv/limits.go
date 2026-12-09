package pluginenv

import (
	"net/url"
	"strings"
)

/**
 * 脚本改写能力的统一资源上限。
 *
 * 两个插件引擎（JavaScript / Lua）必须共享同一组数值：用户在两者之间迁移
 * 脚本时，同样的内容不应因为引擎不同而被接受或拒绝。常量放在这里而不是各
 * 引擎内部，避免两份字面量在后续演进中漂移。
 */
const (
	// MinStatusCode 是脚本可写状态码的下界。
	MinStatusCode = 100
	// MaxStatusCode 是脚本可写状态码的上界。
	//
	// 取值放宽到 999 而不是 HTTP 标准上限 599：脚本常把上游响应改写成自定义
	// 错误码，宿主只负责把整数写回状态行，不存在边界风险。
	MaxStatusCode = 999

	// MaxMutationStringBytes 限制单个改写字符串字段（method/path/query）。
	MaxMutationStringBytes = 16 << 10
	// MaxMutationBodyBytes 限制脚本单次写入的请求体/响应体体积。
	//
	// 与请求/响应快照上限（48 KiB）对齐：脚本能读到的样本不应超过它能写回
	// 的上限。早期取值 16 KiB，导致脚本读到 48 KiB 的响应体却无法写回——
	// 计划校验整条拒绝，「完全接管响应」出现无法解释的缺口。
	MaxMutationBodyBytes = 48 << 10
	// MaxMutationHeaders 限制单次改写增删的头数量。
	MaxMutationHeaders = 128
	// MaxMutationHeaderNameBytes 限制头名体积。
	MaxMutationHeaderNameBytes = 256
	// MaxMutationHeaderValueBytes 限制头值体积。
	MaxMutationHeaderValueBytes = 8 << 10
	// MaxMutationVerdictTags 限制裁决携带的标签数量。
	MaxMutationVerdictTags = 32
	// MaxMutationVerdictTagBytes 限制单个裁决标签体积。
	MaxMutationVerdictTagBytes = 128
	// MaxObserveHitsForScript 限制暴露给后置脚本的「仅观察命中」条数。
	//
	// 一次请求可能命中多个阶段的观察规则，全部塞进脚本视图会让快照体积随
	// 命中数线性放大（JavaScript 快照有 128 KiB 硬预算）。取前 N 条即可满足
	// 「多数命中做聚合判断」的典型用法；超出部分由访问日志与安全事件承载。
	MaxObserveHitsForScript = 16
)

/**
 * forbiddenRequestHeaders 是脚本不可增删的请求头。
 *
 * Host 决定路由与站点匹配，Content-Length 与 Transfer-Encoding 决定消息
 * 边界，逐跳头由传输层生成；脚本改动这些会破坏代理层的请求构造，而不是
 * 表达策略。表按小写归一化存储。
 */
var forbiddenRequestHeaders = map[string]struct{}{
	"host":                {},
	"content-length":      {},
	"transfer-encoding":   {},
	"connection":          {},
	"keep-alive":          {},
	"te":                  {},
	"trailer":             {},
	"upgrade":             {},
	"proxy-authenticate":  {},
	"proxy-authorization": {},
	"proxy-connection":    {},
}

/**
 * forbiddenResponseHeaders 是脚本不可增删的响应头。
 *
 * 与请求侧的差异：Host 在响应上没有意义，因此不再限制；逐跳头与
 * Content-Length 仍由宿主生成。Set-Cookie、Location、WWW-Authenticate
 * 允许脚本设置——它们本身就是响应语义的一部分（例如脚本签发自己的会话
 * Cookie）。安全性由头名校验与值中的控制字符校验保证，不靠内容嗅探。
 */
var forbiddenResponseHeaders = map[string]struct{}{
	"content-length":     {},
	"transfer-encoding":  {},
	"connection":         {},
	"keep-alive":         {},
	"te":                 {},
	"trailer":            {},
	"upgrade":            {},
	"proxy-authenticate": {},
	"proxy-connection":   {},
}

/**
 * IsForbiddenRequestHeader 报告脚本是否不得改写该请求头。
 *
 * @param name 头名，大小写不敏感。
 * @return 属于保留头时为 true。
 */
func IsForbiddenRequestHeader(name string) bool {
	_, forbidden := forbiddenRequestHeaders[strings.ToLower(strings.TrimSpace(name))]
	return forbidden
}

/**
 * IsForbiddenResponseHeader 报告脚本是否不得改写该响应头。
 *
 * @param name 头名，大小写不敏感。
 * @return 属于保留头时为 true。
 */
func IsForbiddenResponseHeader(name string) bool {
	_, forbidden := forbiddenResponseHeaders[strings.ToLower(strings.TrimSpace(name))]
	return forbidden
}

// sensitiveHeaderNames 是需要脱敏展示的凭据类头名。
//
// 只覆盖「值本身即凭据」的头：Authorization、Cookie、Set-Cookie、
// Proxy-Authorization、X-Api-Key。其余头（含 X-Auth-Token 这类语义重叠但
// 未统一的私有头）保持原值，避免脱敏面失控导致脚本判定依据被清空。
var sensitiveHeaderNames = map[string]struct{}{
	"authorization":       {},
	"cookie":              {},
	"set-cookie":          {},
	"proxy-authorization": {},
	"x-api-key":           {},
}

/**
 * SensitiveHeader 报告头名是否属于凭据类，渲染到脚本视图或日志前必须脱敏。
 *
 * JS 与 Lua 两套脚本引擎共用本函数，保证同一份响应头在两个运行时里得到
 * 相同的脱敏结果；请求头不经过本函数，脚本需要读取 Cookie 等做判定。
 *
 * @param name 头名，大小写不敏感。
 * @return 属于凭据类头时为 true。
 */
func SensitiveHeader(name string) bool {
	_, ok := sensitiveHeaderNames[strings.ToLower(strings.TrimSpace(name))]
	return ok
}

/**
 * IsHTTPToken 报告字符串是否符合 RFC 7230 的 token 语法。
 *
 * 方法名与头名共用同一套语法；调用方在调用前完成长度检查。
 *
 * @param value 待校验字符串。
 * @return 是合法 token 时为 true。
 */
func IsHTTPToken(value string) bool {
	if value == "" {
		return false
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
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

/**
 * IsValidHeaderValue 报告头值是否可安全写回响应或请求。
 *
 * 允许水平制表符，拒绝其余控制字符与 DEL：CR/LF 会造成头注入，其他控制
 * 字符在多数客户端里同样属于非法值。
 *
 * @param value 待校验的头值。
 * @return 可安全写回时为 true。
 */
func IsValidHeaderValue(value string) bool {
	for i := 0; i < len(value); i++ {
		if value[i] == '\t' {
			continue
		}
		if value[i] < 0x20 || value[i] == 0x7f {
			return false
		}
	}
	return true
}

/**
 * IsValidMutationPath 报告脚本给出的新路径是否合法。
 *
 * 规则：必须以单个 / 开头，不得携带 query、fragment、控制字符或绝对 URL。
 * 这样脚本无法把请求改写到本站之外，也不会构造出代理层无法解析的路径。
 * 长度上限由调用方单独检查，避免把「超长」与「非法」混成同一个错误。
 *
 * @param path 脚本给出的新路径。
 * @return 合法时为 true。
 */
func IsValidMutationPath(path string) bool {
	if path == "" || !strings.HasPrefix(path, "/") || strings.HasPrefix(path, "//") {
		return false
	}
	if strings.ContainsAny(path, "?#\r\n") {
		return false
	}
	for i := 0; i < len(path); i++ {
		if path[i] < 0x20 || path[i] == 0x7f {
			return false
		}
	}
	parsed, err := url.ParseRequestURI(path)
	if err != nil || parsed.IsAbs() || parsed.Host != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
		return false
	}
	return true
}

/**
 * IsValidMutationQuery 报告脚本给出的新查询串是否合法。
 *
 * 拒绝 fragment 与控制字符，并要求 net/url 能解析。空串是合法值，表示
 * 清空查询串。
 *
 * @param query 脚本给出的原始查询串（不含前导 ?）。
 * @return 合法时为 true。
 */
func IsValidMutationQuery(query string) bool {
	if strings.ContainsAny(query, "#\r\n") {
		return false
	}
	if _, err := url.ParseQuery(query); err != nil {
		return false
	}
	return true
}
