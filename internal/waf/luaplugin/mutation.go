package luaplugin

import (
	"strings"

	lua "github.com/yuin/gopher-lua"

	"My-OpenWaf/internal/pluginenv"
)

/**
 * 请求/响应改写的资源上限。
 *
 * 数值统一放在 internal/pluginenv：两个引擎的能力边界必须一致，用户在
 * 两者之间迁移脚本时不会因为某一边更严而踩坑。
 */
const (
	// maxMutationBodyBytes 限制脚本写入的请求体/响应体体积。
	maxMutationBodyBytes = pluginenv.MaxMutationBodyBytes
	// maxMutationStringBytes 限制改写字段（method/path/query）体积。
	maxMutationStringBytes = pluginenv.MaxMutationStringBytes
	// maxMutationHeaders 限制单次改写增删的头数量。
	maxMutationHeaders = pluginenv.MaxMutationHeaders
	// maxMutationHeaderNameBytes 限制头名体积。
	maxMutationHeaderNameBytes = pluginenv.MaxMutationHeaderNameBytes
	// maxMutationHeaderValueBytes 限制头值体积。
	maxMutationHeaderValueBytes = pluginenv.MaxMutationHeaderValueBytes
)

/**
 * requestMutationFromTable 从脚本返回表的 request 子表解析请求改写。
 *
 * 只读已知键，未知键忽略；非法条目逐项跳过而不是让整份改写失败——与
 * decisionFromTable 处理响应头的方式一致，一个写错的头名不应该让脚本的
 * 其余改写全部失效。用户可在 dry-run 返回值里逐项核对实际生效的内容。
 */
func requestMutationFromTable(tbl *lua.LTable) *RequestMutation {
	if tbl == nil {
		return nil
	}
	mutation := &RequestMutation{}
	changed := false

	if value, ok := luaStringField(tbl, "method"); ok {
		if method := truncateString(strings.TrimSpace(value), maxMutationStringBytes); method != "" && pluginenv.IsHTTPToken(method) {
			mutation.Method = &method
			changed = true
		}
	}
	if value, ok := luaStringField(tbl, "path"); ok {
		if path, valid := safeMutationPath(value); valid {
			mutation.Path = &path
			changed = true
		}
	}
	// query 是 raw_query 的别名：脚本作者更可能写 query。
	if value, ok := luaStringField(tbl, "raw_query"); ok {
		if query, valid := safeMutationQuery(value); valid {
			mutation.RawQuery = &query
			changed = true
		}
	} else if value, ok := luaStringField(tbl, "query"); ok {
		if query, valid := safeMutationQuery(value); valid {
			mutation.RawQuery = &query
			changed = true
		}
	}
	if value, ok := luaStringField(tbl, "body"); ok {
		body := truncateString(value, maxMutationBodyBytes)
		mutation.Body = &body
		changed = true
	}
	if headers := requestHeadersFromTable(tbl); len(headers) > 0 {
		mutation.SetHeaders = headers
		changed = true
	}
	if deleted := headerNamesFromValue(tbl.RawGetString("delete_headers"), allowedRequestHeader); len(deleted) > 0 {
		mutation.DeleteHeaders = deleted
		changed = true
	}

	if !changed {
		return nil
	}
	return mutation
}

/**
 * responseMutationFromTable 从脚本返回表的 response 子表解析响应改写。
 *
 * 与 request 子表对称：status_code（别名 status）/ body / headers / delete_headers。
 */
func responseMutationFromTable(tbl *lua.LTable) *ResponseMutation {
	if tbl == nil {
		return nil
	}
	mutation := &ResponseMutation{}
	changed := false

	if status, ok := responseStatusCodeFromTable(tbl); ok {
		mutation.StatusCode = status
		changed = true
	}
	if value, ok := luaStringField(tbl, "body"); ok {
		body := truncateString(value, maxMutationBodyBytes)
		mutation.Body = &body
		changed = true
	} else if value, ok := luaStringField(tbl, "response_body"); ok {
		// response_body 是 jsplugin 响应计划的别名（JS 侧折叠为 body）。子表
		// 与它对齐，避免「同一个键在 JS 生效、在 Lua 静默无效」。
		body := truncateString(value, maxMutationBodyBytes)
		mutation.Body = &body
		changed = true
	}
	// headers 与 set_headers 都接受：response 子表沿用 Decision 顶层的 headers
	// 写法，同时兼容 jsplugin 的 set_headers。
	if headers := responseHeadersFromTable(tbl); len(headers) > 0 {
		mutation.SetHeaders = headers
		changed = true
	}
	if deleted := headerNamesFromValue(tbl.RawGetString("delete_headers"), allowedResponseHeader); len(deleted) > 0 {
		mutation.DeleteHeaders = deleted
		changed = true
	}

	if !changed {
		return nil
	}
	return mutation
}

// luaStringField 读取字符串字段；字段缺失或类型不符时返回 ok=false。
func luaStringField(tbl *lua.LTable, key string) (string, bool) {
	value, ok := tbl.RawGetString(key).(lua.LString)
	if !ok {
		return "", false
	}
	return string(value), true
}

/**
 * responseStatusCodeFromTable 解析响应子表声明的状态码。
 *
 * status_code 与 status 都接受：后者是 jsplugin 响应计划的规范键，用户在
 * 两个引擎之间迁移脚本时不必记忆差异。status_code 优先，同时出现时不做
 * 冲突报错——Lua 侧整体语义是「非法条目跳过」，与 request 子表的别名处理
 * 保持一致。
 *
 * 只接受 100..999 的整数：小数会被 int 截断成另一个合法码，导致脚本的
 * 笔误静默改变响应状态。
 *
 * @param tbl 脚本返回的 response 子表。
 * @return 合法状态码与是否命中。
 */
func responseStatusCodeFromTable(tbl *lua.LTable) (int, bool) {
	value := tbl.RawGetString("status_code")
	if value == lua.LNil {
		value = tbl.RawGetString("status")
	}
	n, ok := value.(lua.LNumber)
	if !ok {
		return 0, false
	}
	status := int(n)
	if n != lua.LNumber(status) || status < minDecisionStatusCode || status > maxDecisionStatusCode {
		return 0, false
	}
	return status, true
}

/**
 * requestHeadersFromTable 解析 request 子表的 set_headers / headers。
 *
 * 两个键名都接受：set_headers 是 jsplugin 的写法，headers 是 Lua 判定表顶层
 * 的写法，用户在两个引擎之间迁移时不必记忆差异。
 */
func requestHeadersFromTable(tbl *lua.LTable) map[string]string {
	for _, key := range []string{"set_headers", "headers"} {
		if headers, ok := tbl.RawGetString(key).(*lua.LTable); ok {
			if parsed := collectHeaders(headers, allowedRequestHeader); len(parsed) > 0 {
				return parsed
			}
		}
	}
	return nil
}

// responseHeadersFromTable 解析 response 子表的 headers / set_headers。
func responseHeadersFromTable(tbl *lua.LTable) map[string]string {
	for _, key := range []string{"headers", "set_headers"} {
		if headers, ok := tbl.RawGetString(key).(*lua.LTable); ok {
			if parsed := collectHeaders(headers, allowedResponseHeader); len(parsed) > 0 {
				return parsed
			}
		}
	}
	return nil
}

/**
 * collectHeaders 把 Lua 表收集为头映射。
 *
 * filter 决定哪些头名允许（请求侧与响应侧各一张保留头表）。头名必须是
 * HTTP token，头值不得含控制字符：这两项与 jsplugin 的校验完全一致，
 * 不靠内容嗅探决定是否丢弃——响应里出现 "cookie" 字样是正常的业务内容，
 * 按文本匹配会把合法响应改写成残缺内容。
 */
func collectHeaders(tbl *lua.LTable, filter func(string) bool) map[string]string {
	if tbl == nil {
		return nil
	}
	headers := make(map[string]string, maxMutationHeaders)
	visited := 0
	tbl.ForEach(func(key, value lua.LValue) {
		if len(headers) >= maxMutationHeaders || visited >= maxDecisionTableEntries {
			return
		}
		visited++
		name, nameOK := key.(lua.LString)
		raw, valueOK := value.(lua.LString)
		if !nameOK || !valueOK || len(name) == 0 || len(name) > maxMutationHeaderNameBytes {
			return
		}
		headerName := string(name)
		headerValue := string(raw)
		if !pluginenv.IsHTTPToken(headerName) || !filter(headerName) {
			return
		}
		if !pluginenv.IsValidHeaderValue(headerValue) {
			return
		}
		headers[headerName] = truncateString(headerValue, maxMutationHeaderValueBytes)
	})
	if len(headers) == 0 {
		return nil
	}
	return headers
}

/**
 * headerNamesFromValue 解析 delete_headers。
 *
 * 数组形态是 Lua 里最自然的写法（{ "X-A", "X-B" }）；对象形态
 * （{ ["X-A"] = true }）同样接受，与 jsplugin 的 delete_headers 语义对齐。
 * 对象形态的标记按真值判定：false / 0 / "" 的键不删除。
 *
 * filter 决定哪些头名允许删除：请求侧与响应侧各有一张保留头表，删掉 Host 或
 * Content-Length 会破坏代理层的请求构造，比删一个普通头危险得多。
 */
func headerNamesFromValue(value lua.LValue, filter func(string) bool) []string {
	tbl, ok := value.(*lua.LTable)
	if !ok || tbl == nil {
		return nil
	}
	names := make([]string, 0, maxMutationHeaders)

	// 对象形态。数字键属于数组部分，留给下面的顺序遍历。
	visited := 0
	tbl.ForEach(func(key, val lua.LValue) {
		if len(names) >= maxMutationHeaders || visited >= maxDecisionTableEntries {
			return
		}
		visited++
		if _, numeric := key.(lua.LNumber); numeric {
			return
		}
		name, isString := key.(lua.LString)
		if !isString || !isTruthyMarker(val) {
			return
		}
		if sanitized, valid := normalizeHeaderName(string(name)); valid && filter(sanitized) {
			names = append(names, sanitized)
		}
	})

	// 数组形态。
	for i := 1; i <= tbl.Len() && len(names) < maxMutationHeaders; i++ {
		raw, isString := tbl.RawGetInt(i).(lua.LString)
		if !isString {
			continue
		}
		if sanitized, valid := normalizeHeaderName(string(raw)); valid && filter(sanitized) {
			names = append(names, sanitized)
		}
	}

	if len(names) == 0 {
		return nil
	}
	return names
}

// isTruthyMarker 判定对象形态的删除标记是否为真。
func isTruthyMarker(value lua.LValue) bool {
	switch typed := value.(type) {
	case lua.LBool:
		return bool(typed)
	case lua.LNumber:
		return typed != 0
	case lua.LString:
		return typed != ""
	default:
		return false
	}
}

// normalizeHeaderName 校验并返回头名；不合法时 ok=false。
func normalizeHeaderName(name string) (string, bool) {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" || len(trimmed) > maxMutationHeaderNameBytes {
		return "", false
	}
	if !pluginenv.IsHTTPToken(trimmed) {
		return "", false
	}
	return trimmed, true
}

/**
 * allowedRequestHeader 限制脚本能增删的请求头。
 *
 * 保留头表统一定义在 internal/pluginenv，与 jsplugin 共用：Host 决定路由
 * 与站点匹配，Content-Length 与 Transfer-Encoding 决定消息边界，逐跳头由
 * 传输层生成——脚本改动这些会破坏代理层的请求构造，而不是表达策略。
 */
func allowedRequestHeader(name string) bool {
	return !pluginenv.IsForbiddenRequestHeader(name)
}

/**
 * allowedResponseHeader 限制脚本能增删的响应头。
 *
 * 逐跳头与 Content-Length 由宿主生成；Set-Cookie / Location 等响应语义头
 * 允许脚本设置，与 jsplugin 的响应阶段保持一致。
 */
func allowedResponseHeader(name string) bool {
	return !pluginenv.IsForbiddenResponseHeader(name)
}

/**
 * safeMutationPath 校验脚本给出的新路径。
 *
 * 与 jsplugin 的 validateJSPath 共用 pluginenv.IsValidMutationPath：必须是
 * 单个 / 开头的相对路径，不得携带 query、fragment、控制字符或绝对 URL。
 */
func safeMutationPath(raw string) (string, bool) {
	path := truncateString(raw, maxMutationStringBytes)
	if !pluginenv.IsValidMutationPath(path) {
		return "", false
	}
	return path, true
}

// safeMutationQuery 校验脚本给出的新查询串。
func safeMutationQuery(raw string) (string, bool) {
	query := truncateString(raw, maxMutationStringBytes)
	if !pluginenv.IsValidMutationQuery(query) {
		return "", false
	}
	return query, true
}
