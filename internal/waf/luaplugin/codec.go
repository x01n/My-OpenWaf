package luaplugin

import (
	"encoding/base64"
	"encoding/hex"
	"net/url"
	"strings"

	lua "github.com/yuin/gopher-lua"
)

/**
 * 脚本侧编解码接口。
 *
 * 沙箱只开放 base/table/string/math 四个标准库，string.* 工作在字节层面，
 * 没有 base64/hex/url 这些协议编码；而它们是 WAF 策略最常见的需求：
 *   - base64：解码 Basic 认证与 base64 混淆的 payload；
 *   - hex：解码 0x... 十六进制混淆（SQL/XSS 绕过常见形态）；
 *   - url：表单编码语义的转义/反转义，用于检测双重编码绕过。
 *
 * JavaScript 侧挂同一组同名接口（jsplugin/quickjs_cgo.go 的 installCodec），
 * 语义与降级形态完全一致：输入按 16 KiB 截断；非法输入解码返回 nil 而非
 * 抛错——检测场景遇到坏数据应该「检不出」而不是让整份脚本失败。所有调用
 * 计入 128 次宿主 API 预算，超预算静默返回 nil。
 */

// buildBase64Table 构造 ctx.base64 = { encode, decode }。
func buildBase64Table(L *lua.LState, budget *apiBudget) *lua.LTable {
	table := L.NewTable()
	table.RawSetString("encode", L.NewFunction(func(l *lua.LState) int {
		if !budget.allow() {
			l.Push(lua.LNil)
			return 1
		}
		raw := truncateString(l.CheckString(1), maxAPIStringBytes)
		l.Push(lua.LString(base64.StdEncoding.EncodeToString([]byte(raw))))
		return 1
	}))
	table.RawSetString("decode", L.NewFunction(func(l *lua.LState) int {
		if !budget.allow() {
			l.Push(lua.LNil)
			return 1
		}
		// 容忍首尾空白：脚本常解 Base64 头值的行折行形态。
		decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(l.CheckString(1)))
		if err != nil {
			l.Push(lua.LNil)
			return 1
		}
		l.Push(lua.LString(truncateString(string(decoded), maxAPIStringBytes)))
		return 1
	}))
	return table
}

// buildHexTable 构造 ctx.hex = { encode, decode }。
func buildHexTable(L *lua.LState, budget *apiBudget) *lua.LTable {
	table := L.NewTable()
	table.RawSetString("encode", L.NewFunction(func(l *lua.LState) int {
		if !budget.allow() {
			l.Push(lua.LNil)
			return 1
		}
		raw := truncateString(l.CheckString(1), maxAPIStringBytes)
		l.Push(lua.LString(hex.EncodeToString([]byte(raw))))
		return 1
	}))
	table.RawSetString("decode", L.NewFunction(func(l *lua.LState) int {
		if !budget.allow() {
			l.Push(lua.LNil)
			return 1
		}
		decoded, err := hex.DecodeString(l.CheckString(1))
		if err != nil {
			l.Push(lua.LNil)
			return 1
		}
		l.Push(lua.LString(truncateString(string(decoded), maxAPIStringBytes)))
		return 1
	}))
	return table
}

// buildURLCodec 构造 ctx.url_encode / ctx.url_decode。
// decode 为 true 时是反转义：非法 % 序列返回 nil，与 base64/hex 的降级形态一致。
func buildURLCodec(L *lua.LState, budget *apiBudget, decode bool) *lua.LFunction {
	return L.NewFunction(func(l *lua.LState) int {
		if !budget.allow() {
			l.Push(lua.LNil)
			return 1
		}
		raw := truncateString(l.CheckString(1), maxAPIStringBytes)
		if decode {
			decoded, err := url.QueryUnescape(raw)
			if err != nil {
				l.Push(lua.LNil)
				return 1
			}
			l.Push(lua.LString(decoded))
			return 1
		}
		l.Push(lua.LString(url.QueryEscape(raw)))
		return 1
	})
}
