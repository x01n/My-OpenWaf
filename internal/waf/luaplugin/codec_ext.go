package luaplugin

import (
	"context"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"time"
	"unicode/utf8"

	lua "github.com/yuin/gopher-lua"
)

/**
 * 脚本侧扩展工具接口：json / crypto / time / regex / random。
 *
 * 现有 codec.go 只覆盖协议编码（base64/hex/url），策略脚本仍缺失最常见的
 * 四类能力：结构化数据解析、摘要校验（Webhook 签名、Cookie 完整性）、
 * 时间窗口判断与正则匹配。JavaScript 侧在 jsplugin/quickjs_cgo.go 的
 * installCodec 中挂载同名同语义接口（JSON 例外，见下）。
 *
 * 与 codec.go 的差异：本文件的参数读取刻意宽容。codec.go 使用
 * lua.CheckString，参数类型错误会抛 Lua 错误并终止整份脚本；这里按用户
 * 约定「非法输入一律降级」，类型不符、长度超限、编译失败都只返回
 * nil/false，检测脚本因此不会因为一条畸形数据而整段失效。
 *
 * 长度语义与 base64/hex/url 的「截断后转码」不同：摘要、JSON、时间解析
 * 与正则匹配对输入长度敏感，截断后继续计算会返回「看似成功但对应错误
 * 输入」的结果（哈希不匹配、JSON 失真、正则漏检）。这些接口在超长时
 * 直接降级为 nil/false，绝不静默截断；对应上限分别是 maxAPIStringBytes
 * （16 KiB）、maxTimeLayoutBytes（128 字节）与 maxRegexPatternBytes
 * （512 字节）。
 *
 * 所有调用计入 apiBudget（与 log/kv 同一份 128 次预算），超预算静默降级。
 */

const (
	// maxRegexPatternBytes 限制正则 pattern 源码长度。
	// Go 的 regexp 是 RE2 实现，编译与匹配都是线性时间、无灾难性回溯，
	// 因此这里只需要限制编译期内存，不需要回溯深度防护。
	maxRegexPatternBytes = 512

	// maxTimeLayoutBytes 限制时间布局串长度。Go 布局是若干参考时刻片段
	// 的替换规则，正常写法不超过 64 字节。
	maxTimeLayoutBytes = 128

	// maxJSONDepth 限制 JSON 编解码的嵌套深度。Lua 表可以自引用
	// （t.self = t），没有深度上限时递归转换会耗尽 Go 栈。
	maxJSONDepth = 16

	// JSON 编码按每次展开访问和转义后的总字节计费，不按独立表去重。
	maxJSONEncodeNodes = 4096
	maxJSONEncodeBytes = 16 * 1024

	// maxRandomBytes 限制 random.hex 单次生成的随机字节数。
	maxRandomBytes = 64
)

// Unix 时间戳的可表示区间（0001-01-01 至 9999-12-31），用于拒绝溢出值。
const (
	minUnixSeconds = -62135596800
	maxUnixSeconds = 253402300799
)

// JSON 两种后端分别输出 UTF-8 替换符或 \\ufffd；只探测一个固定短标量。
var jsonInvalidUTF8Bytes = func() int {
	encoded, _ := json.Marshal("\xff")
	return len(encoded) - 2
}()

/**
 * jsonEncodeBudget 约束单次 encode 的展开工作与预计输出大小。
 * 字节数按 encoding/json 的默认 HTML 转义计费；重名对象键保守计入所有项。
 */
type jsonEncodeBudget struct {
	ctx   context.Context
	nodes int
	bytes int
}

func (b *jsonEncodeBudget) alive() bool {
	return b.ctx == nil || b.ctx.Err() == nil
}

func (b *jsonEncodeBudget) addBytes(size int) bool {
	if !b.alive() || size > maxJSONEncodeBytes-b.bytes {
		return false
	}
	b.bytes += size
	return true
}

/**
 * addString 只计算 JSON 字符串长度，不创建转义后的副本。
 * 非法 UTF-8 每个无效字节按当前 encoding/json 的替换符长度计费。
 */
func (b *jsonEncodeBudget) addString(raw string) bool {
	if len(raw) > maxAPIStringBytes || !b.addBytes(2) {
		return false
	}
	for i := 0; i < len(raw); {
		size, encoded := 1, 1
		if ch := raw[i]; ch < utf8.RuneSelf {
			switch ch {
			case '\\', '"', '\b', '\f', '\n', '\r', '\t':
				encoded = 2
			case '<', '>', '&':
				encoded = 6
			default:
				if ch < 0x20 {
					encoded = 6
				}
			}
		} else {
			ch, width := utf8.DecodeRuneInString(raw[i:])
			size, encoded = width, width
			if ch == utf8.RuneError && width == 1 {
				encoded = jsonInvalidUTF8Bytes
			} else if ch == '\u2028' || ch == '\u2029' {
				encoded = 6
			}
		}
		if !b.addBytes(encoded) {
			return false
		}
		i += size
	}
	return true
}

/**
 * buildJSONTable 构造 ctx.json = { encode, decode }。
 *
 * JavaScript 侧刻意不挂载 ctx.json：QuickJS 已提供 ECMAScript 内建的
 * JSON.parse / JSON.stringify，重复实现只会多一套与标准库行为不一致的
 * 语义。Lua 沙箱只有 base/table/string/math 四个库，没有 JSON 能力，
 * 因此这一项是 Lua 侧单边补齐。
 *
 * @param L Lua 状态机。
 * @param budget 单次执行的宿主 API 预算。
 * @return 可直接挂到 ctx.json 的表。
 */
func buildJSONTable(L *lua.LState, budget *apiBudget) *lua.LTable {
	table := L.NewTable()
	table.RawSetString("encode", L.NewFunction(func(l *lua.LState) int {
		if !budget.allow() {
			l.Push(lua.LNil)
			return 1
		}
		encodeBudget := &jsonEncodeBudget{ctx: l.Context()}
		value, ok := luaValueToJSON(l.Get(1), 0, encodeBudget)
		if !ok || !encodeBudget.alive() {
			l.Push(lua.LNil)
			return 1
		}
		encoded, err := json.Marshal(value)
		if err != nil || len(encoded) > encodeBudget.bytes || !encodeBudget.alive() {
			l.Push(lua.LNil)
			return 1
		}
		l.Push(lua.LString(encoded))
		return 1
	}))
	table.RawSetString("decode", L.NewFunction(func(l *lua.LState) int {
		if !budget.allow() {
			l.Push(lua.LNil)
			return 1
		}
		raw, ok := luaBoundedStringArg(l, 1)
		if !ok {
			l.Push(lua.LNil)
			return 1
		}
		var decoded any
		if err := json.Unmarshal([]byte(raw), &decoded); err != nil {
			l.Push(lua.LNil)
			return 1
		}
		value, ok := jsonValueToLua(l, decoded, 0)
		if !ok {
			l.Push(lua.LNil)
			return 1
		}
		l.Push(value)
		return 1
	}))
	return table
}

/**
 * luaValueToJSON 把 Lua 值转换成 encoding/json 可序列化的 Go 值。
 *
 * 空表按对象 {} 编码：Lua 无法区分「空数组」与「空对象」，与 encoding/json
 * 处理空 map 的默认形态保持一致。表项超过 maxAPIMapEntries 或嵌套超过
 * maxJSONDepth，或单次展开节点/预计字节预算耗尽时返回 ok=false。
 *
 * @param value Lua 值。
 * @param depth 当前嵌套深度。
 * @param budget 单次编码共享的工作量、输出字节与取消预算。
 * @return Go 值与转换是否成功。
 */
func luaValueToJSON(value lua.LValue, depth int, budget *jsonEncodeBudget) (any, bool) {
	if depth > maxJSONDepth || !budget.alive() {
		return nil, false
	}
	budget.nodes++
	if budget.nodes > maxJSONEncodeNodes {
		return nil, false
	}
	switch typed := value.(type) {
	case *lua.LNilType:
		return nil, budget.addBytes(4)
	case lua.LBool:
		size := 5
		if typed {
			size = 4
		}
		return bool(typed), budget.addBytes(size)
	case lua.LNumber:
		number := float64(typed)
		if math.IsNaN(number) || math.IsInf(number, 0) {
			return nil, false
		}
		encoded, err := json.Marshal(number)
		return number, err == nil && budget.addBytes(len(encoded))
	case lua.LString:
		raw := string(typed)
		return raw, budget.addString(raw)
	case *lua.LTable:
		return luaTableToJSON(typed, depth, budget)
	default:
		// 函数、userdata、channel 等没有 JSON 表示。
		return nil, false
	}
}

/**
 * luaTableToJSON 把 Lua 表转换为 JSON 数组或对象。
 *
 * 键恰好是连续的 1..n 整数时按数组编码，其余按对象编码（数字键转十进制
 * 字符串）。先用 Next 收集至多 256 项以确定形状，再转换有界快照。
 * ForEach 无法提前退出，不能用于超限或取消后需要停止的遍历。
 *
 * @param value Lua 表。
 * @param depth 当前嵌套深度。
 * @param budget 单次编码共享的预算。
 * @return JSON 兼容值与转换是否成功。
 */
func luaTableToJSON(value *lua.LTable, depth int, budget *jsonEncodeBudget) (any, bool) {
	type entry struct {
		key, value lua.LValue
	}
	var entries []entry
	maxKey := 0
	numericOnly := true
	for key := lua.LValue(lua.LNil); ; {
		if !budget.alive() {
			return nil, false
		}
		next, item := value.Next(key)
		if next == lua.LNil {
			break
		}
		if len(entries) == maxAPIMapEntries {
			return nil, false
		}
		key = next
		entries = append(entries, entry{key, item})
		number, ok := key.(lua.LNumber)
		if !ok {
			numericOnly = false
			continue
		}
		index := float64(number)
		if math.Trunc(index) != index || index < 1 || index > maxAPIMapEntries {
			numericOnly = false
			continue
		}
		if int(index) > maxKey {
			maxKey = int(index)
		}
	}
	count := len(entries)
	if !budget.addBytes(2 + max(count-1, 0)) {
		return nil, false
	}
	if count == 0 {
		return map[string]any{}, true
	}
	if numericOnly && maxKey == count {
		items := make([]any, count)
		for _, item := range entries {
			index := int(item.key.(lua.LNumber))
			converted, valid := luaValueToJSON(item.value, depth+1, budget)
			if !valid {
				return nil, false
			}
			items[index-1] = converted
		}
		return items, true
	}
	object := make(map[string]any, count)
	for _, item := range entries {
		if !budget.alive() {
			return nil, false
		}
		name, valid := luaJSONKey(item.key)
		if !valid || !budget.addString(name) || !budget.addBytes(1) {
			return nil, false
		}
		converted, valid := luaValueToJSON(item.value, depth+1, budget)
		if !valid {
			return nil, false
		}
		object[name] = converted
	}
	return object, true
}

/**
 * luaJSONKey 把 Lua 表键转换为 JSON 对象键。
 *
 * 只接受字符串与整数值数字：Lua 的数字键在对象形态下转十进制字符串，
 * 其它类型（表、函数）没有自然的键表示，直接判定编码失败。
 *
 * @param key Lua 表键。
 * @return JSON 对象键与转换是否成功。
 */
func luaJSONKey(key lua.LValue) (string, bool) {
	switch typed := key.(type) {
	case lua.LString:
		raw := string(typed)
		if len(raw) > maxAPIStringBytes {
			return "", false
		}
		return raw, true
	case lua.LNumber:
		number := float64(typed)
		if math.IsNaN(number) || math.IsInf(number, 0) {
			return "", false
		}
		return strconv.FormatFloat(number, 'g', -1, 64), true
	default:
		return "", false
	}
}

/**
 * jsonValueToLua 把 encoding/json 解出的 Go 值转换为 Lua 值。
 *
 * JSON 数组转换为 1 起始的 Lua 数组，对象转换为字符串键的表；数字统一为
 * Lua 的 float64。嵌套超过深度上限或类型未知时返回 ok=false。
 *
 * @param L Lua 状态机。
 * @param value json.Unmarshal 产出的 Go 值。
 * @param depth 当前嵌套深度。
 * @return Lua 值与转换是否成功。
 */
func jsonValueToLua(L *lua.LState, value any, depth int) (lua.LValue, bool) {
	if depth > maxJSONDepth {
		return lua.LNil, false
	}
	switch typed := value.(type) {
	case nil:
		return lua.LNil, true
	case bool:
		return lua.LBool(typed), true
	case float64:
		if math.IsNaN(typed) || math.IsInf(typed, 0) {
			return lua.LNil, false
		}
		return lua.LNumber(typed), true
	case string:
		if len(typed) > maxAPIStringBytes {
			return lua.LNil, false
		}
		return lua.LString(typed), true
	case []any:
		table := L.NewTable()
		for i, item := range typed {
			if i >= maxAPIMapEntries {
				return lua.LNil, false
			}
			converted, ok := jsonValueToLua(L, item, depth+1)
			if !ok {
				return lua.LNil, false
			}
			table.RawSetInt(i+1, converted)
		}
		return table, true
	case map[string]any:
		if len(typed) > maxAPIMapEntries {
			return lua.LNil, false
		}
		table := L.NewTable()
		for key, item := range typed {
			// 超长键截断后可能与其他键碰撞，宁可直接失败也不返回失真数据。
			if len(key) > maxAPIStringBytes {
				return lua.LNil, false
			}
			converted, ok := jsonValueToLua(L, item, depth+1)
			if !ok {
				return lua.LNil, false
			}
			table.RawSetString(key, converted)
		}
		return table, true
	default:
		return lua.LNil, false
	}
}

/**
 * buildCryptoTable 构造 ctx.crypto = { sha256, md5, hmac_sha256 }。
 *
 * 全部使用 Go 标准库，输出小写十六进制，与 JavaScript 侧同名接口逐字节
 * 一致。摘要输入一旦超过 maxAPIStringBytes 直接返回 nil：截断后计算出的
 * 摘要与脚本传入的数据不对应，若被用于签名校验会得出错误结论。
 *
 * @param L Lua 状态机。
 * @param budget 单次执行的宿主 API 预算。
 * @return 可直接挂到 ctx.crypto 的表。
 */
func buildCryptoTable(L *lua.LState, budget *apiBudget) *lua.LTable {
	table := L.NewTable()
	table.RawSetString("sha256", L.NewFunction(func(l *lua.LState) int {
		if !budget.allow() {
			l.Push(lua.LNil)
			return 1
		}
		raw, ok := luaBoundedStringArg(l, 1)
		if !ok {
			l.Push(lua.LNil)
			return 1
		}
		sum := sha256.Sum256([]byte(raw))
		l.Push(lua.LString(hex.EncodeToString(sum[:])))
		return 1
	}))
	table.RawSetString("md5", L.NewFunction(func(l *lua.LState) int {
		if !budget.allow() {
			l.Push(lua.LNil)
			return 1
		}
		raw, ok := luaBoundedStringArg(l, 1)
		if !ok {
			l.Push(lua.LNil)
			return 1
		}
		sum := md5.Sum([]byte(raw))
		l.Push(lua.LString(hex.EncodeToString(sum[:])))
		return 1
	}))
	table.RawSetString("hmac_sha256", L.NewFunction(func(l *lua.LState) int {
		if !budget.allow() {
			l.Push(lua.LNil)
			return 1
		}
		key, ok := luaBoundedStringArg(l, 1)
		if !ok {
			l.Push(lua.LNil)
			return 1
		}
		message, ok := luaBoundedStringArg(l, 2)
		if !ok {
			l.Push(lua.LNil)
			return 1
		}
		mac := hmac.New(sha256.New, []byte(key))
		mac.Write([]byte(message))
		l.Push(lua.LString(hex.EncodeToString(mac.Sum(nil))))
		return 1
	}))
	return table
}

/**
 * buildTimeTable 构造 ctx.time = { now, format, parse }。
 *
 * format 与 parse 统一按 UTC 解释：脚本部署在不同时区时，同一份策略必须
 * 得到同一结果；Lua 与 JavaScript 两侧共用这一约定。layout 使用 Go 的
 * 参考时间写法（例如 "2006-01-02 15:04:05"）。非法时间戳、非法 layout
 * 或无法解析的文本一律返回 nil，不抛脚本异常。
 *
 * @param L Lua 状态机。
 * @param budget 单次执行的宿主 API 预算。
 * @return 可直接挂到 ctx.time 的表。
 */
func buildTimeTable(L *lua.LState, budget *apiBudget) *lua.LTable {
	table := L.NewTable()
	table.RawSetString("now", L.NewFunction(func(l *lua.LState) int {
		if !budget.allow() {
			l.Push(lua.LNil)
			return 1
		}
		l.Push(lua.LNumber(time.Now().Unix()))
		return 1
	}))
	table.RawSetString("format", L.NewFunction(func(l *lua.LState) int {
		if !budget.allow() {
			l.Push(lua.LNil)
			return 1
		}
		seconds, ok := luaUnixSecondsArg(l, 1)
		if !ok {
			l.Push(lua.LNil)
			return 1
		}
		layout, ok := luaLayoutArg(l, 2)
		if !ok {
			l.Push(lua.LNil)
			return 1
		}
		l.Push(lua.LString(time.Unix(seconds, 0).UTC().Format(layout)))
		return 1
	}))
	table.RawSetString("parse", L.NewFunction(func(l *lua.LState) int {
		if !budget.allow() {
			l.Push(lua.LNil)
			return 1
		}
		layout, ok := luaLayoutArg(l, 1)
		if !ok {
			l.Push(lua.LNil)
			return 1
		}
		text, ok := luaBoundedStringArg(l, 2)
		if !ok {
			l.Push(lua.LNil)
			return 1
		}
		parsed, err := time.ParseInLocation(layout, text, time.UTC)
		if err != nil {
			l.Push(lua.LNil)
			return 1
		}
		l.Push(lua.LNumber(parsed.Unix()))
		return 1
	}))
	return table
}

/**
 * buildRegexTable 构造 ctx.regex = { match, find }。
 *
 * Go 的 regexp 是 RE2：没有回溯，pattern 与输入规模都是线性时间，天然
 * 不存在灾难性回溯，因此无需额外的执行步数限制；只需要限制 pattern 长度
 * 以约束编译期内存。编译失败或超长 pattern 返回 false/nil（检不出）。
 *
 * @param L Lua 状态机。
 * @param budget 单次执行的宿主 API 预算。
 * @return 可直接挂到 ctx.regex 的表。
 */
func buildRegexTable(L *lua.LState, budget *apiBudget) *lua.LTable {
	table := L.NewTable()
	table.RawSetString("match", L.NewFunction(func(l *lua.LState) int {
		pattern, text, ok := luaRegexArgs(l, budget)
		if !ok {
			l.Push(lua.LBool(false))
			return 1
		}
		compiled, err := regexp.Compile(pattern)
		if err != nil {
			l.Push(lua.LBool(false))
			return 1
		}
		l.Push(lua.LBool(compiled.MatchString(text)))
		return 1
	}))
	table.RawSetString("find", L.NewFunction(func(l *lua.LState) int {
		pattern, text, ok := luaRegexArgs(l, budget)
		if !ok {
			l.Push(lua.LNil)
			return 1
		}
		compiled, err := regexp.Compile(pattern)
		if err != nil {
			l.Push(lua.LNil)
			return 1
		}
		// 用索引而不是 FindString 判定：空匹配（如 "^"）是合法命中，
		// 必须返回 ""；只有 location == nil 才是「无匹配」。
		location := compiled.FindStringIndex(text)
		if location == nil {
			l.Push(lua.LNil)
			return 1
		}
		l.Push(lua.LString(text[location[0]:location[1]]))
		return 1
	}))
	return table
}

/**
 * buildRandomTable 构造 ctx.random = { hex, uuid }。
 *
 * 使用 crypto/rand：WAF 脚本生成的 UUID 常被写入 KV 作为一次性令牌，
 * 可预测的随机源会让令牌失效。读取系统熵失败、参数越界或预算耗尽时
 * 返回 nil，由脚本自行决定降级路径。
 *
 * @param L Lua 状态机。
 * @param budget 单次执行的宿主 API 预算。
 * @return 可直接挂到 ctx.random 的表。
 */
func buildRandomTable(L *lua.LState, budget *apiBudget) *lua.LTable {
	table := L.NewTable()
	table.RawSetString("hex", L.NewFunction(func(l *lua.LState) int {
		if !budget.allow() {
			l.Push(lua.LNil)
			return 1
		}
		count, ok := luaRandomHexArg(l, 1)
		if !ok {
			l.Push(lua.LNil)
			return 1
		}
		encoded, ok := luaRandomHex(count)
		if !ok {
			l.Push(lua.LNil)
			return 1
		}
		l.Push(lua.LString(encoded))
		return 1
	}))
	table.RawSetString("uuid", L.NewFunction(func(l *lua.LState) int {
		if !budget.allow() {
			l.Push(lua.LNil)
			return 1
		}
		identifier, ok := luaRandomUUID()
		if !ok {
			l.Push(lua.LNil)
			return 1
		}
		l.Push(lua.LString(identifier))
		return 1
	}))
	return table
}

/**
 * luaStringArg 读取第 index 个字符串参数。
 *
 * 数字按十进制文本接受（便于 "id=" .. 42 这类写法）；nil、布尔、表等
 * 返回 ok=false，由调用方降级为 nil/false 而不是抛 Lua 错误。
 *
 * @param l Lua 状态机。
 * @param index 参数位置（1 起始）。
 * @return 字符串值与是否可接受。
 */
func luaStringArg(l *lua.LState, index int) (string, bool) {
	switch typed := l.Get(index).(type) {
	case lua.LString:
		return string(typed), true
	case lua.LNumber:
		return strconv.FormatFloat(float64(typed), 'g', -1, 64), true
	default:
		return "", false
	}
}

/**
 * luaBoundedStringArg 读取一个不超过 maxAPIStringBytes 的字符串参数。
 *
 * 摘要、JSON、时间解析与正则匹配都对输入长度敏感：截断后继续计算会得到
 * 「看似成功但对应错误输入」的结果，因此超长时返回 ok=false，由调用方
 * 降级为 nil/false，绝不静默截断。
 *
 * @param l Lua 状态机。
 * @param index 参数位置（1 起始）。
 * @return 字符串值与是否可接受。
 */
func luaBoundedStringArg(l *lua.LState, index int) (string, bool) {
	raw, ok := luaStringArg(l, index)
	if !ok || len(raw) > maxAPIStringBytes {
		return "", false
	}
	return raw, true
}

/**
 * luaLayoutArg 读取时间布局参数。
 *
 * 布局串超长时返回 ok=false，而不是截断后格式化：截断的布局会输出与脚本
 * 请求不同的时间文本。
 *
 * @param l Lua 状态机。
 * @param index 参数位置（1 起始）。
 * @return 布局串与是否可接受。
 */
func luaLayoutArg(l *lua.LState, index int) (string, bool) {
	layout, ok := luaStringArg(l, index)
	if !ok || len(layout) > maxTimeLayoutBytes {
		return "", false
	}
	return layout, true
}

/**
 * luaUnixSecondsArg 读取时间戳参数并校验可表示区间。
 *
 * 只接受有限整数；区间限制在 Go time.Unix 能稳定格式化的 0001..9999 年，
 * 避免极端值产出与脚本预期无关的年份。
 *
 * @param l Lua 状态机。
 * @param index 参数位置（1 起始）。
 * @return Unix 秒与是否合法。
 */
func luaUnixSecondsArg(l *lua.LState, index int) (int64, bool) {
	number, ok := l.Get(index).(lua.LNumber)
	if !ok {
		return 0, false
	}
	value := float64(number)
	if math.IsNaN(value) || math.IsInf(value, 0) || math.Trunc(value) != value {
		return 0, false
	}
	if value < minUnixSeconds || value > maxUnixSeconds {
		return 0, false
	}
	return int64(value), true
}

/**
 * luaRandomHexArg 读取 random.hex 的字节数参数。
 *
 * 只接受 1..maxRandomBytes 的有限整数：超限直接失败而不是静默钳制，
 * 避免脚本以为拿到了请求长度的熵。
 *
 * @param l Lua 状态机。
 * @param index 参数位置（1 起始）。
 * @return 字节数与是否合法。
 */
func luaRandomHexArg(l *lua.LState, index int) (int64, bool) {
	number, ok := l.Get(index).(lua.LNumber)
	if !ok {
		return 0, false
	}
	value := float64(number)
	if math.IsNaN(value) || math.IsInf(value, 0) || math.Trunc(value) != value {
		return 0, false
	}
	if value < 1 || value > maxRandomBytes {
		return 0, false
	}
	return int64(value), true
}

/**
 * luaRegexArgs 读取 (pattern, text) 并统一执行预算与长度校验。
 *
 * pattern 超过 maxRegexPatternBytes、文本超过 maxAPIStringBytes 时都返回
 * ok=false：在截断文本上匹配可能漏掉真实命中，属于错误结果而非「检不出」
 * 之外的另一种降级，因此不采用截断。
 *
 * @param l Lua 状态机。
 * @param budget 单次执行的宿主 API 预算。
 * @return pattern、文本与是否可继续匹配。
 */
func luaRegexArgs(l *lua.LState, budget *apiBudget) (string, string, bool) {
	if !budget.allow() {
		return "", "", false
	}
	pattern, ok := luaStringArg(l, 1)
	if !ok || len(pattern) > maxRegexPatternBytes {
		return "", "", false
	}
	text, ok := luaBoundedStringArg(l, 2)
	if !ok {
		return "", "", false
	}
	return pattern, text, true
}

/**
 * luaRandomHex 生成 n 字节随机数据的十六进制文本。
 *
 * n 必须是 1..maxRandomBytes 的整数：超限返回 ok=false 而不是静默钳制，
 * 避免脚本以为拿到了 n 字节的熵却实际更短。
 *
 * @param n 随机字节数。
 * @return 十六进制文本与是否成功。
 */
func luaRandomHex(n int64) (string, bool) {
	if n < 1 || n > maxRandomBytes {
		return "", false
	}
	raw := make([]byte, n)
	if _, err := rand.Read(raw); err != nil {
		return "", false
	}
	return hex.EncodeToString(raw), true
}

/**
 * luaRandomUUID 生成 RFC 4122 v4 UUID。
 *
 * @return 36 字符的 UUID 文本与是否成功。
 */
func luaRandomUUID() (string, bool) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", false
	}
	raw[6] = (raw[6] & 0x0f) | 0x40
	raw[8] = (raw[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", raw[0:4], raw[4:6], raw[6:8], raw[8:10], raw[10:16]), true
}
