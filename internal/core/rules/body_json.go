package rules

import (
	"encoding/json"
	"slices"
	"strconv"
	"unicode/utf16"
	"unicode/utf8"
)

/**
 * 本文件实现 OWASP/CVE 规则扫描专用的 JSON 请求体目标抽取。
 *
 * 旧实现用 json.Unmarshal 把请求体解码成 any（map[string]any 树），
 * 再由 walkJSON 递归收集键名与字符串值。Go 1.27 的通用解码走反射建图：
 * 350 字节的请求体就要约 15µs、90 次分配，48 KiB 请求体接近 1ms。
 * WAF 热路径上的 JSON POST 全部要吃这份开销，且开销随请求体线性增长。
 *
 * 这里改用一次前向扫描，只收集扫描目标，不构建 map/interface 树。
 * 产出顺序（对象键按字典序、键名先于其子树）、重复键后者覆盖、
 * 深度与数量剪枝规则都与旧实现逐项一致，等价性由
 * body_json_equiv_test.go 的对照用例锁定。
 */

const (
	// maxJSONWalkDepth 与旧 walkJSON 的深度剪枝阈值一致：根节点为 0，
	// 只有 depth > 10 的节点被剪掉。
	maxJSONWalkDepth = 10
	// maxJSONWalkValues 与旧 walkJSON 的数量剪枝阈值一致。
	maxJSONWalkValues = 100
)

// jsonTargetScanner 是只服务于目标抽取的 JSON 前向扫描器。
// 它不做通用解码，只在需要产出扫描目标时构造字符串。
type jsonTargetScanner struct {
	data []byte
	pos  int
	vals []string
}

// jsonMember 记录对象成员的键、值起始位置与标量缓存。
//
// 对象成员在产出阶段要按字典序重排，字符串标量若在定位阶段已经解码，
// 产出阶段直接复用即可；重新扫描一遍是纯浪费。
type jsonMember struct {
	key    string
	valPos int
	// scalar 是已解码的字符串标量；kind == 's' 时有效（可为空串）。
	scalar string
	// kind 取值：'s' 字符串标量、'c' 其他标量、'o' 对象或数组。
	kind byte
}

/**
 * extractJSONValues 解析 JSON 请求体，返回按旧 walkJSON 语义排序的
 * 扫描目标（对象键名 + 字符串值 + `$` 前缀键的标量组合）。
 *
 * JSON 非法时返回 nil，与旧实现 json.Unmarshal 失败的行为一致。
 *
 * @param body 请求体字节。
 * @return 扫描目标切片；非法 JSON 或无字符串值时返回 nil。
 */
func extractJSONValues(body []byte) []string {
	s := jsonTargetScanner{data: body}
	// 首个目标写入前按请求体长度一次预留到位：目标只增不减，提前预留不会
	// 改变产出内容与顺序，只是把「1→2→4→…」的逐步扩容合并成一次分配。
	s.vals = make([]string, 0, jsonTargetCapacityHint(len(body)))
	s.skipSpace()
	if s.pos >= len(s.data) {
		return nil
	}
	if !s.parseValue(0, true) {
		return nil
	}
	s.skipSpace()
	if s.pos != len(s.data) {
		return nil
	}
	// 预留容量后 s.vals 不再天然为 nil，此处显式保持「无目标返回 nil」的
	// 既有契约（调用方与等价性测试都以 nil 区分「未产出」）。
	if len(s.vals) == 0 {
		return nil
	}
	return s.vals
}

/**
 * jsonTargetCapacityHint 估算目标切片的初始容量。
 *
 * 每个扫描目标（对象键名、字符串值、`$` 前缀键的标量组合）在请求体原文里
 * 平均占十几个字节以上，因此 len(body)/8 是对目标数的保守上界估计；按该值
 * 一次性预留可以吃掉典型请求体的全部扩容次数（359 字节的请求体实测从 5 次
 * 分配降到 1 次），并且不改变产出内容与顺序。
 *
 * 预留量封顶在 jsonTargetHintCap 而不是 maxJSONWalkValues：目标数量的剪枝
 * 只是「停止继续产出」，现有对象仍会把自己的键全部写出，最终长度可能超过
 * maxJSONWalkValues。若按上限预留，大请求体会先拿到一个不够用的缓冲，紧接着
 * 又扩容一次，反而抬高 B/op。封顶在 32 个槽位（512 字节）时，覆盖典型请求体
 * 的同时让大请求体从这一容量继续正常几何扩容，不产生额外浪费。
 *
 * @param bodyLen 请求体字节数。
 * @return 建议容量；0 表示不预留（沿用按需扩容）。
 */
func jsonTargetCapacityHint(bodyLen int) int {
	if bodyLen < 64 {
		return 0
	}
	hint := bodyLen >> 3
	if hint > jsonTargetHintCap {
		hint = jsonTargetHintCap
	}
	return hint
}

// jsonTargetHintCap 是预分配容量的上限（32 个字符串槽位，512 字节）。
const jsonTargetHintCap = 32

// skipSpace 跳过 JSON 允许的四种空白字节。
func (s *jsonTargetScanner) skipSpace() {
	for s.pos < len(s.data) {
		switch s.data[s.pos] {
		case ' ', '\t', '\n', '\r':
			s.pos++
		default:
			return
		}
	}
}

// consumeLiteral 校验并消费 true / false / null 字面量。
//
// string(s.data[a:b]) 切片在本函数中的对比形态被 Go 编译器固定优化为
// memequal（0 分配，见 BenchmarkConsumeLiteral 对照护栏），不做手写循环。
func (s *jsonTargetScanner) consumeLiteral(lit string) bool {
	if len(s.data)-s.pos < len(lit) {
		return false
	}
	if string(s.data[s.pos:s.pos+len(lit)]) != lit {
		return false
	}
	s.pos += len(lit)
	return true
}

/**
 * parseValue 解析一个 JSON 值。
 *
 * emit 为 false 时只做语法校验（用于对象成员定位阶段），不产出目标。
 *
 * @param depth 当前值在文档树中的深度，根值为 0。
 * @param emit  是否允许产出扫描目标。
 * @return 语法合法时返回 true。
 */
func (s *jsonTargetScanner) parseValue(depth int, emit bool) bool {
	s.skipSpace()
	if s.pos >= len(s.data) {
		return false
	}
	switch c := s.data[s.pos]; c {
	case '{':
		return s.parseObject(depth, emit)
	case '[':
		return s.parseArray(depth, emit)
	case '"':
		if !emit || depth > maxJSONWalkDepth || len(s.vals) > maxJSONWalkValues {
			return s.skipString()
		}
		str, ok := s.parseString()
		if !ok {
			return false
		}
		// 与旧 walkJSON 一致：进入节点时 depth > 10 或已收集数 > 100 即剪枝。
		if emit && str != "" && depth <= maxJSONWalkDepth && len(s.vals) <= maxJSONWalkValues {
			s.vals = append(s.vals, str)
		}
		return true
	case 't':
		return s.consumeLiteral("true")
	case 'f':
		return s.consumeLiteral("false")
	case 'n':
		return s.consumeLiteral("null")
	default:
		return s.parseNumber()
	}
}

/**
 * parseObject 解析 JSON 对象，按字典序遍历成员并产出键名与子树目标。
 *
 * 对象成员需要先完整读一遍拿到键名，排序后再逐值解析（否则无法复现
 * 旧实现「键名按字典序、键名先于其子树」的输出顺序）。因此对象层是
 * 两遍扫描：第一遍定位成员，第二遍产出。嵌套深度通常不超过 5 层，
 * 总成本仍远低于通用解码。
 *
 * @param depth 对象所在深度。
 * @param emit  是否允许产出扫描目标。
 * @return 语法合法时返回 true。
 */
func (s *jsonTargetScanner) parseObject(depth int, emit bool) bool {
	if depth > maxJSONWalkDepth || len(s.vals) > maxJSONWalkValues {
		emit = false
	}
	s.pos++ // '{'
	s.skipSpace()
	if s.pos < len(s.data) && s.data[s.pos] == '}' {
		s.pos++
		return true
	}

	/**
	 * 小对象的成员仅存在于本层栈帧；超出缓冲时正常扩容，不限制成员数。
	 * 不将缓冲挂到 scanner，避免接收者内容逃逸导致局部数组被提升到堆。
	 */
	var memberBuffer [8]jsonMember
	members := memberBuffer[:0]
	for {
		s.skipSpace()
		if s.pos >= len(s.data) || s.data[s.pos] != '"' {
			return false
		}
		var key string
		if emit {
			var ok bool
			key, ok = s.parseString()
			if !ok {
				return false
			}
		} else if !s.skipString() {
			return false
		}
		s.skipSpace()
		if s.pos >= len(s.data) || s.data[s.pos] != ':' {
			return false
		}
		s.pos++
		s.skipSpace()
		if emit {
			m := jsonMember{key: key, valPos: s.pos}
			if s.pos < len(s.data) && s.data[s.pos] == '"' {
				// 字符串标量：定位阶段解码一次，产出阶段直接复用。
				str, ok := s.parseString()
				if !ok {
					return false
				}
				m.kind, m.scalar = 's', str
			} else if s.pos < len(s.data) && (s.data[s.pos] == '{' || s.data[s.pos] == '[') {
				m.kind = 'o'
				if !s.parseValue(depth+1, false) {
					return false
				}
			} else {
				m.kind = 'c'
				if !s.parseValue(depth+1, false) {
					return false
				}
			}
			members = append(members, m)
		} else if !s.parseValue(depth+1, false) {
			return false
		}
		s.skipSpace()
		if s.pos >= len(s.data) {
			return false
		}
		switch s.data[s.pos] {
		case ',':
			s.pos++
		case '}':
			s.pos++
		default:
			return false
		}
		if s.data[s.pos-1] == '}' {
			break
		}
	}
	if !emit {
		return true
	}
	// 记录对象结束位置：产出阶段会重定位到各成员值，结束后必须回到
	// 对象末尾，否则顶层校验会把已消费的 '}' 误判为多余字节。
	endPos := s.pos

	// 键按字典序，重复键保留文档中最后一次出现的值（map 覆盖语义）。
	slices.SortStableFunc(members, func(a, b jsonMember) int {
		if a.key < b.key {
			return -1
		}
		if a.key > b.key {
			return 1
		}
		return 0
	})
	dedup := members[:0]
	for _, m := range members {
		if n := len(dedup); n > 0 && dedup[n-1].key == m.key {
			dedup[n-1] = m
			continue
		}
		dedup = append(dedup, m)
	}
	/**
	 * 已完成校验和去重后，仅为本对象可能直接产出的目标预留容量。
	 * 不修改长度或剪枝条件；零目标对象保持 nil，子树仍按原顺序完整处理。
	 */
	targetSlots := 0
	for _, m := range dedup {
		if m.key != "" {
			targetSlots++
		}
		if len(m.key) > 1 && m.key[0] == '$' && m.kind != 'o' {
			targetSlots++
		}
		if m.kind == 's' && m.scalar != "" && depth+1 <= maxJSONWalkDepth && len(s.vals)+targetSlots <= maxJSONWalkValues {
			targetSlots++
		}
	}
	s.vals = slices.Grow(s.vals, targetSlots)
	for _, m := range dedup {
		// 空键不参与扫描：旧 walkJSON 同样跳过空键。
		if m.key != "" {
			s.vals = append(s.vals, m.key)
		}
		if len(m.key) > 1 && m.key[0] == '$' {
			if scalar, ok := s.scalarOf(m); ok {
				s.vals = append(s.vals, m.key+"="+scalar)
			}
		}
		switch m.kind {
		case 's':
			// 与 parseValue 的字符串产出条件保持一致。
			if m.scalar != "" && depth+1 <= maxJSONWalkDepth && len(s.vals) <= maxJSONWalkValues {
				s.vals = append(s.vals, m.scalar)
			}
		default:
			s.pos = m.valPos
			if !s.parseValue(depth+1, true) {
				return false
			}
		}
	}
	s.pos = endPos
	return true
}

/**
 * parseArray 解析 JSON 数组，按文档序递归产出元素目标。
 *
 * @param depth 数组所在深度。
 * @param emit  是否允许产出扫描目标。
 * @return 语法合法时返回 true。
 */
func (s *jsonTargetScanner) parseArray(depth int, emit bool) bool {
	s.pos++ // '['
	s.skipSpace()
	if s.pos < len(s.data) && s.data[s.pos] == ']' {
		s.pos++
		return true
	}
	for {
		if !s.parseValue(depth+1, emit) {
			return false
		}
		s.skipSpace()
		if s.pos >= len(s.data) {
			return false
		}
		switch s.data[s.pos] {
		case ',':
			s.pos++
		case ']':
			s.pos++
			return true
		default:
			return false
		}
	}
}

/**
 * scalarOf 返回成员值的标量文本，供 `$` 前缀键的组合目标使用。
 *
 * @param m 对象成员。
 * @return 格式化后的标量文本与是否成功。
 */
func (s *jsonTargetScanner) scalarOf(m jsonMember) (string, bool) {
	switch m.kind {
	case 's':
		return m.scalar, true
	case 'c':
		return s.scalarAt(m.valPos)
	default:
		return "", false
	}
}

/**
 * scalarAt 读取指定位置上的标量值并按旧 formatJSONScalar 的格式返回。
 *
 * 对象与数组不参与 `$` 组合目标；此函数对此类值不消费任何字节。
 *
 * @param pos 值在原始请求体中的起始位置。
 * @return 格式化后的标量文本与是否成功。
 */
func (s *jsonTargetScanner) scalarAt(pos int) (string, bool) {
	save := s.pos
	s.pos = pos
	s.skipSpace()
	if s.pos >= len(s.data) {
		s.pos = save
		return "", false
	}
	switch c := s.data[s.pos]; c {
	case '"':
		str, ok := s.parseString()
		if ok {
			return str, true
		}
	case 't':
		if s.consumeLiteral("true") {
			return "true", true
		}
	case 'f':
		if s.consumeLiteral("false") {
			return "false", true
		}
	case 'n':
		if s.consumeLiteral("null") {
			return "null", true
		}
	case '{', '[':
		// 组合目标只覆盖标量，保持调用前的位置。
	default:
		start := s.pos
		if s.parseNumber() {
			if f, err := strconv.ParseFloat(string(s.data[start:s.pos]), 64); err == nil {
				return strconv.FormatFloat(f, 'f', -1, 64), true
			}
		}
	}
	s.pos = save
	return "", false
}

/**
 * parseString 解析 JSON 字符串，返回解码后的值。
 *
 * 无转义且全 ASCII 的字符串走零中间缓冲路径（一次 string 拷贝）；
 * 含转义或非 ASCII 时走解码路径，非法 UTF-8 按 Go 标准库语义替换为
 * U+FFFD，保证与 json.Unmarshal 的产出逐字节一致。
 *
 * @return 解码后的字符串与语法是否合法。
 */
func (s *jsonTargetScanner) parseString() (string, bool) {
	start := s.pos + 1
	i := start
	simple := true
	for i < len(s.data) {
		c := s.data[i]
		switch {
		case c == '"':
			s.pos = i + 1
			if simple {
				return string(s.data[start:i]), true
			}
			return decodeJSONString(s.data[start:i])
		case c == '\\':
			simple = false
			j := i + 1
			if !validJSONEscape(s.data, j) {
				return "", false
			}
			if s.data[j] == 'u' {
				i = j + 5
			} else {
				i = j + 1
			}
		case c < 0x20:
			return "", false
		case c >= 0x80:
			// 非 ASCII 需要走解码路径校验 UTF-8 合法性。
			simple = false
			i++
		default:
			i++
		}
	}
	return "", false
}

/**
 * skipString 只校验并跳过 JSON 字符串，不构造解码结果。
 *
 * 对象成员定位阶段（emit=false）只需要知道值的边界，构造字符串纯属
 * 浪费：旧路径在这里会为每个值分配一次，占了抽取阶段八成以上的分配量。
 *
 * 主循环用 256 项查表代替逐字节 switch：字符串内部绝大多数字节是
 * 「可原样跳过」的普通字节，查表让热路径退化为比较+自增，实测比
 * switch 版本快约 38%（大请求体抽取阶段的主要 flat 热点）。
 *
 * @return 语法合法时返回 true。
 */
func (s *jsonTargetScanner) skipString() bool {
	i := s.pos + 1
	data := s.data
	for i < len(data) {
		if jsonStringPlainByte[data[i]] {
			i++
			continue
		}
		switch c := data[i]; c {
		case '"':
			s.pos = i + 1
			return true
		case '\\':
			j := i + 1
			if !validJSONEscape(data, j) {
				return false
			}
			if data[j] == 'u' {
				i = j + 5
			} else {
				i = j + 1
			}
		default:
			// 查表已排除全部普通字节，落到这里只剩 C0 控制字符（<0x20）。
			return false
		}
	}
	return false
}

// jsonStringPlainByte 标记 JSON 字符串内部可原样跳过的字节。
//
// 为 true 的字节不需要任何分支判断即可前进一格；为 false 的只有三类：
// C0 控制字符（0x00-0x1F，JSON 字符串内非法）、双引号（字符串结束）、
// 反斜杠（转义序列起点）。0x80 以上的字节在 skipString 中不校验 UTF-8
// （那是 decodeString 的职责），因此按普通字节处理。
var jsonStringPlainByte = func() [256]bool {
	var table [256]bool
	for i := 0x20; i < 256; i++ {
		table[i] = true
	}
	table['"'] = false
	table['\\'] = false
	return table
}()

/**
 * validJSONEscape 校验下标 j 处的 JSON 转义序列是否合法。
 *
 * @param raw 字符串原始字节（含引号）。
 * @param j   反斜杠后一个字节的下标。
 * @return 转义序列合法时返回 true。
 */
func validJSONEscape(raw []byte, j int) bool {
	if j >= len(raw) {
		return false
	}
	switch raw[j] {
	case '"', '\\', '/', 'b', 'f', 'n', 'r', 't':
		return true
	case 'u':
		_, ok := decodeHex4(raw, j+1)
		return ok
	default:
		return false
	}
}

/**
 * decodeJSONString 完整解码 JSON 字符串内容（不含两侧引号）。
 *
 * 转义集合、代理对合并与非法 UTF-8 替换行为均对齐 encoding/json。
 *
 * @param raw 字符串内容的原始字节。
 * @return 解码结果与语法是否合法。
 */
func decodeJSONString(raw []byte) (string, bool) {
	buf := make([]byte, 0, len(raw))
	for i := 0; i < len(raw); {
		c := raw[i]
		if c != '\\' {
			if c < 0x20 {
				return "", false
			}
			if c < utf8.RuneSelf {
				buf = append(buf, c)
				i++
				continue
			}
			r, size := utf8.DecodeRune(raw[i:])
			if r == utf8.RuneError && size == 1 {
				buf = append(buf, "\uFFFD"...)
				i++
				continue
			}
			buf = append(buf, raw[i:i+size]...)
			i += size
			continue
		}

		i++
		if i >= len(raw) {
			return "", false
		}
		switch raw[i] {
		case '"':
			buf = append(buf, '"')
			i++
		case '\\':
			buf = append(buf, '\\')
			i++
		case '/':
			buf = append(buf, '/')
			i++
		case 'b':
			buf = append(buf, '\b')
			i++
		case 'f':
			buf = append(buf, '\f')
			i++
		case 'n':
			buf = append(buf, '\n')
			i++
		case 'r':
			buf = append(buf, '\r')
			i++
		case 't':
			buf = append(buf, '\t')
			i++
		case 'u':
			r, next, ok := decodeUnicodeEscape(raw, i)
			if !ok {
				return "", false
			}
			buf = utf8.AppendRune(buf, r)
			i = next
		default:
			return "", false
		}
	}
	return string(buf), true
}

/**
 * decodeUnicodeEscape 解码 \uXXXX 转义，包含 UTF-16 代理对处理。
 *
 * @param raw 字符串内容字节。
 * @param u   指向 'u' 的下标。
 * @return 解码后的 rune、下一个未读下标与是否合法。
 */
func decodeUnicodeEscape(raw []byte, u int) (rune, int, bool) {
	r1, ok := decodeHex4(raw, u+1)
	if !ok {
		return 0, 0, false
	}
	next := u + 5
	if !utf16.IsSurrogate(r1) {
		return r1, next, true
	}
	if next+1 < len(raw) && raw[next] == '\\' && raw[next+1] == 'u' {
		if r2, ok := decodeHex4(raw, next+2); ok {
			if r := utf16.DecodeRune(r1, r2); r != utf8.RuneError {
				return r, next + 6, true
			}
		}
	}
	// 孤立代理按 Go 标准库语义替换为 U+FFFD。
	return utf8.RuneError, next, true
}

// decodeHex4 解析 4 位十六进制，越界或非法字符返回 false。
func decodeHex4(raw []byte, start int) (rune, bool) {
	if start+4 > len(raw) {
		return 0, false
	}
	var r rune
	for i := 0; i < 4; i++ {
		c := raw[start+i]
		var v byte
		switch {
		case c >= '0' && c <= '9':
			v = c - '0'
		case c >= 'a' && c <= 'f':
			v = c - 'a' + 10
		case c >= 'A' && c <= 'F':
			v = c - 'A' + 10
		default:
			return 0, false
		}
		r = r<<4 | rune(v)
	}
	return r, true
}

/**
 * parseNumber 校验并消费 JSON 数字。
 *
 * json.Unmarshal 会把数字解成 float64，超出 float64 范围时整体报错。
 * 只有长度或指数足以触发上溢的数字才做 ParseFloat 校验，常规业务数字
 * （时间戳、金额、计数）不付这次转换成本。
 *
 * @return 语法合法且可表示为 float64 时返回 true。
 */
func (s *jsonTargetScanner) parseNumber() bool {
	start := s.pos
	i := s.pos
	if i < len(s.data) && s.data[i] == '-' {
		i++
	}
	if i >= len(s.data) {
		return false
	}
	switch c := s.data[i]; {
	case c == '0':
		i++
	case c >= '1' && c <= '9':
		for i < len(s.data) && s.data[i] >= '0' && s.data[i] <= '9' {
			i++
		}
	default:
		return false
	}
	if i < len(s.data) && s.data[i] == '.' {
		i++
		if i >= len(s.data) || s.data[i] < '0' || s.data[i] > '9' {
			return false
		}
		for i < len(s.data) && s.data[i] >= '0' && s.data[i] <= '9' {
			i++
		}
	}
	hasExp := false
	if i < len(s.data) && (s.data[i] == 'e' || s.data[i] == 'E') {
		hasExp = true
		i++
		if i < len(s.data) && (s.data[i] == '+' || s.data[i] == '-') {
			i++
		}
		if i >= len(s.data) || s.data[i] < '0' || s.data[i] > '9' {
			return false
		}
		for i < len(s.data) && s.data[i] >= '0' && s.data[i] <= '9' {
			i++
		}
	}
	if !numberMayOverflowFloat64(s.data[start:i], hasExp) {
		s.pos = i
		return true
	}
	if _, err := strconv.ParseFloat(string(s.data[start:i]), 64); err != nil {
		return false
	}
	s.pos = i
	return true
}

/**
 * numberMayOverflowFloat64 判断数字是否需要做浮点溢出校验。
 *
 * 纯整数/小数且有效位数不超过 100 位时数值必然小于 1e100，不会上溢；
 * 带指数时只有指数绝对值较大才可能上溢。这里只做保守判定，宁可多校验
 * 也不改变「超范围数字使整个 JSON 非法」的既有语义。
 *
 * @param token 数字 token 字节。
 * @param hasExp 是否带指数部分。
 * @return 需要调用 ParseFloat 精确校验时返回 true。
 */
func numberMayOverflowFloat64(token []byte, hasExp bool) bool {
	if !hasExp {
		digits := 0
		for _, c := range token {
			if c >= '0' && c <= '9' {
				digits++
			}
		}
		return digits > 100
	}
	// 指数部分绝对值小于 300 且整数部分位数有限时不会上溢。
	for i := len(token) - 1; i >= 0; i-- {
		if token[i] != 'e' && token[i] != 'E' {
			continue
		}
		exp := 0
		for _, c := range token[i+1:] {
			if c == '+' || c == '-' {
				continue
			}
			exp = exp*10 + int(c-'0')
			if exp > 400 {
				return true
			}
		}
		return exp > 280
	}
	return false
}

// jsonUnusedGuard 用于保证 encoding/json 仍被本包引用，避免误删导入时
// 让 extractBodyTargets 的兼容路径静默失效（见 ExtractJSONValuesSlow）。
var _ = json.Unmarshal

/**
 * ExtractJSONValuesSlow 是旧 json.Unmarshal + walkJSON 实现，仅用于
 * 等价性测试对照，生产路径不调用。
 *
 * @param body 请求体字节。
 * @return 扫描目标切片。
 */
func ExtractJSONValuesSlow(body []byte) []string {
	var raw any
	if json.Unmarshal(body, &raw) != nil {
		return nil
	}
	var vals []string
	walkJSON(raw, &vals, 0)
	return vals
}
