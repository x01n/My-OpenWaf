package cve

// 本文件实现 hasCVEHighRiskPunctuation 各标点分支的「两级闸门」子串判定。
//
// 背景：原实现按标点类别逐条调用 strings.Contains，请求头值（尤其是含 ';'
// 的浏览器 UA）会依次付出十余次整串扫描。这里把同一类别内的 needle 集合
// 预编译成「首字节位图 + 次字节位图 + 候选区间」三级结构，单遍扫描即可
// 判定「集合内任一 needle 是否出现」。
//
// 语义与逐条 strings.Contains(lower, needle) 的 OR 结果逐字节等价：
//   - needle 全部为 ASCII 小写，lower 已由 lowerCVERawTarget 折叠；
//   - 首字节/次字节位图只做「不可能出现」的排除，不产生假阴性；
//   - 位图命中后仍用完整前缀比对，不产生假阳性。
//
// 表在 init 阶段由 needle 字面量构建，避免手工维护十六进制位图。

// cvePunctGroup 描述某个首字节对应的候选 needle 区间与次字节位图。
type cvePunctGroup struct {
	lo, hi int16
	second [4]uint64
}

// cvePunctGate 是单个标点类别的 needle 集合及其两级闸门。
type cvePunctGate struct {
	needles []string
	starts  [4]uint64
	groups  [256]cvePunctGroup
}

/**
 * newCVEPunctGate 由 needle 字面量构建两级闸门。
 *
 * needle 必须全部非空；约定为 ASCII 小写字面量（与 lowerCVERawTarget 的
 * 折叠结果对齐）。构建只在 init 阶段执行一次。
 *
 * @param needles 同一语义类别（OR 关系）的 needle 集合。
 * @return 已构建完成的闸门。
 */
func newCVEPunctGate(needles []string) *cvePunctGate {
	g := &cvePunctGate{needles: make([]string, 0, len(needles))}
	buckets := make([][]string, 256)
	for _, needle := range needles {
		if needle == "" {
			continue
		}
		buckets[needle[0]] = append(buckets[needle[0]], needle)
	}
	for first := 0; first < 256; first++ {
		list := buckets[first]
		if len(list) == 0 {
			continue
		}
		grp := &g.groups[first]
		grp.lo = int16(len(g.needles))
		for _, needle := range list {
			if len(needle) == 1 {
				// 单字节 needle 不需要次字节命中：该首字节下所有次字节都放行。
				grp.second = [4]uint64{^uint64(0), ^uint64(0), ^uint64(0), ^uint64(0)}
			} else {
				nb := needle[1]
				grp.second[nb>>6] |= 1 << (nb & 63)
			}
			g.needles = append(g.needles, needle)
		}
		grp.hi = int16(len(g.needles))
		g.starts[first>>6] |= 1 << (first & 63)
	}
	return g
}

/**
 * containsAny 判定 s 中是否出现集合内任一 needle。
 *
 * 单遍扫描：首字节位图排除绝大多数位置，次字节位图把候选收窄到同一首字节
 * 分组，最后只在区间内做完整前缀比对。返回 false 时集合内 needle 绝无
 * 可能出现（无假阴性）。
 *
 * @param s 已折叠为小写的扫描目标。
 * @return 是否命中集合内任一 needle。
 */
func (g *cvePunctGate) containsAny(s string) bool {
	for i := 0; i+1 < len(s); i++ {
		b0 := s[i]
		if g.starts[b0>>6]&(1<<(b0&63)) == 0 {
			continue
		}
		b1 := s[i+1]
		grp := &g.groups[b0]
		if grp.second[b1>>6]&(1<<(b1&63)) == 0 {
			continue
		}
		for j := int(grp.lo); j < int(grp.hi); j++ {
			if hasPrefixAt(s, i, g.needles[j]) {
				return true
			}
		}
	}
	return false
}

// 各标点类别对应的 gate。needle 集合必须与 hasCVEHighRiskPunctuation 各
// 分支的 strings.Contains 链逐条一致。

// cveGateDollar：'$' 分支中第一个 OR 链。
var cveGateDollar = newCVEPunctGate([]string{
	"${", "$gt", "$ne", "$regex", "$where", "$or", "$and", "$1$2",
})

// cveGateDollarCapture1 / cveGateDollarCapture2 对应 '$' 分支的兜底形态：
// "$1" 与 "$2" 必须在同一目标中同时出现，不能合并进 OR 集合。
var cveGateDollarCapture1 = newCVEPunctGate([]string{"$1"})
var cveGateDollarCapture2 = newCVEPunctGate([]string{"$2"})

// cveGateBrace：'{' 或 '}' 分支。
var cveGateBrace = newCVEPunctGate([]string{
	"${", "#{", "{{", "expression=", "groovy", "async=false",
	"addresponseheader", "unserialize", "o:", "a:",
})

// cveGateSemicolon：';' 分支。
var cveGateSemicolon = newCVEPunctGate([]string{
	"select", "union", "drop", "insert", "update", "delete", "exec",
	"system", "whoami", "uname", "ifconfig", "ipconfig",
	"users;.jsp", "/hax?",
})

// cveGateAngle：'<' 或 '>' 分支。
var cveGateAngle = newCVEPunctGate([]string{
	"<!", "<script", "<sorted-set", "<dynamic-proxy", "</",
})

// cveGateParen：'(' 或 ')' 分支。
var cveGateParen = newCVEPunctGate([]string{
	"${", "jndi:", "runtime", "exec", "processbuilder", "class.forname",
	"objectclass=", ")(|", ")(uid=",
})

// cveGateBracket：'[' 或 ']' 分支。
var cveGateBracket = newCVEPunctGate([]string{
	"this[", "window[", "globalthis", "constructor", "__proto__",
})
