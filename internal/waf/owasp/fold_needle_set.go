package owasp

/**
 * foldNeedleSet 是按首字节分组的「ASCII 折叠子串」needle 集合，附带两字节
 * 前缀位图。
 *
 * 这类 needle 集合原本写作「按首字节 switch，再逐个 hasASCIIFoldAt 探测」。
 * 对干净流量，绝大多数位置的首字节确实落在某个 case 上（URL/UA 里的字母、
 * 点、斜杠、数字），于是每字节要付出若干次探测，而探测总是在第二、三个
 * 字节就失败。profile 中 hasCleanHeaderDangerousNeedleAt 与
 * hasPlainTargetAttackKeyword 合计约占 GET 全管道 9%，其中绝大部分是这些
 * 必然失败的短探测。
 *
 * 这里把同一份 needle 列表编译成两张表：
 *   - byFirst[首字节] 给出该首字节下需要尝试的 needle（与 switch 分派等价）；
 *   - pairMask[首字节][次字节] 是「该两字节前缀确实出现在某条 needle 开头」
 *     的位图。两字节前缀不在位图里时，任何 needle 都不可能在此处匹配，
 *     因此可以零探测跳过。
 *
 * 两张表都由 needle 列表推导，因此不存在与实际 needle 集合漂移的可能：
 * byFirst 的分组键就是 needle[0]，pairMask 的位就是 needle[0..1]。
 */
type foldNeedleSet struct {
	byFirst  [256][]string
	pairMask [256][4]uint64
}

/**
 * newFoldNeedleSet 从 needle 列表构建集合。
 *
 * @param needles 全部已小写的 needle，长度必须不小于 2。
 * @returns 构建好的集合指针（仅在 init 阶段构建）。
 */
func newFoldNeedleSet(needles []string) *foldNeedleSet {
	set := &foldNeedleSet{}
	for _, needle := range needles {
		first := needle[0]
		set.byFirst[first] = append(set.byFirst[first], needle)
		second := needle[1]
		set.pairMask[first][second>>6] |= 1 << (second & 63)
	}
	return set
}

/**
 * matchAt 判断 s 从位置 i 起是否命中集合内任一 needle（ASCII 折叠比较）。
 *
 * 与「switch + hasASCIIFoldAt OR 链」逐字节等价：首字节已由调用方折叠，
 * 两字节闸门只会跳过必然不匹配的 needle，不会跳过任何可能匹配的 needle。
 *
 * @param s          被检字符串。
 * @param i          起始位置。
 * @param firstLower s[i] 折叠后的小写字节。
 * @returns 是否命中。
 */
func (set *foldNeedleSet) matchAt(s string, i int, firstLower byte) bool {
	needles := set.byFirst[firstLower]
	// 最短 needle 也是 2 字节：末字节位置不可能匹配任何 needle。
	if len(needles) == 0 || i+1 >= len(s) {
		return false
	}
	second := lowerASCIIByte(s[i+1])
	if set.pairMask[firstLower][second>>6]&(1<<(second&63)) == 0 {
		return false
	}
	for _, needle := range needles {
		if hasASCIIFoldAt(s, i, needle) {
			return true
		}
	}
	return false
}

// cleanHeaderDangerousNeedles 覆盖「干净头值快速通道」需要排除的危险形态。
var cleanHeaderDangerousNeedles = newFoldNeedleSet([]string{
	"../",
	"..\\",
	".nip.io",
	".xip.io",
	".sslip.io",
	"/bin/",
	"/proc/",
	"://",
	"::ffff:",
	"::1",
	")(",
	"@java.",
	"__schema",
	"__type",
	"0x7f",
	"169.254.169.254",
	"100.100.100.200",
	"127.0.",
	"alter",
	"and1=1",
	"alert(",
	"assert(",
	"aced0005",
	"benchmark",
	"boot.ini",
	"concat(",
	"char(",
	"chr(",
	"constructor.constructor",
	"confirm(",
	"cmd.exe",
	"curl ",
	"delete",
	"drop",
	"dumpfile",
	"data:text/html",
	"document.",
	"extractvalue",
	"eval(",
	"exec(",
	"etc/",
	"fetch(",
	"fromcharcode",
	"group_concat",
	"group by",
	"getclass",
	"getruntime",
	"insert",
	"information_schema",
	"innerhtml",
	"jndi:",
	"javascript:",
	"localhost",
	"metadata.google",
	"meta-inf",
	"new java.",
	"outfile",
	"or1=1",
	"order by",
	"onload",
	"onerror",
	"onclick",
	"objectclass",
	"objectinputstream",
	"prompt(",
	"powershell.exe",
	"runtime.getruntime",
	"ro0ab",
	"select",
	"sleep",
	"substr(",
	"substring(",
	"system(",
	"shell_exec",
	"truncate",
	"union",
	"update",
	"updatexml",
	"unix:",
	"vbscript:",
	"waitfor",
	"window.",
	"whoami",
	"wget ",
	"web-inf",
	"win.ini",
	"ysoserial",
})

// plainTargetAttackNeedles 覆盖「干净目标快速通道」需要排除的攻击关键字。
var plainTargetAttackNeedles = newFoldNeedleSet([]string{
	"..",
	".git",
	".env",
	".svn",
	".ssh",
	"alter",
	"and1=1",
	"androxgh0st",
	"benchmark",
	"boot.ini",
	"backup.",
	"curl",
	"delete",
	"drop",
	"db.",
	"dump.",
	"etc/",
	"insert",
	"jndi",
	"javascript",
	"localhost",
	"ldap",
	"meta-inf",
	"onclick",
	"onload",
	"onerror",
	"or1=1",
	"passwd",
	"select",
	"sleep",
	"script",
	"shell_exec",
	"truncate",
	"union",
	"update",
	"waitfor",
	"whoami",
	"wget",
	"web-inf",
	"win.ini",
	"www.",
	"__",
	"127.0.",
	"169.254",
})
