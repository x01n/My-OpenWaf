package logredact

/**
 * asciiFoldNeedleSet 是「一段文本是否包含任一给定 ASCII 关键字」的加速器。
 *
 * 原始实现把每个提示词各自做一次 strings.Contains，单次判定要做 N 次子串
 * 扫描；访问日志热路径上这类判定按请求执行十余次，CPU profile 显示它们合计
 * 占去采集开销的两成以上。
 *
 * 加速器保留「先比首字节、再逐词比较」的语义，把首字节筛选换成表查找：
 * groups 直接以「原始字节」为下标（大小写两槽指向同一组），因此热循环里
 * 不需要做任何大小写折叠；每组再用第二字节位图做一次二级筛选，两级都通过
 * 的起点才逐字节比较。
 *
 * 判定与「逐词 ASCII 大小写无关子串搜索」完全一致：任何提示词都至少三个字节，
 * 候选起点仍做完整比较；非 ASCII 字节不可能匹配全 ASCII 提示词，最多因共享
 * 位图下标多做一次比较，不会误命中。
 */
type asciiFoldNeedleSet struct {
	// groups 以原始首字节为下标；大小写两槽共享同一组提示词。
	groups [256]asciiFoldNeedleGroup
	// minLen 是所有提示词的最短长度，用于收紧扫描上界。
	minLen int
}

// asciiFoldNeedleGroup 是首字节折叠值相同的一组提示词。
type asciiFoldNeedleGroup struct {
	// secondMask 位 i 置位表示组内存在第二字节折叠值为 i 的提示词。
	secondMask uint64
	needles    []string
}

// buildASCIIFoldNeedleSet 由全小写提示词表构造加速器；入参顺序即比较顺序。
//
// @param needles 全小写提示词表；空串被忽略。
// @return 可复用的只读加速器。
func buildASCIIFoldNeedleSet(needles []string) *asciiFoldNeedleSet {
	set := &asciiFoldNeedleSet{minLen: -1}
	lowerStart := -1
	lowerEnd := -1
	for _, needle := range needles {
		if needle == "" {
			continue
		}
		if set.minLen < 0 || len(needle) < set.minLen {
			set.minLen = len(needle)
		}
		first := needle[0]
		if first < 'a' || first > 'z' {
			continue
		}
		group := &set.groups[first]
		group.needles = append(group.needles, needle)
		if len(needle) > 1 {
			group.secondMask |= uint64(1) << asciiFoldSecondIndex(needle[1])
		}
		if lowerStart < 0 || int(first) < lowerStart {
			lowerStart = int(first)
		}
		if int(first) > lowerEnd {
			lowerEnd = int(first)
		}
	}
	if set.minLen < 0 {
		set.minLen = 0
	}
	// 把每个已用的小写首字节槽位同步到大写槽位：热循环直接用原始字节索引，
	// 从而免掉逐字节的大小写折叠。只读共享，不复制提示词本身。
	for b := lowerStart; b >= 0 && b <= lowerEnd; b++ {
		if len(set.groups[b].needles) == 0 {
			continue
		}
		set.groups[b-('a'-'A')] = set.groups[b]
	}
	return set
}

/**
 * Contains 报告 value 是否包含集合内任一提示词（ASCII 大小写无关）。
 *
 * @param value 任意字节序列，允许包含非 ASCII 与非法 UTF-8。
 * @return 命中任一提示词时为 true。
 */
func (s *asciiFoldNeedleSet) Contains(value string) bool {
	if value == "" || s.minLen == 0 || len(value) < s.minLen {
		return false
	}
	// 位置 i 只可能作为长度 >= minLen 的匹配起点，末尾 minLen-1 字节无需扫描。
	last := len(value) - s.minLen
	for i := 0; i <= last; i++ {
		group := &s.groups[value[i]]
		if len(group.needles) == 0 {
			continue
		}
		// 第二字节筛选：minLen > 1 时 value[i+1] 一定在界内。
		if s.minLen > 1 && group.secondMask&(uint64(1)<<asciiFoldSecondIndex(value[i+1])) == 0 {
			continue
		}
		for _, needle := range group.needles {
			if len(needle) > len(value)-i {
				continue
			}
			if asciiFoldPrefix(value[i:i+len(needle)], needle) {
				return true
			}
		}
	}
	return false
}

// asciiFoldSecondIndex 把第二字节折叠为 5 位下标（0-31），用作位图索引。
//
// 只用低 5 位是因为 ASCII 大小写恰只差第 6 个比特（0x20），折叠后低 5 位不变；
// 位图只有 64 位，直接用字节值（0-255）移位会溢出成 0，导致位图恒为空。
// 非 ASCII 字节会与某些 ASCII 值共享下标，最坏结果只是多做一次完整比较，
// 不会漏判。
func asciiFoldSecondIndex(b byte) uint {
	return uint(b & 0x1f)
}

// asciiFoldByte 把 A-Z 折叠为小写，其余字节原样返回。
func asciiFoldByte(b byte) byte {
	if 'A' <= b && b <= 'Z' {
		return b + ('a' - 'A')
	}
	return b
}

// asciiFoldPrefix 判断 s 是否与 lower 前缀（全小写）ASCII 大小写无关相等。
func asciiFoldPrefix(s, lower string) bool {
	for i := 0; i < len(s); i++ {
		if asciiFoldByte(s[i]) != lower[i] {
			return false
		}
	}
	return true
}

// sensitiveLogValueHintSet 与 sensitiveLogValuePattern 首个捕获组的字面量集合同步，
// 用于 SanitizeLogText 前置短路。TestSensitiveLogValueHintsCoverPattern 兜住漏改。
var sensitiveLogValueHintSet = buildASCIIFoldNeedleSet(SensitiveLogValueHints)

// sensitiveLogKeyPartSet 与 sensitiveLogKeyParts 同步，用于 header 名的敏感项判定。
var sensitiveLogKeyPartSet = buildASCIIFoldNeedleSet(sensitiveLogKeyParts)

/**
 * ContainsSensitiveLogHintFold 报告文本是否可能触发敏感取值正则。
 *
 * 未命中时 SanitizeLogText 可以直接返回原串：三个正则都要求出现这些字面量
 * 之一，字面量不出现则正则必然无法匹配。判定大小写无关（正则带 (?i)）。
 *
 * @param value 待扫描文本。
 * @return 命中任一提示词（ASCII 大小写无关）时为 true。
 */
func ContainsSensitiveLogHintFold(value string) bool {
	return sensitiveLogValueHintSet.Contains(value)
}
