package cve

// 本文件是第 26 轮 D 方向续作的等价优化：把 rawBody 的「字节分类」与
// 「前缀折叠匹配」合并为单遍扫描。
//
// 改动前的实现（detector.go 原 rawBodyHasCVEByteIndicator）在主循环里对每个
// 小写化后的字节位置调用 2~17 次 hasRawBodyPrefixFoldAt，对同一 rawBody 产生
// 大量短前缀调用（profile 中该函数链合计约 30% CPU）。
//
// 等价性论证：原实现的全部判定项都是「位置无关的子串存在性」——
//   - 返回 true 的分支：只要该前缀在 body 任意折叠位置出现即返回 true；
//   - flag 分支（braceIndicator 等）：只要该前缀在任意位置出现即置位，
//     循环覆盖全部位置，因此与「body 包含该子串（ASCII 折叠）」等价；
//   - 分类位（hasBrace/hasSemicolon/hasAngle/hasParen/hasBracket）：
//     只要 body 出现对应标点即置位。
// 因此整个函数等价于「标点存在性 + 前缀子串存在性」的布尔组合，
// 单遍扫描 + 两级位图门控不改变任何判定结果。
// detector_golden_test.go 的 33877 样本 golden 差分与
// rawbody_indicator_equiv_test.go 的逐位置对照共同锁定该等价性。

// cveRawBodyPrefixKind 是前缀命中后的判定类别位集合。
//
// 一条前缀可以同时点亮多个类别（例如 union 同时提供分号与花括号证据），
// 与原实现中同一分支内的多处赋值等价。
type cveRawBodyPrefixKind uint8

const (
	// cveRawBodyHit 表示该前缀出现即判定 rawBody 可疑（原 return true 分支）。
	cveRawBodyHit cveRawBodyPrefixKind = 1 << iota
	// cveRawBodyBrace 表示该前缀是「花括号上下文」的证据之一。
	cveRawBodyBrace
	// cveRawBodySemicolon 表示该前缀是「分号语句」的证据之一。
	cveRawBodySemicolon
	// cveRawBodyAngle 表示该前缀是「尖括号标签」的证据之一。
	cveRawBodyAngle
	// cveRawBodyParen 表示该前缀是「括号调用」的证据之一。
	cveRawBodyParen
	// cveRawBodyBracket 表示该前缀是「方括号下标」的证据之一。
	cveRawBodyBracket
)

// cveRawBodyPrefix 是一条 rawBody 前缀字面量及其判定类别。
//
// text 恒为小写 ASCII，长度 >= 2；匹配按 ASCII 折叠语义进行
// （仅 A-Z 折叠，其余字节精确比较），与 hasRawBodyPrefixFoldAt 一致。
type cveRawBodyPrefix struct {
	text string
	kind cveRawBodyPrefixKind
}

// cveRawBodyPrefixes 是 rawBody 前缀字面量全集，按首字节分组、组内按文本排序。
//
// 该表由 detector.go 原 rawBodyHasCVEByteIndicator 的 switch 分支机械提取
// （144 条，与源码 hasRawBodyPrefixFoldAt 调用数逐条一致），并由
// TestCVERawBodyPrefixTableShapes 校验条目数、首字节归属与长度下界；
// TestRawBodyHasCVEByteIndicatorPerPositionEquivalence 对旧实现做逐位置对照。
var cveRawBodyPrefixes = []cveRawBodyPrefix{
	// 首字节 '"'
	{"\"alg\":\"none", cveRawBodyHit},
	// 首字节 '#'
	{"#_member", cveRawBodyHit},
	{"#{", cveRawBodyBrace},
	// 首字节 '$'
	{"$1", cveRawBodyHit},
	{"$1$2", cveRawBodyHit},
	{"$and", cveRawBodyHit},
	{"$gt", cveRawBodyHit},
	{"$ne", cveRawBodyHit},
	{"$or", cveRawBodyHit},
	{"$regex", cveRawBodyHit},
	{"$where", cveRawBodyHit},
	{"${", cveRawBodyHit},
	// 首字节 ')'
	{")(uid=", cveRawBodyHit},
	{")(|", cveRawBodyHit},
	// 首字节 '+'
	{"+adw-", cveRawBodyHit},
	// 首字节 '.'
	{"....//", cveRawBodyHit},
	{"../", cveRawBodyHit},
	{"..\\", cveRawBodyHit},
	// 首字节 '/'
	{"/.ds_store", cveRawBodyHit},
	{"/.env", cveRawBodyHit},
	{"/.git/config", cveRawBodyHit},
	{"/.htaccess", cveRawBodyHit},
	{"/.htpasswd", cveRawBodyHit},
	{"/.svn/entries", cveRawBodyHit},
	{"/application.properties", cveRawBodyHit},
	{"/cgi-bin/", cveRawBodyHit},
	{"/database.yml", cveRawBodyHit},
	{"/etc/passwd", cveRawBodyHit},
	{"/etc/shadow", cveRawBodyHit},
	{"/settings.py", cveRawBodyHit},
	{"/sys/dict/loadtreedata", cveRawBodyHit},
	{"/sys/duplicate/check", cveRawBodyHit},
	{"/sys/user/querysysuser", cveRawBodyHit},
	{"/web.config", cveRawBodyHit},
	{"/wp-config.php", cveRawBodyHit},
	// 首字节 '0'
	{"0x", cveRawBodyHit},
	// 首字节 '1'
	{"169.254.169.254", cveRawBodyHit},
	// 首字节 '<'
	{"<!doctype", cveRawBodyHit},
	{"<!entity", cveRawBodyHit},
	{"</", cveRawBodyAngle},
	{"<dynamic-proxy>", cveRawBodyHit},
	{"<script", cveRawBodyAngle},
	{"<sorted-set>", cveRawBodyHit},
	// 首字节 '@'
	{"@fs/", cveRawBodyHit},
	{"@type", cveRawBodyHit},
	// 首字节 '_'
	{"__proto__", cveRawBodyHit},
	{"__viewstate", cveRawBodyHit},
	// 首字节 'a'
	{"a:", cveRawBodyBrace},
	{"actioncontext", cveRawBodyHit},
	{"actuator/gateway", cveRawBodyHit},
	{"addresponseheader", cveRawBodyHit},
	{"async=false", cveRawBodyBrace},
	{"authhash", cveRawBodyHit},
	{"aws4-hmac-sha256", cveRawBodyHit},
	// 首字节 'c'
	{"cgi-bin/fwbcgi", cveRawBodyHit},
	{"cgiinfo", cveRawBodyHit},
	{"charset=utf-16", cveRawBodyHit},
	{"charset=utf-32", cveRawBodyHit},
	{"charset=utf-7", cveRawBodyHit},
	{"child_process", cveRawBodyHit},
	{"class.forname", cveRawBodyHit},
	{"classloader", cveRawBodyHit},
	{"compresseddatatable", cveRawBodyHit},
	{"constructor", cveRawBodyHit},
	{"content-length", cveRawBodyHit},
	{"customcss", cveRawBodyHit},
	// 首字节 'd'
	{"delete", cveRawBodySemicolon},
	{"deploywebpackage.do", cveRawBodyHit},
	{"developmentserver", cveRawBodyHit},
	{"diagnostic.cgi", cveRawBodyHit},
	{"drop", cveRawBodySemicolon},
	// 首字节 'e'
	{"eval-stdin", cveRawBodyHit},
	{"exec", cveRawBodyParen | cveRawBodySemicolon},
	{"expression=", cveRawBodyHit},
	// 首字节 'f'
	{"file://", cveRawBodyHit},
	// 首字节 'g'
	{"garequestaction=activate", cveRawBodyHit},
	{"getruntime", cveRawBodyHit},
	{"globalprotect", cveRawBodyHit},
	{"globalthis", cveRawBodyBrace | cveRawBodyBracket},
	{"graphql", cveRawBodyHit},
	{"groovy", cveRawBodyBrace | cveRawBodyBracket},
	// 首字节 'h'
	{"hostcheck_validate", cveRawBodyHit},
	{"hostname", cveRawBodyHit},
	{"http://", cveRawBodyHit},
	{"https://", cveRawBodyHit},
	// 首字节 'i'
	{"ifconfig", cveRawBodyHit},
	{"insert", cveRawBodySemicolon},
	{"introspection", cveRawBodyHit},
	{"invokefunction", cveRawBodyHit},
	{"ipconfig", cveRawBodyHit},
	{"iso-2022-jp", cveRawBodyHit},
	// 首字节 'j'
	{"java.lang.runtime", cveRawBodyHit},
	{"javax.faces.viewstate", cveRawBodyHit},
	{"javax.naming", cveRawBodyHit},
	{"jdbc:", cveRawBodyHit},
	{"jndi:", cveRawBodyHit},
	{"json-patch+json", cveRawBodyHit},
	// 首字节 'l'
	{"ldap://", cveRawBodyHit},
	{"ldaps://", cveRawBodyHit},
	{"loginok.html", cveRawBodyHit},
	// 首字节 'm'
	{"metadata.google", cveRawBodyHit},
	{"metadatauploader", cveRawBodyHit},
	{"msotlpn_dwp", cveRawBodyHit},
	{"multipart/form-data", cveRawBodyHit},
	// 首字节 'n'
	{"net user", cveRawBodyHit},
	// 首字节 'o'
	{"o:", cveRawBodyBrace},
	{"objectclass=", cveRawBodyHit},
	{"ognl", cveRawBodyHit},
	// 首字节 'p'
	{"php://", cveRawBodyHit},
	{"ping.cgi", cveRawBodyHit},
	{"priorityqueue", cveRawBodyHit},
	{"processbuilder", cveRawBodyHit},
	// 首字节 'r'
	{"raw??", cveRawBodyHit},
	{"reflect.method", cveRawBodyHit},
	{"rememberme=", cveRawBodyHit},
	{"rmi://", cveRawBodyHit},
	{"runtime", cveRawBodyParen},
	// 首字节 's'
	{"scriptengine", cveRawBodyHit},
	{"select", cveRawBodySemicolon},
	{"serializ", cveRawBodyHit},
	{"shift-jis", cveRawBodyHit},
	{"signout.aspx", cveRawBodyHit},
	{"solrsearch", cveRawBodyHit},
	{"spinstall0.aspx", cveRawBodyHit},
	{"swupdatefileuploader", cveRawBodyHit},
	{"syscmd.cgi", cveRawBodyHit},
	{"system", cveRawBodySemicolon},
	{"systeminfo", cveRawBodyHit},
	// 首字节 't'
	{"themeeditor", cveRawBodyHit},
	{"this[", cveRawBodyBracket},
	{"toolpane.aspx", cveRawBodyHit},
	{"toolshell", cveRawBodyHit},
	{"transfer-encoding", cveRawBodyHit},
	// 首字节 'u'
	{"uname", cveRawBodyHit},
	{"union", cveRawBodyBrace | cveRawBodySemicolon},
	{"unlicensed.xhtml", cveRawBodyHit},
	{"unserialize", cveRawBodyBrace | cveRawBodySemicolon},
	{"update", cveRawBodyBrace | cveRawBodySemicolon},
	// 首字节 'v'
	{"validate/code", cveRawBodyHit},
	{"valuestack", cveRawBodyHit},
	// 首字节 'w'
	{"webinterface/function", cveRawBodyHit},
	{"whoami", cveRawBodyHit},
	{"window[", cveRawBodyBracket},
	// 首字节 'x'
	{"x-middleware", cveRawBodyHit},
}

// cveRawBodyPrefixGroup 是同一首字节下的前缀区间与第二字节位图。
//
// second 记录组内全部前缀第二字节（小写折叠后）的位集合：某位置的第二字节
// 不在位集合内时，组内任何前缀都不可能匹配，可跳过整组比较。该跳过是安全的
// （无假阴性），因为位集合由组内前缀逐一取 text[1] 计算而来。
type cveRawBodyPrefixGroup struct {
	lo, hi int32
	second [4]uint64
}

// cveRawBodyPrefixGroups 是首字节索引的前缀分组表；索引为小写折叠后的字节。
var cveRawBodyPrefixGroups, cveRawBodyPrefixStarts = buildCVERawBodyPrefixIndex(cveRawBodyPrefixes)

// buildCVERawBodyPrefixIndex 从扁平前缀表构建首字节分组与两级位图索引。
//
// 构建期做三项内部一致性检查（表是代码常量，检查失败即为开发期缺陷）：
// 表必须按首字节分组且组内按文本升序、前缀长度 >= 2、首字节与 text[0] 一致。
//
// @param prefixes 扁平前缀表（只读）。
// @return 首字节分组表与首字节位图。
func buildCVERawBodyPrefixIndex(prefixes []cveRawBodyPrefix) ([256]cveRawBodyPrefixGroup, [4]uint64) {
	var groups [256]cveRawBodyPrefixGroup
	var starts [4]uint64
	if len(prefixes) == 0 {
		return groups, starts
	}
	i := 0
	for i < len(prefixes) {
		first := prefixes[i].text[0]
		if first >= 'A' && first <= 'Z' {
			panic("cve: rawBody 前缀表必须使用小写字面量")
		}
		j := i + 1
		for j < len(prefixes) && prefixes[j].text[0] == first {
			if prefixes[j].text < prefixes[j-1].text {
				panic("cve: rawBody 前缀表组内未按文本升序排列")
			}
			j++
		}
		var second [4]uint64
		for k := i; k < j; k++ {
			if len(prefixes[k].text) < 2 {
				panic("cve: rawBody 前缀长度必须 >= 2")
			}
			b := prefixes[k].text[1]
			second[b>>6] |= 1 << (b & 63)
		}
		groups[first] = cveRawBodyPrefixGroup{lo: int32(i), hi: int32(j), second: second}
		starts[first>>6] |= 1 << (first & 63)
		i = j
	}
	return groups, starts
}

// cveFoldSuffixMatch 判断 rest 是否按 ASCII 折叠语义以 text[1:] 开头。
//
// 调用方保证 lowerCVEASCIIByte(rest[0]) == text[1]；本函数从 text[1] 起重比
// （多比较一个字节，不影响结果，换取实现上的直接可读性）。
//
// @param rest body[i+1:] 切片。
// @param text 小写前缀字面量。
// @return rest 前 len(text)-1 字节是否折叠等于 text[1:]。
func cveFoldSuffixMatch(rest []byte, text string) bool {
	if len(rest) < len(text)-1 {
		return false
	}
	for k := 1; k < len(text); k++ {
		if lowerCVEASCIIByte(rest[k-1]) != text[k] {
			return false
		}
	}
	return true
}

// rawBodyHasCVEByteIndicator 单遍扫描 rawBody，判定是否存在 CVE 可疑字节形态。
//
// 与原实现（逐位置 switch + 多次 hasRawBodyPrefixFoldAt）逐输入等价：
//   - % \ | ` 任一出现即判定可疑（原实现在同一位置立即返回）；
//   - 标点分类位（花括号/分号/尖括号/圆括号/方括号）与对应前缀证据同时
//     出现时判定可疑；
//   - 144 条前缀任一出现即按其类别置位或直接判定可疑。
//
// @param body 原始请求体（未归一化）。
// @return 是否包含 CVE 可疑字节形态。
func rawBodyHasCVEByteIndicator(body []byte) bool {
	var hasBrace, hasSemicolon, hasAngle, hasParen, hasBracket bool
	var indicator cveRawBodyPrefixKind

	for i := 0; i < len(body); i++ {
		b := body[i]
		switch b {
		case '%', '\\', '|', '`':
			return true
		case '{', '}':
			hasBrace = true
		case ';':
			hasSemicolon = true
		case '<', '>':
			hasAngle = true
		case '(', ')':
			hasParen = true
		case '[', ']':
			hasBracket = true
		}

		// 一级门：该字节（小写折叠后）是否是任一前缀的首字节。
		lb := lowerCVEASCIIByte(b)
		if cveRawBodyPrefixStarts[lb>>6]&(1<<(lb&63)) == 0 {
			continue
		}
		group := &cveRawBodyPrefixGroups[lb]
		rest := body[i+1:]
		if len(rest) == 0 {
			continue
		}
		// 二级门：该位置的第二字节是否出现在组内前缀的第二字节集合中。
		nb := lowerCVEASCIIByte(rest[0])
		if group.second[nb>>6]&(1<<(nb&63)) == 0 {
			continue
		}
		for k := group.lo; k < group.hi; k++ {
			p := &cveRawBodyPrefixes[k]
			if p.text[1] != nb {
				continue
			}
			if !cveFoldSuffixMatch(rest, p.text) {
				continue
			}
			if p.kind&cveRawBodyHit != 0 {
				return true
			}
			indicator |= p.kind
		}
	}

	return (hasBrace && indicator&cveRawBodyBrace != 0) ||
		(hasSemicolon && indicator&cveRawBodySemicolon != 0) ||
		(hasAngle && indicator&cveRawBodyAngle != 0) ||
		(hasParen && indicator&cveRawBodyParen != 0) ||
		(hasBracket && indicator&cveRawBodyBracket != 0)
}
