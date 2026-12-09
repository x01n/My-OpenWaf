package owasp

import "strings"

/**
 * maliciousClientUASignature 描述一个确定性攻击工具 User-Agent 特征。
 *
 * @property needle 小写匹配子串。
 * @property name 工具可读名称，用于命中说明。
 */
type maliciousClientUASignature struct {
	needle string
	name   string
}

// maliciousClientUASignatures 只收录攻击工具自报标识。curl、python-requests、
// go-http-client 等通用 HTTP 客户端不在此列，避免把正常自动化流量判成攻击。
var maliciousClientUASignatures = []maliciousClientUASignature{
	{"sqlmap", "sqlmap"},
	{"nikto", "nikto"},
	{"nmap", "nmap"},
	{"masscan", "masscan"},
	{"zmap", "zmap"},
	{"openvas", "openvas"},
	{"nessus", "nessus"},
	{"qualys", "qualys"},
	{"acunetix", "acunetix"},
	{"netsparker", "netsparker"},
	{"burpcollaborator", "burp collaborator"},
	{"burpsuite", "burp suite"},
	{"burp suite", "burp suite"},
	{"dirbuster", "dirbuster"},
	{"gobuster", "gobuster"},
	{"wfuzz", "wfuzz"},
	{"ffuf", "ffuf"},
	{"faster u fool", "ffuf"},
	{"feroxbuster", "feroxbuster"},
	{"nuclei", "nuclei"},
	{"zgrab", "zgrab"},
	{"xspider", "xspider"},
	{"crawler4j", "crawler4j"},
	{"commix", "commix"},
	{"xsser", "xsser"},
	{"w3af", "w3af"},
	{"skipfish", "skipfish"},
	{"arachni", "arachni"},
	{"joomscan", "joomscan"},
	{"wpscan", "wpscan"},
	{"droopescan", "droopescan"},
	{"shodan", "shodan"},
	{"censys", "censys"},
	{"zoomeye", "zoomeye"},
	{"havij", "havij"},
	{"pangolin", "pangolin"},
	{"metasploit", "metasploit"},
	{"thc-hydra", "hydra"},
	{"patator", "patator"},
	{"mercuryboard_user_agent_sql_injection", "mercuryboard sqli scanner"},
	{"interact.sh", "interactsh oast"},
	{"oast.", "oast callback"},
}

/**
 * headerUserAgent 从已标准化的请求头表中取 User-Agent 原始值。
 *
 * @param headers 请求头映射，键大小写不保证统一。
 * @returns User-Agent 值；不存在时返回空串。
 */
func headerUserAgent(headers map[string]string) string {
	if value, ok := headers["user-agent"]; ok {
		return value
	}
	for key, value := range headers {
		if strings.EqualFold(key, "user-agent") {
			return value
		}
	}
	return ""
}

/**
 * CheckMaliciousUserAgent 用确定性签名识别攻击/扫描工具的 User-Agent。
 *
 * @param userAgent 原始 User-Agent 值。
 * @returns 命中结果；未命中时 ok 为 false。
 */func CheckMaliciousUserAgent(userAgent string) (OWASPHit, bool) {
	userAgent = strings.TrimSpace(userAgent)
	if userAgent == "" {
		return OWASPHit{}, false
	}
	// 折叠 + 门控设计（第 26 轮 D 续作等价优化）：
	//
	// 原实现每次调用先 toLowerASCII 整条 UA 再逐签名 strings.Contains，
	// 对浏览器 UA 每请求付出一次 string 拷贝（112B）+ 43 次 SIMD 查找。
	// 现改为两步：
	//   1) 单遍扫描 UA，把「相邻两字节的小写折叠值」写入栈上布隆过滤器；
	//   2) 按签名表顺序，先用布隆门查签名 needle 的前 2 字节，
	//      未命中即证明 needle 绝无可能出现（无假阴性），跳过昂贵的子串查找；
	//      命中则用 containsASCIIFold 做 ASCII 折叠子串校验。
	// containsASCIIFold 与「小写化后 strings.Contains」逐字节等价（同为
	// A-Z 折叠、其余字节原样比较），故命中与否、命中顺序（表序首个）与
	// Desc/Snippet 完全一致。预过滤无假阴性，因此不可能引入漏报。
	var pairBloom maliciousUAPairBloom
	pairBloom.addString(userAgent)
	for _, signature := range maliciousClientUASignatures {
		if len(signature.needle) >= 2 &&
			!pairBloom.mayContainPair(signature.needle[0], signature.needle[1]) {
			continue
		}
		if !containsASCIIFold(userAgent, signature.needle) {
			continue
		}
		return OWASPHit{
			Category: CatMaliciousClient,
			RuleID:   "owasp:client:001",
			Score:    8,
			Snippet:  userAgentSnippet(userAgent),
			Desc:     "恶意攻击工具 User-Agent：" + signature.name,
		}, true
	}
	return OWASPHit{}, false
}

// maliciousUAPairBloom 是签名 needle 前 2 字节的最小布隆过滤器。
//
// 4096 位容量可容纳典型 UA 的全部相邻字节对（长 UA 一般 <500 个 2-gram），
// 对 43 个签名的查询假阳性率约 2%，假阴性率恒为 0（只增位、不删位）。
// 512B 尺寸使调用方能以栈变量使用，避免引入池化与并发约定。
type maliciousUAPairBloom [64]uint64

// uaPairIndex 计算折叠后相邻字节对在布隆过滤器中的槽位索引。
func uaPairIndex(a, b byte) uint32 {
	h := uint32(a)<<8 | uint32(b)
	// 32 位乘法溢出按模 2^32 定义；Fibonacci 哈希取高 12 位打散低位冲突。
	return (h * 2654435761) >> 20
}

// addPair 写入一个折叠后字节对。
func (f *maliciousUAPairBloom) addPair(a, b byte) {
	idx := uaPairIndex(a, b)
	f[idx>>6] |= 1 << (idx & 63)
}

// mayContainPair 查询字节对是否可能出现过。
//
// 返回 false 时该字节对绝无可能出现（无假阴性）；返回 true 时可能是
// 哈希碰撞，由调用方继续做精确子串校验。
func (f *maliciousUAPairBloom) mayContainPair(a, b byte) bool {
	idx := uaPairIndex(a, b)
	return f[idx>>6]&(1<<(idx&63)) != 0
}

// addString 扫描 ua 的相邻字节对写入布隆过滤器；字节对按 ASCII 折叠语义
// 写入（与 containsASCIIFold 的比较语义一致）。
func (f *maliciousUAPairBloom) addString(ua string) {
	if len(ua) < 2 {
		return
	}
	prev := lowerASCIIByte(ua[0])
	for i := 1; i < len(ua); i++ {
		cur := lowerASCIIByte(ua[i])
		f.addPair(prev, cur)
		prev = cur
	}
}

// userAgentSnippet 限制命中片段长度，避免把超长 UA 原样带入日志。
func userAgentSnippet(userAgent string) string {
	const maxSnippet = 160
	if len(userAgent) <= maxSnippet {
		return userAgent
	}
	return userAgent[:maxSnippet] + "..."
}
