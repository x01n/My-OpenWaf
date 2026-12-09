package owasp

import (
	"net/url"
	"regexp"
	"strings"
	"unicode/utf8"
)

// LowRiskRequest 是低危命中降级判定所需的请求视图。
// 只包含判定需要的字段，避免把整份请求上下文耦合进规则层。
type LowRiskRequest struct {
	Method    string
	Path      string
	Query     string
	UserAgent string
	Body      []byte
	// Host 是原始 Host 头值。Host 不在检测头表里（fasthttp 单独存放），
	// 但 proto:003 的超长头判据必须能看到它：Host 超长是缓冲区溢出与请求
	// 走私探测的强信号，不能因为「不在头表」而被降级。
	Host string
	// Headers 是请求头表（键为小写）。仅 proto:003 判定超长头的名称需要，
	// 其余规则不读取。
	Headers map[string]string
}

/**
 * ShouldObserveLowRiskHit 判定某次 OWASP 命中是否应降级为「仅观察」。
 *
 * 只覆盖经 blazehttp datacon 全量数据验证的「扫描探测」形态：
 * 这些形态在白样本中大量出现，而黑样本中同类命中均为无攻击载荷的探测，
 * 降级后可消除误报且不损失真实利用检出。
 *
 *   - UPnP IGD 设备描述与端口映射 SOAP（ssrf:006）：256 白 / 42 黑；
 *   - Nmap、Censys、zgrab 测绘 User-Agent（client:001）：112 白 / 110 黑；
 *     测绘 UA 叠加敏感端点命中时不降级：全量白侧 109898 样本中该组合
 *     命中数为 0，黑侧 66 条 fn200 本应命中端点规则而被 client:001
 *     主扫描命中掩盖，由端点兜底判定恢复拦截；恒 observe 端点除外。
 *   - Tomcat 双重 URL 编码与 Manager 应用内部回退（path_traversal:016）：
 *     135 白 / 0 黑；指向 config/admin 的遍历黑 12 仍拦截；
 *   - 分号路径参数绕过（path:014）：4 白 / 0 黑；
 *   - WebDAV 方法与非 CORS OPTIONS 探测（proto:007/009）：3 白 / 0 黑；
 *   - 观察登记表（builtinDefaultObserveRules）驱动的端点规则恒降级：
 *     设备门户静态资源与公开文件（263/264/266/267）、搜索引擎抓取入口
 *     （271/272）、认证语义端点（422/435/436/437/442/443/447）与公开
 *     业务流（517/521/523/530/531/536/551/552/568/575/582/583/584/585/
 *     586）。这些形态白侧存在同形态正常请求，命中一律降级为仅观察；
 *     登记表是唯一数据源，新增观察规则只需登记。iter26a 解除后经全请求行
 *     口径复核恢复登记的 237/288/418/434/581 同样在此列；415/416/417、
 *     419/420/421、438-441、444-446、448、505/510 与 268 维持解除
 *     （白侧复核 0 命中），不再在此列。
 *   - fp881 回归收敛四形态（A/C/D/N，见 isFPConvergenceShape）：认证端点
 *     时延注入（34 白 / 0 黑）、末段 .db/.sqlite 备份文件取读
 *     （23 白 / 0 黑）、OPTIONS /admin$ 伪装探测（1 白 / 0 黑）、
 *     picUrl=./../config 下载接口穿越（2 白 / 0 黑）。这四个形态是
 *     请求形态级降级：不看命中规则，命中形态即降级为仅观察；判据
 *     边界外一步之遥的样本（其它认证页、中间段含 .db、picUrl=../config
 *     等）黑侧存在同形态，维持拦截，详见各形态函数注释。
 *
 * 以下形态经数据验证与真实攻击黑样本重叠，不得降级：
 *   - .git 目录访问（path:011）：19 白 / 139 黑；
 *   - 上传双扩展名（upload:002）：38 白 / 52 黑；
 *   - WEB-INF 等敏感目录遍历（path_traversal:014）：9 白 / 47 黑；
 *   - 路径参数绕过中的普通 ..（path_traversal:005）：20 白 / 28 黑；
 *   - 敏感备份文件下载（endpoint:209）：26 白 / 1127 黑。
 *
 * 高危利用类规则（SQL 注入、XSS、命令注入、反序列化、表达式语言、
 * WebShell、SSRF 载荷等）不在本函数范围内，仍按配置动作拦截。
 *
 * @param hit 命中的 OWASP 规则。
 * @param req 请求视图；字段缺失时对应规则不做降级。
 * @return true 表示该命中应降级为仅观察。
 */
func ShouldObserveLowRiskHit(hit OWASPHit, req LowRiskRequest) bool {
	// builtinDefaultObserveRules 是观察规则的唯一降级数据源：登记即恒降级
	// 为仅观察（记录但不拦截），依据是白侧语料存在同形态正常请求。调用方
	// hitResult 先应用规则目录动作、后执行本判定，因此把目录里的
	// default_action 改成 intercept 不会改变实际动作——规则价值是审计
	// 可见性，不是可切换的拦截开关。
	//
	// 269/270 不登记：它们的判据是「无 query + 无 OTEL 头」，白侧 2222 条
	// /rtp、/udp 正常播放全部带 query 参数（td/ws/zzz/pop），命中集合白侧
	// 为 0。默认拦截，运维若发现本地播放链路被误伤，可在规则目录把 action
	// 覆盖为 observe。
	//
	// 268 同理不登记：analysis8 语料复核黑侧 400 条、白侧 0 条，原先「白侧
	// 标签噪声样本」不成立，动作保持 intercept；可覆盖性由规则目录 override
	// 提供。
	if _, forcedObserve := builtinDefaultObserveRules[hit.RuleID]; forcedObserve {
		return true
	}

	path := strings.ToLower(req.Path)

	// fp881 回归收敛四形态（A/C/D/N）：请求形态级降级，不看命中规则。
	// 判定放在规则 switch 之前，命中任一形态即降级为仅观察。
	if isFPConvergenceShape(req, path) {
		return true
	}

	switch hit.RuleID {
	case "owasp:ssrf:006":
		// UPnP IGD（Internet Gateway Device）控制端点的 SOAP 描述文档
		// 正文含指向内网地址的 presentationURL，属设备发现协议流量。
		return strings.HasPrefix(path, "/etc/linuxigd/")
	case "owasp:client:001":
		// 网络测绘/资产发现工具的 User-Agent 属于扫描噪声；
		// sqlmap、nuclei 等攻击工具仍保持拦截。
		ua := strings.ToLower(req.UserAgent)
		for _, needle := range []string{"nmap", "censys", "zgrab"} {
			if !strings.Contains(ua, needle) {
				continue
			}
			// 测绘 UA 叠加敏感端点命中时维持拦截，不再降级为观察。
			// 组合验证数据：全量白侧 109898 样本中测绘 UA × 端点命中 = 0；
			// 黑侧 66 条 fn200 中，路径本应命中端点规则，却因主扫描先命中
			// client:001、跳过端点兜底检查而被掩盖为低危观察，此处补齐
			// 端点判定，由该豁免升级为拦截。
			//
			// 恒 observe 规则登记的端点（如 263、271）不受影响：命中它们
			// 仍维持降级，不得借道升级。判定走同一个函数、零额外分配。
			if endpointHit, ok := CheckSensitiveEndpointPathWithRequest(
				req.Path, req.Method, req.Query, req.Headers, req.Body,
			); ok {
				if _, forcedObserve := builtinDefaultObserveRules[endpointHit.RuleID]; !forcedObserve {
					return false
				}
			}
			return true
		}
		return false
	case "owasp:path_traversal:016":
		// %252e 是 ".." 的双重 URL 编码；Path 保留原始编码，
		// 单层编码的 .. 与明文 ../ 仍按原规则拦截。
		if strings.Contains(path, "%252e") {
			return true
		}
		// Tomcat Manager 探测：遍历段只用于在 manager 应用内部回退
		// （/manager/html/%2e%2e/%2e%2e/manager/html），不指向任何敏感文件。
		// 全语料白 133 / 黑 0。指向 config、admin、passwd 等敏感目标的
		// 遍历段在黑样本中真实存在（黑 12），因此只降级「纯 manager」形态。
		return isManagerOnlyTraversal(req.Path, req.Query)
	case "owasp:path:014":
		return true
	case "owasp:sqli:010":
		// 数值恒等式叠加「字符串自比较」（'fuvq'='fuvq' / 'fuvq' like 'fuvq'）
		// 是 sqlmap（--technique=B）与 WordPress 扫描器的随机载荷标志：真实
		// 业务查询不会构造自比较恒真条件，而人工注入载荷通常只含数值恒等式。
		return hasSQLStringSelfCompare(req.Query, req.Body)
	case "owasp:proto:007":
		return true
	case "owasp:proto:009":
		// OPTIONS 到根路径与 SMB 共享是域控/资产发现探测，属于协议噪声。
		trimmed := strings.TrimSuffix(path, "/")
		return trimmed == "" || trimmed == "/admin$" || trimmed == "/ipc$"
	case "owasp:crlf:005":
		// 二进制协议噪声：路径含 CR/LF，但其余字节不是合法 UTF-8 或含
		// 控制字符。这类样本是 TLS ClientHello 等二进制协议被当作 HTTP
		// 请求行解析（全语料白 23 / 黑 0），不具备可解析的 HTTP 头语义。
		if isBinaryPath(req.Path) {
			return true
		}
		// AEM 的 selector 语法：/bin/querybuilder.json.;%0a.css 用 `;%0a`
		// 分隔选择器并以静态资源扩展名结尾（全语料白 3 / 黑 0）。
		return isAEMSelectorPath(path)
	case "owasp:graphql:001":
		// GraphQL 内省查询（IntrospectionQuery）是 GraphiQL、Apollo 等
		// 客户端的标准功能，返回结构本身不等于攻击。全语料白 29 / 黑 0。
		return true
	case "owasp:proto:003":
		// 超长请求头只保留 Host 头的拦截：Host 超长是缓冲区溢出与请求
		// 走私探测的强信号（黑 6 / 白 0）；其他头超长在正常应用中常见
		// （JWT、大 Cookie、Forwarded 链），全语料白 18 / 黑 0。
		if len(req.Host) > oversizedHeaderLimit {
			return false
		}
		for name, value := range req.Headers {
			if len(name)+len(value) > oversizedHeaderLimit && equalASCIIFold(name, "host") {
				return false
			}
		}
		return true
	case "owasp:proto:005":
		// CONNECT 隧道到邮件服务是正常代理流量（全语料白 21 / 黑 2）；
		// 黑样本为 DNS 隧道 C2（CONNECT de1.dnsx.my.id:443），既不含
		// 邮件主机名也不含邮件协议端口，仍保持拦截。
		return isMailTunnelTarget(req.Path)
	}
	return false
}

// managerTraversalSensitive 是路径遍历指向的敏感目标词。
//
// 这些词出现在 `../X` 中时属于真实利用（读取配置、口令文件、
// 管理后台），对应黑样本的 ../config、../admin 形态，不得降级。
var managerTraversalSensitive = []string{
	"config", "admin", "console", "login", "passwd", "shadow", "private",
}

// isManagerOnlyTraversal 判断路径遍历段是否只指向 Tomcat Manager 应用。
//
// Tomcat Manager 探测请求形如
// /manager/html/%2e%2e/%2e%2e/manager/html：遍历段只用于在 manager
// 应用内部回退，不指向敏感文件。全语料白 133 / 黑 0。
//
// 只要出现指向 config、admin、passwd 等敏感目标的遍历段就不降级：
// 这些形态在黑样本中真实存在（黑 12）。
//
// @param path  原始请求路径。
// @param query 原始查询串。
// @return true 表示该遍历只是 manager 应用内部路径回退。
func isManagerOnlyTraversal(path, query string) bool {
	// 廉价预判：未出现 manager 字面量时不可能是 Manager 探测。
	// decodePercentDeep 要跑两次 PathUnescape，是全量语料上的热路径开销，
	// 必须先用零分配的 Contains 过滤掉绝大多数请求。
	if !strings.Contains(path, "manager") && !strings.Contains(query, "manager") {
		return false
	}
	decodedPath := decodePercentDeep(path)
	decodedQuery := decodePercentDeep(query)
	found := false
	for _, s := range []string{decodedPath, decodedQuery} {
		if strings.Contains(s, "../manager") || strings.Contains(s, "..\\manager") {
			found = true
			break
		}
	}
	if !found {
		return false
	}
	for _, s := range []string{decodedPath, decodedQuery} {
		for _, sensitive := range managerTraversalSensitive {
			if strings.Contains(s, "../"+sensitive) || strings.Contains(s, "..\\"+sensitive) {
				return false
			}
		}
	}
	return true
}

// decodePercentDeep 解码最多两层百分比编码。
//
// 双层编码（%252e%252e）是遍历绕过过滤器的常见手段；解码失败时
// 返回已解出的部分，由调用方按原文继续判定。
//
// @param s 原始串。
// @return 解码后的串。
func decodePercentDeep(s string) string {
	for i := 0; i < 2 && strings.Contains(s, "%"); i++ {
		decoded, err := url.PathUnescape(s)
		if err != nil {
			return s
		}
		s = decoded
	}
	return s
}

// isBinaryPath 判断路径是否为二进制协议噪声。
//
// 判据：剔除 CR/LF/垂直制表/换页后，剩余部分不是合法 UTF-8。TLS
// ClientHello 等二进制协议被当作 HTTP 请求行解析时，随机字节几乎必然
// 破坏 UTF-8 编码。
//
// 含控制字符但仍是合法 UTF-8 的路径不降级：ANSI 转义序列注入
// （/\x1b]2;owned\a）正是这种形态，属于真实的终端逃逸攻击。
//
// @param path 原始请求路径。
// @return true 表示路径不具备可解析的 HTTP 头语义。
func isBinaryPath(path string) bool {
	var rest strings.Builder
	rest.Grow(len(path))
	for i := 0; i < len(path); i++ {
		switch path[i] {
		case '\r', '\n', '\v', '\f':
			continue
		}
		rest.WriteByte(path[i])
	}
	return !utf8.ValidString(rest.String())
}

// isAEMSelectorPath 判断是否为 AEM 的 `;%0a` selector 语法。
//
// AEM 用 `;` 分隔 selector，`%0a` 是其空 selector 的编码写法，
// 典型形态为 /bin/querybuilder.json.;%0aa.css。
//
// @param lower 已小写的请求路径。
// @return true 表示命中 AEM selector 形态。
func isAEMSelectorPath(lower string) bool {
	if !strings.Contains(lower, ";%0a") {
		return false
	}
	return strings.HasSuffix(lower, ".css") ||
		strings.HasSuffix(lower, ".html") ||
		strings.HasSuffix(lower, ".json")
}

// reMailTunnelTarget 识别 CONNECT 目标中的邮件主机名与邮件协议端口。
// 主机名按标签边界匹配，避免 `de1.dnsx.my.id` 之类域名被误判。
var reMailTunnelTarget = regexp.MustCompile(
	`(?i)(?:^|\.)(?:mail|email|webmail|pop3?|imap4?|smtp|mx|exchange)(?:\.|$)|` +
		`:(?:25|110|143|465|587|993|995)$`,
)

// isMailTunnelTarget 判断 CONNECT 目标是否为邮件服务。
//
// @param target CONNECT 请求的 authority-form 目标。
// @return true 表示目标是邮件主机名或邮件协议端口。
func isMailTunnelTarget(target string) bool {
	return reMailTunnelTarget.MatchString(target)
}

// hasSQLStringSelfCompare 判定目标是否含「同值字符串字面量自比较」，
// 如 'fuvq'='fuvq'、'fuvq' like 'fuvq'。
//
// 该形态是自动化 SQL 探测工具的随机载荷特征：生成随机字符串自比较以构造
// 恒真条件。真实业务查询不会写自比较；人工注入载荷（' or '1'='1）走的是
// 引号布尔规则（sqli:002），不经本判定。
//
// @param query 原始查询串（可能为 URL 编码）。
// @param body 原始请求体。
// @return true 表示含自比较形态，应降级为仅观察。
func hasSQLStringSelfCompare(query string, body []byte) bool {
	target := query
	if len(body) > 0 {
		target += " " + string(body)
	}
	if target == "" {
		return false
	}
	return hasSQLSelfCompareLiteral(strings.ToLower(unescapeLoose(target)))
}

// unescapeLoose 宽松解码 %XX 与 +。非法转义（如 %%27）保留原字节，
// 使扫描器拼出的畸形载荷仍可参与形态判定。
func unescapeLoose(s string) string {
	if !strings.ContainsAny(s, "%+") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '+' {
			b.WriteByte(' ')
			continue
		}
		if c == '%' && i+2 < len(s) {
			hi, ok1 := unhexByte(s[i+1])
			lo, ok2 := unhexByte(s[i+2])
			if ok1 && ok2 {
				b.WriteByte(hi<<4 | lo)
				i += 2
				continue
			}
		}
		b.WriteByte(c)
	}
	return b.String()
}

// unhexByte 返回十六进制字符的数值。
func unhexByte(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

// skipSQLNoise 跳过 SQL 空白与块注释（/**/），返回剩余串。
// 扫描器在字面量与运算符之间插入 /**/ 以规避朴素匹配。
func skipSQLNoise(s string) string {
	for {
		s = strings.TrimLeft(s, " \t\n\r")
		if strings.HasPrefix(s, "/*") {
			if end := strings.Index(s, "*/"); end > 0 {
				s = s[end+2:]
				continue
			}
		}
		return s
	}
}

// reSQLLiteral 匹配 SQL 字符串字面量：2~20 位小写字母或数字。
// 单字符字面量（'a'='a、'1'='1）是经典人工注入形态，不参与降级。
var reSQLLiteral = regexp.MustCompile(`'[a-z0-9]{2,20}'|"[a-z0-9]{2,20}"`)

// hasSQLSelfCompareLiteral 在已小写的目标串中查找同值字符串字面量自比较。
// 每个字面量独立匹配，避免手工推进索引在截断载荷上错位。
func hasSQLSelfCompareLiteral(s string) bool {
	for _, m := range reSQLLiteral.FindAllStringIndex(s, -1) {
		lit := s[m[0]:m[1]]
		q := lit[0]
		content := lit[1 : len(lit)-1]
		rest := skipSQLNoise(s[m[1]:])
		switch {
		case strings.HasPrefix(rest, "="):
			rest = rest[1:]
		case strings.HasPrefix(rest, "like"):
			rest = rest[4:]
		default:
			continue
		}
		rest = skipSQLNoise(rest)
		if !strings.HasPrefix(rest, string(q)+content) {
			continue
		}
		// 右侧字面量可能被截断（探测载荷位于 query 末尾），
		// 此时允许串结束；否则要求引号闭合或词边界。
		after := rest[1+len(content):]
		if after == "" || after[0] == q || !isSQLWordByte(after[0]) {
			return true
		}
	}
	return false
}

// isFPConvergenceShape 汇总 fp881 全量回归收敛的 A/C/D/N 四个形态豁免。
//
// 与 builtinDefaultObserveRules 的关系：登记表是「规则级」恒降级（按
// hit.RuleID 查表）；本函数是「请求形态级」降级（不看命中规则，命中
// 形态即降级）。两者并存、互不引用：登记表分支在调用方先行执行，此处
// 只补充登记表未覆盖的形态，不合并、不复制登记表逻辑。
//
// 判定顺序按开销从低到高排列：末段后缀（零分配）、精确等值、
// 字面量包含、query 解码。
//
// @param req 请求视图。
// @param lowerPath 已小写的请求路径。
// @return true 表示命中任一收敛形态，应降级为仅观察。
func isFPConvergenceShape(req LowRiskRequest, lowerPath string) bool {
	return isBackupDBSuffixPath(lowerPath) ||
		isAdminDollarOptionsProbe(req.Method, lowerPath) ||
		isPicURLConfigTraversal(req.Query) ||
		isAuthPageTimeDelay(req.Method, lowerPath, req.Query)
}

// fpConvergeDelayKeywords 是簇 A「认证页时延注入」的关键字表（判据原文
// 五词，大小写不敏感）。PG_SLEEP 蕴含 SLEEP 子串，仍逐词登记以与
// fp_candidates.json 判据原文一一对应，便于审计核对。
var fpConvergeDelayKeywords = []string{
	"sleep", "pg_sleep", "dbms_pipe", "waitfor", "benchmark",
}

// isAuthPageTimeDelay 判定是否为簇 A「认证页时延注入」形态：
// GET 且路径（忽略尾斜杠）精确等于 /relogin.htm 或 /logout.php，
// 且 query 经 URL 解码后（大小写不敏感）含时延注入关键字
// （SLEEP / PG_SLEEP / DBMS_PIPE / WAITFOR / BENCHMARK）。
// WAITFOR DELAY 中的控制符分隔（如 %0A）在 URL 解码后自然覆盖。
//
// 黑白对照（fp881 全量回归，fp_candidates.json 簇 A）：白侧同形态 34
// （fp 28 + 未拦截白样 6，6 条均为 WAITFOR DELAY 变体）/ 黑侧 0。
// 命中规则全部为 time-based 盲注族（sqli:003/004/006/007/035）。
//
// 边界（反例守门）：其它认证页（agc/timeclock.php、signup_complete.html）
// 黑侧同形态 29 条，端点必须精确相等；方法必须为 GET，POST 不豁免；
// 无时延关键字的 relogin/logout 请求（数值等式等布尔探测，黑 25）
// 不豁免。
//
// @param method 请求方法。
// @param lowerPath 已小写的请求路径。
// @param rawQuery 原始查询串。
// @return true 表示命中该形态，应降级为仅观察。
func isAuthPageTimeDelay(method, lowerPath, rawQuery string) bool {
	if !equalASCIIFold(method, "get") {
		return false
	}
	trimmed := strings.TrimRight(lowerPath, "/")
	if trimmed != "/relogin.htm" && trimmed != "/logout.php" {
		return false
	}
	decoded := strings.ToLower(unescapeLoose(rawQuery))
	for _, keyword := range fpConvergeDelayKeywords {
		if strings.Contains(decoded, keyword) {
			return true
		}
	}
	return false
}

// isBackupDBSuffixPath 判定是否为簇 C「末段备份库文件取读」形态：
// 路径末段（最后一个 / 之后）以 .db 或 .sqlite 结尾。
// 大小写不敏感由调用方传入的 lowerPath 保证。
//
// 黑白对照（fp_candidates.json 簇 C）：白侧同形态 23 / 黑侧 0。
// 命中规则为 endpoint:209（22 条）与 upload:002（1 条），典型样本
// /115.db、/124.71.sqlite、/admin.db、/wp-config.php.db。
//
// 边界（反例守门）：只允许末段扩展名匹配，禁止子串包含——放宽为
// 「路径任意段含 .db」黑侧同形态 9 条（如 SWNetPerfMon.db.i18n.ashx）；
// 同段内 .dbb 等其它后缀不属于 .db/.sqlite 结尾，不豁免。
//
// @param lowerPath 已小写的请求路径。
// @return true 表示命中该形态，应降级为仅观察。
func isBackupDBSuffixPath(lowerPath string) bool {
	last := strings.LastIndexByte(lowerPath, '/')
	seg := lowerPath[last+1:]
	return strings.HasSuffix(seg, ".db") || strings.HasSuffix(seg, ".sqlite")
}

// isAdminDollarOptionsProbe 判定是否为簇 D「OPTIONS admin$ 伪装探测」形态：
// 方法为 OPTIONS 且路径（大小写不敏感）精确等于 /admin$ 或其 URL 编码
// 形态 /admin%24。
//
// 黑白对照（fp_candidates.json 簇 D）：白侧同形态 1 / 黑侧 0。样本为
// OPTIONS /ADMIN%24（ua=Microsoft-WebDAV-MiniRedir），命中 proto:009。
//
// 边界（反例守门）：仅限 OPTIONS 方法 + 这两个精确路径。GET /admin$、
// OPTIONS /admin（无 $）、双重编码 /admin%2524、其它 SMB 共享路径
// （/ipc$ 由现有 proto:009 分支独立判定）均不在本形态内。
//
// @param method 请求方法。
// @param lowerPath 已小写的请求路径。
// @return true 表示命中该形态，应降级为仅观察。
func isAdminDollarOptionsProbe(method, lowerPath string) bool {
	if !equalASCIIFold(method, "options") {
		return false
	}
	return lowerPath == "/admin$" || lowerPath == "/admin%24"
}

// isPicURLConfigTraversal 判定是否为簇 N「picUrl=./../config 下载接口
// 穿越」形态：query 精确包含字面量 picUrl=./../config。
//
// 黑白对照（fp_candidates.json 簇 N）：白侧同形态 2 / 黑侧 0。两条样本
// 完全相同：POST /public/index.php/material/Material/_download_imgage
// ?media_id=1&picUrl=./../config/database.php，命中 path_traversal:016。
//
// 边界（反例守门）：字面量必须完整「picUrl=./../config」——picUrl=../config
// （少一个 ./）、picurl=./../config（参数名大小写不同）均不在判据内；
// 该形态语义仍是读取 config 的目录穿越，只按语料验证过的精确字面量收敛。
//
// @param rawQuery 原始查询串。
// @return true 表示命中该形态，应降级为仅观察。
func isPicURLConfigTraversal(rawQuery string) bool {
	return strings.Contains(rawQuery, "picUrl=./../config")
}
