package owasp

import "strings"

// cmdHeaderGzipMinBody 是 gzip 流头的最小长度：magic 两字节 + 压缩方法一字节。
const cmdHeaderGzipMinBody = 3

// cmdHeaderGzipRuleID 是「cmd 请求头 + gzip 请求体」组合规则的稳定编号。
const cmdHeaderGzipRuleID = "owasp:cmd:050"

// CheckCmdHeaderGzipBody 判定「cmd: 请求头 + gzip 请求体」组合。
//
// UFIDA NC 的 CacheInvokeServlet 把待执行命令放在 cmd 请求头里，请求体用
// gzip 流承载其余参数；WAF 不对请求体做通用解压（避免 zip bomb 与 CPU
// 开销），只识别这一强组合：cmd 头非空，且请求体以 gzip 魔数与 deflate
// 压缩方法字节（1f 8b 08）开头。
//
// 该判定是规则 owasp:cmd:050 的唯一发射点，不进入任何 *Patterns 切片，
// 元信息由 BuiltinRuleDefinitions 单独登记。
//
// @param headers 请求头表；键的大小写由调用方决定，本函数按大小写不敏感匹配。
// @param body    原始请求体。
// @return 命中结果；未命中时返回零值与 false。
func CheckCmdHeaderGzipBody(headers map[string]string, body []byte) (OWASPHit, bool) {
	if len(body) < cmdHeaderGzipMinBody ||
		body[0] != 0x1f || body[1] != 0x8b || body[2] != 0x08 {
		return OWASPHit{}, false
	}
	cmd := ""
	for key, value := range headers {
		if strings.EqualFold(key, "cmd") {
			cmd = value
			break
		}
	}
	if strings.TrimSpace(cmd) == "" {
		return OWASPHit{}, false
	}
	return OWASPHit{
		Category: CatCmdInject,
		RuleID:   cmdHeaderGzipRuleID,
		Score:    8,
		Desc:     "cmd 请求头携带 gzip 压缩命令载荷",
	}, true
}
