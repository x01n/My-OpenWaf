package owasp

import "My-OpenWaf/internal/waf/owasp/internal/zipslip"

// zipSlipRuleID 是压缩包内文件名穿越（zip slip）规则的稳定编号。
const zipSlipRuleID = "owasp:upload:008"

// CheckZipSlipBody 判定上传的 zip 归档是否含路径穿越文件名。
//
// 攻击者把 ../../js/x.jsp 打进 zip 再上传，服务端解压时会把文件写到
// 目标目录之外。multipart 解析只能看到归档本身的文件名（如 ceshi.zip），
// 归档内的文件名必须扫描原始请求体才能发现。该判定是规则
// owasp:upload:008 的唯一发射点，不进入任何 *Patterns 切片，元信息由
// BuiltinRuleDefinitions 单独登记。
//
// @param body 原始请求体。
// @return 命中结果；未命中时返回零值与 false。
func CheckZipSlipBody(body []byte) (OWASPHit, bool) {
	if !zipslip.Match(body) {
		return OWASPHit{}, false
	}
	return OWASPHit{
		Category: CatFileUpload,
		RuleID:   zipSlipRuleID,
		Score:    6,
		Desc:     "上传压缩包内文件名路径穿越（zip slip）",
	}, true
}
