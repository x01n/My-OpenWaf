package zipslip

import "regexp"

var reZipSlipLocalHeader = regexp.MustCompile(`PK\x03\x04[\s\S]{0,600}?\.\./\.\./`)

// Match 判定原始请求体是否含 Zip Slip 本地文件头字节模式。
//
// @param body 原始请求体，不解析或复制。
// @return 是否满足原有长度检查与最多 600 字节间隔的匹配规则。
func Match(body []byte) bool {
	return len(body) >= 8 && reZipSlipLocalHeader.Match(body)
}
