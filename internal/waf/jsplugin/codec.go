package jsplugin

import (
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

/**
 * 脚本侧编解码辅助函数。
 *
 * QuickJS 只提供 ECMAScript 标准内建对象，没有 base64/hex 这类协议编码；
 * 而它们是 WAF 策略最常见的需求（解 Basic 认证、解十六进制混淆、检测
 * 双重 URL 编码）。这里以纯 Go 实现，与 Lua 侧同名接口
 * （luaplugin/codec.go）保持逐字节一致的语义：
 *   - 输入按 16 KiB 截断，与两端的字符串 API 上限一致；
 *   - 非法输入解码返回 ok=false，由挂载层降级为 null 而不是抛脚本异常。
 *
 * 函数放在无 build tag 的文件里，quickjs 挂载层（quickjs_cgo.go 的
 * installCodec）与本文件的单元测试共用同一份实现。
 *
 * 扩展接口（crypto/time/regex/random）的长度语义与 base64/hex/url 不同：
 * 摘要、时间解析与正则匹配对输入长度敏感，截断后继续计算会返回「看似
 * 成功但对应错误输入」的结果，因此超长时直接返回 ok=false，由挂载层降级
 * 为 null/false，绝不静默截断。对应的上限是 maxScriptCodecBytes（16 KiB）、
 * maxScriptTimeLayoutBytes（128 字节）与 maxScriptRegexPatternBytes
 * （512 字节）。
 *
 * JSON 不在本文件实现：QuickJS 自带 ECMAScript 内建的 JSON.parse /
 * JSON.stringify，重复挂载 ctx.json 只会多一套与标准库不一致的语义。
 */

// maxScriptCodecBytes 限制单次编解码的输入与输出体积，与 Lua 侧
// maxAPIStringBytes（16 KiB）对齐：两端迁移脚本不会因截断上限不同踩坑。
const maxScriptCodecBytes = 16 << 10

// truncateScriptString 按 UTF-8 字符边界截断，避免截断出无效编码。
func truncateScriptString(value string) string {
	if len(value) <= maxScriptCodecBytes {
		return value
	}
	end := maxScriptCodecBytes
	for end > 0 && !utf8.RuneStart(value[end]) {
		end--
	}
	return value[:end]
}

// base64EncodeScriptString 对输入做标准 base64 编码。
func base64EncodeScriptString(raw string) string {
	return base64.StdEncoding.EncodeToString([]byte(truncateScriptString(raw)))
}

// base64DecodeScriptString 解码标准 base64；容忍首尾空白，非法输入返回 ok=false。
func base64DecodeScriptString(raw string) (string, bool) {
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(raw))
	if err != nil {
		return "", false
	}
	return truncateScriptString(string(decoded)), true
}

// hexEncodeScriptString 对输入做小写十六进制编码。
func hexEncodeScriptString(raw string) string {
	return hex.EncodeToString([]byte(truncateScriptString(raw)))
}

// hexDecodeScriptString 解码十六进制；奇数长度或非法字符返回 ok=false。
func hexDecodeScriptString(raw string) (string, bool) {
	decoded, err := hex.DecodeString(raw)
	if err != nil {
		return "", false
	}
	return truncateScriptString(string(decoded)), true
}

// scriptURLEncode 表单编码语义的 URL 转义（空格 → +，& = 等百分号转义）。
func scriptURLEncode(raw string) string {
	return url.QueryEscape(truncateScriptString(raw))
}

// scriptURLDecode 反转义表单编码的 URL；非法 % 序列返回 ok=false。
func scriptURLDecode(raw string) (string, bool) {
	decoded, err := url.QueryUnescape(raw)
	if err != nil {
		return "", false
	}
	return decoded, true
}

/**
 * 扩展工具的长度上限。
 *
 * maxScriptTimeLayoutBytes 限制 Go 时间布局串；maxScriptRegexPatternBytes
 * 限制正则源码；maxScriptRandomBytes 限制 random.hex 单次生成的字节数。
 */
const (
	maxScriptTimeLayoutBytes   = 128
	maxScriptRegexPatternBytes = 512
	maxScriptRandomBytes       = 64
)

/**
 * Unix 时间戳的可表示区间（0001-01-01 至 9999-12-31）。
 *
 * 超出区间的 time.Unix 仍能格式化，但年份与脚本传入的期望无关；统一拒绝
 * 以保证 Lua 与 JavaScript 两侧对同一个值给出同样的降级结果。
 */
const (
	minScriptUnixSeconds = -62135596800
	maxScriptUnixSeconds = 253402300799
)

/**
 * scriptSHA256Hex 计算 SHA-256 并返回小写十六进制。
 *
 * 输入超过 maxScriptCodecBytes 时返回 ok=false，而不是截断后计算：
 * 截断摘要与脚本传入的数据不对应，用于签名校验会得到错误结论。
 *
 * @param raw 待摘要的字节串。
 * @return 十六进制摘要与是否成功。
 */
func scriptSHA256Hex(raw string) (string, bool) {
	if len(raw) > maxScriptCodecBytes {
		return "", false
	}
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:]), true
}

/**
 * scriptMD5Hex 计算 MD5 并返回小写十六进制。
 *
 * 与 scriptSHA256Hex 相同，超长输入直接失败而不是截断后计算。
 *
 * @param raw 待摘要的字节串。
 * @return 十六进制摘要与是否成功。
 */
func scriptMD5Hex(raw string) (string, bool) {
	if len(raw) > maxScriptCodecBytes {
		return "", false
	}
	sum := md5.Sum([]byte(raw))
	return hex.EncodeToString(sum[:]), true
}

/**
 * scriptHMACSHA256Hex 计算 HMAC-SHA256 并返回小写十六进制。
 *
 * key 与 message 任一超过 maxScriptCodecBytes 都返回 ok=false：截断密钥
 * 会静默改变签名结果，截断消息会让校验通过错误的数据。
 *
 * @param key 共享密钥。
 * @param message 待认证消息。
 * @return 十六进制签名与是否成功。
 */
func scriptHMACSHA256Hex(key, message string) (string, bool) {
	if len(key) > maxScriptCodecBytes || len(message) > maxScriptCodecBytes {
		return "", false
	}
	mac := hmac.New(sha256.New, []byte(key))
	mac.Write([]byte(message))
	return hex.EncodeToString(mac.Sum(nil)), true
}

/**
 * scriptTimeNow 返回当前 Unix 秒。
 *
 * @return Unix 秒整数。
 */
func scriptTimeNow() int64 {
	return time.Now().Unix()
}

/**
 * scriptTimeFormat 按 Go 参考时间布局格式化 Unix 秒。
 *
 * 统一按 UTC 解释：脚本部署在不同时区时，同一份策略必须得到同一结果。
 *
 * @param unixSeconds Unix 秒，必须是有限整数且在 0001..9999 年内。
 * @param layout Go 参考时间布局，最长 maxScriptTimeLayoutBytes。
 * @return 格式化文本与是否成功。
 */
func scriptTimeFormat(unixSeconds float64, layout string) (string, bool) {
	if len(layout) > maxScriptTimeLayoutBytes {
		return "", false
	}
	seconds, ok := scriptUnixSeconds(unixSeconds)
	if !ok {
		return "", false
	}
	return time.Unix(seconds, 0).UTC().Format(layout), true
}

/**
 * scriptTimeParse 按 Go 参考时间布局解析时间文本，返回 Unix 秒。
 *
 * 与 scriptTimeFormat 对称，统一按 UTC 解释；布局或文本超长、格式不匹配
 * 都返回 ok=false，由挂载层降级为 null。
 *
 * @param layout Go 参考时间布局，最长 maxScriptTimeLayoutBytes。
 * @param text 时间文本，最长 maxScriptCodecBytes。
 * @return Unix 秒与是否成功。
 */
func scriptTimeParse(layout, text string) (int64, bool) {
	if len(layout) > maxScriptTimeLayoutBytes || len(text) > maxScriptCodecBytes {
		return 0, false
	}
	parsed, err := time.ParseInLocation(layout, text, time.UTC)
	if err != nil {
		return 0, false
	}
	return parsed.Unix(), true
}

/**
 * scriptUnixSeconds 校验并转换 Unix 秒参数。
 *
 * 只接受有限整数；小数、NaN、Inf 与超出 0001..9999 年的值都返回
 * ok=false，避免产生与脚本预期无关的年份。
 *
 * @param value 脚本给出的数值。
 * @return Unix 秒与是否合法。
 */
func scriptUnixSeconds(value float64) (int64, bool) {
	if math.IsNaN(value) || math.IsInf(value, 0) || math.Trunc(value) != value {
		return 0, false
	}
	if value < minScriptUnixSeconds || value > maxScriptUnixSeconds {
		return 0, false
	}
	return int64(value), true
}

/**
 * scriptRegexMatch 报告文本是否包含正则匹配。
 *
 * Go 的 regexp 是 RE2：无回溯、线性时间，不存在灾难性回溯，因此无需
 * 额外的执行步数限制。pattern 超过 maxScriptRegexPatternBytes 或编译
 * 失败返回 false；文本超过 maxScriptCodecBytes 也返回 false，避免在
 * 截断文本上得出错误结论。
 *
 * @param pattern 正则表达式。
 * @param text 待匹配文本。
 * @return 是否匹配。
 */
func scriptRegexMatch(pattern, text string) bool {
	compiled, ok := compileScriptPattern(pattern, text)
	if !ok {
		return false
	}
	return compiled.MatchString(text)
}

/**
 * scriptRegexFind 返回文本中第一个正则匹配的完整文本。
 *
 * 降级语义与 scriptRegexMatch 一致：非法 pattern 或超长输入返回 ok=false。
 * 空匹配（如 "^"）返回空串与 ok=true，由挂载层原样返回 ""；只有「无匹配」
 * 与「参数不合法」才是 ok=false。
 *
 * @param pattern 正则表达式。
 * @param text 待匹配文本。
 * @return 匹配文本与是否可用。
 */
func scriptRegexFind(pattern, text string) (string, bool) {
	compiled, ok := compileScriptPattern(pattern, text)
	if !ok {
		return "", false
	}
	location := compiled.FindStringIndex(text)
	if location == nil {
		return "", false
	}
	return text[location[0]:location[1]], true
}

/**
 * compileScriptPattern 校验长度并编译正则。
 *
 * @param pattern 正则表达式。
 * @param text 待匹配文本，仅用于长度校验。
 * @return 编译结果与是否可继续匹配。
 */
func compileScriptPattern(pattern, text string) (*regexp.Regexp, bool) {
	if len(pattern) > maxScriptRegexPatternBytes || len(text) > maxScriptCodecBytes {
		return nil, false
	}
	compiled, err := regexp.Compile(pattern)
	if err != nil {
		return nil, false
	}
	return compiled, true
}

/**
 * scriptRandomHex 生成 n 字节随机数据的十六进制文本。
 *
 * 使用 crypto/rand：生成的令牌必须不可预测，math/rand 不适用于安全场景。
 * n 必须是 1..maxScriptRandomBytes 的有限整数；超限返回 ok=false 而不是
 * 静默钳制，避免脚本以为拿到了请求长度的熵。
 *
 * @param n 随机字节数。
 * @return 十六进制文本与是否成功。
 */
func scriptRandomHex(n float64) (string, bool) {
	if math.IsNaN(n) || math.IsInf(n, 0) || math.Trunc(n) != n {
		return "", false
	}
	if n < 1 || n > maxScriptRandomBytes {
		return "", false
	}
	raw := make([]byte, int(n))
	if _, err := rand.Read(raw); err != nil {
		return "", false
	}
	return hex.EncodeToString(raw), true
}

/**
 * scriptRandomUUID 生成 RFC 4122 v4 UUID。
 *
 * @return 36 字符的 UUID 文本与是否成功。
 */
func scriptRandomUUID() (string, bool) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", false
	}
	raw[6] = (raw[6] & 0x0f) | 0x40
	raw[8] = (raw[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", raw[0:4], raw[4:6], raw[6:8], raw[8:10], raw[10:16]), true
}
