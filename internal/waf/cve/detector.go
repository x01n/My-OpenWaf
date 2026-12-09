package cve

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"mime"
	"mime/multipart"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"

	"My-OpenWaf/internal/ac"
	"My-OpenWaf/internal/pkg/snippet"
)

// CVEDetector 编排 CVE 漏洞检测，下挂按技术栈划分的多个子检测器
// （PHP、Java、Node.js 与通用）。
type CVEDetector struct {
	phpDetector     *PHPCVEDetector
	javaDetector    *JavaCVEDetector
	nodeDetector    *NodeCVEDetector
	generalDetector *GeneralCVEDetector
	customRules     []CustomCVERule
	compiledCustom  atomic.Pointer[[]compiledCustomRule]
	mu              sync.RWMutex
}

/**
 * compiledCustomRules 返回当前已编译自定义规则的共享只读切片。
 *
 * 写侧（重载/新增/删除）在持有 d.mu 时构建新切片并 Store；读侧仅一次原子 Load，
 * 与被替换的历史切片完全解耦，热路径不再参与读写锁竞争。
 */
func (d *CVEDetector) compiledCustomRules() []compiledCustomRule {
	if p := d.compiledCustom.Load(); p != nil {
		return *p
	}
	return nil
}

type CVEMatch struct {
	CVEID       string
	Category    string
	Severity    string
	Description string
	MatchedPart string
	Pattern     string
	Action      string // 取值：drop、block、log
	CaptchaType string // 规则级 CAPTCHA 类型；为空则继承全局配置
	// Source/CVSSScore/CWEType/References 来自数据库规则行（cve_rules），
	// 供安全事件展示规则来源与危险度明细；内置注册表规则无对应行时为空。
	Source     string
	CVSSScore  float64
	CWEType    string
	References string
	// Snippet 是触发命中的内容片段，由收口处按规则正则提取并截断。
	Snippet string
}

// CustomCVERule 是从数据库载入的用户自定义或自动生成的 CVE 规则。
type CustomCVERule struct {
	ID          uint
	CVEID       string
	Category    string
	Pattern     string // 检测用的正则表达式
	Target      string // 取值：all、url、url_body、body、header、cookie
	Severity    string
	Action      string
	CaptchaType string // 规则级 CAPTCHA 类型；为空则继承全局配置
	Enabled     bool
	Description string
	// Source/CVSSScore/CWEType/References 是数据库规则行的展示元信息，
	// 不参与检测判定；内置注册表规则没有数据库行。
	Source     string
	CVSSScore  float64
	CWEType    string
	References string
}

type compiledCustomRule struct {
	rule CustomCVERule
	re   *regexp.Regexp
}

// CVERule 表示一条颗粒化的 CVE 检测规则
type CVERule struct {
	ID          string                                                          // 唯一标识，如 "cve-2021-44228"
	Name        string                                                          // 规则名称
	Description string                                                          // 规则描述
	CVE         string                                                          // CVE 编号
	Severity    string                                                          // 取值：critical/high/medium/low
	Category    string                                                          // 取值：cve_general/cve_java/cve_node/cve_php
	Enabled     bool                                                            // 是否启用
	Sensitivity string                                                          // 敏感度级别覆盖
	CheckFunc   func(uri, body, ua string, headers map[string]string) *CVEMatch // 检测函数
}

// CVERuleOverride 支持 JSON 配置禁用、敏感度和动作覆盖。
type CVERuleOverride struct {
	Enabled     *bool  `json:"enabled,omitempty"`
	Sensitivity string `json:"sensitivity,omitempty"`
	Action      string `json:"action,omitempty"`
	StatusCode  int    `json:"status_code,omitempty"`
	RedirectTo  string `json:"redirect_to,omitempty"`
	CaptchaType string `json:"captcha_type,omitempty"`
}

// CVERuleRegistry 线程安全的规则注册表
type CVERuleRegistry struct {
	mu    sync.RWMutex
	rules []*CVERule          // 保持插入顺序
	index map[string]*CVERule // 按ID快速查找
}

var globalCVERuleRegistry = &CVERuleRegistry{
	index: make(map[string]*CVERule),
}

// Register 注册一条颗粒化规则到注册表（不重复注册）
func (r *CVERuleRegistry) Register(rule *CVERule) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.index[rule.ID]; exists {
		return
	}
	r.rules = append(r.rules, rule)
	r.index[rule.ID] = rule
}

// All 返回注册表中所有内置规则的只读快照。
func (r *CVERuleRegistry) All() []CVERule {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]CVERule, 0, len(r.rules))
	for _, rule := range r.rules {
		if rule == nil {
			continue
		}
		out = append(out, *rule)
	}
	return out
}

// ApplyOverrides 应用 JSON 配置的禁用/敏感度覆盖
func (r *CVERuleRegistry) ApplyOverrides(overrides map[string]CVERuleOverride) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for id, ov := range overrides {
		if rule, ok := r.index[id]; ok {
			if ov.Enabled != nil {
				rule.Enabled = *ov.Enabled
			}
			if ov.Sensitivity != "" {
				rule.Sensitivity = ov.Sensitivity
			}
		}
	}
}

func ParseCVERuleOverrides(raw string) map[string]CVERuleOverride {
	if raw == "" || raw == "{}" {
		return nil
	}
	var overrides map[string]CVERuleOverride
	if err := json.Unmarshal([]byte(raw), &overrides); err != nil {
		return nil
	}
	return overrides
}

// DetectAll 执行注册表中所有启用的颗粒化规则
func (r *CVERuleRegistry) DetectAll(uri, body, ua string, headers map[string]string) []CVEMatch {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var matches []CVEMatch
	combinedLower := registryCombinedLower(uri, body, ua, headers)
	acHit := registryACData.ac.MatchMask(combinedLower)
	for _, rule := range r.rules {
		if !rule.Enabled {
			continue
		}
		if !shouldScanRegisteredCVERuleAC(rule, combinedLower, &acHit) {
			continue
		}
		if m := rule.CheckFunc(uri, body, ua, headers); m != nil {
			matches = append(matches, registryRuleMatch(rule, *m))
		}
	}
	return matches
}

// DetectFirst 按注册表顺序返回首个命中的已启用注册规则。
func (r *CVERuleRegistry) DetectFirst(uri, body, ua string, headers map[string]string) (CVEMatch, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	combinedLower := registryCombinedLower(uri, body, ua, headers)
	acHit := registryACData.ac.MatchMask(combinedLower)
	for _, rule := range r.rules {
		if !rule.Enabled {
			continue
		}
		if !shouldScanRegisteredCVERuleAC(rule, combinedLower, &acHit) {
			continue
		}
		if m := rule.CheckFunc(uri, body, ua, headers); m != nil {
			return registryRuleMatch(rule, *m), true
		}
	}
	return CVEMatch{}, false
}

// registryRuleMatch 为注册表规则的命中补齐解释性信息。
//
// 注册表规则的检测正则封闭在各自的 CheckFunc 内，对外只返回 CVEMatch，
// 无法回溯命中的目标串，因此这里不提取匹配片段（不引入与命中无关的
// 上下文），只补 CVE 元信息缺省值与来源标记；来源为 builtin 表示该行
// 不属于 cve_rules 数据库表，没有可展示的采集来源与 CVSS/CWE 明细。
func registryRuleMatch(rule *CVERule, m CVEMatch) CVEMatch {
	if m.Source == "" {
		m.Source = "builtin"
	}
	if m.Category == "" {
		m.Category = rule.Category
	}
	if m.Severity == "" {
		m.Severity = rule.Severity
	}
	if m.Description == "" {
		m.Description = rule.Description
	}
	return m
}

func registryCombinedLower(uri, body, ua string, headers map[string]string) string {
	var b strings.Builder
	b.Grow(len(uri) + len(body) + len(ua) + len(headers)*32)
	b.WriteString(uri)
	b.WriteByte('\n')
	b.WriteString(body)
	b.WriteByte('\n')
	b.WriteString(ua)
	for k, v := range headers {
		b.WriteByte('\n')
		b.WriteString(k)
		b.WriteByte(':')
		b.WriteString(v)
	}
	return strings.ToLower(b.String())
}

func registeredCVERuleContainsAny(combinedLower string, needles ...string) bool {
	for _, needle := range needles {
		if strings.Contains(combinedLower, needle) {
			return true
		}
	}
	return false
}

func hasGraphQLIntrospectionSignalLower(s string) bool {
	if strings.Contains(s, "__schema") || strings.Contains(s, "introspectionquery") {
		return true
	}
	for i := strings.Index(s, "__type"); i >= 0; {
		end := i + len("__type")
		if end >= len(s) || !isGraphQLNameByte(s[end]) {
			return true
		}
		next := i + 1
		if next >= len(s) {
			return false
		}
		idx := strings.Index(s[next:], "__type")
		if idx < 0 {
			return false
		}
		i = next + idx
	}
	return false
}

func isGraphQLNameByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '_'
}

func registeredCVERuleContainsLowCmdSignal(combinedLower string) bool {
	if len(combinedLower) == 0 {
		return false
	}
	if lowCmdTokenAtBoundary(combinedLower, 0) {
		return true
	}
	for i := 0; i < len(combinedLower)-1; i++ {
		if lowCmdBoundaryByte(combinedLower[i]) && lowCmdTokenAtBoundary(combinedLower, i+1) {
			return true
		}
	}
	return false
}

func lowCmdBoundaryByte(b byte) bool {
	switch b {
	case '&', '?', '=', '|', ';', '`', ' ', '\t', '\r', '\n':
		return true
	default:
		return false
	}
}

func lowCmdTokenAtBoundary(s string, offset int) bool {
	switch s[offset] {
	case 'w':
		return lowCmdSimpleTokenAt(s, offset, "whoami") ||
			lowCmdWhoAt(s, offset) ||
			lowCmdWhitespaceTokenAt(s, offset, "wget")
	case 'i':
		return lowCmdSimpleTokenAt(s, offset, "id") ||
			lowCmdSimpleTokenAt(s, offset, "ifconfig") ||
			lowCmdSimpleTokenAt(s, offset, "ipconfig")
	case 'h':
		return lowCmdSimpleTokenAt(s, offset, "hostname")
	case 's':
		return lowCmdSimpleTokenAt(s, offset, "systeminfo") ||
			lowCmdSimpleTokenAt(s, offset, "set")
	case 'p':
		return lowCmdSimpleTokenAt(s, offset, "pwd") ||
			lowCmdSimpleTokenAt(s, offset, "printenv") ||
			lowCmdPingOptionAt(s, offset)
	case 'e':
		return lowCmdCommandContextTokenAt(s, offset, "env")
	case 'u':
		return lowCmdUnameAt(s, offset)
	case 'c':
		return lowCmdWhitespaceTokenAt(s, offset, "curl") ||
			lowCmdCatEtcAt(s, offset)
	case 'n':
		return lowCmdWhitespaceTokenAt(s, offset, "nslookup") ||
			lowCmdNetUserAt(s, offset)
	case 'd':
		return lowCmdWhitespaceTokenAt(s, offset, "dig")
	case 't':
		return lowCmdWhitespaceTokenAt(s, offset, "traceroute")
	case 'l':
		return lowCmdLsLAAt(s, offset)
	default:
		return false
	}
}

func lowCmdSimpleTokenAt(s string, offset int, token string) bool {
	return hasPrefixAt(s, offset, token) && lowCmdSuffixAfter(s, offset+len(token))
}

func lowCmdCommandContextTokenAt(s string, offset int, token string) bool {
	if offset == 0 {
		return lowCmdSimpleTokenAt(s, offset, token)
	}
	switch s[offset-1] {
	case '|', ';', '`', ' ', '\t', '\r', '\n':
		return lowCmdSimpleTokenAt(s, offset, token)
	default:
		return false
	}
}

func lowCmdWhitespaceTokenAt(s string, offset int, token string) bool {
	end := offset + len(token)
	return hasPrefixAt(s, offset, token) && end < len(s) && isASCIISpaceByte(s[end])
}

func lowCmdUnameAt(s string, offset int) bool {
	end := offset + len("uname")
	if !hasPrefixAt(s, offset, "uname") {
		return false
	}
	pos := end
	for pos < len(s) && isASCIISpaceByte(s[pos]) {
		pos++
	}
	if pos+2 <= len(s) && s[pos] == '-' && s[pos+1] >= 'a' && s[pos+1] <= 'z' {
		pos += 2
	}
	return lowCmdSuffixAfter(s, pos)
}

func lowCmdWhoAt(s string, offset int) bool {
	if hasPrefixAt(s, offset, "who") {
		return lowCmdSpaceOrEndAfter(s, offset+len("who"))
	}
	if hasPrefixAt(s, offset, "w") {
		return lowCmdSpaceOrEndAfter(s, offset+len("w"))
	}
	return false
}

func lowCmdSpaceOrEndAfter(s string, offset int) bool {
	return offset >= len(s) || isASCIISpaceByte(s[offset])
}

func lowCmdNetUserAt(s string, offset int) bool {
	if !hasPrefixAt(s, offset, "net") {
		return false
	}
	pos := offset + len("net")
	if pos >= len(s) || !isASCIISpaceByte(s[pos]) {
		return false
	}
	for pos < len(s) && isASCIISpaceByte(s[pos]) {
		pos++
	}
	return hasPrefixAt(s, pos, "user")
}

func lowCmdCatEtcAt(s string, offset int) bool {
	if !hasPrefixAt(s, offset, "cat") {
		return false
	}
	pos := offset + len("cat")
	if pos >= len(s) || !isASCIISpaceByte(s[pos]) {
		return false
	}
	for pos < len(s) && isASCIISpaceByte(s[pos]) {
		pos++
	}
	return hasPrefixAt(s, pos, "/etc/passwd") || hasPrefixAt(s, pos, "/etc/shadow") || hasPrefixAt(s, pos, "/etc/hosts")
}

func lowCmdLsLAAt(s string, offset int) bool {
	if !hasPrefixAt(s, offset, "ls") {
		return false
	}
	pos := offset + len("ls")
	if pos >= len(s) || !isASCIISpaceByte(s[pos]) {
		return false
	}
	for pos < len(s) && isASCIISpaceByte(s[pos]) {
		pos++
	}
	return hasPrefixAt(s, pos, "-la")
}

func lowCmdPingOptionAt(s string, offset int) bool {
	if !hasPrefixAt(s, offset, "ping") {
		return false
	}
	pos := offset + len("ping")
	if pos >= len(s) || !isASCIISpaceByte(s[pos]) {
		return false
	}
	for pos < len(s) && isASCIISpaceByte(s[pos]) {
		pos++
	}
	return pos+2 <= len(s) && s[pos] == '-' && (s[pos+1] == 'n' || s[pos+1] == 'c')
}

func lowCmdSuffixAfter(s string, offset int) bool {
	for offset < len(s) && isASCIISpaceByte(s[offset]) {
		offset++
	}
	if offset >= len(s) {
		return true
	}
	switch s[offset] {
	case '&', ';', '|', ')', '`':
		return true
	case '%':
		return offset+2 < len(s) && isLowerHexByte(s[offset+1]) && isLowerHexByte(s[offset+2])
	default:
		return false
	}
}

func isASCIISpaceByte(b byte) bool {
	return b == ' ' || b == '\t' || b == '\r' || b == '\n' || b == '\v' || b == '\f'
}

func isLowerHexByte(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f')
}

func hasJavaCodeInjectSignalLower(value string) bool {
	if strings.Contains(value, "processbuilder") ||
		strings.Contains(value, "javax.script") ||
		strings.Contains(value, "scriptenginemanager") ||
		strings.Contains(value, "getmethod") ||
		strings.Contains(value, "newinstance") ||
		strings.Contains(value, "unsafe") {
		return true
	}
	if strings.Contains(value, "runtime") && strings.Contains(value, "exec") {
		return true
	}
	if strings.Contains(value, "class") && strings.Contains(value, "forname") {
		return true
	}
	return strings.Contains(value, "reflect.method") && strings.Contains(value, "invoke")
}

func hasJavaOGNLSpELSignalLower(value string) bool {
	if strings.Contains(value, "#{") ||
		strings.Contains(value, "#context[") ||
		strings.Contains(value, "#attr[") ||
		strings.Contains(value, "#application[") ||
		strings.Contains(value, "#session[") ||
		strings.Contains(value, "#request[") ||
		strings.Contains(value, "#parameters[") ||
		strings.Contains(value, "#root") ||
		strings.Contains(value, "%23%7b") ||
		strings.Contains(value, "%24%7b") ||
		strings.Contains(value, ".getclass().forname") ||
		strings.Contains(value, "_memberaccess") ||
		strings.Contains(value, "actioncontext") ||
		strings.Contains(value, "java.lang.") ||
		strings.Contains(value, "ognlutil") ||
		strings.Contains(value, "valuestack") {
		return true
	}
	return strings.Contains(value, "${") && strings.Contains(value, "t(java.")
}

func hasDeepPathTraversalSignalLower(value string) bool {
	var slashCount, backslashCount, encodedCount int
	for i := 0; i < len(value); i++ {
		switch value[i] {
		case '.':
			if hasPrefixAt(value, i, "....//") ||
				hasPrefixAt(value, i, "..%c0%af") ||
				hasPrefixAt(value, i, "..%ef%bc%8f") ||
				hasPrefixAt(value, i, "..%25%35%63") ||
				hasPrefixAt(value, i, "..%c1%1c") ||
				hasPrefixAt(value, i, "..%c1%9c") ||
				hasPrefixAt(value, i, "..%c0%9v") ||
				hasPrefixAt(value, i, "..%uff0e%uff0e") ||
				hasPrefixAt(value, i, "..;/") {
				return true
			}
			if hasPrefixAt(value, i, "../") {
				slashCount++
				if slashCount >= 4 {
					return true
				}
				i += len("../") - 1
				continue
			}
			if hasPrefixAt(value, i, `..\`) {
				backslashCount++
				if backslashCount >= 4 {
					return true
				}
				i += len(`..\`) - 1
				continue
			}
		case '\\':
			if hasPrefixAt(value, i, `\.\.\.\.\`) {
				return true
			}
		case '/':
			if hasPrefixAt(value, i, "/.%2e/.%2e/") {
				return true
			}
		case '%':
			if hasPrefixAt(value, i, "%252e%252e/") || hasPrefixAt(value, i, "%c0%ae%c0%ae/") {
				return true
			}
			if hasPrefixAt(value, i, "%2e%2e%2f") {
				encodedCount++
				if encodedCount >= 4 {
					return true
				}
				i += len("%2e%2e%2f") - 1
				continue
			}
			if hasPrefixAt(value, i, "%2e%2e%5c") {
				encodedCount++
				if encodedCount >= 4 {
					return true
				}
				i += len("%2e%2e%5c") - 1
				continue
			}
		}
	}
	return false
}

func hasNoSQLInjectSignalLower(value string) bool {
	for i := 0; i < len(value); i++ {
		if value[i] != '$' {
			continue
		}
		if hasPrefixAt(value, i, "$gt") ||
			hasPrefixAt(value, i, "$ne") ||
			hasPrefixAt(value, i, "$regex") ||
			hasPrefixAt(value, i, "$where") ||
			hasPrefixAt(value, i, "$or") ||
			hasPrefixAt(value, i, "$and") ||
			hasPrefixAt(value, i, "$not") ||
			hasPrefixAt(value, i, "$exists") ||
			hasPrefixAt(value, i, "$elemmatch") ||
			hasPrefixAt(value, i, "$nin") ||
			hasPrefixAt(value, i, "$lt") ||
			hasPrefixAt(value, i, "$gte") ||
			hasPrefixAt(value, i, "$lte") ||
			hasPrefixAt(value, i, "$in") ||
			hasPrefixAt(value, i, "$type") ||
			hasPrefixAt(value, i, "$size") ||
			hasPrefixAt(value, i, "$all") ||
			hasPrefixAt(value, i, "$mod") {
			return true
		}
	}
	return false
}

func hasCommvaultDeploySignalLower(value string) bool {
	return strings.Contains(value, "deploywebpackage.do") &&
		strings.Contains(value, "commcellname") &&
		strings.Contains(value, "servicepack") &&
		strings.Contains(value, "version=") &&
		registeredCVERuleContainsAny(value, "../", "%2e%2e", "http://", "https://", "/commandcenter/webpackage.do", ".zip")
}

func hasNGINXRewriteCaptureSignalLower(value string) bool {
	return strings.Contains(value, "$1$2") ||
		strings.Contains(value, "$1$2$3") ||
		(strings.Contains(value, "$1") && strings.Contains(value, "$2"))
}

func hasSharePointJWTBypassSignalLower(value string) bool {
	if !strings.Contains(value, "/_layouts/15/metadata/json/1") {
		return false
	}
	if !hasJWTSigningBypassSignalLower(value) {
		return false
	}
	return strings.Contains(value, "act:") || strings.Contains(value, "actor")
}

func hasJWTSigningBypassSignalLower(lower string) bool {
	if strings.Contains(lower, `"alg":"none`) {
		return true
	}
	if i := strings.Index(lower, "alg="); i >= 0 {
		rest := strings.ToUpper(lower[i+len("alg="):])
		return strings.HasPrefix(rest, "NONE")
	}
	return false
}

func requestHasCommvaultDeploySignal(req *CVERequest) bool {
	return lowerTargetsContainAny(req.URLTargetsLower, "deploywebpackage.do") &&
		lowerTargetsContainAny(req.BodyTargetsLower, "commcellname") &&
		lowerTargetsContainAny(req.BodyTargetsLower, "servicepack") &&
		lowerTargetsContainAny(req.BodyTargetsLower, "version=") &&
		lowerTargetsContainAny(req.BodyTargetsLower, "../", "%2e%2e", "http://", "https://", "/commandcenter/webpackage.do", ".zip")
}

func hasRouterCGIPathSignalLower(value string) bool {
	return strings.Contains(value, "cgi") ||
		strings.Contains(value, "webcm") ||
		strings.Contains(value, "goform/") ||
		strings.Contains(value, "formlogin") ||
		strings.Contains(value, "boarddata")
}

func hasViteFSBypassSignalLower(value string) bool {
	return strings.Contains(value, "@fs/") &&
		registeredCVERuleContainsAny(value, "raw??", "html-proxy", "htmlproxy", "inline", "?url", "&url", ".html")
}

func hasLangflowValidateCodeSignalLower(value string) bool {
	return strings.Contains(value, "validate/code") &&
		registeredCVERuleContainsAny(value, "__import__", "exec(", "eval(", "open(", "subprocess", "child_process", "import os", "import subprocess")
}

func hasSharePointToolShellSignalLower(value string) bool {
	if strings.Contains(value, "spinstall0.aspx") || strings.Contains(value, "info3.aspx") {
		return true
	}
	return strings.Contains(value, "toolpane.aspx") &&
		strings.Contains(value, "displaymode=edit") &&
		strings.Contains(value, "signout.aspx") &&
		registeredCVERuleContainsAny(value, "msotlpn_dwp", "compresseddatatable", "__viewstate")
}

func hasJeecgSQLiSignalLower(value string) bool {
	return (strings.Contains(value, "/sys/") || strings.Contains(value, "/jmreport/")) &&
		registeredCVERuleContainsAny(value,
			"union", "select", "insert", "update", "delete", "drop",
			"sleep(", "benchmark(", "waitfor delay", "extractvalue", "updatexml", "load_file",
			"into outfile", "into dumpfile", " or ", " and ", "--", "#",
		)
}

func lowerTargetsHaveJavaInjectSignal(targets []string) bool {
	for _, lower := range targets {
		if hasJavaCodeInjectSignalLower(lower) || hasJavaOGNLSpELSignalLower(lower) {
			return true
		}
	}
	return false
}

func lowerTargetsHaveDeepPathTraversalSignal(targets []string) bool {
	for _, lower := range targets {
		if hasDeepPathTraversalSignalLower(lower) {
			return true
		}
	}
	return false
}

func lowerTargetsHaveNoSQLInjectSignal(targets []string) bool {
	for _, lower := range targets {
		if hasNoSQLInjectSignalLower(lower) {
			return true
		}
	}
	return false
}

func shouldScanRegisteredCVERuleAC(rule *CVERule, combinedLower string, hit *ac.Mask) bool {
	if _, ok := registryNeedleGroups[rule.CVE]; ok {
		return registryACGate(rule.CVE, hit)
	}
	switch rule.CVE {
	case "CVE-2023-GRAPHQL":
		return hasGraphQLIntrospectionSignalLower(combinedLower)
	case "CVE-2025-30208":
		return hasViteFSBypassSignalLower(combinedLower)
	case "CVE-2025-3248":
		return hasLangflowValidateCodeSignalLower(combinedLower)
	case "CVE-2025-53770":
		return hasSharePointToolShellSignalLower(combinedLower)
	case "CVE-2025-34028":
		return hasCommvaultDeploySignalLower(combinedLower)
	case "CVE-2023-1454":
		return hasJeecgSQLiSignalLower(combinedLower)
	case "CVE-2019-3929":
		return hasRouterCGIPathSignalLower(combinedLower)
	case "CVE-2024-JAVAINJ":
		return hasJavaCodeInjectSignalLower(combinedLower) || hasJavaOGNLSpELSignalLower(combinedLower)
	case "CVE-2024-DEEPPATH":
		return hasDeepPathTraversalSignalLower(combinedLower)
	case "CVE-2024-NOSQLI":
		return hasNoSQLInjectSignalLower(combinedLower)
	case "CVE-2024-LOWCMD":
		return registeredCVERuleContainsLowCmdSignal(combinedLower)
	case "CVE-2026-42945", "CVE-2026-9256":
		return hasNGINXRewriteCaptureSignalLower(combinedLower)
	case "CVE-2026-55040":
		return hasSharePointJWTBypassSignalLower(combinedLower)
	default:
		return true
	}
}

// GetGlobalCVERuleRegistry 返回全局颗粒化规则注册表
func GetGlobalCVERuleRegistry() *CVERuleRegistry {
	return globalCVERuleRegistry
}

// CVERequest 保存供 CVE 扫描使用的归一化请求数据。
type CVERequest struct {
	Path        string
	RawQuery    string
	Headers     map[string]string
	Body        string
	ContentType string
	// 多层解码后的变体，供多轮检测使用。
	DecodedPath        string
	DecodedQuery       string
	DecodedBody        string
	URLTargets         []string
	BodyTargets        []string
	URLBodyTargets     []string
	HeaderTargets      []string
	URLTargetsLower    []string
	BodyTargetsLower   []string
	HeaderTargetsLower []string
	AllTargets         []string // 聚合后的扫描目标（path + query + 请求头值 + body）
	AllTargetsLower    []string // 预先小写化的 AllTargets，供 hasCVESuspiciousContent 使用
}

// NewCVEDetector 初始化全部子检测器。
func NewCVEDetector() *CVEDetector {
	return &CVEDetector{
		phpDetector:     NewPHPCVEDetector(),
		javaDetector:    NewJavaCVEDetector(),
		nodeDetector:    NewNodeCVEDetector(),
		generalDetector: NewGeneralCVEDetector(),
	}
}

// BuildCVERequest 由原始请求组成部分构造归一化的 CVERequest。
func BuildCVERequest(path, rawQuery string, headers map[string]string, body []byte, contentType string) *CVERequest {
	req := &CVERequest{}
	BuildCVERequestInto(req, path, rawQuery, headers, body, contentType)
	return req
}

// BuildCVERequestInto 由原始请求组成部分填充 dst，复用调用方持有的 CVERequest。
func BuildCVERequestInto(dst *CVERequest, path, rawQuery string, headers map[string]string, body []byte, contentType string) {
	bodyStr := buildCVEBodyString(body, contentType)

	decodedPath := multiDecode(path)
	decodedQuery := multiDecode(rawQuery)
	decodedBody := multiDecode(bodyStr)

	urlTargetCount := 1
	if decodedPath != path {
		urlTargetCount++
	}
	if rawQuery != "" {
		urlTargetCount++
		if decodedQuery != rawQuery {
			urlTargetCount++
		}
	}

	bodyTargetCount := 0
	if bodyStr != "" {
		bodyTargetCount++
		if decodedBody != bodyStr {
			bodyTargetCount++
		}
	}

	contentTypeCount := 0
	if contentType != "" {
		contentTypeCount = 1
	}

	maxTargetCount := urlTargetCount + len(headers) + contentTypeCount + bodyTargetCount
	targetStorage := make([]string, maxTargetCount*2)
	targets := targetStorage[:0:maxTargetCount]
	targets = append(targets, path)
	if decodedPath != path {
		targets = append(targets, decodedPath)
	}
	if rawQuery != "" {
		targets = append(targets, rawQuery)
		if decodedQuery != rawQuery {
			targets = append(targets, decodedQuery)
		}
	}
	urlTargetsEnd := len(targets)

	headerTargetsStart := len(targets)
	for _, v := range headers {
		duplicate := false
		for _, existing := range targets[headerTargetsStart:] {
			if existing == v {
				duplicate = true
				break
			}
		}
		if !duplicate {
			targets = append(targets, v)
		}
	}
	headerTargetsEnd := len(targets)

	if contentType != "" {
		targets = append(targets, contentType)
	}
	bodyTargetsStart := len(targets)
	if bodyStr != "" {
		targets = append(targets, bodyStr)
		if decodedBody != bodyStr {
			targets = append(targets, decodedBody)
		}
	}

	urlTargets := targets[:urlTargetsEnd]
	headerTargets := targets[headerTargetsStart:headerTargetsEnd]
	bodyTargets := targets[bodyTargetsStart:]

	var urlBodyTargets []string
	if len(bodyTargets) == 0 {
		urlBodyTargets = urlTargets
	} else if headerTargetsStart == headerTargetsEnd && contentType == "" {
		urlBodyTargets = targets
	} else {
		urlBodyTargets = make([]string, 0, len(urlTargets)+len(bodyTargets))
		urlBodyTargets = append(urlBodyTargets, urlTargets...)
		urlBodyTargets = append(urlBodyTargets, bodyTargets...)
	}

	targetsLower := targetStorage[maxTargetCount : maxTargetCount+len(targets) : maxTargetCount+len(targets)]
	for i, t := range targets {
		targetsLower[i] = strings.ToLower(t)
	}
	urlTargetsLower := targetsLower[:urlTargetsEnd]
	headerTargetsLower := targetsLower[headerTargetsStart:headerTargetsEnd]
	bodyTargetsLower := targetsLower[bodyTargetsStart:]

	*dst = CVERequest{
		Path:               path,
		RawQuery:           rawQuery,
		Headers:            headers,
		Body:               bodyStr,
		ContentType:        contentType,
		DecodedPath:        decodedPath,
		DecodedQuery:       decodedQuery,
		DecodedBody:        decodedBody,
		URLTargets:         urlTargets,
		BodyTargets:        bodyTargets,
		URLBodyTargets:     urlBodyTargets,
		HeaderTargets:      headerTargets,
		URLTargetsLower:    urlTargetsLower,
		BodyTargetsLower:   bodyTargetsLower,
		HeaderTargetsLower: headerTargetsLower,
		AllTargets:         targets,
		AllTargetsLower:    targetsLower,
	}
}

func buildCVEBodyString(body []byte, contentType string) string {
	if len(body) == 0 {
		return ""
	}
	if strings.Contains(lowerCVERawTarget(contentType), "multipart/form-data") {
		return buildCVEMultipartBodyString(body, contentType)
	}
	return string(body)
}

func buildCVEMultipartBodyString(body []byte, contentType string) string {
	_, params, err := mime.ParseMediaType(contentType)
	if err != nil {
		return ""
	}
	boundary := params["boundary"]
	if boundary == "" {
		return ""
	}

	reader := multipart.NewReader(bytes.NewReader(body), boundary)
	var out strings.Builder
	for i := 0; i < 20; i++ {
		part, err := reader.NextPart()
		if err != nil {
			break
		}
		appendCVEMultipartPartTarget(&out, part)
		part.Close()
	}
	return out.String()
}

func appendCVEMultipartPartTarget(out *strings.Builder, part *multipart.Part) {
	if out.Len() > 0 {
		out.WriteByte('\n')
	}
	if name := part.FormName(); name != "" {
		out.WriteString("name=")
		out.WriteString(name)
		out.WriteByte('\n')
	}
	filename := part.FileName()
	if filename != "" {
		out.WriteString("filename=")
		out.WriteString(filename)
		out.WriteByte('\n')
	}
	if partContentType := part.Header.Get("Content-Type"); partContentType != "" {
		out.WriteString("content-type=")
		out.WriteString(partContentType)
		out.WriteByte('\n')
	}

	buf, _ := io.ReadAll(io.LimitReader(part, 4096))
	if len(buf) == 0 || !cveBodyBytesMostlyText(buf) {
		return
	}
	out.Write(buf)
}

func cveBodyBytesMostlyText(body []byte) bool {
	if len(body) == 0 {
		return false
	}
	printable := 0
	for _, b := range body {
		if (b >= 0x20 && b <= 0x7e) || b == '\n' || b == '\r' || b == '\t' {
			printable++
		}
	}
	return printable*100 >= len(body)*90
}

func lowerTargetsContainAny(targets []string, needles ...string) bool {
	if len(needles) == 1 {
		needle := needles[0]
		for _, lower := range targets {
			if strings.Contains(lower, needle) {
				return true
			}
		}
		return false
	}

	for _, lower := range targets {
		for _, needle := range needles {
			if strings.Contains(lower, needle) {
				return true
			}
		}
	}
	return false
}

func requestTargetContainsAny(req *CVERequest, target string, needles ...string) bool {
	switch target {
	case "url":
		return lowerTargetsContainAny(req.URLTargetsLower, needles...)
	case "body":
		return lowerTargetsContainAny(req.BodyTargetsLower, needles...)
	case "url_body":
		return lowerTargetsContainAny(req.URLTargetsLower, needles...) ||
			lowerTargetsContainAny(req.BodyTargetsLower, needles...)
	case "header":
		return lowerTargetsContainAny(req.HeaderTargetsLower, needles...)
	case "cookie":
		cookie, ok := cveHeaderValueOK(req.Headers, "Cookie")
		if !ok {
			return false
		}
		return stringsContainsAny(strings.ToLower(cookie), needles...)
	default:
		return lowerTargetsContainAny(req.AllTargetsLower, needles...)
	}
}

func stringsContainsAny(value string, needles ...string) bool {
	for _, needle := range needles {
		if strings.Contains(value, needle) {
			return true
		}
	}
	return false
}

// HasRawCVESuspiciousContent 在构造完整 CVERequest 之前先嗅探原始请求组成部分。
//
// 它保守地镜像既有 CVE 快路径的判据：只要任一原始字段在归一化后可能变可疑，
// 调用方就必须走完整的 BuildCVERequest + Detect 路径，不得据此提前放行。
const (
	rawCVEHeaderOther = iota
	rawCVEHeaderContentLength
	rawCVEHeaderTransferEncoding
	rawCVEHeaderMiddlewareSubrequest
	rawCVEHeaderUserAgent
	rawCVEHeaderAccept
	rawCVEHeaderAcceptLanguage
)

func rawCVEHeaderKind(name string) int {
	switch name {
	case "Content-Length", "content-length":
		return rawCVEHeaderContentLength
	case "Transfer-Encoding", "transfer-encoding":
		return rawCVEHeaderTransferEncoding
	case "X-Middleware-Subrequest", "x-middleware-subrequest":
		return rawCVEHeaderMiddlewareSubrequest
	case "User-Agent", "user-agent":
		return rawCVEHeaderUserAgent
	case "Accept", "accept":
		return rawCVEHeaderAccept
	case "Accept-Language", "accept-language":
		return rawCVEHeaderAcceptLanguage
	}

	switch len(name) {
	case len("content-length"):
		if strings.EqualFold(name, "content-length") {
			return rawCVEHeaderContentLength
		}
	case len("transfer-encoding"):
		if strings.EqualFold(name, "transfer-encoding") {
			return rawCVEHeaderTransferEncoding
		}
	case len("x-middleware-subrequest"):
		if strings.EqualFold(name, "x-middleware-subrequest") {
			return rawCVEHeaderMiddlewareSubrequest
		}
	case len("user-agent"):
		if strings.EqualFold(name, "user-agent") {
			return rawCVEHeaderUserAgent
		}
	case len("accept"):
		if strings.EqualFold(name, "accept") {
			return rawCVEHeaderAccept
		}
	case len("accept-language"):
		if strings.EqualFold(name, "accept-language") {
			return rawCVEHeaderAcceptLanguage
		}
	}
	return rawCVEHeaderOther
}

func HasRawCVESuspiciousContent(path, rawQuery string, headers map[string]string, body []byte, contentType string) bool {
	if rawTargetHasCVESuspiciousContent(path) ||
		rawTargetHasCVESuspiciousContent(rawQuery) ||
		rawContentTypeHasCVESuspiciousContent(contentType) {
		return true
	}

	hasCL := false
	hasTE := false
	for k, v := range headers {
		headerKind := rawCVEHeaderKind(k)
		switch headerKind {
		case rawCVEHeaderContentLength:
			hasCL = true
		case rawCVEHeaderTransferEncoding:
			hasTE = true
			vl := strings.ToLower(v)
			if strings.Contains(vl, " chunked") || strings.Contains(vl, "\tchunked") ||
				strings.Contains(vl, "chunked ") || strings.Contains(vl, ",chunked") {
				return true
			}
		case rawCVEHeaderMiddlewareSubrequest:
			if strings.Contains(strings.ToLower(v), "middleware") {
				return true
			}
		}

		if shouldSkipRawCVEHeaderTarget(headerKind, v) {
			continue
		}
		if rawTargetHasCVESuspiciousContent(v) {
			return true
		}
	}
	if hasCL && hasTE {
		return true
	}
	if rawBodyHasCVESuspiciousContent(body) {
		return true
	}
	return false
}

func shouldSkipRawCVEHeaderTarget(headerKind int, value string) bool {
	switch headerKind {
	case rawCVEHeaderUserAgent:
		return value == "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
	case rawCVEHeaderAccept:
		switch value {
		case "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
			"text/html",
			"application/json":
			return true
		}
	case rawCVEHeaderAcceptLanguage:
		return value == "zh-CN,zh;q=0.9,en;q=0.8" || value == "en-US,en;q=0.9"
	}
	return false
}

func rawTargetHasCVESuspiciousContent(raw string) bool {
	if raw == "" {
		return false
	}
	// 含 '%' 的目标无需折叠即可定论，保持原实现的判定次序（先 '%'/base64，
	// 后折叠），避免为这类目标白白分配小写副本。
	if strings.IndexByte(raw, '%') >= 0 {
		return true
	}
	lower := lowerCVERawTarget(raw)
	return rawTargetHasCVESuspiciousContentFast(raw, lower)
}

/**
 * rawTargetHasCVESuspiciousContentFast 是 rawTargetHasCVESuspiciousContent 的
 * 单遍扫描主体，接收调用方已算好的折叠结果。
 *
 * 等价改写（判据集合与返回语义完全不变）：
 *   - 高风险标点与「已知指示前缀首字节」合并为一次扫描：原实现对每个目标
 *     固定执行一次 ContainsAny 与六次逐类 Contains，合并后只扫一遍。调用方
 *     已先行排除含 '%' 的目标，故此处不再重复判断。
 *   - 见过指标前缀首字节时才调用 hasCVEKnownIndicator；该函数内部正是先用
 *     cveKnownIndicatorStarts 过滤首字节，未见过时必然返回 false，可安全跳过。
 *   - base64 候选判定保持原样调用，不改变「padding 之后出现字母表字节即
 *     放行」的既有行为。
 *
 * @param raw   原始目标（已确认不含 '%'）。
 * @param lower 折叠后的小写目标。
 * @return 是否存在 CVE 可疑内容。
 */
func rawTargetHasCVESuspiciousContentFast(raw, lower string) bool {
	punct, indicator := scanCVETargetBytes(raw)
	if punct {
		if hasCVEHighRiskPunctuation(raw, lower) {
			return true
		}
		if !indicator {
			return false
		}
		return hasCVEKnownIndicator(lower)
	}
	if looksLikeStdBase64(raw) {
		return true
	}
	if !indicator {
		return false
	}
	return hasCVEKnownIndicator(lower)
}

/**
 * scanCVETargetBytes 单遍扫描目标字节，统计两类预筛信号。
 *
 * @param raw 原始目标。
 * @return punct     目标含高风险标点或 '%'（'%' 由调用方先行判定，此处仅保持并集语义）。
 * @return indicator 目标含 CVE 已知指示前缀的首字节。
 */
func scanCVETargetBytes(raw string) (punct, indicator bool) {
	for i := 0; i < len(raw); i++ {
		b := raw[i]
		switch b {
		case '%', '\\', '|', '`', '$', '{', '}', ';', '<', '>', '(', ')', '[', ']':
			punct = true
			continue
		}
		if cveKnownIndicatorStarts[b>>6]&(1<<(b&63)) != 0 {
			indicator = true
		}
	}
	return punct, indicator
}

func rawContentTypeHasCVESuspiciousContent(contentType string) bool {
	if contentType == "" {
		return false
	}
	if strings.EqualFold(contentType, "application/json") {
		return false
	}
	if strings.Contains(contentType, "%") {
		return true
	}
	lower := lowerCVERawTarget(contentType)
	return hasCVEHighRiskPunctuation(contentType, lower) || hasCVEKnownIndicator(lower)
}

func rawBodyHasCVESuspiciousContent(body []byte) bool {
	if len(body) == 0 {
		return false
	}
	if looksLikeStdBase64Bytes(body) {
		return true
	}
	if rawBodyIsSimpleJSONWithoutCVEIndicator(body) {
		return false
	}
	return rawBodyHasCVEByteIndicator(body)
}

func looksLikeStdBase64Bytes(body []byte) bool {
	if len(body) < 4 || len(body)%4 != 0 {
		return false
	}
	padding := 0
	for _, c := range body {
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '+', c == '/':
			if padding > 0 {
				return false
			}
		case c == '=':
			padding++
			if padding > 2 {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func rawBodyIsSimpleJSONWithoutCVEIndicator(body []byte) bool {
	tokenStart := -1
	for i, b := range body {
		if isSimpleJSONTokenByte(b) {
			if tokenStart == -1 {
				tokenStart = i
			}
			continue
		}
		if tokenStart != -1 {
			if rawBodyTokenHasCVEIndicator(body, tokenStart, i) ||
				(b == ':' && rawBodyTokenHasColonCVEIndicator(body, tokenStart, i)) {
				return false
			}
			tokenStart = -1
		}
		switch b {
		case ' ', '\t', '\r', '\n', '{', '}', '[', ']', ':', ',', '"':
			continue
		default:
			return false
		}
	}
	if tokenStart != -1 && rawBodyTokenHasCVEIndicator(body, tokenStart, len(body)) {
		return false
	}
	return true
}

func isSimpleJSONTokenByte(b byte) bool {
	return (b >= 'A' && b <= 'Z') ||
		(b >= 'a' && b <= 'z') ||
		(b >= '0' && b <= '9') ||
		b == '_'
}

func rawBodyTokenHasCVEIndicator(body []byte, offset, end int) bool {
	tokenLen := end - offset
	switch lowerCVEASCIIByte(body[offset]) {
	case '_':
		if tokenLen < len("__proto__") {
			return false
		}
		return hasRawBodyPrefixFoldAt(body, offset, "__proto__") ||
			hasRawBodyPrefixFoldAt(body, offset, "__viewstate") ||
			hasRawBodyPrefixFoldAt(body, offset, "__import__")
	case 'a':
		if tokenLen < len("authhash") {
			return false
		}
		return hasRawBodyPrefixFoldAt(body, offset, "addresponseheader") ||
			hasRawBodyPrefixFoldAt(body, offset, "actioncontext") ||
			hasRawBodyPrefixFoldAt(body, offset, "authhash")
	case 'b':
		if tokenLen < len("busybox") {
			return false
		}
		return hasRawBodyPrefixFoldAt(body, offset, "busybox")
	case 'c':
		if tokenLen < len("cgi") {
			return false
		}
		return hasRawBodyPrefixFoldAt(body, offset, "cgi") ||
			hasRawBodyPrefixFoldAt(body, offset, "cgiinfo") ||
			hasRawBodyPrefixFoldAt(body, offset, "citrix") ||
			hasRawBodyPrefixFoldAt(body, offset, "classloader") ||
			hasRawBodyPrefixFoldAt(body, offset, "commcellname") ||
			hasRawBodyPrefixFoldAt(body, offset, "compresseddatatable") ||
			hasRawBodyPrefixFoldAt(body, offset, "confluence") ||
			hasRawBodyPrefixFoldAt(body, offset, "constructor") ||
			hasRawBodyPrefixFoldAt(body, offset, "crushftp") ||
			hasRawBodyPrefixFoldAt(body, offset, "customcss") ||
			hasRawBodyPrefixFoldAt(body, offset, "curl")
	case 'd':
		if tokenLen < len("dana") {
			return false
		}
		return hasRawBodyPrefixFoldAt(body, offset, "dana") ||
			hasRawBodyPrefixFoldAt(body, offset, "developmentserver")
	case 'e':
		if tokenLen < len("eval") {
			return false
		}
		return hasRawBodyPrefixFoldAt(body, offset, "eval") ||
			hasRawBodyPrefixFoldAt(body, offset, "exec") ||
			hasRawBodyPrefixFoldAt(body, offset, "extractvalue")
	case 'f':
		if tokenLen < len("fwbcgi") {
			return false
		}
		return hasRawBodyPrefixFoldAt(body, offset, "filename") ||
			hasRawBodyPrefixFoldAt(body, offset, "fwbcgi")
	case 'g':
		if tokenLen < len("groovy") {
			return false
		}
		return hasRawBodyPrefixFoldAt(body, offset, "getruntime") ||
			hasRawBodyPrefixFoldAt(body, offset, "globalprotect") ||
			hasRawBodyPrefixFoldAt(body, offset, "graphql") ||
			hasRawBodyPrefixFoldAt(body, offset, "groovy")
	case 'h':
		if tokenLen < len("hostname") {
			return false
		}
		return hasRawBodyPrefixFoldAt(body, offset, "hostcheck_validate") ||
			hasRawBodyPrefixFoldAt(body, offset, "hostname")
	case 'i':
		if tokenLen < len("ivanti") {
			return false
		}
		return hasRawBodyPrefixFoldAt(body, offset, "ifconfig") ||
			hasRawBodyPrefixFoldAt(body, offset, "introspection") ||
			hasRawBodyPrefixFoldAt(body, offset, "invokefunction") ||
			hasRawBodyPrefixFoldAt(body, offset, "ipconfig") ||
			hasRawBodyPrefixFoldAt(body, offset, "ivanti")
	case 'j':
		if tokenLen < len("jeecg") {
			return false
		}
		return hasRawBodyPrefixFoldAt(body, offset, "jeecg")
	case 'l':
		if tokenLen < len("lua") {
			return false
		}
		return hasRawBodyPrefixFoldAt(body, offset, "ldap") ||
			hasRawBodyPrefixFoldAt(body, offset, "localhost") ||
			hasRawBodyPrefixFoldAt(body, offset, "lua")
	case 'm':
		if tokenLen < len("magicinfo") {
			return false
		}
		return hasRawBodyPrefixFoldAt(body, offset, "magicinfo") ||
			hasRawBodyPrefixFoldAt(body, offset, "metadatauploader") ||
			hasRawBodyPrefixFoldAt(body, offset, "msotlpn_dwp")
	case 'o':
		if tokenLen < len("ognl") {
			return false
		}
		return hasRawBodyPrefixFoldAt(body, offset, "ognl") ||
			hasRawBodyPrefixFoldAt(body, offset, "open")
	case 'p':
		if tokenLen < len("priorityqueue") {
			return false
		}
		return hasRawBodyPrefixFoldAt(body, offset, "priorityqueue") ||
			hasRawBodyPrefixFoldAt(body, offset, "processbuilder")
	case 'r':
		if tokenLen < len("runtime") {
			return false
		}
		return hasRawBodyPrefixFoldAt(body, offset, "runtime")
	case 's':
		if tokenLen < len("sys") {
			return false
		}
		return hasRawBodyPrefixFoldAt(body, offset, "scriptengine") ||
			hasRawBodyPrefixFoldAt(body, offset, "select") ||
			hasRawBodyPrefixFoldAt(body, offset, "serializ") ||
			hasRawBodyPrefixFoldAt(body, offset, "servicepack") ||
			hasRawBodyPrefixFoldAt(body, offset, "sleep") ||
			hasRawBodyPrefixFoldAt(body, offset, "solrsearch") ||
			hasRawBodyPrefixFoldAt(body, offset, "spel") ||
			hasRawBodyPrefixFoldAt(body, offset, "struts") ||
			hasRawBodyPrefixFoldAt(body, offset, "subprocess") ||
			hasRawBodyPrefixFoldAt(body, offset, "swupdatefileuploader") ||
			hasRawBodyPrefixFoldAt(body, offset, "sys") ||
			hasRawBodyPrefixFoldAt(body, offset, "system") ||
			hasRawBodyPrefixFoldAt(body, offset, "systeminfo")
	case 't':
		if tokenLen < len("template") {
			return false
		}
		return hasRawBodyPrefixFoldAt(body, offset, "template") ||
			hasRawBodyPrefixFoldAt(body, offset, "themeeditor") ||
			hasRawBodyPrefixFoldAt(body, offset, "toolshell")
	case 'u':
		if tokenLen < len("uname") {
			return false
		}
		return hasRawBodyPrefixFoldAt(body, offset, "uname") ||
			hasRawBodyPrefixFoldAt(body, offset, "union") ||
			hasRawBodyPrefixFoldAt(body, offset, "updatexml") ||
			hasRawBodyPrefixFoldAt(body, offset, "upload")
	case 'v':
		if tokenLen < len("valuestack") {
			return false
		}
		return hasRawBodyPrefixFoldAt(body, offset, "valuestack")
	case 'w':
		if tokenLen < len("wget") {
			return false
		}
		return hasRawBodyPrefixFoldAt(body, offset, "wget") ||
			hasRawBodyPrefixFoldAt(body, offset, "whoami")
	case 'x':
		if tokenLen < len("xstream") {
			return false
		}
		return hasRawBodyPrefixFoldAt(body, offset, "xstream")
	}
	return false
}

func rawBodyTokenHasColonCVEIndicator(body []byte, start, end int) bool {
	switch lowerCVEASCIIByte(body[start]) {
	case 'a':
		return end-start == 1
	case 'j':
		return (end-start == len("jdbc") && hasRawBodyPrefixFoldAt(body, start, "jdbc")) ||
			(end-start == len("jndi") && hasRawBodyPrefixFoldAt(body, start, "jndi"))
	case 'o':
		return end-start == 1
	}
	return false
}

func hasRawBodyPrefixFoldAt(body []byte, offset int, prefix string) bool {
	if len(body)-offset < len(prefix) {
		return false
	}
	for i := 0; i < len(prefix); i++ {
		if lowerCVEASCIIByte(body[offset+i]) != prefix[i] {
			return false
		}
	}
	return true
}

func lowerCVEASCIIByte(b byte) byte {
	if b >= 'A' && b <= 'Z' {
		return b + ('a' - 'A')
	}
	return b
}

func lowerCVERawTarget(raw string) string {
	for i := 0; i < len(raw); i++ {
		b := raw[i]
		if (b >= 'A' && b <= 'Z') || b >= 0x80 {
			return strings.ToLower(raw)
		}
	}
	return raw
}

// Detect 依次执行全部子检测器、自定义规则与注册表规则，返回所有命中。
//
// 串行执行并在命中后尽早退出：每请求派生 4 个 goroutine 会引入约 10μs 的
// 额外开销，在规模化场景下不可忽略。
//
// @param req 归一化的请求数据
// @param categorySensitivity 可选的分类敏感度覆盖；某分类设为 "none" 时整体跳过该子检测器
// @return 全部命中结果
func (d *CVEDetector) Detect(req *CVERequest, categorySensitivity ...map[string]string) []CVEMatch {
	// 快路径：短且干净的请求直接跳过 CVE 扫描。
	if !hasCVESuspiciousContent(req) {
		return nil
	}

	var catSens map[string]string
	if len(categorySensitivity) > 0 {
		catSens = categorySensitivity[0]
	}

	var matches []CVEMatch

	// 一次性计算四子检测器 AC hit mask
	hits := computeSubDetectorHits(req)

	// 串行执行各子检测器：绝大多数请求不会命中任何规则，串行可省去
	// goroutine 派生与同步开销。通用检测器覆盖面最广，故排在首位。
	isDetectorEnabled := func(key string) bool {
		if catSens == nil {
			return true
		}
		level := strings.ToLower(strings.TrimSpace(catSens[key]))
		return level != "none" && level != "off"
	}

	if isDetectorEnabled("cve_general") {
		if m := d.generalDetector.Detect(req, &hits); len(m) > 0 {
			matches = append(matches, m...)
		}
	}
	if isDetectorEnabled("cve_php") {
		if m := d.phpDetector.Detect(req, &hits); len(m) > 0 {
			matches = append(matches, m...)
		}
	}
	if isDetectorEnabled("cve_java") {
		if m := d.javaDetector.Detect(req, &hits); len(m) > 0 {
			matches = append(matches, m...)
		}
	}
	if isDetectorEnabled("cve_node") {
		if m := d.nodeDetector.Detect(req, &hits); len(m) > 0 {
			matches = append(matches, m...)
		}
	}

	// 自定义规则
	customs := d.compiledCustomRules()

	for _, cr := range customs {
		if !cr.rule.Enabled {
			continue
		}
		target := pickTarget(req, cr.rule.Target)
		if cr.re.MatchString(target) {
			matches = append(matches, newCustomCVEMatch(cr, target))
		}
	}

	// 执行注册表中的颗粒化规则
	uri := req.DecodedPath
	if req.DecodedQuery != "" {
		uri = uri + "?" + req.DecodedQuery
	}
	ua := cveHeaderValue(req.Headers, "User-Agent")
	regMatches := globalCVERuleRegistry.DetectAll(uri, req.Body, ua, req.Headers)
	matches = append(matches, regMatches...)

	return matches
}

// DetectFirst 以与 Detect 相同的检测器顺序返回首个 CVE 命中。
func (d *CVEDetector) DetectFirst(req *CVERequest, categorySensitivity ...map[string]string) (CVEMatch, bool) {
	if !hasCVESuspiciousContent(req) {
		return CVEMatch{}, false
	}

	var catSens map[string]string
	if len(categorySensitivity) > 0 {
		catSens = categorySensitivity[0]
	}

	isDetectorEnabled := func(key string) bool {
		if catSens == nil {
			return true
		}
		level := strings.ToLower(strings.TrimSpace(catSens[key]))
		return level != "none" && level != "off"
	}

	// 一次性计算四子检测器 AC hit mask
	hits := computeSubDetectorHits(req)

	if isDetectorEnabled("cve_general") {
		if m, ok := d.generalDetector.DetectFirst(req, &hits); ok {
			return m, true
		}
	}
	if isDetectorEnabled("cve_php") {
		if m, ok := d.phpDetector.DetectFirst(req, &hits); ok {
			return m, true
		}
	}
	if isDetectorEnabled("cve_java") {
		if m, ok := d.javaDetector.DetectFirst(req, &hits); ok {
			return m, true
		}
	}
	if isDetectorEnabled("cve_node") {
		if m, ok := d.nodeDetector.DetectFirst(req, &hits); ok {
			return m, true
		}
	}

	customs := d.compiledCustomRules()

	for _, cr := range customs {
		if !cr.rule.Enabled {
			continue
		}
		target := pickTarget(req, cr.rule.Target)
		if cr.re.MatchString(target) {
			return newCustomCVEMatch(cr, target), true
		}
	}

	uri := req.DecodedPath
	if req.DecodedQuery != "" {
		uri = uri + "?" + req.DecodedQuery
	}
	ua := cveHeaderValue(req.Headers, "User-Agent")
	return globalCVERuleRegistry.DetectFirst(uri, req.Body, ua, req.Headers)
}

// newCustomCVEMatch 组装自定义/数据库规则的命中结果。
//
// 除检测判定字段外，一并透传规则行的来源与危险度元信息（Source、
// CVSSScore、CWEType、References），并把命中的目标串交给 snippet 提取
// 片段，使安全事件能解释"匹配到了什么"。
func newCustomCVEMatch(cr compiledCustomRule, target string) CVEMatch {
	return CVEMatch{
		CVEID:       cr.rule.CVEID,
		Category:    cr.rule.Category,
		Severity:    cr.rule.Severity,
		Description: cr.rule.Description,
		MatchedPart: cr.rule.Target,
		Pattern:     cr.rule.Pattern,
		Action:      cr.rule.Action,
		CaptchaType: cr.rule.CaptchaType,
		Source:      cr.rule.Source,
		CVSSScore:   cr.rule.CVSSScore,
		CWEType:     cr.rule.CWEType,
		References:  cr.rule.References,
		Snippet:     snippet.Extract([]*regexp.Regexp{cr.re}, target),
	}
}

// hasCVESuspiciousContent 是廉价的预过滤：对明显干净的请求直接跳过 CVE 扫描，
// 判据为常见利用特征。
func hasCVEHighRiskPunctuation(raw, lower string) bool {
	var hasPipeOrBacktick bool
	if strings.IndexByte(raw, '\\') >= 0 {
		return true
	}
	if strings.IndexByte(raw, '|') >= 0 {
		hasPipeOrBacktick = true
	}
	if hasPipeOrBacktick || strings.IndexByte(raw, '`') >= 0 {
		return true
	}
	if strings.IndexByte(raw, '$') >= 0 {
		if cveGateDollar.containsAny(lower) {
			return true
		}
		// NGINX rewrite 多捕获引用分离形态($1 与 $2 同视窗但不相邻)
		return cveGateDollarCapture1.containsAny(lower) && cveGateDollarCapture2.containsAny(lower)
	}
	if strings.IndexByte(raw, '{') >= 0 || strings.IndexByte(raw, '}') >= 0 {
		return cveGateBrace.containsAny(lower)
	}
	if strings.IndexByte(raw, ';') >= 0 {
		return cveGateSemicolon.containsAny(lower)
	}
	if strings.IndexByte(raw, '<') >= 0 || strings.IndexByte(raw, '>') >= 0 {
		return cveGateAngle.containsAny(lower)
	}
	if strings.IndexByte(raw, '(') >= 0 || strings.IndexByte(raw, ')') >= 0 {
		return cveGateParen.containsAny(lower)
	}
	if strings.IndexByte(raw, '[') >= 0 || strings.IndexByte(raw, ']') >= 0 {
		return cveGateBracket.containsAny(lower)
	}
	return false
}

func hasCVESuspiciousContent(req *CVERequest) bool {
	if checkHTTPSmuggling(req) {
		return true
	}
	// 结构化 API 入口（JSON + base64 载荷）不含任何高风险标点，若不在此放行
	// 会在规则层之前被丢弃；本函数只放行，不产生命中（见其文档注释）。
	if hasStructuredCVEAPIEndpoint(req) {
		return true
	}
	if hasCVEHeaderNameIndicator(req.Headers) {
		return true
	}
	for i, t := range req.AllTargets {
		if len(t) < 3 {
			continue
		}
		lower := req.AllTargetsLower[i]
		if hasCVEHighRiskPunctuation(t, lower) {
			return true
		}
		if hasCVEKnownIndicator(lower) {
			return true
		}
	}
	return false
}

/**
 * hasStructuredCVEAPIEndpoint 判断请求是否落在「结构化 API 攻击入口」上。
 *
 * hasCVESuspiciousContent 以高风险标点与已知指示前缀为依据跳过明显干净的请求。
 * JSON + base64 载荷类攻击（Telerik Report Server 报表上传）整串不含任何高风险
 * 标点，会在进入任何规则之前被判为干净而丢弃。本函数只对已知的这类入口放行到
 * 规则层：它本身不产生命中，命中与否仍由各规则自己的严格判据决定。
 *
 * @param req 归一化请求
 * @return 属于需要放行的结构化入口返回 true
 */
func hasStructuredCVEAPIEndpoint(req *CVERequest) bool {
	path := req.DecodedPath
	if path == "" {
		path = req.Path
	}
	return cvePathIs(path, telerikRegisterPath) || cvePathIs(path, telerikReportAPI)
}

func hasCVEHeaderNameIndicator(headers map[string]string) bool {
	for k, v := range headers {
		if strings.EqualFold(k, "x-middleware-subrequest") && strings.Contains(strings.ToLower(v), "middleware") {
			return true
		}
	}
	return false
}

func hasPrefixAt(s string, offset int, prefix string) bool {
	return len(s)-offset >= len(prefix) && strings.HasPrefix(s[offset:], prefix)
}

// hasCVEKnownIndicator 判定 lower 中是否出现任一 CVE 已知攻击前缀。
// 原实现对每个「热点字节」逐一尝试 130 个 hasPrefixAt；现改为两级闸门：
// 先用首字节位图快速排除绝大多数位置，再用次字节位图收窄到唯一候选
// 区间，最后仅在区间内做少量 hasPrefixAt 精确比对。判定语义不变。
func hasCVEKnownIndicator(lower string) bool {
	for i := 0; i < len(lower); i++ {
		b := lower[i]
		if cveKnownIndicatorStarts[b>>6]&(1<<(b&63)) == 0 {
			continue
		}
		group := &cveKnownIndicatorGroups[b]
		if i+1 >= len(lower) {
			// 所有前缀长度均 >= 2，末字节不可能构成完整命中。
			return false
		}
		nb := lower[i+1]
		if group.second[nb>>6]&(1<<(nb&63)) == 0 {
			continue
		}
		for j := int(group.lo); j < int(group.hi); j++ {
			if hasPrefixAt(lower, i, cveKnownIndicatorPrefixes[j]) {
				return true
			}
		}
	}
	return false
}

// ReloadCustomRules 热重载自定义 CVE 规则（并发安全）。
func (d *CVEDetector) ReloadCustomRules(rules []CustomCVERule) {
	compiled := make([]compiledCustomRule, 0, len(rules))
	for _, r := range rules {
		re, err := regexp.Compile("(?i)" + r.Pattern)
		if err != nil {
			continue // 跳过无法编译的正则
		}
		compiled = append(compiled, compiledCustomRule{rule: r, re: re})
	}
	d.mu.Lock()
	d.customRules = rules
	snapshot := compiled
	d.compiledCustom.Store(&snapshot)
	d.mu.Unlock()
}

// AddCustomRule 在运行时追加单条规则。
func (d *CVEDetector) AddCustomRule(rule CustomCVERule) {
	re, err := regexp.Compile("(?i)" + rule.Pattern)
	if err != nil {
		return
	}
	d.mu.Lock()
	d.customRules = append(d.customRules, rule)
	snapshot := append(append([]compiledCustomRule(nil), d.compiledCustomRules()...), compiledCustomRule{rule: rule, re: re})
	d.compiledCustom.Store(&snapshot)
	d.mu.Unlock()
}

// RemoveCustomRule 按 ID 移除规则。
func (d *CVEDetector) RemoveCustomRule(id uint) {
	d.mu.Lock()
	defer d.mu.Unlock()
	var kept []compiledCustomRule
	for _, cr := range d.compiledCustomRules() {
		if cr.rule.ID != id {
			kept = append(kept, cr)
		}
	}
	snapshot := kept
	d.compiledCustom.Store(&snapshot)
	for i, r := range d.customRules {
		if r.ID == id {
			d.customRules = append(d.customRules[:i], d.customRules[i+1:]...)
			break
		}
	}
}

// pickTarget 按 target 选择要匹配的请求部分。
func pickTarget(req *CVERequest, target string) string {
	switch target {
	case "url":
		return req.DecodedPath + "?" + req.DecodedQuery
	case "url_body":
		return req.DecodedPath + "?" + req.DecodedQuery + "\n" + req.DecodedBody
	case "body":
		return req.DecodedBody
	case "header":
		var sb strings.Builder
		for _, v := range req.Headers {
			sb.WriteString(v)
			sb.WriteByte('\n')
		}
		return sb.String()
	case "cookie":
		return cveHeaderValue(req.Headers, "Cookie")
	default:
		return strings.Join(req.AllTargets, "\n")
	}
}

func cveHeaderValue(headers map[string]string, name string) string {
	value, _ := cveHeaderValueOK(headers, name)
	return value
}

func cveHeaderValueOK(headers map[string]string, name string) (string, bool) {
	if len(headers) == 0 {
		return "", false
	}
	if value, ok := headers[name]; ok {
		return value, true
	}
	if lower := cveLowerHeaderName(name); lower != name {
		if value, ok := headers[lower]; ok {
			return value, true
		}
	}
	for key, value := range headers {
		if strings.EqualFold(key, name) {
			return value, true
		}
	}
	return "", false
}

func cveLowerHeaderName(name string) string {
	switch name {
	case "Authorization":
		return "authorization"
	case "CGIINFO":
		return "cgiinfo"
	case "Content-Type":
		return "content-type"
	case "Cookie":
		return "cookie"
	case "Host":
		return "host"
	case "Origin":
		return "origin"
	case "Referer":
		return "referer"
	case "User-Agent":
		return "user-agent"
	}
	return strings.ToLower(name)
}

// multiDecode 先做 URL 解码，再对结果尝试 base64 解码。
func multiDecode(s string) string {
	if s == "" {
		return s
	}

	d2 := s
	if strings.ContainsAny(s, "%+") {
		d1, err := url.QueryUnescape(s)
		if err != nil {
			d1 = s
		}
		d2, err = url.QueryUnescape(d1)
		if err != nil {
			d2 = d1
		}
	}

	if looksLikeStdBase64(s) {
		if b, err := base64.StdEncoding.DecodeString(s); err == nil && len(b) > 0 && isPrintable(b) {
			return d2 + "\x00" + string(b)
		}
	}
	return d2
}

func looksLikeStdBase64(s string) bool {
	if len(s) < 4 || len(s)%4 != 0 {
		return false
	}
	padding := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '+', c == '/':
			if padding > 0 {
				return false
			}
		case c == '=':
			padding++
			if padding > 2 {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func isPrintable(b []byte) bool {
	printable := 0
	for _, c := range b {
		if c >= 0x20 && c <= 0x7E || c == '\n' || c == '\r' || c == '\t' {
			printable++
		}
	}
	return len(b) > 0 && float64(printable)/float64(len(b)) > 0.8
}
