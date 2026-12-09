package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode"
)

// MaxSiteForwardingRules 是单站点路径转发规则的条数上限。
// 上限存在的意义是让「规则匹配」保持线性且有界，也避免单条 JSON 无限膨胀。
const MaxSiteForwardingRules = 64

var (
	// ErrSiteForwardingRulesInvalid 表示 forwarding_rules 不是合法的规则数组。
	ErrSiteForwardingRulesInvalid = errors.New("forwarding_rules must be a JSON array")
	// ErrSiteForwardingRulesTooMany 表示规则条数超过上限。
	ErrSiteForwardingRulesTooMany = fmt.Errorf("forwarding_rules exceeds %d rules", MaxSiteForwardingRules)
	// ErrSiteForwardingPrefixEmpty 表示规则缺少路径前缀。
	ErrSiteForwardingPrefixEmpty = errors.New("forwarding rule path_prefix is required")
	// ErrSiteForwardingPrefixSlash 表示路径前缀没有以 / 开头。
	ErrSiteForwardingPrefixSlash = errors.New("forwarding rule path_prefix must start with /")
	// ErrSiteForwardingPrefixRoot 表示路径前缀为 /（应改用站点默认上游）。
	ErrSiteForwardingPrefixRoot = errors.New("forwarding rule path_prefix must not be /")
	// ErrSiteForwardingPrefixInvalid 表示路径前缀包含不允许的字符。
	ErrSiteForwardingPrefixInvalid = errors.New("forwarding rule path_prefix must not contain whitespace, control characters, ?, # or //")
	// ErrSiteForwardingPrefixDuplicate 表示同一站点内出现重复路径前缀。
	ErrSiteForwardingPrefixDuplicate = errors.New("forwarding rule path_prefix is duplicated")
	// ErrSiteForwardingUpstreamsEmpty 表示启用中的规则没有配置上游。
	ErrSiteForwardingUpstreamsEmpty = errors.New("forwarding rule upstreams is required when enabled")
)

/**
 * NormalizeSiteForwardingPathPrefix 规范化并校验路径转发规则的路径前缀。
 *
 * 规则：
 *   - 必须以单个 / 开头，且不能是 / 本身（整站转发应配置站点默认上游）；
 *   - 不允许空白、控制字符、?、#，也不允许内部出现 //；
 *   - 去掉尾部多余的 /：/app/ 规范化为 /app。
 *
 * @param raw 用户输入的路径前缀。
 * @return 规范化后的前缀；不合法时返回错误。
 */
func NormalizeSiteForwardingPathPrefix(raw string) (string, error) {
	prefix := strings.TrimSpace(raw)
	if prefix == "" {
		return "", ErrSiteForwardingPrefixEmpty
	}
	if !strings.HasPrefix(prefix, "/") {
		return "", ErrSiteForwardingPrefixSlash
	}
	if strings.ContainsAny(prefix, "?#") {
		return "", ErrSiteForwardingPrefixInvalid
	}
	if strings.ContainsFunc(prefix, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	}) {
		return "", ErrSiteForwardingPrefixInvalid
	}
	// 先收敛尾部斜杠再判断内部 //：/app/ 与 /app/// 都应规范化为 /app。
	trimmed := strings.TrimRight(prefix, "/")
	if trimmed == "" {
		return "", ErrSiteForwardingPrefixRoot
	}
	if strings.Contains(trimmed, "//") {
		return "", ErrSiteForwardingPrefixInvalid
	}
	return trimmed, nil
}

/**
 * NormalizeSiteForwardingRules 解析并规范化站点路径转发规则 JSON。
 *
 * 返回规范化后的 JSON 文本与规则切片：调用方应把规范化 JSON 写回模型，
 * 使校验结果与落库内容一致（尾部斜杠、空白上游、空 ID 等都被收敛）。
 *
 * @param raw Site.ForwardingRules 原始 JSON 文本。
 * @return canonicalJSON、规则列表与错误。
 */
func NormalizeSiteForwardingRules(raw string) (string, []SiteForwardingRule, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "[]" {
		return "", nil, nil
	}
	var rules []SiteForwardingRule
	if err := json.Unmarshal([]byte(raw), &rules); err != nil {
		return "", nil, ErrSiteForwardingRulesInvalid
	}
	if len(rules) > MaxSiteForwardingRules {
		return "", nil, ErrSiteForwardingRulesTooMany
	}
	seen := make(map[string]struct{}, len(rules))
	out := make([]SiteForwardingRule, 0, len(rules))
	for i := range rules {
		rule := rules[i]
		prefix, err := NormalizeSiteForwardingPathPrefix(rule.PathPrefix)
		if err != nil {
			return "", nil, fmt.Errorf("rule %d: %w", i+1, err)
		}
		if _, dup := seen[prefix]; dup {
			return "", nil, fmt.Errorf("rule %d: %w (%s)", i+1, ErrSiteForwardingPrefixDuplicate, prefix)
		}
		seen[prefix] = struct{}{}
		rule.PathPrefix = prefix
		rule.Upstreams = normalizeForwardingUpstreams(rule.Upstreams)
		if rule.Enabled && len(rule.Upstreams) == 0 {
			return "", nil, fmt.Errorf("rule %d: %w", i+1, ErrSiteForwardingUpstreamsEmpty)
		}
		out = append(out, rule)
	}
	canonical, err := json.Marshal(out)
	if err != nil {
		return "", nil, ErrSiteForwardingRulesInvalid
	}
	return string(canonical), out, nil
}

func normalizeForwardingUpstreams(values []string) []string {
	out := make([]string, 0, len(values))
	for _, value := range values {
		if trimmed := strings.TrimSpace(value); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

/**
 * MatchSiteForwardingPrefix 报告请求路径是否命中路径前缀（按路径段边界）。
 *
 * @param requestPath 客户端请求路径（不含查询串）。
 * @param prefix 已规范化的路径前缀。
 * @return 命中返回 true。
 */
func MatchSiteForwardingPrefix(requestPath, prefix string) bool {
	if requestPath == "" || prefix == "" {
		return false
	}
	if requestPath == prefix {
		return true
	}
	if len(requestPath) <= len(prefix) {
		return false
	}
	return strings.HasPrefix(requestPath, prefix) && requestPath[len(prefix)] == '/'
}

/**
 * StripSiteForwardingPrefix 剥离命中的路径前缀。
 *
 * @param requestPath 客户端请求路径（不含查询串）。
 * @param prefix 已规范化的路径前缀。
 * @return 转发路径与是否命中；命中 /app 本身时返回 /。
 */
func StripSiteForwardingPrefix(requestPath, prefix string) (string, bool) {
	if !MatchSiteForwardingPrefix(requestPath, prefix) {
		return "", false
	}
	rest := requestPath[len(prefix):]
	if rest == "" {
		return "/", true
	}
	if rest[0] != '/' {
		return "/" + rest, true
	}
	return rest, true
}

/**
 * RedactSiteForwardingRuleKeys 返回规则的 API 输出副本：私钥替换为 nil，
 * 并标记「已配置私钥」。证书本身是公钥材料，保留原值供前端展示。
 *
 * @param rules 已解析的规则列表。
 * @return 脱敏后的副本；原切片不被修改。
 */
func RedactSiteForwardingRuleKeys(rules []SiteForwardingRule) []SiteForwardingRule {
	if len(rules) == 0 {
		return rules
	}
	out := make([]SiteForwardingRule, len(rules))
	copy(out, rules)
	for i := range out {
		key := out[i].UpstreamTLSClientKeyPEM
		out[i].UpstreamTLSClientKeySet = key != nil && strings.TrimSpace(*key) != ""
		out[i].UpstreamTLSClientKeyPEM = nil
	}
	return out
}
