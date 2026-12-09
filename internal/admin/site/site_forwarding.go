package site

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"My-OpenWaf/internal/admin/shared"
	"My-OpenWaf/internal/store"
	"My-OpenWaf/internal/store/upstream"
)

const (
	// maxSiteForwardingRuleUpstreams 限制单条规则的上游条数，避免轮询成本无界。
	maxSiteForwardingRuleUpstreams = 16
	// maxSiteForwardingPrefixBytes 限制路径前缀长度。
	maxSiteForwardingPrefixBytes = 512
	// maxSiteForwardingNoteBytes 限制备注长度。
	maxSiteForwardingNoteBytes = 256
	// maxSiteForwardingUpstreamBytes 限制单条上游地址长度。
	maxSiteForwardingUpstreamBytes = 4096
)

/**
 * normalizeAndValidateSiteForwardingRules 校验并规范化站点路径转发规则。
 *
 * 校验项：
 *   - JSON 结构、路径前缀规范（段边界、无重复、非 /）；
 *   - 规则上游 URL 的协议白名单（与站点 upstream_urls 同口径）；
 *   - 规则级 Host 头模板；
 *   - 规则级 mTLS PEM 对：未设置继承站点、成对空白显式不使用、成对非空必须可解析。
 *
 * previousRaw 是更新前的规则 JSON：API 输出已把私钥替换为 nil，前端编辑后
 * 回传的规则通常只有证书、没有私钥，此时按规则 ID（回退 path_prefix）沿用
 * 既有私钥，避免「编辑备注就丢私钥」。
 *
 * @param item 待保存的站点（ForwardingRules 会被规范化后回写）。
 * @param previousRaw 更新前的规则 JSON；新建站点传空串。
 * @return 校验失败时返回可直接回给管理端的错误。
 */
func normalizeAndValidateSiteForwardingRules(item *store.Site, previousRaw string) error {
	if item == nil {
		return nil
	}
	if strings.TrimSpace(item.ForwardingRules) == "" {
		item.ForwardingRules = ""
		return nil
	}
	_, rules, err := store.NormalizeSiteForwardingRules(item.ForwardingRules)
	if err != nil {
		return err
	}
	previous := parsePreviousSiteForwardingRules(previousRaw)
	for i := range rules {
		rule := &rules[i]
		if len(rule.PathPrefix) > maxSiteForwardingPrefixBytes {
			return fmt.Errorf("rule %q: path_prefix exceeds %d bytes", rule.PathPrefix, maxSiteForwardingPrefixBytes)
		}
		if len(rule.Note) > maxSiteForwardingNoteBytes {
			return fmt.Errorf("rule %q: note exceeds %d bytes", rule.PathPrefix, maxSiteForwardingNoteBytes)
		}
		if len(rule.Upstreams) > maxSiteForwardingRuleUpstreams {
			return fmt.Errorf("rule %q: upstreams exceeds %d entries", rule.PathPrefix, maxSiteForwardingRuleUpstreams)
		}
		for _, target := range rule.Upstreams {
			if len(target) > maxSiteForwardingUpstreamBytes {
				return fmt.Errorf("rule %q: upstream exceeds %d bytes", rule.PathPrefix, maxSiteForwardingUpstreamBytes)
			}
		}
		if len(rule.Upstreams) > 0 {
			encoded, err := json.Marshal(rule.Upstreams)
			if err != nil {
				return fmt.Errorf("rule %q: invalid upstreams", rule.PathPrefix)
			}
			if err := shared.ValidateSiteUpstreamURLs(string(encoded)); err != nil {
				return fmt.Errorf("rule %q: %w", rule.PathPrefix, err)
			}
		}
		if err := shared.ValidateSiteUpstreamHost(rule.UpstreamHost); err != nil {
			return fmt.Errorf("rule %q: %w", rule.PathPrefix, err)
		}
		if err := normalizeSiteForwardingRuleMTLS(rule, previous); err != nil {
			return fmt.Errorf("rule %q: %w", rule.PathPrefix, err)
		}
	}
	canonical, err := json.Marshal(rules)
	if err != nil {
		return store.ErrSiteForwardingRulesInvalid
	}
	item.ForwardingRules = string(canonical)
	return nil
}

// normalizeSiteForwardingRuleMTLS 处理规则级 mTLS 三态与私钥沿用，并回写规范化 PEM。
func normalizeSiteForwardingRuleMTLS(rule *store.SiteForwardingRule, previous []store.SiteForwardingRule) error {
	if rule.UpstreamTLSClientCertPEM == nil && rule.UpstreamTLSClientKeyPEM == nil {
		// 继承站点级配置。
		return nil
	}
	certPEM := ""
	keyPEM := ""
	if rule.UpstreamTLSClientCertPEM != nil {
		certPEM = *rule.UpstreamTLSClientCertPEM
	}
	if rule.UpstreamTLSClientKeyPEM != nil {
		keyPEM = *rule.UpstreamTLSClientKeyPEM
	}
	certTrim := strings.TrimSpace(certPEM)
	keyTrim := strings.TrimSpace(keyPEM)
	if certTrim == "" && keyTrim == "" {
		// 成对空白 = 显式不使用客户端证书（覆盖站点级 mTLS）。
		empty := ""
		rule.UpstreamTLSClientCertPEM = &empty
		rule.UpstreamTLSClientKeyPEM = &empty
		return nil
	}
	if certTrim != "" && keyTrim == "" {
		// 私钥已脱敏：仅当证书未变时才允许沿用同一规则的既有私钥。
		if prev := findPreviousSiteForwardingRule(previous, rule); prev != nil && prev.UpstreamTLSClientKeyPEM != nil {
			keyPEM = *prev.UpstreamTLSClientKeyPEM
			keyTrim = strings.TrimSpace(keyPEM)
		}
	}
	_, canonCert, canonKey, _, _, exceeded, err := upstream.NormalizeSiteUpstreamMTLS(certPEM, keyPEM)
	if exceeded {
		return errors.New("upstream_tls_client_cert_pem/upstream_tls_client_key_pem exceeds the 256 KiB limit")
	}
	if err != nil {
		if errors.Is(err, upstream.ErrSiteUpstreamMTLSUnpaired) {
			return errInvalidSiteUpstreamCert
		}
		return errors.New("invalid upstream_tls_client_cert_pem/upstream_tls_client_key_pem pair: " + err.Error())
	}
	rule.UpstreamTLSClientCertPEM = &canonCert
	rule.UpstreamTLSClientKeyPEM = &canonKey
	return nil
}

func parsePreviousSiteForwardingRules(raw string) []store.SiteForwardingRule {
	_, rules, err := store.NormalizeSiteForwardingRules(raw)
	if err != nil {
		return nil
	}
	return rules
}

func findPreviousSiteForwardingRule(previous []store.SiteForwardingRule, rule *store.SiteForwardingRule) *store.SiteForwardingRule {
	if len(previous) == 0 || rule == nil {
		return nil
	}
	if rule.ID != "" {
		for i := range previous {
			if previous[i].ID == rule.ID {
				return &previous[i]
			}
		}
	}
	for i := range previous {
		if previous[i].PathPrefix == rule.PathPrefix {
			return &previous[i]
		}
	}
	return nil
}

/**
 * redactSiteForwardingKeys 脱敏站点路径转发规则中的私钥。
 *
 * 管理面输出（列表/详情/写回显）必须先调用：规则 JSON 里保存着上游 mTLS
 * 私钥，未经脱敏会随站点响应泄露。证书是公钥材料，保留原值供前端展示；
 * 私钥替换为 nil 并附带 upstream_tls_client_key_set 标记。
 *
 * 解析失败时 fail closed：直接清空 forwarding_rules，绝不回退为原样输出。
 *
 * @param item 待输出的站点。
 */
func redactSiteForwardingKeys(item *store.Site) {
	if item == nil {
		return
	}
	if strings.TrimSpace(item.ForwardingRules) == "" {
		return
	}
	_, rules, err := store.NormalizeSiteForwardingRules(item.ForwardingRules)
	if err != nil || len(rules) == 0 {
		item.ForwardingRules = ""
		return
	}
	encoded, err := json.Marshal(store.RedactSiteForwardingRuleKeys(rules))
	if err != nil {
		item.ForwardingRules = ""
		return
	}
	item.ForwardingRules = string(encoded)
}
