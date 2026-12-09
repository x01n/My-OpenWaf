package snapshot

import (
	"crypto"
	"sort"

	"My-OpenWaf/internal/store"
)

/**
 * ForwardingRule 是站点级路径转发规则的编译结果。
 *
 * 上游字段已与站点级配置合并为终值：命中规则后数据面直接把这些字段覆盖到
 * 派生 SiteRuntime 上，transport 池键、TLS 参数与 Host 头随之切换。
 */
type ForwardingRule struct {
	// PathPrefix 是已规范化的路径前缀（无尾部斜杠）。
	PathPrefix string
	// UpstreamURLs 是该规则独占的上游列表。
	UpstreamURLs []string

	UpstreamHost          string
	UpstreamTLSSkipVerify bool
	UpstreamTLSServerName string

	UpstreamTLSClientCertDER []byte
	UpstreamTLSClientCertKey crypto.PrivateKey
	UpstreamTLSClientCertSet bool
	UpstreamTLSClientCertBad bool
	UpstreamTLSClientCertFP  string
}

// compileSiteForwardingRules 编译站点路径转发规则。
//
// 只保留启用且带上游的规则，并按前缀长度降序排序：更具体的前缀先匹配，
// 避免 /app 抢先命中 /appinfo 的请求。长度相同时保持配置顺序。
func compileSiteForwardingRules(rules []store.SiteForwardingRule, site store.Site) []ForwardingRule {
	if len(rules) == 0 {
		return nil
	}
	out := make([]ForwardingRule, 0, len(rules))
	for i := range rules {
		rule := rules[i]
		if !rule.Enabled || rule.PathPrefix == "" || len(rule.Upstreams) == 0 {
			continue
		}
		compiled := ForwardingRule{
			PathPrefix:            rule.PathPrefix,
			UpstreamURLs:          append([]string(nil), rule.Upstreams...),
			UpstreamHost:          rule.UpstreamHost,
			UpstreamTLSServerName: rule.UpstreamTLSServerName,
		}
		if compiled.UpstreamHost == "" {
			compiled.UpstreamHost = site.UpstreamHost
		}
		compiled.UpstreamTLSSkipVerify = site.UpstreamTLSSkipVerify
		if rule.UpstreamTLSSkipVerify != nil {
			compiled.UpstreamTLSSkipVerify = *rule.UpstreamTLSSkipVerify
		}
		if compiled.UpstreamTLSServerName == "" {
			compiled.UpstreamTLSServerName = site.UpstreamTLSServerName
		}
		if rule.UpstreamTLSClientCertPEM == nil && rule.UpstreamTLSClientKeyPEM == nil {
			// 继承站点级 mTLS 运行态字段。
			compiled.UpstreamTLSClientCertDER = site.UpstreamTLSClientCertDER
			compiled.UpstreamTLSClientCertKey = site.UpstreamTLSClientCertKey
			compiled.UpstreamTLSClientCertSet = site.UpstreamTLSClientCertSet
			compiled.UpstreamTLSClientCertBad = site.UpstreamTLSClientCertBad
			compiled.UpstreamTLSClientCertFP = site.UpstreamTLSClientCertFP
		} else {
			// 复用站点模型同一套 PEM 解析，显式空串即「不使用客户端证书」。
			scope := store.Site{
				UpstreamTLSClientCertPEM: rule.UpstreamTLSClientCertPEM,
				UpstreamTLSClientKeyPEM:  rule.UpstreamTLSClientKeyPEM,
			}
			scope.PrepareUpstreamMTLSRuntime()
			compiled.UpstreamTLSClientCertDER = scope.UpstreamTLSClientCertDER
			compiled.UpstreamTLSClientCertKey = scope.UpstreamTLSClientCertKey
			compiled.UpstreamTLSClientCertSet = scope.UpstreamTLSClientCertSet
			compiled.UpstreamTLSClientCertBad = scope.UpstreamTLSClientCertBad
			compiled.UpstreamTLSClientCertFP = scope.UpstreamTLSClientCertFP
		}
		out = append(out, compiled)
	}
	sort.SliceStable(out, func(i, j int) bool {
		return len(out[i].PathPrefix) > len(out[j].PathPrefix)
	})
	return out
}

/**
 * MatchForwardingRule 返回命中请求路径的转发规则（最长前缀优先）。
 *
 * @param requestPath 客户端请求路径（不含查询串）。
 * @return 命中的规则；未命中返回 nil。
 */
func (rt *SiteRuntime) MatchForwardingRule(requestPath string) *ForwardingRule {
	if rt == nil || len(rt.ForwardingRules) == 0 || requestPath == "" {
		return nil
	}
	for i := range rt.ForwardingRules {
		if store.MatchSiteForwardingPrefix(requestPath, rt.ForwardingRules[i].PathPrefix) {
			return &rt.ForwardingRules[i]
		}
	}
	return nil
}

/**
 * UpstreamBasesForPool 返回该站点会实际使用的全部上游地址：站点默认上游
 * 加上所有启用规则的上游。transport 池修剪与连接配额按此集合计算，避免
 * 规则上游的池被误判为不活跃而反复重建。
 *
 * @return 上游地址切片（可能含重复）。
 */
func (rt *SiteRuntime) UpstreamBasesForPool() []string {
	if rt == nil {
		return nil
	}
	total := len(rt.UpstreamURLs)
	for i := range rt.ForwardingRules {
		total += len(rt.ForwardingRules[i].UpstreamURLs)
	}
	if total == 0 {
		return nil
	}
	out := make([]string, 0, total)
	out = append(out, rt.UpstreamURLs...)
	for i := range rt.ForwardingRules {
		out = append(out, rt.ForwardingRules[i].UpstreamURLs...)
	}
	return out
}
