package proxy

import (
	"github.com/cloudwego/hertz/pkg/app"

	"My-OpenWaf/internal/pluginenv"
	"My-OpenWaf/internal/snapshot"
	"My-OpenWaf/internal/store"
)

/**
 * pluginEnvLookup 由数据面注入：从 hertz 请求上下文补齐脚本环境中的请求侧
 * 字段（TLS 指纹、请求 ID、上游地址、Geo 与 IP 声誉）。
 *
 * proxy 无法导入 dataplane（会成环），TLS 指纹与 Geo/声誉解析器又只由数据面
 * 在请求入口持有，因此用一个查找函数把这一段数据接过来。未注入时环境中这些
 * 字段保持零值，脚本仍可执行，只是拿不到对应数据。
 */
var pluginEnvLookup func(c *app.RequestContext) pluginenv.Env

// SetPluginEnvLookup 注册数据面的请求侧环境查找函数。
func SetPluginEnvLookup(lookup func(c *app.RequestContext) pluginenv.Env) {
	pluginEnvLookup = lookup
}

/**
 * buildPluginEnv 构造响应阶段脚本可见的统一环境。
 *
 * 数据面查找函数提供请求期已确定的字段（请求 ID、TLS 指纹、Geo、IP 声誉与
 * 上游地址），站点与防护开关以站点运行时为准。合并方向只允许「有用数据
 * 覆盖空值」，任何一步都不得用零值抹掉查找函数已经填好的非空字段——响应
 * 阶段拿不到请求期数据源，一旦覆盖就再也补不回来。
 *
 * @param rt 站点运行时。
 * @param c Hertz 请求上下文，可为 nil。
 * @return 响应阶段基础环境。
 */
func buildPluginEnv(rt snapshot.SiteRuntime, c *app.RequestContext) pluginenv.Env {
	var env pluginenv.Env
	if pluginEnvLookup != nil {
		env = pluginEnvLookup(c)
	}
	if rt.Site.ID != 0 {
		env.Site.ID = rt.Site.ID
	}
	if rt.Site.Host != "" {
		env.Site.Host = rt.Site.Host
	}
	if env.Site.Host == "" && c != nil {
		env.Site.Host = string(c.Host())
	}
	if rt.PolicyID != 0 {
		env.Site.PolicyID = rt.PolicyID
	}
	// 上游地址来自站点运行时快照；查找函数已填时同样保留，拷贝一份避免
	// 脚本侧视图与快照共享底层数组。
	if len(rt.UpstreamURLs) > 0 {
		env.Upstream = pluginenv.Upstream{URLs: append([]string(nil), rt.UpstreamURLs...)}
	}
	applyProtectionToPluginEnv(&env.Protection, rt.EffectiveProtection)
	if env.Runtime.ServerVersion == "" {
		env.Runtime.ServerVersion = pluginenv.ServerVersion()
	}
	return env
}

/**
 * applyProtectionToPluginEnv 把生效防护配置投影到脚本可见字段。
 *
 * 只搬运字段、不推导默认值：nil 配置表示站点没有覆盖且全局配置不可用，
 * 此时保留环境中已有的防护视图，与「没有任何防护在生效」的事实一致。
 *
 * @param dst 目标防护视图。
 * @param prot 生效防护配置，可为 nil。
 */
func applyProtectionToPluginEnv(dst *pluginenv.Protection, prot *store.ProtectionConfig) {
	if dst == nil || prot == nil {
		return
	}
	*dst = pluginenv.Protection{
		OWASPEnabled:     prot.OWASPEnabled,
		CVEEnabled:       prot.CVEEnabled,
		BotEnabled:       prot.BotDetectionEnabled,
		RateLimitEnabled: prot.RequestRateLimitEnabled,
		OWASPSensitivity: prot.OWASPSensitivity,
	}
}
