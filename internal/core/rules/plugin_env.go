package rules

import (
	"strings"
	"time"

	"My-OpenWaf/internal/core/pipeline"
	"My-OpenWaf/internal/pluginenv"
	"My-OpenWaf/internal/snapshot"
	"My-OpenWaf/internal/store"
	"My-OpenWaf/internal/waf/bot/geoip"
	"My-OpenWaf/internal/waf/iprep"
)

/**
 * BuildPluginEnv 把请求上下文与站点运行时快照转换为脚本可见的统一环境。
 *
 * 只填充请求期已确定的静态部分；Runtime 中的 stage/phase 由各阶段视图在
 * 构造时覆盖——同一请求会先后经过 Lua pre、内置检测、Lua post 与响应阶段，
 * 环境对象只有一份，阶段字段必须按「当前执行点」而不是按请求固定。
 *
 * Geo 与 IP 声誉的数据源允许为 nil：未配置 GeoIP 库或未启用 IP 声誉时对应
 * 字段保持空值/nil，脚本侧因此能区分「无数据」与「数据为 0」。
 *
 * @param reqCtx 请求上下文，可为 nil。
 * @param rt 站点运行时，可为 nil。
 * @param prot 生效防护配置，可为 nil。
 * @param geoResolver GeoIP 解析器，可为 nil。
 * @param ipRep IP 声誉检查器，可为 nil。
 * @return 统一环境快照。
 */
func BuildPluginEnv(
	reqCtx *pipeline.RequestCtx,
	rt *snapshot.SiteRuntime,
	prot *store.ProtectionConfig,
	geoResolver *geoip.MaxMindResolver,
	ipRep *iprep.IPReputation,
) pluginenv.Env {
	var env pluginenv.Env
	if reqCtx == nil {
		return env
	}

	env.Site.ID = reqCtx.SiteID
	env.Site.Host = reqCtx.Host
	env.Runtime.RequestID = reqCtx.RequestID
	env.Runtime.ServerVersion = pluginenv.ServerVersion()
	// 时间戳只在入口计算一次：同一请求的请求/响应阶段脚本看到同一个值，
	// 保证跨阶段时间窗口判断一致（响应阶段环境由请求期快照继承）。
	env.Runtime.UnixTime = time.Now().Unix()
	env.Runtime.Protocol = reqCtx.Protocol
	env.Runtime.ZeroRTT = reqCtx.ZeroRTT

	if rt != nil {
		if rt.Site.ID != 0 {
			env.Site.ID = rt.Site.ID
		}
		if rt.Site.Host != "" {
			env.Site.Host = rt.Site.Host
		}
		env.Site.PolicyID = rt.PolicyID
		// 上游地址来自站点运行时快照，拷贝一份避免脚本侧视图与快照共享底层数组。
		if len(rt.UpstreamURLs) > 0 {
			env.Upstream.URLs = append([]string(nil), rt.UpstreamURLs...)
		}
	}
	if prot != nil {
		env.Protection = pluginenv.Protection{
			OWASPEnabled:     prot.OWASPEnabled,
			CVEEnabled:       prot.CVEEnabled,
			BotEnabled:       prot.BotDetectionEnabled,
			RateLimitEnabled: prot.RequestRateLimitEnabled,
			OWASPSensitivity: prot.OWASPSensitivity,
			OWASPAction:      prot.OWASPAction,
			CVEAction:        prot.CVEAction,
			RateLimitAction:  prot.RequestRateLimitAction,
			RateLimitWindow:  prot.RequestRateLimitWindow,
			RateLimitMax:     prot.RequestRateLimitMax,
			AutoBanAction:    prot.AutoBanAction,
			ChallengeAction:  prot.ChallengeAction,
		}
	}

	env.TLS = pluginenv.TLS{
		Version: reqCtx.TLS.TLSVersion,
		JA3:     reqCtx.TLS.JA3Hash,
		JA4:     reqCtx.TLS.JA4,
		SNI:     reqCtx.TLS.SNI,
		ALPN:    strings.Join(reqCtx.TLS.ALPN, ","),
	}

	if geoResolver != nil && reqCtx.ClientIP != nil {
		info := geoResolver.Lookup(reqCtx.ClientIP)
		// GeoInfo 没有省级字段：保持空串而不是用城市名顶替。
		env.Geo = pluginenv.Geo{
			Country: info.Country,
			City:    info.City,
		}
	}

	if ipRep != nil && reqCtx.ClientIP != nil {
		decision := ipRep.Check(reqCtx.ClientIP)
		if decision.Matched {
			score := 0
			if !decision.Allowed {
				// 名单与自动封禁是二值判断，没有连续评分；命中封禁按满分表达，
				// 白名单命中按 0 分表达。两者都算「有声誉数据」。
				score = 100
			}
			env.IPReputation = &pluginenv.IPReputation{Score: score}
		}
	}

	return env
}

/**
 * WithPluginEnvStage 返回覆盖了阶段字段的环境副本。
 *
 * 值拷贝保证阶段视图之间互不影响：Lua pre 把 stage 写成 pre 之后，后续 post
 * 与响应阶段仍能拿到原始静态环境。
 *
 * @param env 基础环境。
 * @param stage 执行阶段标识（pre/post/response/request）。
 * @param phase 管道阶段名（lua_pre/lua_post/lua_response/js_request/js_response）。
 * @return 阶段化的环境副本。
 */
func WithPluginEnvStage(env pluginenv.Env, stage, phase string) pluginenv.Env {
	env.Runtime.Stage = stage
	env.Runtime.Phase = phase
	return env
}

/**
 * WithDegradedPhases 把本次请求的检测降级阶段名写入脚本环境。
 *
 * 降级清单来自 pipeline.RequestCtx 的池化切片，生命周期与请求上下文绑定；
 * 环境可能被响应阶段脚本在请求上下文归还之后读取，因此这里必须拷贝一份，
 * 不能让 Env 直接指向池化底层数组。
 *
 * @param env 基础环境。
 * @param phases 本次请求因并发额度不足而降级的阶段名。
 * @return 填好降级清单的环境副本；无降级时原样返回。
 */
func WithDegradedPhases(env pluginenv.Env, phases []string) pluginenv.Env {
	if len(phases) == 0 {
		return env
	}
	env.Runtime.DegradedPhases = append([]string(nil), phases...)
	return env
}
