package admin

import (
	"context"
	"io/fs"
	"log/slog"
	"strings"

	"github.com/cloudwego/hertz/pkg/app"
	"github.com/cloudwego/hertz/pkg/app/server"

	"My-OpenWaf/internal/admin/access"
	"My-OpenWaf/internal/admin/auth"
	"My-OpenWaf/internal/admin/detect/cverules"
	"My-OpenWaf/internal/admin/detect/owasprules"
	"My-OpenWaf/internal/admin/event"
	"My-OpenWaf/internal/admin/protect"
	"My-OpenWaf/internal/admin/protect/bot"
	"My-OpenWaf/internal/admin/protect/captcha"
	"My-OpenWaf/internal/admin/protect/chain"
	"My-OpenWaf/internal/admin/protect/drop"
	protectescalation "My-OpenWaf/internal/admin/protect/escalation"
	pagehandler "My-OpenWaf/internal/admin/protect/page"
	"My-OpenWaf/internal/admin/protect/sensitivity"
	"My-OpenWaf/internal/admin/rule"
	"My-OpenWaf/internal/admin/site"
	"My-OpenWaf/internal/admin/site/errorpage"
	"My-OpenWaf/internal/admin/site/listener"
	"My-OpenWaf/internal/admin/site/observability"
	"My-OpenWaf/internal/admin/system"
	adminapikey "My-OpenWaf/internal/admin/system/apikey"
	"My-OpenWaf/internal/admin/system/certificate"
	dashboard "My-OpenWaf/internal/admin/system/dashboard"
	"My-OpenWaf/internal/admin/system/iplist"
	adminjsplugin "My-OpenWaf/internal/admin/system/jsplugin"
	adminluaplugin "My-OpenWaf/internal/admin/system/luaplugin"
	"My-OpenWaf/internal/admin/system/policy"
	"My-OpenWaf/internal/admin/system/presetbots"
	adminrealtime "My-OpenWaf/internal/admin/system/realtime"
	"My-OpenWaf/internal/admin/system/threatintel"
	adminupstream "My-OpenWaf/internal/admin/system/upstream"
	"My-OpenWaf/internal/cache"
	"My-OpenWaf/internal/core/adminweb"
	"My-OpenWaf/internal/dataplane"
	dpmetrics "My-OpenWaf/internal/dataplane/metrics"
	"My-OpenWaf/internal/pkg/logger"
	"My-OpenWaf/internal/snapshot"
	"My-OpenWaf/internal/store/repository"
	"My-OpenWaf/internal/upstream"
	"My-OpenWaf/internal/waf/challenge"
	challengepow "My-OpenWaf/internal/waf/challenge/pow"
	"My-OpenWaf/internal/waf/cve"
	"My-OpenWaf/internal/waf/escalation"
	"My-OpenWaf/internal/waf/jsplugin"
	"My-OpenWaf/internal/waf/luaplugin"

	"gorm.io/gorm"
)

type Dependencies struct {
	Repos         *repository.Repos
	Reload        func() error
	ReloadRedis   func() error
	RuntimeState  system.RuntimeStateProvider
	Snapshot      *snapshot.Holder
	StaticFS      string
	JWTSecret     []byte
	Metrics       *dpmetrics.Metrics
	DB            *gorm.DB
	LogDB         *gorm.DB
	TokenMgr      *auth.TokenManager
	BruteForce    *auth.BruteForceDetector
	SessionMgr    *auth.SessionManager
	CVEFeedMgr    *cve.CVEFeedManager
	EscalationMgr *escalation.EscalationManager
	CaptchaMgr    *challenge.CaptchaManager
	ChainMgr      *challenge.ChainChallengeManager
	ACMEStore     *system.ACMEManagerStore
	Realtime      *adminrealtime.RealtimeHub
	Cache         *cache.RedisKV
	Upstreams     *upstream.Pool
	ThreatIntel   threatintel.ThreatIntelSyncer
	// JSEngine 在每次 dry-run 请求时读取当前 QuickJS runtime，避免 handler 捕获 reload 前的旧指针。
	JSEngine func() *jsplugin.Engine
	// LuaEngine 只用于读取运行时统计；可为 nil，此时统计端点返回空列表。
	LuaEngine *luaplugin.Engine
}

func RegisterRoutes(h *server.Hertz, deps *Dependencies) {
	adminLog := logger.New("admin")
	h.Use(SecurityHeaders(deps.Snapshot))
	h.Use(AccessLog(adminLog))

	h.GET("/api/v1/health", system.HealthCheck())

	authDeps := &AuthDeps{
		AccountRepo: deps.Repos.AdminAccount,
		RTRepo:      deps.Repos.RefreshToken,
		JWTSecret:   deps.JWTSecret,
		TokenMgr:    deps.TokenMgr,
		BruteForce:  deps.BruteForce,
		SessionMgr:  deps.SessionMgr,
		DB:          deps.DB,
	}
	h.POST("/api/v1/auth/login", LoginHandler(authDeps))
	h.POST("/api/v1/auth/refresh", RefreshHandler(authDeps))
	h.POST("/api/v1/auth/logout", LogoutHandler(authDeps))

	api := h.Group("/api/v1")
	api.Use(AuthMiddleware(deps.Repos.AdminAPIKey, deps.Repos.AdminAccount, deps.TokenMgr, deps.SessionMgr))

	api.GET("/auth/me", MeHandler(authDeps))
	api.POST("/auth/change-password", ChangeOwnPasswordHandler(authDeps))

	api.GET("/auth/sessions", ListSessionsHandler(authDeps))
	api.POST("/auth/sessions/force-logout", RequireRole(auth.RoleAdmin), ForceLogoutSessionHandler(authDeps))

	r := deps.Repos
	reload := deps.Reload
	revokeCredentials := func(username, reason string) error {
		return revokeUserCredentials(authDeps, username, reason)
	}

	readGroup := api.Group("")
	readGroup.Use(RequireRole(auth.RoleAdmin, auth.RoleOperator, auth.RoleReadonly))
	{
		readGroup.GET("/sites", site.ListSites(r.Site, r.SiteListener))
		readGroup.GET("/sites/:id", site.GetSite(r.Site))
		readGroup.GET("/sites/:id/status", site.GetSiteStatus(r.Site))
		readGroup.GET("/sites/:id/listeners", listener.ListSiteListeners(r.Site, r.SiteListener))

		readGroup.GET("/certificates", certificate.ListCertificates(r.Certificate))
		readGroup.GET("/certificates/:id", certificate.GetCertificate(r.Certificate))
		readGroup.GET("/certificates/acme/config", system.GetACMEConfig(r.SystemSettings))

		// 证书 PEM 解析仅解析用户提交的文本并读取站点列表做匹配展示，
		// 无副作用、不接触库存私钥，属只读操作，故置于 readGroup。
		readGroup.POST("/certificates/parse", certificate.ParseCertificate(r.Site))

		readGroup.GET("/policies", policy.ListPolicies(r.Policy))
		readGroup.GET("/policies/default", policy.GetDefaultPolicy(r.Policy))
		readGroup.GET("/policies/:id", policy.GetPolicy(r.Policy))

		readGroup.GET("/rules", rule.ListRules(r.Rule))
		readGroup.GET("/rules/:id", rule.GetRule(r.Rule))
		readGroup.GET("/rules/templates", rule.GetRuleTemplates())
		readGroup.GET("/rules/export", rule.ExportRules(r.Rule))

		readGroup.GET("/settings", system.ListSettings(r.SystemSettings))
		readGroup.GET("/settings/:key", system.GetSetting(r.SystemSettings))

		readGroup.GET("/protection-settings", protect.GetProtectionSettings(r.SystemSettings))

		readGroup.GET("/ip-lists", iplist.ListIPEntries(r.IPList))
		readGroup.GET("/ip-lists/:id", iplist.GetIPEntry(r.IPList))

		readGroup.GET("/threat-intel-feeds", threatintel.ListThreatIntelFeeds(r.ThreatIntel))
		readGroup.GET("/threat-intel-sync-logs", threatintel.ListThreatIntelSyncLogs(r.ThreatIntelSyncLog))
		readGroup.GET("/lua-plugins", adminluaplugin.ListLuaPlugins(deps.Repos.LuaPlugin, deps.Snapshot))
		// 脚本共享词汇（阶段白名单 / hook 规则 / runtime 环境字段），前端 Lua/JS
		// 插件编辑器据此渲染说明；静态数据，无状态依赖。
		readGroup.GET("/script-capabilities", system.GetScriptCapabilities())
		// stats 是静态段，须与下面的 :id 共存；Hertz 路由树静态优先，
		// 排列同 /security-events/stats（见 TestLuaPluginStatsRouteBeatsIDParam）。
		readGroup.GET("/lua-plugins/stats", adminluaplugin.GetLuaPluginStats(deps.LuaEngine))
		readGroup.GET("/lua-plugins/:id", adminluaplugin.GetLuaPlugin(deps.Repos.LuaPlugin, deps.Snapshot))
		readGroup.GET("/js-plugins", adminjsplugin.ListJSPlugins(deps.Repos.JSPlugin, deps.Snapshot))
		readGroup.GET("/js-plugins/stats", adminjsplugin.GetJSPluginStats(deps.Snapshot))
		readGroup.GET("/js-plugins/runtime", adminjsplugin.GetJSPluginRuntime(deps.Repos.JSPlugin, deps.Snapshot, deps.JSEngine))
		readGroup.GET("/js-plugins/:id", adminjsplugin.GetJSPlugin(deps.Repos.JSPlugin, deps.Snapshot))

		readGroup.GET("/security-events", event.ListSecurityEvents(r.SecurityEvent))
		readGroup.GET("/security-events/stats", event.SecurityEventStats(r.SecurityEvent))
		readGroup.GET("/security-events/timeline", event.SecurityEventTimeline(r.SecurityEvent))
		// requests 是请求级聚合视图（按 request_id 分组），与 :id 的单事件详情语义不同；
		// 静态段必须排在 :id 之前，见 TestSecurityEventRequestsRouteBeatsIDParam。
		readGroup.GET("/security-events/requests", event.ListSecurityEventRequests(r.SecurityEvent))
		readGroup.GET("/security-events/:id", event.GetSecurityEvent(r.SecurityEvent))
		readGroup.GET("/access-logs", event.ListAccessLogs(r.AccessLog))
		readGroup.GET("/access-logs/:id", event.GetAccessLog(r.AccessLog))
		readGroup.GET("/fingerprints", event.ListTLSFingerprints(r.AccessLog))
		readGroup.GET("/request/:request_id", event.GetRequestTrace(r.AccessLog, r.SecurityEvent, r.BotScore))
		readGroup.GET("/sites/:id/security-events", event.ListSiteSecurityEvents(r.Site, r.SecurityEvent))
		readGroup.GET("/sites/:id/security-events/stats", event.SiteSecurityEventStats(r.Site, r.SecurityEvent))
		readGroup.GET("/sites/:id/security-events/timeline", event.SiteSecurityEventTimeline(r.Site, r.SecurityEvent))

		// 误报反馈只读列表：readonly 也可查看；提交与改状态在 opsGroup，删除在 adminGroup。
		readGroup.GET("/false-positives", event.ListFalsePositives(r.FalsePositive))

		// 预置爬虫白名单预览（读端点）。
		readGroup.GET("/preset-bot-whitelist", presetbots.ListPresetBotWhitelist())
		readGroup.GET("/sites/:id/access-logs", observability.ListSiteAccessLogs(r.Site, r.AccessLog))
		readGroup.GET("/sites/:id/access-logs/stats", observability.SiteAccessLogStats(r.Site, r.AccessLog))
		readGroup.GET("/sites/:id/drop-events", observability.ListSiteDropEvents(r.Site, r.DropEvent))
		readGroup.GET("/sites/:id/drop-stats", observability.SiteDropStats(r.Site, r.DropEvent))
		readGroup.GET("/sites/:id/rules", rule.ListSiteRules(r.Site, r.Rule))
		readGroup.GET("/sites/:id/application-route-rules", rule.ListApplicationRouteRules(r.Site, r.AppRouteRule))
		readGroup.GET("/sites/:id/recorded-resources", rule.ListRecordedResources(r.Site, r.RecordedResource))

		readGroup.GET("/sites/:id/access", access.GetAccessConfig(r.AccessControl))
		readGroup.GET("/sites/:id/access/providers", access.ListProviders(r.AccessControl, deps.JWTSecret))
		readGroup.GET("/sites/:id/access/users", access.ListUsers(r.AccessControl))
		readGroup.GET("/sites/:id/access/rules", access.ListPathRules(r.AccessControl))

		dashDeps := &dashboard.DashboardDeps{Metrics: deps.Metrics, ConfigDB: deps.DB, LogDB: deps.LogDB, Cache: deps.Cache, AccessRepo: r.AccessLog}
		readGroup.GET("/dashboard/summary", dashboard.DashboardSummary(dashDeps))

		readGroup.GET("/api-keys", adminapikey.ListAPIKeys(r.AdminAPIKey, r.AdminAccount))

		readGroup.GET("/admin-users", ListAdminUsers(r.AdminAccount))
		readGroup.GET("/network-config", system.GetNetworkConfig(r.SystemSettings))
		readGroup.GET("/network-params", system.GetNetworkParams(r.SystemSettings))
		readGroup.GET("/tls-config", system.GetTLSDefaultConfig(r.SystemSettings))
		readGroup.GET("/tls-cipher-suites", system.ListCipherSuites())
		readGroup.GET("/http2-config", system.GetHTTP2Config(r.SystemSettings))
		readGroup.GET("/image-transform", system.GetImageTransformConfig(r.SystemSettings))
		readGroup.GET("/redis-config", system.GetRedisConfig(r.SystemSettings, false))
		readGroup.GET("/log-config", system.GetLogConfig(r.SystemSettings))

		readGroup.GET("/bot-settings", bot.GetBotSettings(r.SystemSettings))
		readGroup.GET("/bot-stats", bot.GetBotStats(r.BotScore))
		readGroup.GET("/bot-scores", bot.GetBotScores(r.BotScore))

		readGroup.GET("/cve-rules", cverules.ListCVERules(r.CVERule))
		readGroup.GET("/cve-rules/stats", cverules.GetCVERuleStats(r.CVERule))
		readGroup.GET("/cve-feed/status", cverules.GetCVEFeedStatus(deps.CVEFeedMgr, r.CVERule))

		readGroup.GET("/owasp-rules", owasprules.ListOWASPRulesFromRegistry(r.SystemSettings))
		readGroup.GET("/owasp-rules/stats", owasprules.GetOWASPRuleStats(r.SystemSettings))
		readGroup.GET("/policies/:policyId/owasp-rules", owasprules.ListOWASPRulesFromRegistry(r.SystemSettings))
		readGroup.GET("/policies/:policyId/owasp-rules/stats", owasprules.GetOWASPRuleStats(r.SystemSettings))

		readGroup.GET("/captcha/config", captcha.GetCaptchaConfig(r.SystemSettings))

		readGroup.GET("/chain/config", chain.GetChainConfig(r.SystemSettings))
		readGroup.GET("/chain/sessions", chain.ListChainSessions(deps.ChainMgr))

		readGroup.GET("/protection/:id/sensitivity", sensitivity.GetSensitivityConfig(r.SystemSettings))

		readGroup.GET("/protection/:id/escalation", protectescalation.GetEscalationConfig(r.SystemSettings))
		readGroup.GET("/escalation/status/:ip", protectescalation.GetEscalationIPStatus(deps.EscalationMgr))

		readGroup.GET("/sites/:id/error-pages", errorpage.GetSiteErrorPages(r.Site))
		readGroup.GET("/error-pages/defaults", errorpage.GetDefaultErrorPages())

		readGroup.GET("/drop-policy", drop.GetDropPolicy(r.SystemSettings))
		readGroup.GET("/drop-stats", drop.GetDropStats(r.DropEvent))
		readGroup.GET("/drop-events", drop.GetDropEvents(r.DropEvent))
		readGroup.GET("/upstreams/status", adminupstream.UpstreamStatus(deps.Upstreams))
		readGroup.GET("/runtime-config", system.GetRuntimeConfig(deps.RuntimeState, deps.Snapshot, deps.Repos.SystemSettings))
		readGroup.GET("/runtime-config/env-overrides", system.ListRuntimeConfigOverrides(deps.Repos.SystemSettings, deps.DB))
		readGroup.GET("/realtime/ticket", deps.Realtime.TicketHandler())

		readGroup.GET("/page-templates", pagehandler.GetPageTemplates(r.SystemSettings))
		readGroup.GET("/page-templates/:type", pagehandler.GetPageTemplate(r.SystemSettings))
		readGroup.GET("/page-templates/:type/preview", pagehandler.PreviewPageTemplate(r.SystemSettings))
	}

	opsGroup := api.Group("")
	opsGroup.Use(RequireRole(auth.RoleAdmin, auth.RoleOperator))
	{
		opsGroup.POST("/sites", site.CreateSite(r.Site, r.Certificate, reload))
		opsGroup.POST("/sites/:id/update", site.UpdateSite(r.Site, r.Certificate, reload))
		opsGroup.POST("/sites/:id/delete", site.DeleteSite(r.Site, r.SiteListener, reload))
		opsGroup.POST("/sites/:id/start", site.StartSite(r.Site, reload))
		opsGroup.POST("/sites/:id/stop", site.StopSite(r.Site, reload))
		opsGroup.POST("/sites/:id/listeners", listener.CreateSiteListener(r.Site, r.SiteListener, r.Certificate, reload))
		opsGroup.POST("/sites/:id/listeners/:lid/update", listener.UpdateSiteListener(r.Site, r.SiteListener, r.Certificate, reload))
		opsGroup.POST("/sites/:id/listeners/:lid/delete", listener.DeleteSiteListener(r.Site, r.SiteListener, reload))

		opsGroup.POST("/certificates", certificate.CreateCertificate(r.Certificate, reload))
		opsGroup.POST("/certificates/:id/update", certificate.UpdateCertificate(r.Certificate, reload))
		opsGroup.POST("/certificates/:id/apply-to-sites", certificate.ApplyCertificateToSites(r.Certificate, r.Site, r.SiteListener, reload))
		opsGroup.POST("/certificates/:id/delete", certificate.DeleteCertificate(r.Certificate, r.Site, r.SiteListener, reload))
		opsGroup.POST("/certificates/acme/apply", system.ACMEApply(deps.Repos, reload, deps.ACMEStore))
		opsGroup.POST("/certificates/acme/:id/renew", system.ACMERenew(deps.Repos, reload, deps.ACMEStore))

		opsGroup.POST("/policies", policy.CreatePolicy(r.Policy, reload))
		opsGroup.POST("/policies/:id/set-default", policy.SetDefaultPolicy(r.Policy, reload))
		opsGroup.POST("/policies/:id/default", policy.SetDefaultPolicy(r.Policy, reload))
		opsGroup.POST("/policies/:id/update", policy.UpdatePolicy(r.Policy, reload))
		opsGroup.POST("/policies/:id/delete", policy.DeletePolicy(r.Policy, r.Site, reload))

		opsGroup.POST("/rules", rule.CreateRule(r.Rule, reload))
		opsGroup.POST("/rules/:id/update", rule.UpdateRule(r.Rule, reload))
		opsGroup.POST("/rules/:id/delete", rule.DeleteRule(r.Rule, reload))
		opsGroup.POST("/rules/test", rule.TestRule())
		opsGroup.POST("/rules/validate", rule.ValidateRule())
		opsGroup.POST("/rules/import", rule.ImportRules(r.Rule, reload))

		opsGroup.POST("/protection-settings", protect.PutProtectionSettings(r.SystemSettings, reload))

		opsGroup.POST("/ip-lists", iplist.CreateIPEntry(r.IPList, reload))
		opsGroup.POST("/ip-lists/:id/update", iplist.UpdateIPEntry(r.IPList, reload))
		opsGroup.POST("/ip-lists/:id/delete", iplist.DeleteIPEntry(r.IPList, reload))

		opsGroup.POST("/threat-intel-feeds", threatintel.CreateThreatIntelFeed(r.ThreatIntel, reload))
		opsGroup.POST("/threat-intel-feeds/:id/update", threatintel.UpdateThreatIntelFeed(r.ThreatIntel, reload))
		opsGroup.POST("/threat-intel-feeds/:id/delete", threatintel.DeleteThreatIntelFeed(r.ThreatIntel, reload))
		opsGroup.POST("/threat-intel-feeds/:id/sync", threatintel.SyncThreatIntelFeed(r.ThreatIntel, deps.ThreatIntel))

		// 自定义 Lua 策略脚本。校验与试运行虽不改配置，但会编译/执行用户代码，
		// 故一并置于 opsGroup（需要写权限）而非只读组。
		opsGroup.POST("/lua-plugins", adminluaplugin.CreateLuaPlugin(deps.Repos.LuaPlugin, reload))
		opsGroup.POST("/lua-plugins/:id/update", adminluaplugin.UpdateLuaPlugin(deps.Repos.LuaPlugin, reload))
		opsGroup.POST("/lua-plugins/:id/delete", adminluaplugin.DeleteLuaPlugin(deps.Repos.LuaPlugin, reload))
		opsGroup.POST("/lua-plugins/:id/toggle", adminluaplugin.ToggleLuaPlugin(deps.Repos.LuaPlugin, reload))
		opsGroup.POST("/lua-plugins/validate", adminluaplugin.ValidateLuaPlugin())
		opsGroup.POST("/lua-plugins/dry-run", adminluaplugin.DryRunLuaPlugin())
		opsGroup.POST("/js-plugins", adminjsplugin.CreateJSPlugin(deps.Repos.JSPlugin, deps.Snapshot, reload, deps.JSEngine))
		opsGroup.POST("/js-plugins/:id/update", adminjsplugin.UpdateJSPlugin(deps.Repos.JSPlugin, deps.Snapshot, reload, deps.JSEngine))
		opsGroup.POST("/js-plugins/:id/delete", adminjsplugin.DeleteJSPlugin(deps.Repos.JSPlugin, reload))
		opsGroup.POST("/js-plugins/:id/toggle", adminjsplugin.ToggleJSPlugin(deps.Repos.JSPlugin, reload, deps.JSEngine))
		opsGroup.POST("/js-plugins/validate", adminjsplugin.ValidateJSPlugin(deps.JSEngine))
		opsGroup.POST("/js-plugins/dry-run", adminjsplugin.DryRunJSPlugin(deps.JSEngine))

		opsGroup.POST("/reload", system.ReloadSnapshot(reload))

		opsGroup.POST("/bot-settings/update", bot.UpdateBotSettings(r.SystemSettings, reload))

		opsGroup.POST("/cve-rules/:id/toggle", cverules.ToggleCVERule(r.CVERule, deps.CVEFeedMgr, reload))
		opsGroup.POST("/cve-rules/:id/patch", cverules.UpdateSingleCVERule(r.CVERule, deps.CVEFeedMgr, reload))
		opsGroup.POST("/cve-rules/:id/reset", cverules.ResetCVERuleOverride(r.CVERule, reload))
		opsGroup.POST("/cve-rules/batch", cverules.BatchUpdateCVERules(r.CVERule, deps.CVEFeedMgr, reload))
		opsGroup.POST("/cve-rules/sync", cverules.SyncCVERules(deps.CVEFeedMgr, r.CVERule))

		opsGroup.POST("/owasp-rules/:id/update", owasprules.UpdateSingleOWASPRule(r.SystemSettings, reload))
		opsGroup.POST("/owasp-rules/:id/reset", owasprules.ResetOWASPRuleOverride(r.SystemSettings, reload))
		opsGroup.POST("/owasp-rules/batch", owasprules.BatchUpdateOWASPRules(r.SystemSettings, reload))
		opsGroup.POST("/policies/:policyId/owasp-rules/:id", owasprules.UpdateSingleOWASPRule(r.SystemSettings, reload))
		opsGroup.POST("/policies/:policyId/owasp-rules/:id/reset", owasprules.ResetOWASPRuleOverride(r.SystemSettings, reload))
		opsGroup.POST("/policies/:policyId/owasp-rules/batch", owasprules.BatchUpdateOWASPRules(r.SystemSettings, reload))

		opsGroup.POST("/captcha/config", captcha.UpdateCaptchaConfig(r.SystemSettings, reload))
		opsGroup.POST("/captcha/test", captcha.TestCaptcha(r.SystemSettings, deps.CaptchaMgr))

		opsGroup.POST("/page-templates/:type", pagehandler.UpdatePageTemplate(r.SystemSettings, reload))
		opsGroup.POST("/page-templates/:type/reset", pagehandler.ResetPageTemplate(r.SystemSettings, reload))
		opsGroup.POST("/page-templates/:type/preview", pagehandler.PreviewPageTemplateDraft(r.SystemSettings))

		opsGroup.POST("/chain/config", chain.UpdateChainConfig(r.SystemSettings, reload))
		opsGroup.POST("/chain/sessions/:id/delete", chain.DeleteChainSession(deps.ChainMgr))

		opsGroup.POST("/protection/:id/sensitivity", sensitivity.UpdateSensitivityConfig(r.SystemSettings, reload))

		opsGroup.POST("/protection/:id/escalation", protectescalation.UpdateEscalationConfig(r.SystemSettings, reload))
		opsGroup.POST("/escalation/status/:ip/reset", protectescalation.ResetEscalationIPStatus(deps.EscalationMgr))

		opsGroup.POST("/sites/:id/application-route-rules", rule.CreateApplicationRouteRule(r.Site, r.AppRouteRule, reload))
		opsGroup.POST("/sites/:id/application-route-rules/:rid/update", rule.UpdateApplicationRouteRule(r.Site, r.AppRouteRule, reload))
		opsGroup.POST("/sites/:id/application-route-rules/:rid/delete", rule.DeleteApplicationRouteRule(r.Site, r.AppRouteRule, reload))
		opsGroup.POST("/sites/:id/recorded-resources/clear", rule.ClearRecordedResources(r.Site, r.RecordedResource))

		opsGroup.POST("/sites/:id/error-pages", errorpage.UpdateSiteErrorPages(r.Site, reload))
		opsGroup.POST("/error-pages/preview", errorpage.PreviewErrorPage())

		opsGroup.POST("/sites/:id/access", access.SaveAccessConfig(r.AccessControl, reload))
		opsGroup.POST("/sites/:id/access/providers", access.CreateProvider(r.AccessControl, reload, deps.JWTSecret))
		opsGroup.POST("/sites/:id/access/providers/:pid/update", access.UpdateProvider(r.AccessControl, reload, deps.JWTSecret))
		opsGroup.POST("/sites/:id/access/providers/:pid/delete", access.DeleteProvider(r.AccessControl, reload))
		opsGroup.POST("/sites/:id/access/users", access.CreateUser(r.AccessControl, reload))
		opsGroup.POST("/sites/:id/access/users/:uid/update", access.UpdateUser(r.AccessControl, reload))
		opsGroup.POST("/sites/:id/access/users/:uid/delete", access.DeleteUser(r.AccessControl, reload))
		opsGroup.POST("/sites/:id/access/rules", access.CreatePathRule(r.AccessControl, reload))
		opsGroup.POST("/sites/:id/access/rules/:rid/update", access.UpdatePathRule(r.AccessControl, reload))
		opsGroup.POST("/sites/:id/access/rules/:rid/delete", access.DeletePathRule(r.AccessControl, reload))

		// 误报反馈：admin/operator 可提交与更新状态（readonly 不可写）；删除仅 admin。
		opsGroup.POST("/false-positives", event.CreateFalsePositive(r.FalsePositive, r.SecurityEvent))
		opsGroup.POST("/false-positives/:id/status", event.UpdateFalsePositiveStatus(r.FalsePositive))

		// 预置爬虫白名单（Google/Bing/Baidu/360/Yandex 等）。
		opsGroup.POST("/preset-bot-whitelist/seed", presetbots.SeedBotWhitelist(r.IPList, reload))
	}

	adminGroup := api.Group("")
	adminGroup.Use(RequireRole(auth.RoleAdmin))
	{
		adminGroup.POST("/settings", system.CreateSetting(r.SystemSettings, reload))
		adminGroup.POST("/settings/:key", system.SetSetting(r.SystemSettings, reload))
		adminGroup.POST("/settings/:key/update", system.SetSetting(r.SystemSettings, reload))
		adminGroup.POST("/settings/:key/delete", system.DeleteSetting(r.SystemSettings, reload))

		// 配置备份/恢复（高危，仅 admin）。
		adminGroup.GET("/backup/export", system.ExportBackup(deps.DB))
		adminGroup.POST("/backup/import", system.ImportBackup(deps.DB, reload, func() {
			r.CVERule.InvalidateCanonicalSnapshot()
			owasprules.InvalidateOWASPReadSnapshots(deps.DB)
			if err := dataplane.RevokeAllAccessSessions(); err != nil {
				slog.Error("[admin] revoke access sessions after backup import failed", "error", err)
			}
		}))

		adminGroup.POST("/network-config", system.UpdateNetworkConfig(r.SystemSettings, reload))
		adminGroup.POST("/network-params", system.UpdateNetworkParams(r.SystemSettings, reload))
		adminGroup.POST("/runtime-config/env-overrides", system.UpdateRuntimeConfigOverrides(r.SystemSettings, deps.DB, reload))
		adminGroup.POST("/http2-config", system.UpdateHTTP2Config(r.SystemSettings, reload))
		adminGroup.POST("/image-transform", system.UpdateImageTransformConfig(r.SystemSettings, reload))
		adminGroup.POST("/redis-config", system.UpdateRedisConfig(r.SystemSettings, deps.ReloadRedis))
		adminGroup.POST("/log-config", system.UpdateLogConfig(r.SystemSettings))
		adminGroup.POST("/tls-config", system.UpdateTLSDefaultConfig(r.SystemSettings, reload))
		adminGroup.POST("/certificates/acme/config", system.UpdateACMEConfig(r.SystemSettings, reload))
		adminGroup.GET("/certificates/acme/status", system.ACMEStatus(deps.Repos))

		adminGroup.POST("/api-keys", adminapikey.CreateAPIKey(r.AdminAPIKey, r.AdminAccount))
		adminGroup.POST("/api-keys/:id/delete", adminapikey.DeleteAPIKey(r.AdminAPIKey))

		adminGroup.POST("/admin-users", CreateAdminUser(r.AdminAccount))
		adminGroup.POST("/admin-users/:id/update-password", UpdateAdminPassword(r.AdminAccount, revokeCredentials))
		adminGroup.POST("/admin-users/:id/update-role", UpdateAdminRole(r.AdminAccount, revokeCredentials))
		adminGroup.POST("/admin-users/:id/delete", DeleteAdminUser(r.AdminAccount, revokeCredentials))

		adminGroup.POST("/drop-policy/update", drop.UpdateDropPolicy(r.SystemSettings, reload))

		adminGroup.POST("/cve-rules", cverules.CreateCVERule(r.CVERule, deps.CVEFeedMgr, reload))
		adminGroup.POST("/cve-rules/:id/update", cverules.UpdateCVERule(r.CVERule, deps.CVEFeedMgr, reload))
		adminGroup.POST("/cve-rules/:id/delete", cverules.DeleteCVERule(r.CVERule, deps.CVEFeedMgr, reload))

		// 删除误报反馈仅 admin。
		adminGroup.POST("/false-positives/:id/delete", event.DeleteFalsePositive(r.FalsePositive))
	}

	h.GET("/__owaf/pow.wasm", func(ctx context.Context, c *app.RequestContext) {
		challengepow.ServePoWWASM(c)
	})
	h.GET("/__owaf/pow_glue.js", func(ctx context.Context, c *app.RequestContext) {
		challengepow.ServePowGlueJS(c)
	})
	h.GET("/api/v1/realtime/ws", deps.Realtime.WebSocketHandler())
	h.GET("/.well-known/acme-challenge/:token", func(ctx context.Context, c *app.RequestContext) {
		token := strings.TrimSpace(c.Param("token"))
		if token == "" {
			c.Status(404)
			return
		}
		if resp, ok := deps.ACMEStore.GetChallengeResponse(token); ok {
			c.Response.Header.Set("Content-Type", "text/plain")
			c.String(200, resp)
			return
		}
		c.Status(404)
	})

	mountStaticHandler(h, deps.StaticFS)
}

func mountStaticHandler(h *server.Hertz, diskDir string) {
	webFS, err := adminweb.ResolveFS(diskDir)
	if err != nil {
		return
	}

	h.NoRoute(func(ctx context.Context, c *app.RequestContext) {
		path := string(c.Path())
		if strings.HasPrefix(path, "/api/") {
			c.JSON(404, map[string]string{"error": "endpoint not found"})
			return
		}
		serveStaticFile(c, webFS, path)
	})
}

func serveStaticFile(c *app.RequestContext, webFS fs.FS, path string) {
	data, resolvedPath, err := adminweb.ReadRouteFile(webFS, path)
	if err != nil {
		c.String(404, "not found")
		return
	}
	c.Response.Header.Set("Cache-Control", adminweb.CacheControl(resolvedPath))
	c.Response.Header.Set("Vary", "Accept-Encoding")
	// 仅在客户端声明支持时压缩，避免对老代理下发其无法解码的字节流。
	if acceptsGzip(string(c.Request.Header.Peek("Accept-Encoding"))) {
		if body, encoding := adminweb.CompressedBody(resolvedPath, data); encoding != "" {
			c.Response.Header.Set("Content-Encoding", encoding)
			data = body
		}
	}
	c.Data(200, adminweb.ContentType(resolvedPath), data)
}

/**
 * acceptsGzip 按 RFC 9110 判断 gzip 是否可接受，显式项优先于通配符。
 * 重复项采用拒绝优先；非法权重视为拒绝，避免用通配符绕过显式拒绝。
 */
func acceptsGzip(header string) bool {
	gzipSeen, gzipAllowed := false, true
	wildcardSeen, wildcardAllowed := false, true
	for _, part := range strings.Split(header, ",") {
		coding, weight, hasWeight := strings.Cut(part, ";")
		coding = strings.Trim(coding, " \t")
		isGzip := strings.EqualFold(coding, "gzip")
		if !isGzip && coding != "*" {
			continue
		}
		allowed := true
		if hasWeight {
			weight = strings.Trim(weight, " \t")
			allowed = len(weight) >= 2 && strings.EqualFold(weight[:2], "q=") && positiveEncodingQuality(weight[2:])
		}
		if isGzip {
			gzipSeen = true
			gzipAllowed = gzipAllowed && allowed
		} else {
			wildcardSeen = true
			wildcardAllowed = wildcardAllowed && allowed
		}
	}
	if gzipSeen {
		return gzipAllowed
	}
	return wildcardSeen && wildcardAllowed
}

/** positiveEncodingQuality 严格校验 RFC 9110 第 12.4.2 节的 qvalue，并判断其是否非零。 */
func positiveEncodingQuality(value string) bool {
	if len(value) == 0 || len(value) > 5 || (value[0] != '0' && value[0] != '1') {
		return false
	}
	if len(value) > 1 && value[1] != '.' {
		return false
	}
	positive := value[0] == '1'
	for i := 2; i < len(value); i++ {
		if value[i] < '0' || value[i] > '9' || (value[0] == '1' && value[i] != '0') {
			return false
		}
		positive = positive || value[i] != '0'
	}
	return positive
}
