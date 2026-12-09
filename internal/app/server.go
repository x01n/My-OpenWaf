package app

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/cloudwego/hertz/pkg/app"
	"github.com/cloudwego/hertz/pkg/app/server"
	"github.com/cloudwego/hertz/pkg/common/config"
	"github.com/cloudwego/hertz/pkg/common/hlog"
	"github.com/cloudwego/hertz/pkg/common/tracer/stats"
	hertznet "github.com/cloudwego/hertz/pkg/network"
	"github.com/cloudwego/hertz/pkg/network/standard"
	rueidis "github.com/redis/rueidis"
	shconfig "github.com/x01n/http2/config"
	shfactory "github.com/x01n/http2/factory"
	"golang.org/x/crypto/hkdf"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	acmepkg "My-OpenWaf/internal/acme"
	"My-OpenWaf/internal/admin"
	"My-OpenWaf/internal/admin/auth"
	adminsystem "My-OpenWaf/internal/admin/system"
	admindashboard "My-OpenWaf/internal/admin/system/dashboard"
	adminrealtime "My-OpenWaf/internal/admin/system/realtime"
	"My-OpenWaf/internal/cache"
	"My-OpenWaf/internal/core"
	"My-OpenWaf/internal/core/engine"
	"My-OpenWaf/internal/core/health"
	"My-OpenWaf/internal/core/lifecycle"
	coreredis "My-OpenWaf/internal/core/redis"
	"My-OpenWaf/internal/dataplane"
	dpmetrics "My-OpenWaf/internal/dataplane/metrics"
	dptlsfp "My-OpenWaf/internal/dataplane/tlsfp"
	"My-OpenWaf/internal/imagery"
	"My-OpenWaf/internal/netcfg"
	"My-OpenWaf/internal/observability"
	"My-OpenWaf/internal/pkg/logger"
	"My-OpenWaf/internal/pkg/memreclaim"
	"My-OpenWaf/internal/proxy"
	proxytransport "My-OpenWaf/internal/proxy/transport"
	snapshotpkg "My-OpenWaf/internal/snapshot"
	"My-OpenWaf/internal/store"
	authstore "My-OpenWaf/internal/store/auth"
	"My-OpenWaf/internal/store/iplist"
	"My-OpenWaf/internal/store/repository"
	"My-OpenWaf/internal/tlsmeta"
	"My-OpenWaf/internal/upstream"
	"My-OpenWaf/internal/waf/antireplay"
	"My-OpenWaf/internal/waf/bot/geoip"
	"My-OpenWaf/internal/waf/bot/tlsfp"
	"My-OpenWaf/internal/waf/challenge"
	"My-OpenWaf/internal/waf/cve"
	"My-OpenWaf/internal/waf/drop"
	"My-OpenWaf/internal/waf/escalation"
	"My-OpenWaf/internal/waf/iprep"
	"My-OpenWaf/internal/waf/jsplugin"
	"My-OpenWaf/internal/waf/luaplugin"
	"My-OpenWaf/internal/waf/owasp"
	"My-OpenWaf/internal/waf/ratelimit"
	"My-OpenWaf/internal/waf/threatintel"
)

var selfSignedCache = acmepkg.NewSelfSignedCache()

/**
 * dataPlaneTracer 是注册到全部数据面监听上的 Hertz Tracer，nil 表示不采集。
 *
 * 它是包级状态而不是 buildDataServerWithHTTP3Plans 的形参：该函数的调用点有近百处
 * （生产 2 处、测试 90 余处），加形参会强迫所有测试调用点改签名，而遥测是进程级开关，
 * 与单次建监听无关。与 selfSignedCache 同属"进程内共享的监听期资源"。
 *
 * 该变量在 Run 启动阶段写入后即只读；不用 atomic 是刻意的——tracer 的值在监听开始
 * 服务前就已确定，若真出现并发写，那本身就是启动顺序错误，应当被 race detector 抓到。
 */
var dataPlaneTracer *observability.HTTPTrace

/**
 * httpTraceLevel 把配置里的级别字符串映射为 Hertz 的事件级别。
 *
 * 取值已在 LoadConfigFromEnv 校验过（非 base/detailed 会回退到默认值并告警），
 * 因此这里只做映射，不做二次校验。
 *
 * @param level 配置级别：base 或 detailed。
 * @return 对应的 Hertz 事件级别。
 */
func httpTraceLevel(level string) stats.Level {
	if level == "base" {
		return stats.LevelBase
	}
	return stats.LevelDetailed
}

func http2ServerFactoryOptions(cfg snapshotpkg.HTTP2Config) []shconfig.Option {
	// MaxHandlers 刻意不在这个列表里：上游 x01n/http2@v0.3.0 的
	// config.MaxHandlers 只有字段声明（标注 TODO: implement），server 端没有
	// 任何消费点，传进去也只是死配置。实际限制由数据面 handler 闸门承担，
	// 见 buildDataServerWithHTTP3Plans 中的 NewMaxHandlerLimiter。
	return []shconfig.Option{
		shconfig.WithReadTimeout(time.Duration(cfg.ReadTimeoutSeconds) * time.Second),
		shconfig.WithDisableKeepAlive(cfg.DisableKeepalive),
		shconfig.WithPermitProhibitedCipherSuites(cfg.PermitProhibitedCipherSuites),
		shconfig.WithMaxConcurrentStreams(cfg.MaxConcurrentStreams),
		shconfig.WithMaxReadFrameSize(cfg.MaxReadFrameSize),
		shconfig.WithIdleTimeout(time.Duration(cfg.IdleTimeoutSeconds) * time.Second),
		shconfig.WithMaxUploadBufferPerConnection(cfg.MaxUploadBufferPerConnection),
		shconfig.WithMaxUploadBufferPerStream(cfg.MaxUploadBufferPerStream),
		shconfig.WithServerMaxHeaderListSize(uint32(cfg.MaxHeaderBytes + cfg.MaxHeaderFields*32)),
		shconfig.WithServerMaxHeaderFields(cfg.MaxHeaderFields),
	}
}

func buildRateLimiterBackend(client rueidis.Client, prefix string, windowSec, maxReqs int, enabled bool) ratelimit.RateLimiterBackend {
	if rl := ratelimit.NewRedisRateLimiter(client, prefix, windowSec, maxReqs, enabled); rl != nil {
		return rl
	}
	return ratelimit.NewRateLimiter(windowSec, maxReqs, enabled)
}

func effectiveHTTP2Config(sn *snapshotpkg.Snapshot) snapshotpkg.HTTP2Config {
	if sn == nil {
		return snapshotpkg.DefaultHTTP2Config()
	}
	return sn.HTTP2Config
}

/**
 * applyLogConfig 用 log_config 设置行重建日志器，并把着色模式一并注入。
 *
 * 着色模式来自 core.Config（环境变量与逐键覆盖表在那里汇合）：log_config
 * 设置行没有这个字段，它只在这里与 /api/v1/log-config 的保存路径上被重建。
 *
 * @param repo      系统设置仓储；nil 或没有设置行时按环境变量重建。
 * @param colorMode 着色模式：on / off / auto。
 */
func applyLogConfig(repo *repository.SystemSettingsRepo, colorMode string) {
	raw := ""
	if repo != nil {
		if value, err := repo.Get("log_config"); err == nil {
			raw = strings.TrimSpace(value)
		}
	}
	if raw == "" {
		// 没有设置行且着色模式也没有被接管：保持 init() 已经装配好的日志器不动。
		// 这里刻意不做「按环境变量重建一次」——那会白白关闭并重开一次日志文件，
		// 而结果与 init() 完全一致。
		if colorMode == "" || colorMode == "auto" {
			return
		}
		// 着色模式被覆盖表接管：级别 / 文件 / 镜像三项仍跟随环境变量。
		logger.Configure(logger.Config{
			Level:      os.Getenv("MY_OPENWAF_LOG_LEVEL"),
			FilePath:   os.Getenv("MY_OPENWAF_LOG_FILE"),
			AlsoStdout: os.Getenv("MY_OPENWAF_LOG_ALSO_STDOUT") == "1",
			Color:      colorMode,
		})
		return
	}
	var cfg struct {
		Level      string `json:"level"`
		FilePath   string `json:"file_path"`
		AlsoStdout bool   `json:"also_stdout"`
	}
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		return
	}
	logger.Configure(logger.Config{Level: cfg.Level, FilePath: cfg.FilePath, AlsoStdout: cfg.AlsoStdout, Color: colorMode})
}

func adminPasswordMinLength(repo *repository.SystemSettingsRepo) int {
	cfg := store.DefaultProtectionConfig()
	if repo != nil {
		if raw, err := repo.Get("protection"); err == nil && strings.TrimSpace(raw) != "" {
			_ = json.Unmarshal([]byte(raw), &cfg)
		}
	}
	if cfg.LoginMinPasswordLength <= 0 {
		return store.DefaultProtectionConfig().LoginMinPasswordLength
	}
	return cfg.LoginMinPasswordLength
}

func ResetAdminPassword(args []string) error {
	username := "admin"
	passwordArgs := args
	if len(args) == 2 {
		username = args[0]
		passwordArgs = args[1:]
	}
	if len(passwordArgs) != 1 || strings.TrimSpace(passwordArgs[0]) == "" {
		return fmt.Errorf("usage: reset-admin-password [username] <new-password>")
	}

	rt, err := core.NewRuntime(context.Background())
	if err != nil {
		return fmt.Errorf("core init failed: %w", err)
	}
	defer func() { _ = rt.Close() }()

	if err := store.AutoMigrate(rt.DB); err != nil {
		return fmt.Errorf("auto migrate failed: %w", err)
	}

	repo := repository.NewAdminAccountRepo(rt.DB)
	account, err := repo.GetByUsername(username)
	if err != nil {
		return fmt.Errorf("load admin account %q: %w", username, err)
	}
	if account == nil {
		return fmt.Errorf("admin account %q does not exist", username)
	}
	settingsRepo := repository.NewSystemSettingsRepo(rt.DB)
	minLength := adminPasswordMinLength(settingsRepo)
	if len([]rune(passwordArgs[0])) < minLength {
		return fmt.Errorf("new password is shorter than login_min_password_length %d", minLength)
	}
	if err := repo.UpdatePassword(username, passwordArgs[0]); err != nil {
		return fmt.Errorf("reset admin password failed: %w", err)
	}
	fmt.Fprintf(os.Stdout, "Admin password reset successfully for %s\n", username)
	return nil
}

func Run() {
	hlog.SetLevel(hlog.LevelFatal)
	log := logger.New("app")
	ctx, stopBackground := context.WithCancel(context.Background())
	defer stopBackground()
	acmeCtx, cancelACME := context.WithCancel(ctx)
	defer cancelACME()

	rt, err := core.NewRuntime(ctx)
	if err != nil {
		log.Error("core init failed", slog.Any("err", err))
		os.Exit(1)
	}
	defer func() { _ = rt.Close() }()

	if err := store.AutoMigrate(rt.DB); err != nil {
		log.Error("auto migrate failed", slog.Any("err", err))
		os.Exit(1)
	}
	if err := owasp.ReconcileBuiltinCatalog(rt.DB); err != nil {
		log.Error("reconcile OWASP catalog failed", slog.Any("err", err))
		os.Exit(1)
	}
	if err := cve.ReconcileBuiltinCatalog(rt.DB); err != nil {
		log.Error("reconcile CVE catalog failed", slog.Any("err", err))
		os.Exit(1)
	}
	if err := store.AutoMigrateLogsDeferred(rt.LogDB); err != nil {
		log.Error("log auto migrate failed", slog.Any("err", err))
		os.Exit(1)
	}

	seedLog := logger.New("seed")
	password, err := authstore.SeedDefaults(rt.DB, rt.Config.AdminBind, seedLog)
	if err != nil {
		log.Error("seed defaults failed", slog.Any("err", err))
		os.Exit(1)
	}
	if password != "" {
		logger.Banner(
			"FIRST RUN — save these credentials (shown only once)",
			"",
			"  Admin Username : admin",
			"  Admin Password : "+password,
			"",
		)
	}

	// 构建快照前先解析持久化进程密钥，否则动态防护会退化到
	// 那份确定性的公开密钥材料上。
	jwtSecret, err := resolveJWTSecret(rt)
	if err != nil {
		log.Error("resolve persistent JWT secret failed", slog.Any("err", err))
		os.Exit(1)
	}
	if err := rt.SetSnapshotDynamicKeyBase(deriveDynamicProtectionKeyBase(jwtSecret)); err != nil {
		log.Error("configure snapshot dynamic protection key failed", slog.Any("err", err))
		os.Exit(1)
	}
	if err := rt.ReloadSnapshot(); err != nil {
		log.Error("initial snapshot build failed", slog.Any("err", err))
		os.Exit(1)
	}

	// 由 JWT 密钥派生挑战 cookie 密钥，使其在重启后保持稳定。
	challenge.SetChallengeSecret(jwtSecret)

	repos := repository.NewWithLogDB(rt.DB, rt.LogDB)
	repos.CVERule.MarkBuiltinCatalogReady()
	applyLogConfig(repos.SystemSettings, rt.Config.LogColor)
	redisKV := cache.NewRedisKV(rt.Redis)
	rt.RedisKV = redisKV

	var runtimeStateMu sync.RWMutex
	runtimeState := func() (core.Config, bool) {
		runtimeStateMu.RLock()
		cfg := rt.Config
		redisEnabled := rt.Redis != nil
		runtimeStateMu.RUnlock()
		return cfg, redisEnabled
	}

	// 计数缓存：减少 access_logs/security_events 上昂贵的 COUNT(*) 查询。
	queryCache := cache.NewQueryCache(5 * time.Second)
	defer queryCache.Close()
	repos.AccessLog.SetCountCache(queryCache)
	repos.SecurityEvent.SetCountCache(queryCache)
	repos.DropEvent.SetCountCache(queryCache)

	// 热缓存：Redis 支撑的读穿透缓存，面向热点数据与大结果集。
	hotCache := cache.NewHotCache(rt.Redis, logger.New("hotcache"))
	repos.SetHotCache(hotCache)

	// 写队列：由单个 goroutine 异步批处理全部 DB 变更，合并高频操作以降低锁竞争。
	// 容量与批大小从 rt.Config.Queue 注入，与 observability 包内的硬上限对齐。
	writeQueue := observability.NewWriteQueueWithOptions(rt.LogDB, logger.New("writequeue"), observability.WriteQueueOptions{
		Capacity:      rt.Config.Queue.WriteQueueCapacity,
		BatchSize:     rt.Config.Queue.WriteQueueBatchSize,
		BatchInterval: rt.Config.Queue.WriteQueueInterval,
	})
	defer writeQueue.Close()
	repos.SetWriteQueue(writeQueue)

	// 统一写入器：单个 goroutine 抽干全部可观测性通道，
	// 在一个 DB 事务里落盘，消除 SQLite 写锁竞争。
	// 容量、批大小、flush 周期全部从 rt.Config.Queue 注入。
	unifiedWriter := observability.NewUnifiedWriterWithOptions(rt.LogDB, logger.New("writer"), observability.UnifiedWriterOptions{
		EventBufferSize:      rt.Config.Queue.EventBufferSize,
		DropBufferSize:       rt.Config.Queue.DropBufferSize,
		BatchSize:            rt.Config.Queue.BatchSize,
		FlushInterval:        rt.Config.Queue.FlushInterval,
		SlowLogGrace:         rt.Config.Queue.SlowLogGraceDuration,
		SlowLogGraceDisabled: rt.Config.Queue.SlowLogGraceDisabled,
	})
	unifiedWriter.SetRedis(rt.Redis)
	unifiedWriter.SetCountCacheInvalidator(queryCache)
	unifiedWriter.SetFingerprintCacheInvalidator(repos.AccessLog)
	defer unifiedWriter.Close()

	// 事件归档器（按保留策略自动清理安全事件、访问日志与 drop 事件）。
	// 每轮清理后还会做轻量的 SQLite planner/WAL 维护，或对原生后端执行服务侧优化。
	archiver := observability.NewArchiver(rt.LogDB, repos.SecurityEvent, repos.AccessLog, repos.DropEvent, logger.New("archiver"), 30)
	archiver.SetSettingsRepo(repos.SystemSettings)
	archiver.SetSyncLogRepo(repos.ThreatIntelSyncLog)
	archiver.SetBotScoreRepo(repos.BotScore)
	defer archiver.Close()

	responseCache := cache.NewResponseCache(rt.Config.ResponseCacheMB, rt.Config.ResponseCacheTTLSec)
	defer responseCache.Close()
	proxy.SetRequestDecompressionMaxBytes(rt.Config.RequestDecompressionMaxBytes)
	proxy.SetResponseDecompressionMaxBytes(rt.Config.ResponseDecompressionMaxBytes)
	// 高并发峰值后周期性将空闲 heap 归还 OS，降低 RSS 粘滞。
	stopMemReclaim := memreclaim.Start(memreclaim.Config{Logger: logger.New("memreclaim")})
	defer stopMemReclaim()

	// 数据面指标（所有数据监听共享）。
	metrics := dpmetrics.NewMetrics()
	upstreamPool := upstream.NewPool()
	upstreamPool.StartWithResult(ctx, func() []string {
		if sn := rt.Snapshot.Load(); sn != nil {
			return snapshotUpstreams(sn)
		}
		return nil
	}, 10*time.Second, upstream.HTTPProbeWithResult(2*time.Second))

	// 频率限制器——按快照中的保护设置配置。
	sn := rt.Snapshot.Load()
	var prot store.ProtectionConfig
	if sn != nil {
		prot = sn.Protection
	}
	reqRL := ratelimit.NewDynamicRateLimiter(buildRateLimiterBackend(rt.Redis, "openwaf:request", prot.RequestRateLimitWindow, prot.RequestRateLimitMax, prot.RequestRateLimitEnabled))
	errRL := ratelimit.NewDynamicRateLimiter(buildRateLimiterBackend(rt.Redis, "openwaf:error", prot.ErrorRateLimitWindow, prot.ErrorRateLimitMax, prot.ErrorRateLimitEnabled))
	defer reqRL.Close()
	defer errRL.Close()

	// IP 信誉库（黑名单 + 白名单 + 自动封禁）。
	ipRep := iprep.NewIPReputation()
	defer ipRep.Close()
	loadIPLists(ipRep, repos.IPList)
	ipRep.ConfigureAutoBan(prot.AutoBanEnabled, prot.AutoBanThreshold, prot.AutoBanWindow, prot.AutoBanDuration)
	ipRep.ConfigureAutoBanAction(prot.AutoBanAction)

	eng := engine.New(rt.Snapshot, reqRL, errRL, ipRep)

	// 自定义 Lua 策略引擎：脚本由 snapshot 在构建期编译，此处只负责持有与热替换。
	// KV 复用 RedisKV，Redis 不可用时脚本侧 kv.available() 返回 false，
	// 策略降级而非站点不可用。
	luaEngine := luaplugin.NewEngine(rt.RedisKV, logger.New("lua_plugin"))
	luaEngine.SetExecutionConcurrency(rt.Config.LuaPluginPoolSize, 0)
	eng.SetLuaPlugins(luaEngine)

	// QuickJS engine 是进程生命周期资源。脚本集合由 immutable snapshot 持有，
	// reload 到零脚本时仍需保留执行器，避免已取得旧 snapshot 的在途请求失去
	// 与该代脚本配套的 runtime。默认构建未启用 QuickJS 时，空脚本集合不会触发创建。
	var jsEngine *jsplugin.Engine
	var jsEngineMu sync.Mutex
	ensureJSEngine := func(scripts []*jsplugin.Script) error {
		jsEngineMu.Lock()
		defer jsEngineMu.Unlock()
		current, err := ensureJSPluginEngine(jsEngine, scripts, rt.RedisKV, rt.Config.JSPluginPoolSize)
		if err != nil {
			return err
		}
		jsEngine = current
		return nil
	}
	loadJSEngine := func() *jsplugin.Engine {
		jsEngineMu.Lock()
		defer jsEngineMu.Unlock()
		if jsEngine != nil {
			return jsEngine
		}
		current, err := ensureJSPluginEngineForDryRun(nil, rt.RedisKV, rt.Config.JSPluginPoolSize)
		if err != nil {
			return nil
		}
		jsEngine = current
		eng.SetJSPlugins(current)
		return jsEngine
	}
	if sn := rt.Snapshot.Load(); sn != nil {
		if err := ensureJSEngine(sn.JSPlugins); err != nil {
			log.Error("create JavaScript plugin engine failed", slog.Any("err", err))
			os.Exit(1)
		}
	}
	if jsEngine != nil {
		eng.SetJSPlugins(jsEngine)
	}
	defer func() {
		if jsEngine != nil {
			if err := jsEngine.Close(); err != nil {
				log.Warn("close JavaScript plugin engine failed", slog.Any("err", err))
			}
		}
	}()
	cveFeedInterval, err := time.ParseDuration(rt.Config.CVE.FeedInterval)
	if err != nil || cveFeedInterval <= 0 {
		cveFeedInterval = 6 * time.Hour
	}
	cveFeedMgr := cve.NewCVEFeedManagerWithFeed(rt.DB, eng.CVEDetector(), cveFeedInterval, rt.Config.CVE.NVDAPIKey, rt.Config.CVE.AutoApprove, rt.Config.CVE.FeedEnabled, logger.New("cve_feed"))
	cveFeedMgr.Start()
	defer cveFeedMgr.Stop()

	// Drop 执行器（TCP 连接关闭策略）。
	dropCfg := loadDropPolicy(repos.SystemSettings, rt.Config.Drop)
	dropExec := drop.NewDropExecutor(dropCfg.Enabled, logger.New("drop"))
	eng.SetDropExecutor(dropExec)

	// 供 bot 两阶段评分使用的 GeoIP 解析器（库文件缺失时优雅降级）。
	var geoResolver *geoip.MaxMindResolver
	botCfg := rt.Config.Bot
	// loadedGeoIPPath 记录 resolver 当前打开的库路径，供 reload 时判断是否需要换库。
	loadedGeoIPPath := botCfg.GeoIPDBPath
	if botCfg.Enabled {
		geoResolver = geoip.NewMaxMindResolver(botCfg.GeoIPDBPath, botCfg.GeoIPDBPath, botCfg)
		// 持有 city/asn 两个 maxminddb 文件句柄，与本函数里其余资源一样在退出时释放。
		// 放在这里而不是函数开头：Close 会取锁，nil 接收者会 panic。
		defer geoResolver.Close()
		eng.SetGeoResolver(geoResolver, botCfg.ScoreThreshold)
		// 同时设置全局 GeoResolver，使任意位置的 LookupGeo 都可用。
		geoip.SetGeoResolver(geoResolver)
	}

	configSyncLog := logger.New("config_sync")
	var configSyncMu sync.RWMutex
	var configSync *coreredis.ConfigSync

	// Prometheus 兼容的指标收集器。
	promMetrics := observability.NewMetrics()
	if rt.Config.HTTPTrace.Enabled {
		dataPlaneTracer = observability.NewHTTPTrace(httpTraceLevel(rt.Config.HTTPTrace.Level))
		promMetrics.SetHTTPTraceStatsProvider(dataPlaneTracer)
		log.Info("HTTP trace telemetry enabled",
			slog.String("level", rt.Config.HTTPTrace.Level),
			slog.String("metrics_path", "/metrics"))
	}
	promMetrics.SetUnifiedWriterStatsProvider(unifiedWriter)
	promMetrics.SetWriteQueueStatsProvider(writeQueue)
	promMetrics.SetDataPlaneMetricsProvider(func() observability.DataPlaneMetricsSnapshot {
		s := metrics.Summary()
		return observability.DataPlaneMetricsSnapshot{
			QPS1s:         s.QPS1s,
			QPS5s:         s.QPS5s,
			RequestsTotal: s.ReqTotal,
			Status2xx:     s.Status2xx,
			Status4xx:     s.Status4xx,
			Status5xx:     s.Status5xx,
			WAFBlocks:     s.WAFBlocks,
			WAFObserves:   s.WAFObserves,
			BuiltinHits:   s.BuiltinHits,
			// 检测降级计数：并发上限生效时唯一能解释「检测变弱」的指标。
			DetectionDegraded: s.DetectionDegraded,
			// 入站连接上限拒绝数：限流生效与内核/上游故障的区分信号。
			InboundConnectionsRejected: s.InboundConnectionsRejected,
			// HTTP/2 handler 并发闸门拒绝数：max_handlers 生效的区分信号。
			HTTP2HandlersRejected: s.HTTP2HandlersRejected,
			UptimeSec:             s.UptimeSec,
			UniqueIPs:             s.UniqueIPs,
			AttackIPs:             s.AttackIPs,

			WebSocketConnectionsTotal:    s.WebSocketConnectionsTotal,
			WebSocketConnectionsActive:   s.WebSocketConnectionsActive,
			WebSocketConnectionsRejected: s.WebSocketConnectionsRejected,
			WebSocketMessagesInspected:   s.WebSocketMessagesInspected,
			WebSocketInspectHits:         s.WebSocketInspectHits,
			WebSocketTruncated:           s.WebSocketTruncated,
			WebSocketDeflateFailures:     s.WebSocketDeflateFailures,
			WebSocketResponseObserves:    s.WebSocketResponseObserves,
		}
	})
	promMetrics.SetUpstreamMetricsProvider(func() observability.UpstreamMetricsSnapshot {
		states := upstreamPool.Snapshot()
		snapshot := observability.UpstreamMetricsSnapshot{
			KnownCount: int64(len(states)),
		}
		var latencySum int64
		var latencyTargets int64
		for _, st := range states {
			if st.Healthy {
				snapshot.HealthyCount++
			} else {
				snapshot.UnhealthyCount++
			}
			if !st.CheckedAt.IsZero() {
				snapshot.CheckedCount++
			}
			if st.LatencySamples > 0 {
				snapshot.LatencySamples += st.LatencySamples
				latencyTargets++
				latencySum += st.AverageLatencyMs
				if st.LastLatencyMs > snapshot.MaxLastLatencyMs {
					snapshot.MaxLastLatencyMs = st.LastLatencyMs
				}
			}
		}
		if latencyTargets > 0 {
			snapshot.AverageLatencyMs = float64(latencySum) / float64(latencyTargets)
		}
		return snapshot
	})
	// 出站请求净化器计数：畸形头被丢、裸 '%' 被转义都不会让请求失败，因此
	// 没有这三个计数器时，这类客户端流量在 /metrics 上不可见。
	promMetrics.SetUpstreamRequestGuardStatsProvider(func() observability.UpstreamRequestGuardStatsSnapshot {
		s := proxy.UpstreamRequestGuardSnapshot()
		return observability.UpstreamRequestGuardStatsSnapshot{
			DroppedHeaderNames:         s.DroppedHeaderNames,
			DroppedHeaderValues:        s.DroppedHeaderValues,
			SanitizedPaths:             s.SanitizedPaths,
			DroppedSecurityHeaderNames: s.DroppedSecurityHeaderNames,
		}
	})
	// 缓存命中率指标：汇总各缓存层的 hits/misses，通过 /metrics 暴露。
	promMetrics.SetCacheStatsProvider(func() []observability.CacheLayerStats {
		qcHits, qcMisses := queryCache.HitStats()
		hcHits, hcMisses := hotCache.HitStats()
		rcHits, rcMisses := responseCache.HitStats()
		return []observability.CacheLayerStats{
			{Name: "query", Hits: qcHits, Misses: qcMisses},
			// hot 层走 Redis，故障（不可达/超时）与「键不存在」分开计数，
			// 便于区分「缓存未命中」与「依赖不可用导致穿透」。
			{Name: "hot", Hits: hcHits, Misses: hcMisses, Errors: hotCache.ErrorCount()},
			{Name: "response", Hits: rcHits, Misses: rcMisses},
		}
	})
	// Lua 策略脚本指标：脚本失败/超时只写日志就静默跳过，没有指标就无法告警。
	// 这里做单位换算与结构适配，observability 不反向依赖 luaplugin。
	promMetrics.SetLuaScriptStatsProvider(func() []observability.LuaScriptStats {
		stats := luaEngine.Stats()
		out := make([]observability.LuaScriptStats, 0, len(stats))
		for _, s := range stats {
			out = append(out, observability.LuaScriptStats{
				Name:          s.Name,
				Stage:         s.Stage,
				Runs:          s.Runs,
				Failures:      s.Failures,
				Timeouts:      s.Timeouts,
				AvgDurationMs: float64(s.AvgTime.Nanoseconds()) / 1e6,
			})
		}
		return out
	})
	// 图像转换指标：其中 openwaf_imagery_webp_dynamic_available 是 libwebp
	// 装载失败的唯一信号——webp 包加载不到共享库时会静默退回纯 Go 转译路径，
	// 功能照常、只是慢数倍，没有这条 gauge 就无法在部署侧发现。
	promMetrics.SetImageTransformStatsProvider(func() observability.ImageTransformStatsSnapshot {
		m := imagery.Metrics()
		return observability.ImageTransformStatsSnapshot{
			WebPDynamicAvailable: m.WebPDynamicAvailable,
			Applied:              m.Applied,
			Skipped:              m.Skipped,
			TimedOut:             m.TimedOut,
			GateLimit:            m.GateLimit,
			GateInUse:            m.GateInUse,
			GateSkipped:          m.GateSkipped,
		}
	})

	hc := health.New(rt.DB, rt.Snapshot)
	lm := lifecycle.New(log)
	hc.SetReadyFunc(lm.Ready)

	dpLog := logger.New("dataplane")

	// 挑战管理器：CAPTCHA、Shield（5 秒盾）、Chain。
	// 三者都会启动内存态会话清理协程，必须随进程优雅关闭一并停止。
	captchaMgr := challenge.NewCaptchaManager(rt.Redis, time.Duration(prot.CaptchaTimeout)*time.Second)
	defer captchaMgr.Close()

	// 初始化 go-captcha 高级验证码（点击/滑动/旋转）
	goCaptchaCfg := challenge.DefaultGoCaptchaConfig()
	// 目录来自 core.Config：环境变量与逐键覆盖表都在那里汇合，这里不再各自读一遍环境。
	if dir := rt.Config.CaptchaDir; dir != "" {
		goCaptchaCfg.ResourceDir = dir
	}
	goCaptchaProvider := challenge.NewGoCaptchaProvider(goCaptchaCfg, logger.New("gocaptcha"))
	captchaMgr.SetGoCaptchaProvider(goCaptchaProvider)

	shieldMgr := challenge.NewShieldManager(captchaMgr, rt.Redis, prot.ShieldDifficulty)
	defer shieldMgr.Close()
	chainMgr := challenge.NewChainChallengeManager(captchaMgr, rt.Redis)
	defer chainMgr.Close()

	// 防重放 nonce 防护管理器。
	antiReplayMgr := antireplay.NewAntiReplayManager("", rt.Redis, 5*time.Minute)
	eng.SetAntiReplayManager(antiReplayMgr)

	tokenMgr := auth.NewTokenManager(jwtSecret, rt.DB)
	defer tokenMgr.Close()
	// 就绪判定必须包含持久化 JWT 黑名单。黑名单若加载失败，
	// 中间件按失败关闭处理，实例不得对外声明自己已就绪、
	// 可以接收需要鉴权的流量。
	hc.SetReadyFunc(func() bool { return lm.Ready() && tokenMgr.Ready() })
	bruteForce := auth.NewBruteForceDetector(prot.LoginMaxAttempts, time.Duration(prot.LoginLockoutMinutes)*time.Minute)
	defer bruteForce.Close()
	sessionMgr := auth.NewSessionManager(rt.DB)
	defer sessionMgr.Close()

	// 升级（step-up 响应）管理器。
	escalationMgr := escalation.NewEscalationManager(rt.Redis)
	applyProtectionRuntimeConfig := func(p store.ProtectionConfig) {
		reqRL.Reconfigure(p.RequestRateLimitWindow, p.RequestRateLimitMax, p.RequestRateLimitEnabled)
		errRL.Reconfigure(p.ErrorRateLimitWindow, p.ErrorRateLimitMax, p.ErrorRateLimitEnabled)
		ipRep.ConfigureAutoBan(p.AutoBanEnabled, p.AutoBanThreshold, p.AutoBanWindow, p.AutoBanDuration)
		ipRep.ConfigureAutoBanAction(p.AutoBanAction)
		captchaMgr.SetTimeout(time.Duration(p.CaptchaTimeout) * time.Second)
		shieldMgr.SetConfig(challenge.ShieldConfig{
			Difficulty:           p.ShieldDifficulty,
			TimeoutSecs:          p.ShieldTimeoutSecs,
			AutoStartDelay:       p.ShieldAutoStartDelay,
			MaxRetries:           p.ShieldMaxRetries,
			EnvStrictness:        p.ShieldEnvStrictness,
			RequireHTTP2:         p.ShieldRequireHTTP2,
			RequireHTTP3:         p.ShieldRequireHTTP3,
			AllowHTTP1:           p.ShieldAllowHTTP1,
			EnableJSChallenge:    p.ShieldEnableJSChallenge,
			EnableEnvCheck:       p.ShieldEnableEnvCheck,
			EnableDevToolsDetect: p.ShieldEnableDevTools,
		})
		chainMgr.ReconfigureWithCaptchaType(parseChainSteps(p.ChainSteps), p.ShieldDifficulty, challenge.CaptchaType(p.CaptchaType))
		bruteForce.Reconfigure(p.LoginMaxAttempts, time.Duration(p.LoginLockoutMinutes)*time.Minute)
		runtimeCfg, _ := runtimeState()
		dropPolicy := loadDropPolicy(repos.SystemSettings, runtimeCfg.Drop)
		dropExec.Reconfigure(dropPolicy.Enabled)
		eng.SetBotThreshold(dropPolicy.BotScoreThreshold)

		// 把管理界面保存的 GeoIP 配置同步给 resolver。不做这一步的话，
		// UI 上的高风险国家 / 机房 ASN / VPN ASN 保存成功却永远不生效。
		if geoResolver != nil {
			geoCfg := loadBotGeoConfig(repos.SystemSettings, runtimeCfg.Bot)
			// 换库要重新打开 mmap 文件，只在路径真的变了时做。
			if geoCfg.GeoIPDBPath != loadedGeoIPPath {
				geoResolver.Reload(geoCfg.GeoIPDBPath, geoCfg.GeoIPDBPath)
				loadedGeoIPPath = geoCfg.GeoIPDBPath
			}
			geoResolver.UpdateConfig(geoCfg)
		}
		if p.EscalationEnabled {
			steps := p.GetEscalationSteps()
			wafSteps := make([]escalation.EscalationStep, len(steps))
			for i, s := range steps {
				wafSteps[i] = escalation.EscalationStep{Threshold: s.Threshold, Action: s.Action}
			}
			escalationMgr.SetDefaultConfig(escalation.EscalationConfig{
				Enabled:    true,
				WindowSecs: p.EscalationWindowSecs,
				Steps:      wafSteps,
			})
		} else {
			escalationMgr.SetDefaultConfig(escalation.EscalationConfig{Enabled: false})
		}
	}
	applyProtectionRuntimeConfig(prot)
	eng.SetEscalationManager(escalationMgr)
	defer escalationMgr.Close()

	// resourceAggregator 将 AppRoute 命中在内存中按资源唯一键聚合后批量落库，
	// 替代每命中一次 spawn goroutine + 同步 Upsert，显著降低高频写放大与 CPU 占用。
	resourceAggregator := dataplane.NewRecordedResourceAggregator(repos.RecordedResource, logger.New("resource-agg"))
	resourceAggregator.SetRedis(redisKV)
	defer resourceAggregator.Close()
	// 采样率来自 core.Config.AccessLogSamplingRate：环境变量与逐键覆盖表都在那里汇合。
	samplingRate := rt.Config.AccessLogSamplingRate

	// dataListenerOpts 保存创建数据面 handler 时的共享选项。
	dataplane.SetAccessStoreRedisClients(rt.Redis)
	dpOpts := dataplane.Options{
		Holder:                rt.Snapshot,
		Engine:                eng,
		Metrics:               metrics,
		Writer:                unifiedWriter,
		ResponseCache:         responseCache,
		AccessLogSamplingRate: samplingRate,
		Log:                   dpLog,
		CaptchaManager:        captchaMgr,
		ShieldManager:         shieldMgr,
		ChainManager:          chainMgr,
		ResourceAggregator:    resourceAggregator,
		Upstreams:             upstreamPool,
		AccessControlRepo:     repos.AccessControl,
		JWTSecret:             jwtSecret,
	}

	// reconcileListeners 对比当前监听与快照，按需启停。
	// 它同时检测 bind 级别的监听漂移，并自动重启受影响的监听。
	reconcileListeners := func() {
		newSn := rt.Snapshot.Load()
		if newSn == nil {
			return
		}

		type desiredEntry struct {
			siteRT snapshotpkg.SiteRuntime
			tag    string
		}
		desired := make(map[string]desiredEntry)
		for _, siteRT := range listenerRuntimesByBind(newSn) {
			name := siteListenerName(siteRT.Bind)
			desired[name] = desiredEntry{
				siteRT: siteRT,
				tag:    siteListenerFingerprint(siteRT.Bind, newSn),
			}
		}
		desiredH3 := buildHTTP3ServerPlans(newSn)

		for _, name := range lm.Names() {
			if !strings.HasPrefix(name, "h3:") {
				continue
			}
			plan, wantExists := desiredH3[name]
			if !wantExists {
				log.Info("removing stale HTTP/3 listener", slog.String("name", name))
				lm.Remove(name)
				continue
			}
			if lm.Tag(name) != plan.Tag {
				log.Info("restarting HTTP/3 listener due to config change",
					slog.String("name", name),
					slog.String("old_tag", lm.Tag(name)),
					slog.String("new_tag", plan.Tag),
				)
				lm.Remove(name)
			}
		}
		for _, name := range lm.Names() {
			if !strings.HasPrefix(name, "site:") {
				continue
			}
			de, wantExists := desired[name]
			if !wantExists {
				log.Info("removing stale site listener", slog.String("name", name))
				lm.Remove(name)
				continue
			}
			if lm.Tag(name) != de.tag {
				log.Info("restarting site listener due to config change",
					slog.String("name", name),
					slog.String("old_tag", lm.Tag(name)),
					slog.String("new_tag", de.tag),
				)
				lm.Remove(name)
			}
		}

		for name, de := range desired {
			if lm.Has(name) {
				continue
			}
			srv := buildDataServerWithHTTP3Plans(de.siteRT, newSn, dpOpts, desiredH3)
			if srv == nil {
				log.Warn("skipping site listener without valid TLS config", slog.String("name", name), slog.String("bind", de.siteRT.Bind))
				continue
			}
			lm.AddHertzWithTag(name, srv, de.tag)
			if err := lm.StartOne(name); err != nil {
				log.Error("hot-started site listener failed", slog.String("name", name), slog.Any("err", err))
				lm.Remove(name)
				continue
			}
			log.Info("hot-started site listener",
				slog.String("name", name),
				slog.String("bind", de.siteRT.Bind),
				slog.Bool("tls", de.siteRT.Site.TLSEnabled),
			)
		}
		for name, plan := range desiredH3 {
			if lm.Has(name) {
				continue
			}
			h3Srv := newHTTP3ServerFromPlan(plan, newSn, log.With(slog.String("proto", "h3"), slog.String("udp_bind", plan.Bind)), dpOpts.Metrics)
			lm.AddWithTag(name, h3Srv, plan.Tag)
			if err := lm.StartOne(name); err != nil {
				log.Error("hot-started HTTP/3 listener failed", slog.String("name", name), slog.Any("err", err))
				lm.Remove(name)
				continue
			}
			log.Info("hot-started HTTP/3 listener",
				slog.String("name", name),
				slog.String("bind", plan.Bind),
				slog.String("targets", plan.RouteTable.targetSummary()),
			)
		}
	}

	currentProtectionConfig := func() store.ProtectionConfig {
		if current := rt.Snapshot.Load(); current != nil {
			return current.Protection
		}
		return prot
	}

	replaceConfigSync := func(client rueidis.Client, subscribeReload func() error) {
		configSyncMu.Lock()
		old := configSync
		configSync = coreredis.NewConfigSync(client, configSyncLog, "")
		next := configSync
		configSyncMu.Unlock()

		if old != nil {
			old.Close()
		}
		if next != nil && subscribeReload != nil {
			go next.Subscribe(subscribeReload)
		}
	}

	// replaceConfigSync 只关掉被替换下来的那个，最后一个实例得在退出时收尾——
	// 否则它的 Subscribe goroutine 会在优雅关闭期间继续消费 reload 通知。
	// Close 用 sync.Once 且 nil 安全，与上面的 old.Close() 重复调用也无妨。
	defer func() {
		configSyncMu.RLock()
		current := configSync
		configSyncMu.RUnlock()
		current.Close()
	}()

	publishConfigReload := func() {
		configSyncMu.RLock()
		current := configSync
		configSyncMu.RUnlock()
		if current != nil {
			current.PublishReload()
		}
	}

	applySnapshotReload := func() error {
		previousSnapshot := rt.Snapshot.Load()
		if err := rt.ReloadSnapshotWithPrePublish(func(next *snapshotpkg.Snapshot) error {
			if err := ensureJSEngine(next.JSPlugins); err != nil {
				return fmt.Errorf("reconcile JS plugin engine: %w", err)
			}
			eng.SetJSPlugins(jsEngine)
			return nil
		}); err != nil {
			return err
		}
		currentSnapshot := rt.Snapshot.Load()
		if currentSnapshot != previousSnapshot {
			responseCache.Clear()
		}
		if currentSnapshot != nil {
			applyProtectionRuntimeConfig(currentSnapshot.Protection)
			// 热替换 Lua 脚本集合：整体替换是原子的，正在执行的调用继续用旧集合跑完。
			luaEngine.Reload(currentSnapshot.LuaPlugins)
		}
		loadIPLists(ipRep, repos.IPList)
		reconcileListeners()
		upstreamEndpointsChanged := snapshotUpstreamSetChanged(previousSnapshot, currentSnapshot)
		prunedUpstreamTransports := proxytransport.PruneInactiveUpstreamTransports(currentSnapshot)
		closedHTTPTransports, closedH2CTransports, closedHTTP3Transports := 0, 0, 0
		if upstreamEndpointsChanged {
			closedHTTPTransports, closedH2CTransports, closedHTTP3Transports = proxytransport.CloseIdleUpstreamTransports()
		}
		upstreamTransportStats := proxytransport.UpstreamTransportPoolStatsSnapshot()
		if upstreamEndpointsChanged || closedHTTPTransports > 0 || closedH2CTransports > 0 || closedHTTP3Transports > 0 || prunedUpstreamTransports.Changed() {
			log.Info("reconciled idle upstream transports after snapshot reload",
				slog.Bool("upstream_endpoints_changed", upstreamEndpointsChanged),
				slog.Int("http_transports", closedHTTPTransports),
				slog.Int("http2_cleartext_transports", closedH2CTransports),
				slog.Int("http3_transports", closedHTTP3Transports),
				slog.Int("pruned_http_transports", prunedUpstreamTransports.HTTPTransports),
				slog.Int("pruned_http2_cleartext_transports", prunedUpstreamTransports.HTTP2CleartextTransports),
				slog.Int("pruned_http_clients", prunedUpstreamTransports.HTTPClients),
				slog.Int("pruned_http_no_timeout_clients", prunedUpstreamTransports.HTTPNoTimeoutClients),
				slog.Int("pruned_http3_transports", prunedUpstreamTransports.HTTP3Transports),
				slog.Int("pruned_http3_clients", prunedUpstreamTransports.HTTP3Clients),
				slog.Int("pruned_http3_no_timeout_clients", prunedUpstreamTransports.HTTP3NoTimeoutClients),
				slog.Int("http_transport_pool_size", upstreamTransportStats.HTTPTransports),
				slog.Int("http2_cleartext_transport_pool_size", upstreamTransportStats.HTTP2CleartextTransports),
				slog.Int("http3_transport_pool_size", upstreamTransportStats.HTTP3Transports),
				slog.Int("http_client_pool_size", upstreamTransportStats.HTTPClients),
				slog.Int("http_no_timeout_client_pool_size", upstreamTransportStats.HTTPNoTimeoutClients),
				slog.Int("http3_client_pool_size", upstreamTransportStats.HTTP3Clients),
				slog.Int("http3_no_timeout_client_pool_size", upstreamTransportStats.HTTP3NoTimeoutClients),
			)
		}
		return nil
	}

	var runtimeReloadMu sync.Mutex
	var reloadRuntime func(propagate bool) error

	var reloadRedisRuntimeInternal func() error
	reloadRedisRuntimeInternal = func() error {
		stored, err := adminsystem.LoadRedisConfig(repos.SystemSettings)
		if err != nil {
			return err
		}
		var nextClient rueidis.Client
		if stored.Enabled {
			nextClient = coreredis.OptionalClient(coreredis.RedisOptions{
				Addr:     strings.TrimSpace(stored.Addr),
				Password: stored.Password,
				DB:       stored.DB,
			})
			pingCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			if err := coreredis.Ping(pingCtx, nextClient); err != nil {
				if nextClient != nil {
					nextClient.Close()
				}
				return err
			}
		}

		updatedCfg := applyRedisRuntimeReload(rt, stored, nextClient, redisRuntimeReloadDeps{
			runtimeStateMu: &runtimeStateMu,
			redisKV:        redisKV,
			hotCache:       hotCache,
			unifiedWriter:  unifiedWriter,
			captchaMgr:     captchaMgr,
			shieldMgr:      shieldMgr,
			chainMgr:       chainMgr,
			antiReplayMgr:  antiReplayMgr,
			escalationMgr:  escalationMgr,
			reqRL:          reqRL,
			errRL:          errRL,
			currentProtection: func() store.ProtectionConfig {
				return currentProtectionConfig()
			},
			replaceConfigSync: func(client rueidis.Client) {
				replaceConfigSync(client, func() error {
					if reloadRuntime == nil {
						return nil
					}
					return reloadRuntime(false)
				})
			},
		})

		log.Info("redis runtime reloaded",
			slog.Bool("enabled", nextClient != nil),
			slog.String("addr", updatedCfg.RedisAddr),
			slog.Int("db", updatedCfg.RedisDB),
		)
		return nil
	}

	ensureRedisRuntime := func() error {
		runtimeCfg, runtimeRedisEnabled := runtimeState()
		stored, err := adminsystem.LoadRedisConfig(repos.SystemSettings)
		if err != nil {
			return err
		}
		if !redisRuntimeSyncNeeded(stored, runtimeCfg, runtimeRedisEnabled) {
			return nil
		}
		if err := reloadRedisRuntimeInternal(); err != nil {
			log.Warn("redis runtime sync failed during reload",
				slog.Bool("stored_enabled", stored.Enabled),
				slog.String("stored_addr", strings.TrimSpace(stored.Addr)),
				slog.Int("stored_db", stored.DB),
				slog.Any("err", err),
			)
			return fmt.Errorf("redis runtime sync: %w", err)
		}
		return nil
	}

	reloadRuntime = func(propagate bool) error {
		runtimeReloadMu.Lock()
		defer runtimeReloadMu.Unlock()
		if propagate {
			if err := store.BumpRevision(rt.DB); err != nil {
				return err
			}
		}
		if err := applySnapshotReload(); err != nil {
			return err
		}
		stored, err := adminsystem.LoadRedisConfig(repos.SystemSettings)
		if err != nil {
			return err
		}
		runtimeCfg, runtimeRedisEnabled := runtimeState()
		prePublish := shouldPublishConfigReloadBeforeRedisSwitch(propagate, stored, runtimeCfg, runtimeRedisEnabled)
		if prePublish {
			publishConfigReload()
		}
		if err := ensureRedisRuntime(); err != nil {
			return err
		}
		if propagate && !prePublish {
			publishConfigReload()
		}
		return nil
	}

	reload := func() error {
		return reloadRuntime(true)
	}

	// 威胁情报 IP 订阅：后台定时从各订阅源拉取 IP/CIDR 列表并全量替换其派生条目。
	threatIntelMgr := threatintel.NewManager(rt.DB, logger.New("threatintel"), reload)
	threatIntelMgr.Start()
	defer threatIntelMgr.Stop()

	replaceConfigSync(rt.Redis, func() error {
		return reloadRuntime(false)
	})
	defer func() {
		configSyncMu.RLock()
		current := configSync
		configSyncMu.RUnlock()
		if current != nil {
			current.Close()
		}
	}()

	adminSrv := server.Default(server.WithHostPorts(rt.Config.AdminBind))
	adminSrv.GET("/healthz", hc.LivenessHandler())
	adminSrv.GET("/readyz", hc.ReadinessHandler())
	adminSrv.GET("/status", hc.StatusHandler())
	adminSrv.GET("/metrics", dataPlanePrometheusHandler(promMetrics, metrics))
	acmeStore := adminsystem.NewACMEManagerStore(repos.SystemSettings, repos.Certificate, reload, logger.New("acme"))
	dpOpts.ACMEChallengeResponse = acmeStore.GetChallengeResponse
	go acmeStore.RenewLoop(acmeCtx, 12*time.Hour)
	realtimeHub := adminrealtime.NewRealtimeHub(&admindashboard.DashboardDeps{Metrics: metrics, ConfigDB: rt.DB, LogDB: rt.LogDB, Cache: redisKV, AccessRepo: repos.AccessLog}, upstreamPool, hc, repos.AccessLog, repos.SecurityEvent)
	realtimeHub.Start(ctx)

	admin.RegisterRoutes(adminSrv, &admin.Dependencies{
		Repos:  repos,
		Reload: reload,
		ReloadRedis: func() error {
			runtimeReloadMu.Lock()
			defer runtimeReloadMu.Unlock()
			return reloadRedisRuntimeInternal()
		},
		RuntimeState:  runtimeState,
		Snapshot:      rt.Snapshot,
		StaticFS:      rt.Config.AdminStaticDir,
		JWTSecret:     jwtSecret,
		Metrics:       metrics,
		DB:            rt.DB,
		LogDB:         rt.LogDB,
		TokenMgr:      tokenMgr,
		BruteForce:    bruteForce,
		SessionMgr:    sessionMgr,
		CVEFeedMgr:    cveFeedMgr,
		EscalationMgr: escalationMgr,
		CaptchaMgr:    captchaMgr,
		ChainMgr:      chainMgr,
		ACMEStore:     acmeStore,
		Realtime:      realtimeHub,
		Cache:         redisKV,
		Upstreams:     upstreamPool,
		ThreatIntel:   threatIntelMgr,
		LuaEngine:     luaEngine,
		JSEngine:      loadJSEngine,
	})
	lm.AddHertz("admin:"+rt.Config.AdminBind, adminSrv)

	if sn != nil {
		http3Plans := buildHTTP3ServerPlans(sn)
		for _, siteRT := range listenerRuntimesByBind(sn) {
			name := siteListenerName(siteRT.Bind)
			tag := siteListenerFingerprint(siteRT.Bind, sn)
			srv := buildDataServerWithHTTP3Plans(siteRT, sn, dpOpts, http3Plans)
			if srv == nil {
				log.Warn("skipping site listener without valid TLS config", slog.String("name", name), slog.String("bind", siteRT.Bind))
				continue
			}
			lm.AddHertzWithTag(name, srv, tag)
		}
		for name, plan := range http3Plans {
			h3Srv := newHTTP3ServerFromPlan(plan, sn, log.With(slog.String("proto", "h3"), slog.String("udp_bind", plan.Bind)), metrics)
			lm.AddWithTag(name, h3Srv, plan.Tag)
			log.Info("HTTP/3 QUIC listener registered",
				slog.String("name", name),
				slog.String("bind", plan.Bind),
				slog.Bool("per_port", sn.NetworkDefaults.HTTP3PerPortEnabled),
				slog.String("targets", plan.RouteTable.targetSummary()),
			)
		}
	}

	log.Info("My-OpenWaf ready",
		slog.String("db_driver", rt.Config.DBDriver),
		slog.Bool("redis_enabled", rt.Redis != nil),
		slog.String("admin_bind", rt.Config.AdminBind),
	)

	lm.Start()
	lm.WaitForSignal()
	stopBackground()
}

/**
 * h3Allow0RTT 返回 HTTP/3 监听是否接受 0-RTT 早期数据。
 *
 * 判定规则集中在 `snapshotpkg.H3Allow0RTT`，本函数只负责读取进程环境与
 * nil 快照兜底，避免 env 语义在数据面与 Admin 自检之间各写一份而漂移。
 *
 * @param sn 当前快照；nil 表示尚未构建快照，一律关闭。
 * @return 是否接受 HTTP/3 0-RTT 早期数据。
 */
func h3Allow0RTT(sn *snapshotpkg.Snapshot) bool {
	if sn == nil {
		return false
	}
	return snapshotpkg.H3Allow0RTT(os.Getenv(snapshotpkg.H3Allow0RTTEnvKey), sn.TLSDefaults)
}

func siteListenerName(bind string) string {
	return fmt.Sprintf("site:%s", bind)
}

func dataServerHTTP2Enabled(siteRT snapshotpkg.SiteRuntime, tlsCfg *tls.Config) bool {
	if siteRT.Site.TLSEnabled && tlsCfg != nil && alpnSliceIncludes(tlsCfg.NextProtos, "h2") {
		return true
	}
	return false
}

type redisRuntimeReloadDeps struct {
	runtimeStateMu    *sync.RWMutex
	redisKV           *cache.RedisKV
	hotCache          *cache.HotCache
	unifiedWriter     *observability.UnifiedWriter
	captchaMgr        *challenge.CaptchaManager
	shieldMgr         *challenge.ShieldManager
	chainMgr          *challenge.ChainChallengeManager
	antiReplayMgr     *antireplay.AntiReplayManager
	escalationMgr     *escalation.EscalationManager
	reqRL             *ratelimit.DynamicRateLimiter
	errRL             *ratelimit.DynamicRateLimiter
	currentProtection func() store.ProtectionConfig
	replaceConfigSync func(rueidis.Client)
}

func applyRedisRuntimeReload(rt *core.Runtime, stored adminsystem.RedisConfig, nextClient rueidis.Client, deps redisRuntimeReloadDeps) core.Config {
	if rt == nil {
		return core.Config{}
	}

	lock := func() {}
	unlock := func() {}
	if deps.runtimeStateMu != nil {
		lock = deps.runtimeStateMu.Lock
		unlock = deps.runtimeStateMu.Unlock
	}

	lock()
	oldClient := rt.Redis
	updatedCfg := rt.Config
	if stored.Enabled {
		updatedCfg.RedisAddr = strings.TrimSpace(stored.Addr)
		updatedCfg.RedisPassword = stored.Password
		updatedCfg.RedisDB = stored.DB
	} else {
		updatedCfg.RedisAddr = ""
		updatedCfg.RedisPassword = ""
		updatedCfg.RedisDB = 0
	}
	rt.Config = updatedCfg
	rt.Redis = nextClient
	unlock()

	if deps.redisKV != nil {
		deps.redisKV.SetClient(nextClient)
	}
	if deps.hotCache != nil {
		deps.hotCache.SetRedis(nextClient)
	}
	if deps.unifiedWriter != nil {
		deps.unifiedWriter.SetRedis(nextClient)
	}
	if deps.captchaMgr != nil {
		deps.captchaMgr.SetRedis(nextClient)
	}
	if deps.shieldMgr != nil {
		deps.shieldMgr.SetRedis(nextClient)
	}
	if deps.chainMgr != nil {
		deps.chainMgr.SetRedis(nextClient)
	}
	if deps.antiReplayMgr != nil {
		deps.antiReplayMgr.SetRedis(nextClient)
	}
	if deps.escalationMgr != nil {
		deps.escalationMgr.SetRedis(nextClient)
	}

	// 访问控制会话/OAuth state 存储同步切换 Redis/内存后端。
	dataplane.SetAccessStoreRedisClients(nextClient)

	if deps.reqRL != nil || deps.errRL != nil {
		protection := store.DefaultProtectionConfig()
		if deps.currentProtection != nil {
			protection = deps.currentProtection()
		}
		if deps.reqRL != nil {
			deps.reqRL.Swap(buildRateLimiterBackend(nextClient, "openwaf:request", protection.RequestRateLimitWindow, protection.RequestRateLimitMax, protection.RequestRateLimitEnabled))
		}
		if deps.errRL != nil {
			deps.errRL.Swap(buildRateLimiterBackend(nextClient, "openwaf:error", protection.ErrorRateLimitWindow, protection.ErrorRateLimitMax, protection.ErrorRateLimitEnabled))
		}
	}

	if deps.replaceConfigSync != nil {
		deps.replaceConfigSync(nextClient)
	}

	if oldClient != nil && oldClient != nextClient {
		oldClient.Close()
	}

	return updatedCfg
}

func redisRuntimeSyncNeeded(stored adminsystem.RedisConfig, runtimeCfg core.Config, runtimeEnabled bool) bool {
	storedAddr := strings.TrimSpace(stored.Addr)
	runtimeAddr := strings.TrimSpace(runtimeCfg.RedisAddr)

	if !stored.Enabled {
		return runtimeEnabled || runtimeAddr != "" || runtimeCfg.RedisPassword != "" || runtimeCfg.RedisDB != 0
	}
	if !runtimeEnabled {
		return true
	}
	return runtimeAddr != storedAddr || runtimeCfg.RedisPassword != stored.Password || runtimeCfg.RedisDB != stored.DB
}

func shouldPublishConfigReloadBeforeRedisSwitch(propagate bool, stored adminsystem.RedisConfig, runtimeCfg core.Config, runtimeEnabled bool) bool {
	return propagate && runtimeEnabled && redisRuntimeSyncNeeded(stored, runtimeCfg, runtimeEnabled)
}

func snapshotUpstreams(sn *snapshotpkg.Snapshot) []string {
	if sn == nil {
		return nil
	}
	seen := make(map[string]struct{})
	var urls []string
	for _, rt := range sn.Sites {
		for _, raw := range rt.UpstreamURLs {
			raw = strings.TrimSpace(raw)
			if raw == "" {
				continue
			}
			if _, ok := seen[raw]; ok {
				continue
			}
			seen[raw] = struct{}{}
			urls = append(urls, raw)
		}
	}
	sort.Strings(urls)
	return urls
}

func snapshotUpstreamSetChanged(previous, current *snapshotpkg.Snapshot) bool {
	previousUpstreams := snapshotUpstreams(previous)
	currentUpstreams := snapshotUpstreams(current)
	if len(previousUpstreams) != len(currentUpstreams) {
		return true
	}
	for i := range previousUpstreams {
		if previousUpstreams[i] != currentUpstreams[i] {
			return true
		}
	}
	return false
}

func listenerRuntimesByBind(sn *snapshotpkg.Snapshot) []snapshotpkg.SiteRuntime {
	if sn == nil {
		return nil
	}
	byBind := make(map[string]snapshotpkg.SiteRuntime)
	for _, rt := range sn.Sites {
		current, exists := byBind[rt.Bind]
		if !exists || (!current.Site.TLSEnabled && rt.Site.TLSEnabled) {
			byBind[rt.Bind] = *rt
		}
	}
	items := make([]snapshotpkg.SiteRuntime, 0, len(byBind))
	for _, rt := range byBind {
		items = append(items, rt)
	}
	return items
}

func loadIPLists(rep *iprep.IPReputation, repo *repository.IPListRepo) {
	if repo == nil {
		return
	}
	items, err := repo.AllEnabledGlobal()
	if err != nil {
		return
	}
	var blacks, whites []iprep.IPListEntry
	for _, it := range items {
		e, ok := iprep.ParseIPListEntry(it.Value, it.Note, it.Action)
		if !ok {
			continue
		}
		if it.Kind == iplist.IPListBlack {
			blacks = append(blacks, e)
		} else if it.Kind == iplist.IPListWhite {
			whites = append(whites, e)
		}
	}
	rep.SetLists(blacks, whites)
}

/**
 * loadBotGeoConfig 把管理界面保存的 bot_settings 合并进启动时的 BotConfig。
 *
 * 管理端把高风险国家、机房 ASN、VPN/代理 ASN 与 GeoIP 库路径写进 SystemSettings 的
 * `bot_settings`，但 `core.BotConfig` 只来自硬编码默认值加两个环境变量，两条线原先
 * 没有交汇——UI 上保存成功，评分时用的却仍是默认值（`HighRiskCountries` 默认为 nil，
 * 意味着高风险国家评分从未生效）。这里补上缺的那一环。
 *
 * 只覆盖请求里出现过的字段：nil 切片表示「没配过」，保留 fallback；空切片是用户
 * 主动清空，如实生效。
 *
 * @param repo     系统设置仓储，nil 时原样返回 fallback。
 * @param fallback 启动时的 BotConfig（默认值 + 环境变量）。
 * @return 合并后的配置；读取或解析失败时返回 fallback，不让坏数据打断 reload。
 */
func loadBotGeoConfig(repo *repository.SystemSettingsRepo, fallback core.BotConfig) core.BotConfig {
	if repo == nil {
		return fallback
	}
	val, err := repo.Get("bot_settings")
	if err != nil || strings.TrimSpace(val) == "" {
		return fallback
	}
	// 字段名对齐管理端的 BotSettingsResponse：注意那边是 DatacenterASNs（小写 c）、
	// 这边 core.BotConfig 是 DataCenterASNs，靠 json tag 对应而非字段名。
	type botGeoSettings struct {
		HighRiskCountries []string `json:"high_risk_countries"`
		DatacenterASNs    []uint32 `json:"datacenter_asns"`
		VPNProxyASNs      []uint32 `json:"vpn_proxy_asns"`
		GeoIPDBPath       *string  `json:"geoip_db_path"`
	}
	var stored botGeoSettings
	if err := json.Unmarshal([]byte(val), &stored); err != nil {
		return fallback
	}

	cfg := fallback
	if stored.HighRiskCountries != nil {
		cfg.HighRiskCountries = stored.HighRiskCountries
	}
	if stored.DatacenterASNs != nil {
		cfg.DataCenterASNs = uint32SliceToUint(stored.DatacenterASNs)
	}
	if stored.VPNProxyASNs != nil {
		cfg.VPNProxyASNs = uint32SliceToUint(stored.VPNProxyASNs)
	}
	// 路径留空表示沿用环境变量配置的库，不要用空串把已加载的库顶掉。
	if stored.GeoIPDBPath != nil && strings.TrimSpace(*stored.GeoIPDBPath) != "" {
		cfg.GeoIPDBPath = strings.TrimSpace(*stored.GeoIPDBPath)
	}
	return cfg
}

// uint32SliceToUint 转换 ASN 列表：管理端用 uint32，core.BotConfig 用 uint。
func uint32SliceToUint(in []uint32) []uint {
	out := make([]uint, len(in))
	for i, v := range in {
		out[i] = uint(v)
	}
	return out
}

func loadDropPolicy(repo *repository.SystemSettingsRepo, fallback core.DropConfig) core.DropConfig {
	if repo == nil {
		return fallback
	}
	val, err := repo.Get("drop_policy")
	if err != nil || strings.TrimSpace(val) == "" {
		return fallback
	}
	type dropPolicy struct {
		Enabled             *bool `json:"enabled"`
		BotScoreThreshold   *int  `json:"bot_score_threshold"`
		CVEAutoDropCritical *bool `json:"cve_auto_drop_critical"`
		CVEAutoDropHigh     *bool `json:"cve_auto_drop_high"`
	}
	var stored dropPolicy
	if err := json.Unmarshal([]byte(val), &stored); err != nil {
		return fallback
	}
	cfg := fallback
	if stored.Enabled != nil {
		cfg.Enabled = *stored.Enabled
	}
	if stored.BotScoreThreshold != nil && *stored.BotScoreThreshold > 0 {
		cfg.BotScoreThreshold = *stored.BotScoreThreshold
	}
	if stored.CVEAutoDropCritical != nil {
		cfg.CVEAutoDropCritical = *stored.CVEAutoDropCritical
	}
	if stored.CVEAutoDropHigh != nil {
		cfg.CVEAutoDropHigh = *stored.CVEAutoDropHigh
	}
	return cfg
}

func resolveJWTSecret(rt *core.Runtime) ([]byte, error) {
	return resolveJWTSecretWithRandomRead(rt, rand.Read)
}

func resolveJWTSecretWithRandomRead(rt *core.Runtime, randomRead func([]byte) (int, error)) ([]byte, error) {
	if s := strings.TrimSpace(os.Getenv("MY_OPENWAF_JWT_SECRET")); s != "" {
		return []byte(s), nil
	}
	var setting store.SystemSettings
	err := rt.DB.Where(clause.Eq{Column: clause.Column{Name: "key"}, Value: store.SettingKeyJWTSecret}).First(&setting).Error
	if err == nil {
		if setting.Value != "" {
			return []byte(setting.Value), nil
		}
	} else if !errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, fmt.Errorf("load JWT secret from database: %w", err)
	}

	b := make([]byte, 32)
	if _, err := randomRead(b); err != nil {
		return nil, fmt.Errorf("generate JWT secret: %w", err)
	}
	secret := hex.EncodeToString(b)
	if err := rt.DB.Create(&store.SystemSettings{Key: store.SettingKeyJWTSecret, Value: secret}).Error; err != nil {
		return nil, fmt.Errorf("persist generated JWT secret: %w", err)
	}
	return []byte(secret), nil
}

const dynamicProtectionKeyInfo = "my-openwaf/dynamic-protection/encryption-key-base/v1"

/**
 * deriveDynamicProtectionKeyBase 从既有持久化 JWT 密钥派生 32 字节的动态防护密钥基值。
 *
 * 用 HKDF 派生而不是直接复用 JWT 密钥：两者用途不同，一旦动态防护侧出现泄露，
 * 不应连带影响 JWT 的签名安全性。
 *
 * @param jwtSecret 持久化的 JWT 密钥。
 * @return 32 字节的动态防护密钥基值。
 */
func deriveDynamicProtectionKeyBase(jwtSecret []byte) []byte {
	reader := hkdf.New(sha256.New, jwtSecret, nil, []byte(dynamicProtectionKeyInfo))
	key := make([]byte, 32)
	if _, err := io.ReadFull(reader, key); err != nil {
		panic("dynamic protection key derivation failed: " + err.Error())
	}
	return key
}

/**
 * buildDataServer 为某个数据面监听创建 Hertz server。
 *
 * 支持 IPv4 与 IPv6 绑定地址；监听启用 TLS 时会一并配置 TLS 终止。
 *
 * @param siteRT 站点运行时。
 * @param sn 当前快照。
 * @param dpOpts 数据面 handler 选项。
 * @return 配置完成的 Hertz server。
 */
func buildDataServer(siteRT snapshotpkg.SiteRuntime, sn *snapshotpkg.Snapshot, dpOpts dataplane.Options) *server.Hertz {
	return buildDataServerWithHTTP3Plans(siteRT, sn, dpOpts, nil)
}

func buildDataServerWithHTTP3Plans(siteRT snapshotpkg.SiteRuntime, sn *snapshotpkg.Snapshot, dpOpts dataplane.Options, http3Plans map[string]http3ServerPlan) *server.Hertz {
	network, _ := snapshotpkg.EffectiveSiteNetwork(siteRT.Site.ALPN, siteRT.Site.Network, siteRT.NetworkDefaults)
	http2cfg := effectiveHTTP2Config(sn)
	http3Enabled := effectiveHTTP3Enabled(siteRT)
	http3AltSvc, http3AltSvcEnabled := buildHTTP3AltSvcAdvertisementWithPlans(siteRT, sn, http3Plans)
	// 自动检测 IPv6 地址格式（如 [::]:8080）
	if strings.HasPrefix(siteRT.Bind, "[") {
		network = "tcp6"
	}

	// TCP 调优参数（TCP_NODELAY / TCP_CONGESTION / SO_KEEPALIVE）经 Control
	// 回调设置在 listen socket 上，accept 出的连接自动继承；参数变化由
	// siteListenerFingerprint 感知并重建监听（半热生效）。
	listenCfg := net.ListenConfig{
		KeepAlive: keepAlivePeriod(siteRT.NetworkParams.TCP),
	}
	if control := netcfg.ListenerControl(siteRT.NetworkParams.TCP); control != nil {
		listenCfg.Control = control
	}
	rawLn, err := listenCfg.Listen(context.Background(), network, siteRT.Bind)
	if err != nil {
		slog.Error("data listener bind failed",
			slog.String("bind", siteRT.Bind),
			slog.String("network", network),
			slog.Any("err", err),
		)
		return nil
	}
	// 在飞连接上限：包在最内层，超限连接在 TLS 握手与 HTTP 解析之前就被
	// 关闭。明文与 TLS 监听共用同一份配置，0 表示不限制。拒绝回调接到
	// 数据面指标，使限流在 /metrics 与面板上可归因。
	if maxIncoming := siteRT.NetworkParams.TCP.MaxIncomingConnections; maxIncoming > 0 {
		var onReject func()
		if dpOpts.Metrics != nil {
			onReject = dpOpts.Metrics.RecordInboundConnectionRejected
		}
		rawLn = dataplane.NewMaxConnListener(rawLn, maxIncoming, onReject)
		slog.Info("inbound connection limit enabled",
			slog.String("bind", siteRT.Bind),
			slog.Int("max_incoming_connections", maxIncoming),
		)
	}

	// TLS 由 Hertz standard transporter 处理，避免手动 tls.NewListener 后 ALPN 分派失效。
	// TLS 站点只 peek ClientHello；FixURIListener 只能用于明文 HTTP，不能读取 TLS ClientHello。
	var ln net.Listener = rawLn
	var tlsCfg *tls.Config
	needsClientHelloFingerprint := false
	if siteRT.Site.TLSEnabled {
		tlsCfg = buildListenerTLS(siteRT, sn)
		if tlsCfg == nil {
			rawLn.Close()
			return nil
		}
		needsClientHelloFingerprint = needsTLSClientHelloFingerprint(siteRT)
		if needsClientHelloFingerprint {
			ln = dptlsfp.NewTLSFingerprintListener(rawLn)
		}
		effectiveHTTP2 := alpnSliceIncludes(tlsCfg.NextProtos, "h2")
		slog.Info("TLS listener configured",
			slog.String("bind", siteRT.Bind),
			slog.String("network", network),
			slog.Bool("http2_enabled", effectiveHTTP2),
			slog.Bool("http3_enabled", http3Enabled),
			slog.Bool("client_hello_fingerprint_enabled", needsClientHelloFingerprint),
			slog.String("min_tls", tlsVersionName(tlsCfg.MinVersion)),
			slog.String("max_tls", tlsVersionName(tlsCfg.MaxVersion)),
			slog.Any("next_protos", tlsCfg.NextProtos),
			slog.Int("cipher_suite_count", len(tlsCfg.CipherSuites)),
			slog.Int("curve_count", len(tlsCfg.CurvePreferences)),
		)
	}
	if !siteRT.Site.TLSEnabled {
		ln = dataplane.NewFixURIListener(ln)
	}

	transporter := standard.NewTransporter
	if siteRT.Site.TLSEnabled {
		transporter = dataplane.NewFixURITLSTransporterWithObserver(transportMetricsObserver(dpOpts.Metrics))
	}

	opts := []config.Option{
		server.WithListener(ln),
		server.WithTransport(transporter),
		server.WithStreamBody(true),
		server.WithUseRawPath(true),
		server.WithUnescapePathValues(false),
		server.WithDisablePreParseMultipartForm(true),
		server.WithMaxHeaderBytes(http2cfg.MaxHeaderBytes),
		server.WithMaxRequestBodySize(32 << 20),
		server.WithMaxKeepBodySize(64 << 10),
		server.WithSenseClientDisconnection(true),
		// 关闭尾部斜杠自动重定向：Hertz 默认对所有非 GET 请求返回 307，
		// 且 Location 取自被 CleanPath 清理后的路径。本项目用 NoRoute 兜底
		// 全部路径，不存在需要重定向的路由，开启后只会把含 "//" 或 "../"
		// 的代理请求改写成 307 重定向，既泄露规范化后的路径，又让上游
		// 拿到与客户端原始请求不一致的目标。代理语义要求原样转发。
		server.WithRedirectTrailingSlash(false),
		// 将连接读缓冲从默认 4KB 提升到 16KB，减少读取请求头/体时的
		// read 系统调用次数，属于保守的读路径吞吐优化，不影响超时与保活语义。
		server.WithReadBufferSize(16 << 10),
	}
	// 遥测关闭时不注册 Tracer：框架的 engine.enableTrace 由 HasTracer() 决定，
	// 不注册就等于连事件记录都被关掉，而不是"注册了但不处理"。
	if dataPlaneTracer != nil {
		opts = append(opts,
			server.WithTracer(dataPlaneTracer),
			server.WithTraceLevel(dataPlaneTracer.Level()),
		)
	}
	if siteRT.Site.TLSEnabled {
		opts = append(opts,
			server.WithTLS(tlsCfg),
			server.WithOnConnect(func(ctx context.Context, conn hertznet.Conn) context.Context {
				if tlsConn, ok := conn.(interface{ ConnectionState() tls.ConnectionState }); ok {
					state := tlsConn.ConnectionState()
					setTLSHandshakeInfo(conn, state)
					if needsClientHelloFingerprint {
						if fp, ok := tlsfp.TLSFingerprintFromConn(conn); ok {
							ctx = dataplane.ContextWithTLSFingerprint(ctx, fp)
						}
					}
					ctx = dataplane.ContextWithTLSHandshakeInfo(ctx, tlsVersionName(state.Version), state.ServerName, state.NegotiatedProtocol)
				}
				return ctx
			}),
		)
	}
	http2Enabled := dataServerHTTP2Enabled(siteRT, tlsCfg)
	// 明文监听没有 ALPN，http2_enabled 只有在显式注册 h2c 后才生效：
	// Hertz 需要 WithH2C(true) 才会在连接建立时嗅探 HTTP/2 连接前缀，
	// 并且必须同时注册 h2 协议工厂，否则嗅探命中后没有实现可服务。
	// 站点级 alpn 只作用于 TLS 协商，无法表达明文协议，因此这里只跟随
	// 全局网络配置 http2_enabled，与文档「:80 支持 h2c」的声明对齐。
	h2cEnabled := !siteRT.Site.TLSEnabled && siteRT.NetworkDefaults.HTTP2Enabled
	http2Registered := http2Enabled || h2cEnabled
	if http2Enabled {
		opts = append(opts, server.WithALPN(true))
	}
	if h2cEnabled {
		opts = append(opts, server.WithH2C(true))
	}
	srv := server.Default(opts...)
	if http2Registered {
		srv.AddProtocol("h2", shfactory.NewServerFactory(http2ServerFactoryOptions(http2cfg)...))
		slog.Info("HTTP/2 protocol factory registered",
			slog.String("bind", siteRT.Bind),
			slog.Bool("alpn_h2", http2Enabled),
			slog.Bool("h2c", h2cEnabled),
		)
	}
	o := dpOpts
	o.Bind = siteRT.Bind
	o.StreamCloseNotifyDisabled = !http2Registered
	handler := dataplane.Handler(o)

	if http3AltSvcEnabled {
		slog.Info("HTTP/3 Alt-Svc enabled",
			slog.String("bind", siteRT.Bind),
			slog.String("http3_bind", http3AltSvc.udpBind),
			slog.Bool("http3_per_port", siteRT.NetworkDefaults.HTTP3PerPortEnabled),
			slog.String("alt_svc", http3AltSvc.value),
		)
		origHandler := handler
		handler = func(ctx context.Context, c *app.RequestContext) {
			if altSvcValue, ok := http3AltSvc.valueForHost(string(c.Host())); ok {
				c.Response.Header.Set("Alt-Svc", altSvcValue)
			}
			origHandler(ctx, c)
		}
	}

	// HTTP/2 handler 并发闸门：上游 x01n/http2@v0.3.0 的 MaxHandlers 未被实现
	// （config/option.go 标注 TODO: implement，server 端无消费点），max_handlers
	// 只能在这里生效。只在确实注册了 h2 协议栈的监听上启用：该字段属于
	// http2_config，h1-only 监听不存在 h2 handler goroutine。h2c 与 TLS-ALPN h2
	// 共用同一个 Hertz handler，因此闸门对该监听上的 h1 请求同样生效。
	// 位置在最外层（Alt-Svc 补充之后），使拒绝发生在任何 WAF 处理之前；
	// 0（默认）时原样透传，不增加任何开销。
	if maxHandlers := http2cfg.MaxHandlers; http2Registered && maxHandlers > 0 {
		var onReject func()
		if dpOpts.Metrics != nil {
			onReject = dpOpts.Metrics.RecordHTTP2HandlerRejected
		}
		handler = dataplane.NewMaxHandlerLimiter(handler, maxHandlers, onReject)
		slog.Info("http2 handler concurrency limit enabled",
			slog.String("bind", siteRT.Bind),
			slog.Int("max_handlers", maxHandlers),
			slog.Bool("alpn_h2", http2Enabled),
			slog.Bool("h2c", h2cEnabled),
		)
	}

	srv.NoRoute(dataplane.HandlerForBind(siteRT.Bind, handler))
	srv.Handle("CONNECT", "/*any", dataplane.HandlerForBind(siteRT.Bind, handler))
	return srv
}

/**
 * buildListenerTLS 为数据监听构造 *tls.Config。
 * 使用 GetCertificate 回调实现动态证书选择：
 *   - SNI 匹配到已知站点 → 返回该站点的真实证书
 *   - SNI 为空（IP 直接访问）或不匹配任何站点 → 返回自签证书
 *
 * 这样可以防止通过 IP 扫描泄露后端真实站点的域名信息。
 *
 * @param siteRT 站点运行时。
 * @param sn 当前快照。
 * @return TLS 配置；快照为空时返回 nil。
 */
func buildListenerTLS(siteRT snapshotpkg.SiteRuntime, sn *snapshotpkg.Snapshot) *tls.Config {
	if sn == nil {
		return nil
	}

	site := siteRT.Site
	bind := siteRT.Bind

	// 构建 SNI → 证书 的映射（仅本 bind 地址）
	sniCertMap := make(map[string]*tls.Certificate)
	for sniKey, cert := range sn.SiteTLSCertBySNI {
		prefix := "sni:" + bind + "\x00"
		if strings.HasPrefix(sniKey, prefix) {
			sni := strings.TrimPrefix(sniKey, prefix)
			c := cert // 避免闭包引用循环变量
			sniCertMap[sni] = &c
		}
	}

	// 站点自身证书
	var defaultSiteCert *tls.Certificate
	if siteRT.TLSConfig != nil && len(siteRT.TLSConfig.Certificates) > 0 {
		defaultSiteCert = &siteRT.TLSConfig.Certificates[0]
	} else if siteRT.Certificate != nil {
		cert, err := tls.X509KeyPair([]byte(siteRT.Certificate.CertPEM), []byte(siteRT.Certificate.KeyPEM))
		if err == nil {
			if staple, ok := snapshotpkg.ParseOCSPStaple(siteRT.Certificate.OCSPStaplePEM); ok {
				cert.OCSPStaple = staple
			}
			defaultSiteCert = &cert
		}
	}

	// 如果没有任何证书且 SNI 映射也为空，生成一个自签证书兜底
	if defaultSiteCert == nil && len(sniCertMap) == 0 {
		selfSigned, err := selfSignedCache.GetOrCreatePtr(bind)
		if err != nil {
			slog.Warn("自签证书生成失败", slog.String("bind", bind), slog.Any("err", err))
			return nil
		}
		defaultSiteCert = selfSigned
		slog.Info("无站点证书，仅使用自签证书", slog.String("bind", bind))
	}

	minTLSVersion, maxTLSVersion, cipherSuiteNames := snapshotpkg.EffectiveSiteTLS(site.MinTLSVersion, site.MaxTLSVersion, site.CipherSuites, siteRT.TLSDefaults)
	_, effectiveALPN := snapshotpkg.EffectiveSiteNetwork(site.ALPN, site.Network, siteRT.NetworkDefaults)

	// 解析 TLS 版本上下界。
	minVer := snapshotpkg.ParseTLSVersion(minTLSVersion)
	maxVer := snapshotpkg.ParseTLSVersion(maxTLSVersion)
	if minVer == 0 {
		minVer = tls.VersionTLS10
	}
	if maxVer == 0 {
		maxVer = tls.VersionTLS13
	}

	// 解析 ALPN 协议列表。
	alpn := tcpTLSALPNProtocols(effectiveALPN, siteRT.NetworkDefaults)
	if maxTLSVersionBelow(maxVer, tls.VersionTLS12) {
		alpn = removeALPNProtocol(alpn, "h2")
	}

	// 解析 TLS 密码套件
	var cipherSuites []uint16
	if cipherSuiteNames != "" {
		cipherSuites = parseCipherSuites(cipherSuiteNames)
	}
	curves := snapshotpkg.ParseCurvePreferences(siteRT.TLSDefaults.CurvePreferences)
	if len(curves) == 0 {
		curves = []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384}
	}

	var cfg *tls.Config
	cfg = &tls.Config{
		MinVersion:               minVer,
		MaxVersion:               maxVer,
		NextProtos:               alpn,
		CipherSuites:             cipherSuites,
		CurvePreferences:         curves,
		PreferServerCipherSuites: siteRT.TLSDefaults.PreferServerCipherSuites,
		SessionTicketsDisabled:   !siteRT.TLSDefaults.SessionTicketsEnabled,
		// GetCertificate 在 TLS 握手时被调用，根据 ClientHello 中的 SNI 动态选择证书。
		// 核心安全逻辑：只有当 SNI 匹配到已知站点时才返回真实证书，
		// 否则（IP 直接访问或未知域名）返回自签证书，防止域名信息泄露。
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			if hello.Conn != nil {
				setTLSHandshakeInfo(hello.Conn, tls.ConnectionState{ServerName: hello.ServerName})
			}
			// 早退语义不变：ALPN 无 h2、或任一版本不低于 TLS12 时返回 nil，
			// 仅 h2+低版本组合才 Clone 去除 h2，避免在旧协议上协商 h2。
			return tcpTLSConfigForClientHello(cfg, hello), nil
		},
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			sni := strings.ToLower(strings.TrimSpace(hello.ServerName))

			// 该回调在每次 TLS 握手时执行。slog 的可变参数在调用点即求值并装箱，
			// 因此必须先判级别再构造属性，否则默认 info 级别下每次握手都会产生
			// 一批立刻被丢弃的堆分配。
			if slog.Default().Enabled(context.Background(), slog.LevelDebug) {
				clientTLSMin := uint16(0)
				if len(hello.SupportedVersions) > 0 {
					clientTLSMin = hello.SupportedVersions[0]
				}
				slog.Debug("TLS ClientHello received",
					slog.String("bind", bind),
					slog.String("sni", sni),
					slog.Any("client_alpn", hello.SupportedProtos),
					slog.Int("client_tls_first", int(clientTLSMin)),
				)
			}

			// 情况 1：SNI 为空 → IP 直接访问
			if sni == "" {
				if siteRT.TLSDefaults.SelfSignedOnIP {
					return selfSignedForBind(bind), nil
				}
				if defaultSiteCert != nil {
					return defaultSiteCert, nil
				}
				return selfSignedForBind(bind), nil
			}

			// 已配置但不可用的站点证书不能被自签或其他站点证书掩盖。
			if state, found := sn.TLSCertificateStateForSNI(bind, sni); found {
				switch state {
				case snapshotpkg.TLSCertificateStateInvalid:
					return nil, fmt.Errorf("configured TLS certificate is unavailable")
				case snapshotpkg.TLSCertificateStateUnconfigured:
					return selfSignedForBind(bind), nil
				}
			}

			// 情况 2：SNI 精确匹配已知证书
			if cert, ok := sniCertMap[sni]; ok {
				return cert, nil
			}

			// 情况 3：尝试通配符匹配（*.example.com）
			if idx := strings.Index(sni, "."); idx > 0 {
				wild := "*." + sni[idx+1:]
				if cert, ok := sniCertMap[wild]; ok {
					return cert, nil
				}
			}

			// 情况 4：SNI 不匹配任何已知站点 → 检查 snapshot 是否有此站点
			if _, found := sn.MatchSite(bind, sni); !found {
				// 站点不存在：返回自签证书，防止证书泄露真实域名。
				// IP 扫描与随机 SNI 探测会把这条路径打热，同样需要先判级别。
				if slog.Default().Enabled(context.Background(), slog.LevelDebug) {
					slog.Debug("未知 SNI，返回自签证书",
						slog.String("sni", sni),
						slog.String("bind", bind),
					)
				}
				return selfSignedForBind(bind), nil
			}

			// 情况 5：站点存在但没有专用证书，使用默认站点证书
			if defaultSiteCert != nil {
				return defaultSiteCert, nil
			}

			// 兜底：自签证书
			return selfSignedForBind(bind), nil
		},
	}
	applySharedSessionTicketKey(cfg)
	return cfg
}

// selfSignedForBind 获取或生成指定 bind 地址的自签证书。
func selfSignedForBind(bind string) *tls.Certificate {
	cert, err := selfSignedCache.GetOrCreatePtr(bind)
	if err != nil {
		slog.Warn("自签证书生成失败", slog.String("bind", bind), slog.Any("err", err))
		return nil
	}
	return cert
}

// parseALPNProtocols 将逗号分隔的 ALPN 协议名称规范化为小写并去重。
func parseALPNProtocols(raw string) []string {
	seen := make(map[string]struct{})
	var out []string
	add := func(proto string) {
		proto = strings.ToLower(strings.TrimSpace(proto))
		if proto == "" {
			return
		}
		if _, ok := seen[proto]; ok {
			return
		}
		seen[proto] = struct{}{}
		out = append(out, proto)
	}
	if raw != "" {
		for _, proto := range strings.Split(raw, ",") {
			add(proto)
		}
	} else {
		add("h2")
		add("http/1.1")
	}
	if len(out) == 0 {
		out = []string{"h2", "http/1.1"}
	}
	return out
}

func tcpTLSALPNProtocols(raw string, defaults snapshotpkg.NetworkDefaults) []string {
	protos := parseALPNProtocols(raw)
	out := make([]string, 0, len(protos))
	hasH2 := false
	hasH3 := false
	for _, proto := range protos {
		if proto == "h3" {
			hasH3 = true
			continue
		}
		if proto == "h2" {
			hasH2 = true
		}
		out = append(out, proto)
	}
	if hasH3 && !hasH2 && defaults.HTTP2Enabled {
		if len(out) == 0 {
			return []string{"h2", "http/1.1"}
		}
		out = append([]string{"h2"}, out...)
	}
	if len(out) == 0 {
		if defaults.HTTP2Enabled {
			out = []string{"h2", "http/1.1"}
		} else {
			out = []string{"http/1.1"}
		}
	}
	return out
}

func tcpTLSConfigForClientHello(base *tls.Config, hello *tls.ClientHelloInfo) *tls.Config {
	if base == nil || hello == nil {
		return nil
	}
	if !alpnSliceIncludes(base.NextProtos, "h2") {
		return nil
	}
	if !serverMaxTLSVersionBelow(base.MaxVersion, tls.VersionTLS12) && !clientHelloMaxTLSVersionBelow(hello.SupportedVersions, tls.VersionTLS12) {
		return nil
	}
	nextProtos := removeALPNProtocol(base.NextProtos, "h2")
	if len(nextProtos) == len(base.NextProtos) {
		return nil
	}
	cfg := base.Clone()
	cfg.NextProtos = nextProtos
	return cfg
}

func serverMaxTLSVersionBelow(maxVersion uint16, version uint16) bool {
	return maxTLSVersionBelow(maxVersion, version)
}

func maxTLSVersionBelow(maxVersion uint16, version uint16) bool {
	return maxVersion != 0 && maxVersion < version
}

func clientHelloMaxTLSVersionBelow(supportedVersions []uint16, version uint16) bool {
	if len(supportedVersions) == 0 {
		return false
	}
	maxVersion := uint16(0)
	for _, supported := range supportedVersions {
		switch supported {
		case tls.VersionTLS10, tls.VersionTLS11, tls.VersionTLS12, tls.VersionTLS13:
			if supported > maxVersion {
				maxVersion = supported
			}
		}
	}
	return maxVersion != 0 && maxVersion < version
}

func removeALPNProtocol(protos []string, removed string) []string {
	out := make([]string, 0, len(protos))
	for _, proto := range protos {
		if proto == removed {
			continue
		}
		out = append(out, proto)
	}
	return out
}

type tlsHandshakeInfoSetter interface {
	SetTLSHandshakeInfo(version string, sni string, alpn string)
}

func setTLSHandshakeInfo(conn net.Conn, state tls.ConnectionState) {
	for conn != nil {
		if setter, ok := conn.(tlsHandshakeInfoSetter); ok {
			setter.SetTLSHandshakeInfo(tlsVersionName(state.Version), state.ServerName, state.NegotiatedProtocol)
			return
		}
		if unwrapper, ok := conn.(interface{ NetConn() net.Conn }); ok {
			conn = unwrapper.NetConn()
			continue
		}
		break
	}
}

func tlsVersionName(version uint16) string {
	return tlsmeta.CanonicalVersionName(version)
}

func alpnIncludes(raw, proto string) bool {
	for _, p := range parseALPNProtocols(raw) {
		if p == proto {
			return true
		}
	}
	return false
}

func alpnSliceIncludes(values []string, proto string) bool {
	for _, value := range values {
		if value == proto {
			return true
		}
	}
	return false
}

func parseCipherSuites(raw string) []uint16 {
	return tlsmeta.ParseTLSConfigCipherSuites(raw)
}

func tlsCertificateFingerprintMaterial(cert tls.Certificate) string {
	h := sha256.New()
	for _, der := range cert.Certificate {
		fmt.Fprintf(h, " cert_der_len=%d", len(der))
		_, _ = h.Write(der)
	}
	if len(cert.OCSPStaple) > 0 {
		fmt.Fprintf(h, " ocsp_len=%d", len(cert.OCSPStaple))
		_, _ = h.Write(cert.OCSPStaple)
	}
	return hex.EncodeToString(h.Sum(nil))[:16]
}

// siteListenerFingerprint 生成短哈希；只要该 bind 级监听发生任何变化，哈希即改变。
/**
 * keepAlivePeriod 根据 TCP 调优参数计算 keepalive 周期。
 * false 返回 -1（禁用 keepalive 探测）。
 *
 * @param cfg TCP 调优参数。
 * @return keepalive 周期。
 */
func keepAlivePeriod(cfg netcfg.TCPConfig) time.Duration {
	if cfg.KeepAlive {
		return 30 * time.Second
	}
	return -1
}

func siteListenerFingerprint(bind string, sn *snapshotpkg.Snapshot) string {
	h := sha256.New()
	fmt.Fprintf(h, "bind=%s", bind)
	// 全局网络参数参与指纹：TCP 调优设置在 listen socket 上（accept 继承），
	// 参数变更必须重建监听才能作用于新连接，语义为半热生效（在途连接优雅 Shutdown）。
	fmt.Fprintf(h, " network_params=%s", sn.NetworkParams.Fingerprint())

	runtimes := make([]snapshotpkg.SiteRuntime, 0)
	seenSites := make(map[uint]struct{})
	for _, rt := range sn.Sites {
		if rt.Bind != bind {
			continue
		}
		if _, seen := seenSites[rt.Site.ID]; seen {
			continue
		}
		seenSites[rt.Site.ID] = struct{}{}
		runtimes = append(runtimes, *rt)
	}
	sort.Slice(runtimes, func(i, j int) bool {
		if runtimes[i].Site.ID != runtimes[j].Site.ID {
			return runtimes[i].Site.ID < runtimes[j].Site.ID
		}
		if runtimes[i].Bind != runtimes[j].Bind {
			return runtimes[i].Bind < runtimes[j].Bind
		}
		return runtimes[i].Site.Host < runtimes[j].Site.Host
	})
	for _, rt := range runtimes {
		site := rt.Site
		effectiveNetwork, effectiveALPN := snapshotpkg.EffectiveSiteNetwork(site.ALPN, site.Network, rt.NetworkDefaults)
		effectiveMinTLS, effectiveMaxTLS, effectiveCiphers := snapshotpkg.EffectiveSiteTLS(site.MinTLSVersion, site.MaxTLSVersion, site.CipherSuites, rt.TLSDefaults)
		fmt.Fprintf(h, " site=%d tls=%v network=%s min=%s max=%s alpn=%s", site.ID, rt.Site.TLSEnabled, effectiveNetwork, effectiveMinTLS, effectiveMaxTLS, effectiveALPN)
		fmt.Fprintf(h, " http3_enabled=%v http3_bind=%s http3_per_port=%v ciphers=%s curves=%s prefer_server_cipher_suites=%v session_tickets_enabled=%v self_signed_on_ip=%v",
			rt.NetworkDefaults.HTTP3Enabled,
			strings.TrimSpace(rt.NetworkDefaults.HTTP3Bind),
			rt.NetworkDefaults.HTTP3PerPortEnabled,
			effectiveCiphers,
			strings.TrimSpace(rt.TLSDefaults.CurvePreferences),
			rt.TLSDefaults.PreferServerCipherSuites,
			rt.TLSDefaults.SessionTicketsEnabled,
			rt.TLSDefaults.SelfSignedOnIP,
		)
		if rt.Certificate != nil {
			cert, err := tls.X509KeyPair([]byte(rt.Certificate.CertPEM), []byte(rt.Certificate.KeyPEM))
			if err == nil {
				if staple, ok := snapshotpkg.ParseOCSPStaple(rt.Certificate.OCSPStaplePEM); ok {
					cert.OCSPStaple = staple
				}
				fmt.Fprintf(h, " cert_material=%s", tlsCertificateFingerprintMaterial(cert))
			}
		}
	}
	fmt.Fprintf(h, " http2_read_timeout=%d http2_disable_keepalive=%v http2_permit_prohibited_cipher_suites=%v http2_max_concurrent_streams=%d http2_max_read_frame_size=%d http2_idle_timeout=%d http2_max_upload_buffer_per_connection=%d http2_max_upload_buffer_per_stream=%d http2_max_header_bytes=%d http2_max_header_fields=%d http2_max_handlers=%d http2_max_queued_control_frames=%d",
		sn.HTTP2Config.ReadTimeoutSeconds,
		sn.HTTP2Config.DisableKeepalive,
		sn.HTTP2Config.PermitProhibitedCipherSuites,
		sn.HTTP2Config.MaxConcurrentStreams,
		sn.HTTP2Config.MaxReadFrameSize,
		sn.HTTP2Config.IdleTimeoutSeconds,
		sn.HTTP2Config.MaxUploadBufferPerConnection,
		sn.HTTP2Config.MaxUploadBufferPerStream,
		sn.HTTP2Config.MaxHeaderBytes,
		sn.HTTP2Config.MaxHeaderFields,
		sn.HTTP2Config.MaxHandlers,
		sn.HTTP2Config.MaxQueuedControlFrames,
	)

	prefix := "sni:" + bind + "\x00"
	sniKeys := make([]string, 0)
	for sniKey := range sn.SiteTLSCertBySNI {
		if strings.HasPrefix(sniKey, prefix) {
			sniKeys = append(sniKeys, sniKey)
		}
	}
	sort.Strings(sniKeys)
	for _, sniKey := range sniKeys {
		cert := sn.SiteTLSCertBySNI[sniKey]
		if strings.HasPrefix(sniKey, prefix) && len(cert.Certificate) > 0 {
			fmt.Fprintf(h, " sni=%s:material=%s", sniKey, tlsCertificateFingerprintMaterial(cert))
		}
	}
	stateKeys := make([]string, 0)
	for stateKey := range sn.SiteTLSCertStateBySNI {
		if strings.HasPrefix(stateKey, prefix) {
			stateKeys = append(stateKeys, stateKey)
		}
	}
	sort.Strings(stateKeys)
	for _, stateKey := range stateKeys {
		fmt.Fprintf(h, " sni=%s:state=%s", stateKey, sn.SiteTLSCertStateBySNI[stateKey])
	}

	return hex.EncodeToString(h.Sum(nil))[:16]
}

func parseChainSteps(raw string) []challenge.ChainStepConfig {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var steps []challenge.ChainStepConfig
	if err := json.Unmarshal([]byte(raw), &steps); err != nil {
		return nil
	}
	return steps
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
