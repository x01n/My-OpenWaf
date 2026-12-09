package luaplugin

import (
	"context"
	"errors"
	"fmt"
	"math"
	"sort"
	"time"
	"unicode/utf8"

	"My-OpenWaf/internal/pluginenv"

	lua "github.com/yuin/gopher-lua"
)

const (
	// kvKeyPrefix 隔离脚本写入的键，防止脚本覆盖 WAF 自身的缓存键
	// （限速计数、挑战会话等都在同一 Redis 实例里）。
	kvKeyPrefix = "owaf:lua:"

	// kvMaxKeyLen / kvMaxValueLen 限制脚本可写入的键值体积，
	// 避免脚本把 Redis 当对象存储用。
	kvMaxKeyLen   = 256
	kvMaxValueLen = 64 * 1024

	// kvMaxTTL 是脚本可设置的最长过期时间。
	// 不允许无限期驻留：脚本被删除后其遗留数据也应自然清理。
	kvMaxTTL = 24 * time.Hour
	// kvDefaultTTL 用于脚本未指定 ttl 时。
	kvDefaultTTL = 5 * time.Minute
)

// buildContextTable 构造传给 handle(ctx) 的上下文表。
type apiBudget struct {
	calls   int
	kvCalls int
}

func (b *apiBudget) allow() bool {
	if b == nil || b.calls >= maxAPICalls {
		return false
	}
	b.calls++
	return true
}

/**
 * allowKV 单独为 KV 方法记账。
 *
 * KV 预算与 codec/log 等宿主工具分开：编解码与日志打满不应连带关掉 Redis
 * 访问，否则脚本只能在「少打日志」和「KV 失效」之间二选一。
 *
 * @return 仍有余量时为 true，并消耗一次 KV 预算。
 */
func (b *apiBudget) allowKV() bool {
	if b == nil || b.kvCalls >= maxKVCalls {
		return false
	}
	b.kvCalls++
	return true
}

/**
 * verdictToTable 把单条判定元数据转换为 Lua 表。
 *
 * 顶层 ctx.verdict 与 ctx.observe_hits 的每一项共用本函数，保证两处键名
 * 完全一致：脚本对单条命中与命中列表写同一段字段读取代码即可。
 *
 * @param L Lua 状态机。
 * @param view 判定元数据。
 * @return 键名固定的判定表。
 */
func verdictToTable(L *lua.LState, view VerdictView) *lua.LTable {
	t := L.NewTable()
	t.RawSetString("matched", lua.LBool(view.Matched))
	t.RawSetString("phase", lua.LString(view.Phase))
	t.RawSetString("action", lua.LString(view.Action))
	t.RawSetString("category", lua.LString(view.Category))
	t.RawSetString("rule_id", lua.LNumber(view.RuleID))
	t.RawSetString("rule_id_str", lua.LString(view.RuleIDStr))
	// 规则名称、说明与命中片段：复核脚本据此识别已知误报形态。
	t.RawSetString("rule_name", lua.LString(view.RuleName))
	t.RawSetString("rule_desc", lua.LString(view.RuleDesc))
	t.RawSetString("match_desc", lua.LString(view.MatchDesc))
	t.RawSetString("match_snippet", lua.LString(view.MatchSnippet))
	// 风险分值与命中部位：脚本按分值阈值决策、按部位识别误报形态时读取。
	t.RawSetString("match_score", lua.LNumber(view.MatchScore))
	t.RawSetString("match_part", lua.LString(view.MatchPart))
	t.RawSetString("status_code", lua.LNumber(view.StatusCode))
	t.RawSetString("redirect_to", lua.LString(view.RedirectTo))
	t.RawSetString("tags", stringSliceToTable(L, view.Tags))
	return t
}

/**
 * verdictSliceToTable 把判定元数据列表转换为 Lua 数组表。
 *
 * 条数上限取 pluginenv.MaxObserveHitsForScript：命中数随请求放大，脚本视图
 * 必须有界。无数据时返回空表，脚本可用 # 判定。
 *
 * @param L Lua 状态机。
 * @param views 判定元数据列表。
 * @return 从 1 开始索引的判定表数组。
 */
func verdictSliceToTable(L *lua.LState, views []VerdictView) *lua.LTable {
	t := L.NewTable()
	for i, view := range views {
		if i >= pluginenv.MaxObserveHitsForScript {
			break
		}
		t.RawSetInt(i+1, verdictToTable(L, view))
	}
	return t
}

func buildContextTable(L *lua.LState, runCtx context.Context, req RequestView, kv KVBackend, budget *apiBudget) *lua.LTable {
	t := L.NewTable()

	t.RawSetString("request_id", lua.LString(req.RequestID))
	t.RawSetString("client_ip", lua.LString(req.ClientIP))
	t.RawSetString("method", lua.LString(req.Method))
	t.RawSetString("path", lua.LString(req.Path))
	// original_path 是请求阶段插件改写 path 之前的不可变入站路径；与
	// JavaScript 侧 request.original_path 同键同义。空串表示调用方未填充，
	// 语义上等于 path。
	t.RawSetString("original_path", lua.LString(req.OriginalPath))
	t.RawSetString("query", lua.LString(req.RawQuery))
	// raw_query 是 query 的别名：JS 侧快照用 request.raw_query 承载原始 query
	// 串，两套运行时同义不同名会让跨引擎迁移的脚本静默读到空串。这里只加别名，
	// 不改 query 的既有语义。
	t.RawSetString("raw_query", lua.LString(req.RawQuery))
	t.RawSetString("host", lua.LString(req.Host))
	t.RawSetString("user_agent", lua.LString(req.UserAgent))
	t.RawSetString("site_id", lua.LNumber(req.SiteID))
	t.RawSetString("content_type", lua.LString(req.ContentType))
	t.RawSetString("body", lua.LString(req.Body))
	t.RawSetString("content_length", lua.LNumber(req.ContentLength))
	t.RawSetString("truncated", lua.LBool(req.BodyTruncated))

	t.RawSetString("headers", stringMapToTable(L, req.Headers, false))
	t.RawSetString("raw_headers", stringMapToTable(L, req.RawHeaders, false))
	t.RawSetString("query_params", stringMapToTable(L, req.QueryParams, false))
	t.RawSetString("query_values", stringSliceMapToTable(L, req.QueryValues))

	tls := pluginTLSToTable(L, requestTLSFingerprint(req))
	t.RawSetString("tls", tls)
	// geo 与 ctx.tls 对称：请求阶段脚本按地域做上下文判断时不必绕道
	// ctx.env.geo。数据源与 ctx.env.geo 同源（req.Env.Geo），两边恒等。
	t.RawSetString("geo", pluginGeoToTable(L, req.Env.Geo))

	// 内置阶段的判定结果，仅 post 阶段非空。
	t.RawSetString("phase", lua.LString(req.Phase))
	t.RawSetString("action", lua.LString(req.Action))
	t.RawSetString("verdict", verdictToTable(L, req.Verdict))
	// observe_hits 是本次请求全部「仅观察命中」的数组，每项与 verdict 同形。
	// 无命中时是空表而不是 nil：脚本写 `#ctx.observe_hits > 0` 时不必判空。
	t.RawSetString("observe_hits", verdictSliceToTable(L, req.ObserveHits))

	response := L.NewTable()
	response.RawSetString("status_code", lua.LNumber(req.Response.StatusCode))
	response.RawSetString("content_type", lua.LString(req.Response.ContentType))
	response.RawSetString("headers", stringMapToTable(L, req.Response.Headers, true))
	response.RawSetString("raw_headers", stringMapToTable(L, req.Response.RawHeaders, true))
	response.RawSetString("body", lua.LString(req.Response.Body))
	response.RawSetString("content_length", lua.LNumber(req.Response.ContentLength))
	response.RawSetString("truncated", lua.LBool(req.Response.BodyTruncated))
	response.RawSetString("request_host", lua.LString(req.Response.RequestHost))
	response.RawSetString("request_user_agent", lua.LString(req.Response.RequestUserAgent))
	response.RawSetString("tls", pluginTLSToTable(L, req.Response.TLS))
	response.RawSetString("geo", pluginGeoToTable(L, req.Response.Geo))
	t.RawSetString("response", response)

	t.RawSetString("env", pluginEnvToTable(L, req.Env))

	t.RawSetString("config", stringMapToTable(L, req.Config, false))
	// runtime 表在字符串键视图之上补齐结构化字段：ctx.runtime 与
	// ctx.env.runtime 是同一份运行时数据的两个入口，只给字符串键会让脚本
	// 在 ctx.runtime 上读不到 unix_time/zero_rtt/degraded_phases，被迫改写
	// 成 env 路径。数字、布尔与数组按原生类型写入，与 JavaScript 侧
	// env.runtime 的 JSON 形状一致（false 与 nil 在 Lua 条件判断中等价，
	// 空数组使 #runtime.degraded_phases 始终可用）。
	runtimeTable := stringMapToTable(L, req.Runtime, false)
	runtimeTable.RawSetString("unix_time", lua.LNumber(req.Env.Runtime.UnixTime))
	runtimeTable.RawSetString("protocol", lua.LString(req.Env.Runtime.Protocol))
	runtimeTable.RawSetString("zero_rtt", lua.LBool(req.Env.Runtime.ZeroRTT))
	runtimeTable.RawSetString("degraded_phases", stringSliceToTable(L, req.Env.Runtime.DegradedPhases))
	t.RawSetString("runtime", runtimeTable)
	t.RawSetString("metrics", floatMapToTable(L, req.Metrics))
	t.RawSetString("kv", buildKVTable(L, runCtx, kv, budget))
	t.RawSetString("log", buildLogFunction(L, req.Log, budget))
	t.RawSetString("debug", buildDebugFunction(L, req.Debug, budget))

	// 编解码工具：与 JavaScript 侧 ctx.base64 / ctx.hex / ctx.url_encode /
	// ctx.url_decode 同名同语义（见 jsplugin/quickjs_cgo.go 的 installCodec）。
	t.RawSetString("base64", buildBase64Table(L, budget))
	t.RawSetString("hex", buildHexTable(L, budget))
	t.RawSetString("url_encode", buildURLCodec(L, budget, false))
	t.RawSetString("url_decode", buildURLCodec(L, budget, true))

	// 扩展工具：json / crypto / time / regex / random。
	// JavaScript 侧除 json 外同名同语义；ctx.json 只在 Lua 挂载，因为
	// QuickJS 已内建 JSON.parse / JSON.stringify（见 codec_ext.go 注释）。
	t.RawSetString("json", buildJSONTable(L, budget))
	t.RawSetString("crypto", buildCryptoTable(L, budget))
	t.RawSetString("time", buildTimeTable(L, budget))
	t.RawSetString("regex", buildRegexTable(L, budget))
	t.RawSetString("random", buildRandomTable(L, budget))
	return t
}

/**
 * pluginEnvToTable 把统一环境模型转换为 Lua 表。
 *
 * 所有嵌套表都会构造出来，缺少的数据用 nil/空串表达而不是缺键：脚本可以
 * 直接索引 ctx.env.geo.country，不必逐层判空。ip_reputation 无数据时为 nil，
 * 脚本据此区分「没有声誉数据」与「评分为 0」。
 *
 * @param L Lua 状态机。
 * @param env 统一环境快照。
 * @return 可直接挂到 ctx.env 的表。
 */
func pluginEnvToTable(L *lua.LState, env pluginenv.Env) *lua.LTable {
	t := L.NewTable()

	site := L.NewTable()
	site.RawSetString("id", lua.LNumber(env.Site.ID))
	site.RawSetString("host", lua.LString(env.Site.Host))
	site.RawSetString("policy_id", lua.LNumber(env.Site.PolicyID))
	t.RawSetString("site", site)

	protection := L.NewTable()
	protection.RawSetString("owasp_enabled", lua.LBool(env.Protection.OWASPEnabled))
	protection.RawSetString("cve_enabled", lua.LBool(env.Protection.CVEEnabled))
	protection.RawSetString("bot_enabled", lua.LBool(env.Protection.BotEnabled))
	protection.RawSetString("rate_limit_enabled", lua.LBool(env.Protection.RateLimitEnabled))
	protection.RawSetString("owasp_sensitivity", lua.LString(env.Protection.OWASPSensitivity))
	// 动作与限速参数：与 JavaScript 侧整份 JSON 形状逐键一致。
	protection.RawSetString("owasp_action", lua.LString(env.Protection.OWASPAction))
	protection.RawSetString("cve_action", lua.LString(env.Protection.CVEAction))
	protection.RawSetString("rate_limit_action", lua.LString(env.Protection.RateLimitAction))
	protection.RawSetString("rate_limit_window", lua.LNumber(env.Protection.RateLimitWindow))
	protection.RawSetString("rate_limit_max", lua.LNumber(env.Protection.RateLimitMax))
	protection.RawSetString("auto_ban_action", lua.LString(env.Protection.AutoBanAction))
	protection.RawSetString("challenge_action", lua.LString(env.Protection.ChallengeAction))
	t.RawSetString("protection", protection)

	t.RawSetString("tls", pluginTLSToTable(L, env.TLS))
	t.RawSetString("geo", pluginGeoToTable(L, env.Geo))

	if env.IPReputation != nil {
		reputation := L.NewTable()
		reputation.RawSetString("score", lua.LNumber(env.IPReputation.Score))
		t.RawSetString("ip_reputation", reputation)
	} else {
		t.RawSetString("ip_reputation", lua.LNil)
	}

	runtimeTable := L.NewTable()
	runtimeTable.RawSetString("stage", lua.LString(env.Runtime.Stage))
	runtimeTable.RawSetString("phase", lua.LString(env.Runtime.Phase))
	runtimeTable.RawSetString("request_id", lua.LString(env.Runtime.RequestID))
	runtimeTable.RawSetString("server_version", lua.LString(env.Runtime.ServerVersion))
	runtimeTable.RawSetString("unix_time", lua.LNumber(env.Runtime.UnixTime))
	runtimeTable.RawSetString("protocol", lua.LString(env.Runtime.Protocol))
	// zero_rtt 与 JavaScript 侧 JSON 同键同名：两侧脚本判断重放风险窗口时
	// 读取同一字段，迁移脚本不必记形状差异。
	runtimeTable.RawSetString("zero_rtt", lua.LBool(env.Runtime.ZeroRTT))
	// degraded_phases 与 JavaScript 侧 JSON 同键同名：数组形态在两侧一致，
	// 脚本用 #runtime.degraded_phases 与 .length 得到同一长度。没有降级时是
	// 空数组而不是 nil，脚本无需判空即可遍历。
	runtimeTable.RawSetString("degraded_phases", stringSliceToTable(L, env.Runtime.DegradedPhases))
	t.RawSetString("runtime", runtimeTable)

	// upstream.urls 与 JavaScript 的 JSON 形状对齐：两个引擎的脚本都写
	// ctx.env.upstream.urls[...]，迁移脚本时不必记住形状差异。没有上游配置时
	// 是一个空数组（而不是 nil），脚本的 #urls 判定因此始终可用。
	upstream := L.NewTable()
	urls := L.NewTable()
	for i, raw := range env.Upstream.URLs {
		urls.RawSetInt(i+1, lua.LString(raw))
	}
	upstream.RawSetString("urls", urls)
	t.RawSetString("upstream", upstream)

	return t
}

/**
 * requestTLSFingerprint 汇总请求视图里的 TLS 指纹。
 *
 * env.TLS 是统一模型的主来源；数据面在旧路径上可能只填充视图的扁平字段，
 * 此时逐项回退，保证 ctx.tls 与 ctx.env.tls 始终是同一形状且不为空。
 *
 * @param req 请求视图。
 * @return 字段齐全的 TLS 指纹。
 */
func requestTLSFingerprint(req RequestView) pluginenv.TLS {
	fingerprint := req.Env.TLS
	if fingerprint.Version == "" {
		fingerprint.Version = req.TLSVersion
	}
	if fingerprint.JA3 == "" {
		fingerprint.JA3 = req.TLSJA3
	}
	if fingerprint.JA4 == "" {
		fingerprint.JA4 = req.TLSJA4
	}
	if fingerprint.SNI == "" {
		fingerprint.SNI = req.TLSSNI
	}
	return fingerprint
}

// pluginTLSToTable 构造 TLS 指纹子表。
func pluginTLSToTable(L *lua.LState, fingerprint pluginenv.TLS) *lua.LTable {
	t := L.NewTable()
	t.RawSetString("version", lua.LString(fingerprint.Version))
	t.RawSetString("ja3", lua.LString(fingerprint.JA3))
	t.RawSetString("ja4", lua.LString(fingerprint.JA4))
	t.RawSetString("sni", lua.LString(fingerprint.SNI))
	t.RawSetString("alpn", lua.LString(fingerprint.ALPN))
	return t
}

// pluginGeoToTable 构造 GeoIP 子表；无数据时字段为空串。
func pluginGeoToTable(L *lua.LState, geo pluginenv.Geo) *lua.LTable {
	t := L.NewTable()
	t.RawSetString("country", lua.LString(geo.Country))
	t.RawSetString("province", lua.LString(geo.Province))
	t.RawSetString("city", lua.LString(geo.City))
	return t
}

func stringMapToTable(L *lua.LState, m map[string]string, redact bool) *lua.LTable {
	t := L.NewTable()
	keys := sortedStringMapKeys(m)
	for i, k := range keys {
		if i >= maxAPIMapEntries {
			break
		}
		v := m[k]
		if redact && sensitiveHeader(k) {
			v = "[redacted]"
		}
		t.RawSetString(k, lua.LString(truncateString(v, maxAPIStringBytes)))
	}
	return t
}

func floatMapToTable(L *lua.LState, m map[string]float64) *lua.LTable {
	t := L.NewTable()
	keys := sortedFloatMapKeys(m)
	for i, k := range keys {
		if i >= maxAPIMapEntries {
			break
		}
		t.RawSetString(k, lua.LNumber(m[k]))
	}
	return t
}

func stringSliceMapToTable(L *lua.LState, values map[string][]string) *lua.LTable {
	t := L.NewTable()
	for i, key := range sortedStringSliceMapKeys(values) {
		if i >= maxAPIMapEntries {
			break
		}
		t.RawSetString(key, stringSliceToTable(L, values[key]))
	}
	return t
}

func stringSliceToTable(L *lua.LState, values []string) *lua.LTable {
	t := L.NewTable()
	for i, value := range values {
		if i >= maxAPIMapEntries {
			break
		}
		t.RawSetInt(i+1, lua.LString(truncateString(value, maxAPIStringBytes)))
	}
	return t
}

func sortedStringMapKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func sortedFloatMapKeys(m map[string]float64) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func sortedStringSliceMapKeys(m map[string][]string) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func truncateString(value string, limit int) string {
	if len(value) <= limit {
		return value
	}
	if limit <= 0 {
		return ""
	}
	end := limit
	for end > 0 && !utf8.RuneStart(value[end]) {
		end--
	}
	return value[:end]
}

func sensitiveHeader(name string) bool {
	return pluginenv.SensitiveHeader(name)
}

func buildLogFunction(L *lua.LState, logFn func(string, string), budget *apiBudget) *lua.LFunction {
	return L.NewFunction(func(l *lua.LState) int {
		if !budget.allow() || logFn == nil {
			return 0
		}
		level := l.CheckString(1)
		message := truncateString(l.CheckString(2), maxAPIStringBytes)
		logFn(level, message)
		return 0
	})
}

func buildDebugFunction(L *lua.LState, debugFn func(string), budget *apiBudget) *lua.LFunction {
	return L.NewFunction(func(l *lua.LState) int {
		if !budget.allow() || debugFn == nil {
			return 0
		}
		debugFn(truncateString(l.CheckString(1), maxAPIStringBytes))
		return 0
	})
}

/**
 * buildKVTable 构造 ctx.kv 的方法表。
 *
 * 后端不可用时各方法返回 nil/false 而非报错：Redis 故障应让策略降级，
 * 而不是让脚本抛错、进而使请求判定失败。
 */
func buildKVTable(L *lua.LState, runCtx context.Context, kv KVBackend, budget *apiBudget) *lua.LTable {
	t := L.NewTable()

	contextual, supported := kv.(ContextKVBackend)
	available := supported && contextual.AvailableContext(runCtx)
	t.RawSetString("available", L.NewFunction(func(l *lua.LState) int {
		l.Push(lua.LBool(available))
		return 1
	}))

	t.RawSetString("get", L.NewFunction(func(l *lua.LState) int {
		if !available || !budget.allowKV() {
			l.Push(lua.LNil)
			return 1
		}
		key, ok := scriptKey(l.CheckString(1))
		if !ok {
			l.Push(lua.LNil)
			return 1
		}
		if raw, found := getKV(runCtx, kv, key); found {
			l.Push(lua.LString(raw))
		} else {
			l.Push(lua.LNil)
		}
		return 1
	}))

	t.RawSetString("set", L.NewFunction(func(l *lua.LState) int {
		if !available || !budget.allowKV() {
			l.Push(lua.LBool(false))
			return 1
		}
		key, ok := scriptKey(l.CheckString(1))
		value := l.CheckString(2)
		if !ok || len(value) > kvMaxValueLen {
			l.Push(lua.LBool(false))
			return 1
		}
		ttl := ttlFromArg(l, 3)
		l.Push(lua.LBool(setKV(runCtx, kv, key, []byte(value), ttl) == nil))
		return 1
	}))

	t.RawSetString("delete", L.NewFunction(func(l *lua.LState) int {
		if !available || !budget.allowKV() {
			return 0
		}
		if key, ok := scriptKey(l.CheckString(1)); ok {
			deleteKV(runCtx, kv, key)
		}
		return 0
	}))

	// incr 是自定义限速的基础：原子自增并在首次写入时设置过期。
	t.RawSetString("incr", L.NewFunction(func(l *lua.LState) int {
		ttl, err := strictIncrTTLFromArg(l, 2)
		if err != nil {
			l.RaiseError("%s", err.Error())
			return 0
		}
		if !available || !budget.allowKV() {
			l.Push(lua.LNil)
			return 1
		}
		key, ok := scriptKey(l.CheckString(1))
		if !ok {
			l.Push(lua.LNil)
			return 1
		}
		n, err := incrKV(runCtx, kv, key, ttl)
		if err != nil {
			l.Push(lua.LNil)
			return 1
		}
		l.Push(lua.LNumber(n))
		return 1
	}))

	return t
}

func getKV(ctx context.Context, kv KVBackend, key string) ([]byte, bool) {
	contextual, ok := kv.(ContextKVBackend)
	if !ok {
		return nil, false
	}
	return contextual.GetContext(ctx, key)
}

func setKV(ctx context.Context, kv KVBackend, key string, value []byte, ttl time.Duration) error {
	contextual, ok := kv.(ContextKVBackend)
	if !ok {
		return errors.New("luaplugin: KV backend does not support context")
	}
	return contextual.SetContext(ctx, key, value, ttl)
}

func deleteKV(ctx context.Context, kv KVBackend, key string) {
	if contextual, ok := kv.(ContextKVBackend); ok {
		contextual.DeleteContext(ctx, key)
	}
}

func incrKV(ctx context.Context, kv KVBackend, key string, ttl time.Duration) (int64, error) {
	contextual, ok := kv.(ContextKVBackend)
	if !ok {
		return 0, errors.New("luaplugin: KV backend does not support context")
	}
	return contextual.IncrContext(ctx, key, ttl)
}

// scriptKey 校验并加前缀。
// 键过长或为空时返回 false，由调用方降级为 nil/false。
func scriptKey(raw string) (string, bool) {
	if raw == "" || len(raw) > kvMaxKeyLen {
		return "", false
	}
	return kvKeyPrefix + raw, true
}

// ttlFromArg 读取可选的 TTL 参数（秒），并钳制到允许区间。
func ttlFromArg(l *lua.LState, idx int) time.Duration {
	if l.GetTop() < idx {
		return kvDefaultTTL
	}
	num, ok := l.Get(idx).(lua.LNumber)
	if !ok {
		return kvDefaultTTL
	}
	seconds := float64(num)
	if seconds <= 0 || math.IsNaN(seconds) || math.IsInf(seconds, 0) {
		return kvDefaultTTL
	}
	if seconds > float64(kvMaxTTL/time.Second) {
		return kvMaxTTL
	}
	ttl := time.Duration(math.Trunc(seconds)) * time.Second
	if ttl <= 0 {
		return kvDefaultTTL
	}
	return ttl
}

// strictIncrTTLFromArg 读取 ctx.kv.incr 的可选 TTL 秒数。
// 省略参数沿用默认值；显式参数必须是 1..86400 的有限整数。
func strictIncrTTLFromArg(l *lua.LState, idx int) (time.Duration, error) {
	if l.GetTop() < idx {
		return kvDefaultTTL, nil
	}
	num, ok := l.Get(idx).(lua.LNumber)
	if !ok {
		return 0, fmt.Errorf("luaplugin: ctx.kv.incr ttl must be an integer between 1 and %d seconds", kvMaxTTL/time.Second)
	}
	seconds := float64(num)
	maxSeconds := float64(kvMaxTTL / time.Second)
	if math.IsNaN(seconds) || math.IsInf(seconds, 0) || seconds < 1 || seconds > maxSeconds || math.Trunc(seconds) != seconds {
		return 0, fmt.Errorf("luaplugin: ctx.kv.incr ttl must be an integer between 1 and %d seconds", kvMaxTTL/time.Second)
	}
	return time.Duration(seconds) * time.Second, nil
}
