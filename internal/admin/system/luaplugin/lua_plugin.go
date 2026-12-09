package luaplugin

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/cloudwego/hertz/pkg/app"

	"My-OpenWaf/internal/admin/shared"
	"My-OpenWaf/internal/admin/system/sitescope"
	"My-OpenWaf/internal/pluginenv"
	snapshotpkg "My-OpenWaf/internal/snapshot"
	luapluginstore "My-OpenWaf/internal/store/luaplugin"
	"My-OpenWaf/internal/store/repository"
	"My-OpenWaf/internal/waf/luaplugin"
)

// luaPluginRequest 是新建/更新脚本的请求体。
//
// Enabled 用 *bool 表达「未提供则保持原值」；SiteID 用 json.RawMessage 才能
// 区分「未提供」与「显式 null（改回全站）」——**uint 在 Go 里做不到这点，
// 因为 encoding/json 对 null 的语义是「不修改目标」。
type luaPluginRequest struct {
	Name        string          `json:"name"`
	Stage       string          `json:"stage"`
	Source      string          `json:"source"`
	Enabled     *bool           `json:"enabled"`
	Priority    *int            `json:"priority"`
	TimeoutMS   *int            `json:"timeout_ms"`
	Description *string         `json:"description"`
	SiteID      json.RawMessage `json:"site_id"`
}

// luaMaxTimeoutMS 限制单脚本超时上限。
//
// 脚本在数据面同步执行，允许过长会让单个慢脚本拖垮 P99 延迟。
const luaMaxTimeoutMS = 1000

// luaValidationKV 是仅用于启用校验的隔离内存后端。
type luaValidationKV struct {
	mu     sync.Mutex
	values map[string][]byte
}

func newLuaValidationKV() *luaValidationKV {
	return &luaValidationKV{values: make(map[string][]byte)}
}

func (k *luaValidationKV) Available() bool { return k != nil }

func (k *luaValidationKV) AvailableContext(ctx context.Context) bool {
	return k != nil && (ctx == nil || ctx.Err() == nil)
}

func (k *luaValidationKV) Get(key string) ([]byte, bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	value, ok := k.values[key]
	return append([]byte(nil), value...), ok
}

func (k *luaValidationKV) Set(key string, value []byte, _ time.Duration) error {
	k.mu.Lock()
	k.values[key] = append([]byte(nil), value...)
	k.mu.Unlock()
	return nil
}

func (k *luaValidationKV) Delete(key string) {
	k.mu.Lock()
	delete(k.values, key)
	k.mu.Unlock()
}

func (k *luaValidationKV) Incr(key string, _ time.Duration) (int64, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	value := int64(1)
	if raw, ok := k.values[key]; ok {
		parsed, err := strconv.ParseInt(string(raw), 10, 64)
		if err != nil {
			return 0, err
		}
		value = parsed + 1
	}
	k.values[key] = []byte(strconv.FormatInt(value, 10))
	return value, nil
}

func (k *luaValidationKV) GetContext(_ context.Context, key string) ([]byte, bool) {
	return k.Get(key)
}

func (k *luaValidationKV) SetContext(_ context.Context, key string, value []byte, ttl time.Duration) error {
	return k.Set(key, value, ttl)
}

func (k *luaValidationKV) DeleteContext(_ context.Context, key string) { k.Delete(key) }

func (k *luaValidationKV) IncrContext(_ context.Context, key string, ttl time.Duration) (int64, error) {
	return k.Incr(key, ttl)
}

func validateEnabledLuaPlugin(ctx context.Context, item *luapluginstore.LuaPlugin) error {
	if item == nil || !item.Enabled {
		return nil
	}
	siteID := uint(0)
	if item.SiteID != nil {
		siteID = *item.SiteID
	}
	result := luaplugin.DryRunNContext(ctx, luaplugin.Stage(item.Stage), item.Source, luaplugin.RequestView{
		RequestID: "lua-plugin-validation",
		ClientIP:  "192.0.2.1",
		Method:    "GET",
		Path:      "/",
		Host:      "validation.invalid",
		UserAgent: "My-OpenWaf validation",
		SiteID:    siteID,
	}, newLuaValidationKV(), time.Duration(item.TimeoutMS)*time.Millisecond, 1)
	if result.CompileError != "" {
		return errors.New(result.CompileError)
	}
	if result.RuntimeError != "" {
		return errors.New(result.RuntimeError)
	}
	return nil
}

// ListLuaPlugins 返回全部自定义 Lua 策略脚本。
type luaPluginItemResponse struct {
	luapluginstore.LuaPlugin
	CompileError string `json:"compile_error,omitempty"`
}

func newLuaPluginItemResponse(item luapluginstore.LuaPlugin, sn *snapshotpkg.Snapshot) luaPluginItemResponse {
	response := luaPluginItemResponse{LuaPlugin: item}
	if sn != nil && sn.LuaPluginErrors != nil {
		response.CompileError = sn.LuaPluginErrors[item.Name]
	}
	return response
}

func currentLuaPluginSnapshot(holder *snapshotpkg.Holder) *snapshotpkg.Snapshot {
	if holder == nil {
		return nil
	}
	return holder.Load()
}

func ListLuaPlugins(repo *repository.LuaPluginRepo, holders ...*snapshotpkg.Holder) app.HandlerFunc {
	return func(ctx context.Context, c *app.RequestContext) {
		items, err := repo.List()
		if err != nil {
			c.JSON(500, map[string]string{"error": err.Error()})
			return
		}
		var holder *snapshotpkg.Holder
		if len(holders) > 0 {
			holder = holders[0]
		}
		sn := currentLuaPluginSnapshot(holder)
		responseItems := make([]luaPluginItemResponse, 0, len(items))
		for i := range items {
			responseItems = append(responseItems, newLuaPluginItemResponse(items[i], sn))
		}
		c.JSON(200, map[string]any{"items": responseItems, "total": len(responseItems)})
	}
}

// GetLuaPlugin 返回单个脚本。
func GetLuaPlugin(repo *repository.LuaPluginRepo, holders ...*snapshotpkg.Holder) app.HandlerFunc {
	return func(ctx context.Context, c *app.RequestContext) {
		id, err := shared.ParseUintParam(c, "id")
		if err != nil {
			c.JSON(400, map[string]string{"error": "invalid id"})
			return
		}
		item, err := repo.Get(id)
		if err != nil {
			c.JSON(404, map[string]string{"error": "not found"})
			return
		}
		var holder *snapshotpkg.Holder
		if len(holders) > 0 {
			holder = holders[0]
		}
		c.JSON(200, newLuaPluginItemResponse(*item, currentLuaPluginSnapshot(holder)))
	}
}

// luaPluginStatsItem 是单个脚本的运行统计响应项。
//
// 在 admin 层单独定义而非给 luaplugin.Stats 加 json tag：后者的 Go 字段名
// （Runs/Failures/Timeouts/AvgTime）已被文档直接引用，加 tag 只会让两处命名分叉。
type luaPluginStatsItem struct {
	ID    uint   `json:"id"`
	Name  string `json:"name"`
	Stage string `json:"stage"`
	Runs  int64  `json:"runs"`
	// Failures 与 Timeouts 互斥：超时分支直接返回、不累加 Failures，
	// 故成功次数是 Runs-Failures-Timeouts。
	Failures int64 `json:"failures"`
	Timeouts int64 `json:"timeouts"`
	// AvgMS 是平均耗时（毫秒），与 dry-run 的 elapsed_ms 同单位。
	AvgMS float64 `json:"avg_ms"`
}

/**
 * GetLuaPluginStats 返回各脚本的累计运行统计。
 *
 * 脚本失败或超时时只写一条 warn 日志就静默跳过，请求判定不受影响；没有这个
 * 端点，运维无法察觉某条策略已长期失效。看 Timeouts 时应看它与 Runs 的占比，
 * 默认 50ms 超时下偶发一两次是运行时抖动而非脚本问题。
 *
 * @param engine 插件引擎，可为 nil（未装配时返回空列表而非报错）。
 * @return Hertz handler。
 */
func GetLuaPluginStats(engine *luaplugin.Engine) app.HandlerFunc {
	return func(ctx context.Context, c *app.RequestContext) {
		// Engine.Stats() 对 nil 接收者返回 nil，故无需额外判空。
		stats := engine.Stats()
		items := make([]luaPluginStatsItem, 0, len(stats))
		for _, s := range stats {
			items = append(items, luaPluginStatsItem{
				ID:       s.ID,
				Name:     s.Name,
				Stage:    s.Stage,
				Runs:     s.Runs,
				Failures: s.Failures,
				Timeouts: s.Timeouts,
				AvgMS:    float64(s.AvgTime.Nanoseconds()) / 1e6,
			})
		}
		c.JSON(200, map[string]any{"items": items, "total": len(items), "kv_executable": engine.KVContextual()})
	}
}

// CreateLuaPlugin 新建脚本。
//
// 编译校验在保存前完成：语法错误应在此暴露，而不是等到 reload 时才发现。
func CreateLuaPlugin(repo *repository.LuaPluginRepo, reload func() error) app.HandlerFunc {
	return func(ctx context.Context, c *app.RequestContext) {
		var req luaPluginRequest
		if err := c.BindJSON(&req); err != nil {
			c.JSON(400, map[string]string{"error": "请求体格式无效"})
			return
		}

		item := luapluginstore.LuaPlugin{Enabled: true, Priority: 100}
		if errMsg := applyLuaPluginRequest(&item, req, true); errMsg != "" {
			c.JSON(400, map[string]string{"error": errMsg})
			return
		}
		if err := validateEnabledLuaPlugin(ctx, &item); err != nil {
			c.JSON(400, map[string]string{"error": err.Error()})
			return
		}

		if err := repo.Create(&item); err != nil {
			c.JSON(500, map[string]string{"error": err.Error()})
			return
		}
		if err := reload(); err != nil {
			c.JSON(500, map[string]any{"error": "config applied but reload failed: " + err.Error(), "item": item})
			return
		}
		c.JSON(201, item)
	}
}

// UpdateLuaPlugin 更新脚本，仅覆盖请求中提供的字段。
func UpdateLuaPlugin(repo *repository.LuaPluginRepo, reload func() error) app.HandlerFunc {
	return func(ctx context.Context, c *app.RequestContext) {
		id, err := shared.ParseUintParam(c, "id")
		if err != nil {
			c.JSON(400, map[string]string{"error": "invalid id"})
			return
		}
		existing, err := repo.Get(id)
		if err != nil {
			c.JSON(404, map[string]string{"error": "not found"})
			return
		}

		var req luaPluginRequest
		if err := c.BindJSON(&req); err != nil {
			c.JSON(400, map[string]string{"error": "请求体格式无效"})
			return
		}
		if errMsg := applyLuaPluginRequest(existing, req, false); errMsg != "" {
			c.JSON(400, map[string]string{"error": errMsg})
			return
		}
		if err := validateEnabledLuaPlugin(ctx, existing); err != nil {
			c.JSON(400, map[string]string{"error": err.Error()})
			return
		}

		if err := repo.Update(existing); err != nil {
			c.JSON(500, map[string]string{"error": err.Error()})
			return
		}
		if err := reload(); err != nil {
			c.JSON(500, map[string]any{"error": "config applied but reload failed: " + err.Error(), "item": existing})
			return
		}
		c.JSON(200, existing)
	}
}

// DeleteLuaPlugin 删除脚本。
func DeleteLuaPlugin(repo *repository.LuaPluginRepo, reload func() error) app.HandlerFunc {
	return func(ctx context.Context, c *app.RequestContext) {
		id, err := shared.ParseUintParam(c, "id")
		if err != nil {
			c.JSON(400, map[string]string{"error": "invalid id"})
			return
		}
		if _, err := repo.Get(id); err != nil {
			c.JSON(404, map[string]string{"error": "not found"})
			return
		}
		if err := repo.Delete(id); err != nil {
			c.JSON(500, map[string]string{"error": err.Error()})
			return
		}
		if err := reload(); err != nil {
			c.JSON(500, map[string]string{"error": "config applied but reload failed: " + err.Error()})
			return
		}
		c.JSON(204, nil)
	}
}

// ToggleLuaPlugin 切换脚本启用状态。
func ToggleLuaPlugin(repo *repository.LuaPluginRepo, reload func() error) app.HandlerFunc {
	return func(ctx context.Context, c *app.RequestContext) {
		id, err := shared.ParseUintParam(c, "id")
		if err != nil {
			c.JSON(400, map[string]string{"error": "invalid id"})
			return
		}
		existing, err := repo.Get(id)
		if err != nil {
			c.JSON(404, map[string]string{"error": "not found"})
			return
		}

		var body struct {
			Enabled *bool `json:"enabled"`
		}
		if len(c.Request.Body()) > 0 {
			if err := c.BindJSON(&body); err != nil {
				c.JSON(400, map[string]string{"error": err.Error()})
				return
			}
		}
		enabled := !existing.Enabled
		if body.Enabled != nil {
			enabled = *body.Enabled
		}
		if enabled {
			updated := *existing
			updated.Enabled = true
			if err := validateEnabledLuaPlugin(ctx, &updated); err != nil {
				c.JSON(400, map[string]string{"error": err.Error()})
				return
			}
		}

		if err := repo.Toggle(id, enabled); err != nil {
			c.JSON(500, map[string]string{"error": err.Error()})
			return
		}
		if err := reload(); err != nil {
			c.JSON(500, map[string]string{"error": "config applied but reload failed: " + err.Error()})
			return
		}
		c.JSON(200, map[string]any{"id": id, "enabled": enabled})
	}
}

// ValidateLuaPlugin 只做编译校验，不保存也不执行。
func ValidateLuaPlugin() app.HandlerFunc {
	return func(ctx context.Context, c *app.RequestContext) {
		var req struct {
			Stage  string `json:"stage"`
			Source string `json:"source"`
		}
		if err := c.BindJSON(&req); err != nil {
			c.JSON(400, map[string]string{"error": "请求体格式无效"})
			return
		}
		stage := luaplugin.Stage(strings.TrimSpace(req.Stage))
		if !stage.Valid() {
			c.JSON(400, map[string]string{"error": "stage must be pre, post, response or review"})
			return
		}
		item := luapluginstore.LuaPlugin{Name: "<lua-plugin-validate>", Stage: string(stage), Source: req.Source, Enabled: true}
		if err := validateEnabledLuaPlugin(ctx, &item); err != nil {
			c.JSON(200, map[string]any{"valid": false, "error": err.Error()})
			return
		}
		c.JSON(200, map[string]any{"valid": true})
	}
}

// luaDryRunRequest 是试运行的请求体。
type luaDryRunRequest struct {
	Stage      string `json:"stage"`
	Source     string `json:"source"`
	TimeoutMS  int    `json:"timeout_ms"`
	Iterations int    `json:"iterations"`
	// Request 是样例请求，字段与脚本可见的 ctx 对应。
	Request struct {
		ClientIP    string            `json:"client_ip"`
		Method      string            `json:"method"`
		Path        string            `json:"path"`
		Query       string            `json:"query"`
		Host        string            `json:"host"`
		UserAgent   string            `json:"user_agent"`
		SiteID      uint              `json:"site_id"`
		ContentType string            `json:"content_type"`
		Body        string            `json:"body"`
		Headers     map[string]string `json:"headers"`
		TLSVersion  string            `json:"tls_version"`
		TLSJA3      string            `json:"tls_ja3"`
		TLSJA4      string            `json:"tls_ja4"`
		TLSSNI      string            `json:"tls_sni"`
		// Phase/Action 模拟内置引擎的判定，用于验证 post 脚本的分支。
		Phase  string `json:"phase"`
		Action string `json:"action"`
	} `json:"request"`
}

// queryParams 将试运行原始查询串转换为与数据面一致的 Lua 查询参数视图。
// 重复键保留第一个值；非法编码作为空参数处理。
// DryRunLuaPlugin 用样例请求试运行脚本，不影响线上配置。
//
// 策略脚本的错误往往只在真实请求形态下暴露，光有语法校验不够；
// 试运行让用户在保存前看到判定与耗时。
func DryRunLuaPlugin() app.HandlerFunc {
	return func(ctx context.Context, c *app.RequestContext) {
		var req luaDryRunRequest
		if err := c.BindJSON(&req); err != nil {
			c.JSON(400, map[string]string{"error": "请求体格式无效"})
			return
		}
		stage := luaplugin.Stage(strings.TrimSpace(req.Stage))
		if !stage.Valid() {
			c.JSON(400, map[string]string{"error": "stage must be pre, post, response or review"})
			return
		}

		if req.TimeoutMS < 0 || req.TimeoutMS > luaMaxTimeoutMS {
			c.JSON(400, map[string]string{"error": "timeout_ms must be between 0 and 1000"})
			return
		}
		timeout := time.Duration(req.TimeoutMS) * time.Millisecond

		view := luaplugin.RequestView{
			RequestID:   "dry-run",
			ClientIP:    req.Request.ClientIP,
			Method:      req.Request.Method,
			Path:        req.Request.Path,
			RawQuery:    req.Request.Query,
			Host:        req.Request.Host,
			UserAgent:   req.Request.UserAgent,
			SiteID:      req.Request.SiteID,
			ContentType: req.Request.ContentType,
			Body:        req.Request.Body,
			Headers:     req.Request.Headers,
			TLSVersion:  req.Request.TLSVersion,
			TLSJA3:      req.Request.TLSJA3,
			TLSJA4:      req.Request.TLSJA4,
			TLSSNI:      req.Request.TLSSNI,
			Phase:       req.Request.Phase,
			Action:      req.Request.Action,
			Env:         buildDryRunPluginEnv(req.Request.SiteID, req.Request.Host, stage),
		}
		populateDryRunQuery(&req, &view)
		if stage == luaplugin.StagePre {
			view.Phase = ""
			view.Action = ""
		}
		if stage == luaplugin.StageReview {
			// 复核试运行：样例请求的 phase/action 视为原始终态，脚本可据此
			// 验证 verdict 分支；其余终态字段在试运行里没有数据来源，保持零值。
			view.Verdict = luaplugin.VerdictView{
				Matched: true,
				Phase:   req.Request.Phase,
				Action:  req.Request.Action,
			}
		}

		// dry-run 必须与线上 Redis/KV 完全隔离。nil 后端会让 ctx.kv.available()
		// 固定为 false，避免试运行修改生产计数、影响限速或污染跨请求状态。
		c.JSON(200, luaplugin.DryRunNContext(ctx, stage, req.Source, view, nil, timeout, req.Iterations))
	}
}

/**
 * buildDryRunPluginEnv 为试运行构造最小可用环境骨架。
 *
 * 只填充样例请求里确实存在的字段与宿主确定的运行时参数，其余保持零值：
 * 试运行没有站点快照、Geo 解析器与上游配置，伪造这些数据会让用户在预览里
 * 看到线上永远不会出现的值。空 upstream.urls 仍由 pluginenv.Upstream 的
 * 序列化保证是空数组，脚本的 #ctx.env.upstream.urls 判定因此始终可用。
 *
 * UnixTime 补真实当前时间：Lua 沙箱没有时钟，脚本的时间窗口判断必须依赖
 * 该字段，dry-run 里固定为 0 会让此类逻辑的预览结果与线上完全脱节。
 * protocol 保持空串：试运行是合成上下文，没有真实入站协议，伪造
 * "h1"/"h2"/"h3" 会让用户看到线上不会出现的值。
 *
 * @param siteID 样例请求携带的站点 ID。
 * @param host 样例请求携带的 Host。
 * @param stage 脚本所属阶段。
 * @return 供试运行脚本读取的环境骨架。
 */
func buildDryRunPluginEnv(siteID uint, host string, stage luaplugin.Stage) pluginenv.Env {
	phase := "lua_pre"
	switch stage {
	case luaplugin.StagePost:
		phase = "lua_post"
	case luaplugin.StageResponse:
		phase = "lua_response"
	case luaplugin.StageReview:
		phase = "lua_review"
	}
	return pluginenv.Env{
		Site: pluginenv.Site{ID: siteID, Host: host},
		Runtime: pluginenv.Runtime{
			Stage:         string(stage),
			Phase:         phase,
			RequestID:     "dry-run",
			ServerVersion: pluginenv.ServerVersion(),
			UnixTime:      time.Now().Unix(),
		},
	}
}

func populateDryRunQuery(req *luaDryRunRequest, view *luaplugin.RequestView) {
	if view == nil {
		return
	}
	view.QueryParams = nil
	view.QueryValues = nil
	if req == nil || req.Request.Query == "" {
		return
	}
	values, err := url.ParseQuery(req.Request.Query)
	if err != nil {
		return
	}
	view.QueryParams = make(map[string]string, len(values))
	view.QueryValues = make(map[string][]string, len(values))
	for key, items := range values {
		if len(items) == 0 {
			continue
		}
		view.QueryParams[key] = items[0]
		view.QueryValues[key] = append([]string(nil), items...)
	}
}

/**
 * applyLuaPluginRequest 把请求字段应用到模型并校验。
 *
 * @param item     目标模型。
 * @param req      请求体。
 * @param creating 新建时 name/stage/source 为必填。
 * @return 校验错误信息，空字符串表示通过。
 */
func applyLuaPluginRequest(item *luapluginstore.LuaPlugin, req luaPluginRequest, creating bool) string {
	if name := strings.TrimSpace(req.Name); name != "" {
		if !utf8.ValidString(name) {
			return "name must be valid UTF-8"
		}
		if utf8.RuneCountInString(name) > 128 {
			return "name must be at most 128 characters"
		}
		item.Name = name
	} else if creating {
		return "name is required"
	}

	if stage := strings.TrimSpace(req.Stage); stage != "" {
		if !luaplugin.Stage(stage).Valid() {
			return "stage must be pre, post, response or review"
		}
		item.Stage = stage
	} else if creating {
		return "stage is required (pre or post)"
	}

	if req.Source != "" {
		item.Source = req.Source
	} else if creating {
		return "source is required"
	}

	// 保存前编译校验：语法错误应在此暴露，而非等到 reload 才发现。
	// 用最终生效的 stage 校验，因为 stage 影响不了编译但需保证取值合法。
	if err := luaplugin.Validate(luaplugin.Stage(item.Stage), item.Source); err != nil {
		return err.Error()
	}

	if req.Enabled != nil {
		item.Enabled = *req.Enabled
	}
	if req.Priority != nil {
		item.Priority = *req.Priority
	}
	if req.TimeoutMS != nil {
		if *req.TimeoutMS < 0 || *req.TimeoutMS > luaMaxTimeoutMS {
			return "timeout_ms must be between 0 and 1000"
		}
		item.TimeoutMS = *req.TimeoutMS
	}
	if req.Description != nil {
		if !utf8.ValidString(*req.Description) {
			return "description must be valid UTF-8"
		}
		if utf8.RuneCountInString(*req.Description) > 512 {
			return "description must be at most 512 characters"
		}
		item.Description = *req.Description
	}

	// site_id 三态：未提供保持原值，显式 null 改为全站，具体值绑定站点。
	if present, siteID, err := sitescope.ParseSiteScope(req.SiteID); err != nil {
		return err.Error()
	} else if present {
		item.SiteID = siteID
	}

	return ""
}
