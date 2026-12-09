package dataplane

import (
	"strings"

	"github.com/cloudwego/hertz/pkg/app"

	"My-OpenWaf/internal/snapshot"
	"My-OpenWaf/internal/store"
)

// WebSocket 握手 Origin 校验的稳定 reason 常量：命中即拒绝握手并写入审计。
// 取值稳定，供测试断言与管理端筛选；语义见 checkWebSocketOrigin。
const (
	// wsOriginInvalid 表示 Origin 头不是合法的 scheme://host[:port] 形态。
	wsOriginInvalid = "origin_invalid"
	// wsOriginNotAllowed 表示 Origin 合法，但既非本站同源也不在允许列表内。
	wsOriginNotAllowed = "origin_not_allowed"
)

// wsOriginCheckResult 是一次 WebSocket 握手 Origin 检查的判定结果。
type wsOriginCheckResult struct {
	// Reason 稳定原因常量；空串表示放行。
	Reason string
	// Detail 人读诊断描述，只进安全日志，不进审计事件。
	Detail string
}

/**
 * Allowed 报告本次 Origin 检查是否放行。
 *
 * @return Reason 为空串时返回 true。
 */
func (r wsOriginCheckResult) Allowed() bool {
	return r.Reason == ""
}

/**
 * checkWebSocketOrigin 按站点生效配置校验 WebSocket 握手的 Origin 白名单。
 *
 * 语义（仅在站点生效保护配置的 websocket_origin_check 为 true 时生效）：
 *   - 请求不带 Origin 头：放行。非浏览器客户端与同源 GET 不发送 Origin，
 *     拒绝它们会破坏现有 WS 客户端；
 *   - Origin 与请求 Host 同源：放行。同源不存在跨站劫持面；
 *   - Origin 命中 websocket_allowed_origins：放行；
 *   - 其余情况拒绝。空允许列表等价于「只允许同源」，即拒绝所有跨站 Origin。
 *
 * 匹配键由 store.NormalizeWebSocketOrigin / NormalizeWebSocketHostPort 统一
 * 归一（host 小写、默认端口剥离），运行时与配置校验共用同一口径。
 *
 * 本函数必须在向上游发起握手、写回 101 响应之前调用；它只读取请求头，
 * 不触碰请求体与响应流，因此对非 WS 请求没有影响。
 *
 * @param c  Hertz 请求上下文。
 * @param rt 站点运行时快照。
 * @return 检查结果；Reason 为空串表示放行。
 */
func checkWebSocketOrigin(c *app.RequestContext, rt snapshot.SiteRuntime) wsOriginCheckResult {
	if c == nil {
		return wsOriginCheckResult{}
	}
	cfg := rt.EffectiveProtection
	if cfg == nil || !cfg.WebSocketOriginCheck {
		return wsOriginCheckResult{}
	}
	rawOrigin := strings.TrimSpace(string(c.GetHeader("Origin")))
	if rawOrigin == "" {
		return wsOriginCheckResult{}
	}
	originHost, ok := store.NormalizeWebSocketOrigin(rawOrigin)
	if !ok {
		return wsOriginCheckResult{
			Reason: wsOriginInvalid,
			Detail: "Origin must be scheme://host[:port]",
		}
	}
	if requestHost, ok := store.NormalizeWebSocketHostPort(string(c.Host())); ok && requestHost == originHost {
		return wsOriginCheckResult{}
	}
	for _, allowed := range cfg.WebSocketAllowedOrigins {
		if host, ok := store.NormalizeWebSocketOrigin(allowed); ok && host == originHost {
			return wsOriginCheckResult{}
		}
	}
	return wsOriginCheckResult{
		Reason: wsOriginNotAllowed,
		Detail: "Origin " + rawOrigin + " is neither same-origin nor in websocket_allowed_origins",
	}
}
