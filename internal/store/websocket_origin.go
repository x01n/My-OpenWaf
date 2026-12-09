package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

/**
 * NormalizeWebSocketHostPort 把 host[:port] 归一化为可比较的匹配键。
 *
 * 归一规则（Origin 校验与请求 Host 共用同一口径，避免两侧各自实现
 * 默认端口、大小写或 IPv6 方括号处理而漂移）：
 *   - host 转小写并去掉末尾的点（FQDN 常见写法）；
 *   - 端口必须是 1-65535 的十进制整数；
 *   - 80 与 443 视为默认端口，归一为「无端口」：WAF 位于 TLS 终止之后，
 *     入站 scheme 不可靠，按 host+显式端口比较更稳定，也避免
 *     https://a.example 与请求 Host a.example:443 被误判为跨站；
 *   - IPv6 带端口时统一为方括号形态，例如 [::1]:8080；
 *   - 拒绝包含「*」的通配符 host（允许列表不支持通配符匹配）。
 *
 * @param raw host 或 host:port 原文。
 * @return 归一化后的匹配键；格式非法时第二个返回值为 false。
 */
func NormalizeWebSocketHostPort(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", false
	}
	host, port, err := net.SplitHostPort(raw)
	if err != nil {
		switch {
		case strings.HasPrefix(raw, "[") && strings.HasSuffix(raw, "]"):
			// 无端口的 IPv6 字面量（[::1]）。
			host = raw[1 : len(raw)-1]
			port = ""
		case !strings.Contains(raw, ":"):
			host = raw
			port = ""
		default:
			return "", false
		}
	}
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if host == "" || strings.Contains(host, "*") {
		// 允许列表不支持通配符：语义模糊且容易放大信任边界。
		return "", false
	}
	port = strings.TrimSpace(port)
	if port != "" {
		value, err := strconv.Atoi(port)
		if err != nil || value <= 0 || value > 65535 {
			return "", false
		}
		if value == 80 || value == 443 {
			port = ""
		} else {
			port = strconv.Itoa(value)
		}
	}
	if port == "" {
		return host, true
	}
	return net.JoinHostPort(host, port), true
}

/**
 * NormalizeWebSocketOrigin 把完整 Origin 归一化为 host[:port] 匹配键。
 *
 * 只接受浏览器 Origin 规范允许的 http/https scheme，且必须是
 * scheme://host[:port] 形态：拒绝 userinfo、path（"/" 除外）、query、
 * fragment 与通配符。合法 Origin 的 host 部分再交给
 * NormalizeWebSocketHostPort 统一大小写与默认端口。
 *
 * @param raw Origin 头或允许列表项原文。
 * @return 归一化后的匹配键；非 scheme://host[:port] 形态时返回 false。
 */
func NormalizeWebSocketOrigin(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", false
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return "", false
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", false
	}
	if parsed.Host == "" || parsed.User != nil {
		return "", false
	}
	if parsed.Path != "" && parsed.Path != "/" {
		return "", false
	}
	if parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", false
	}
	return NormalizeWebSocketHostPort(parsed.Host)
}

/**
 * NormalizeWebSocketAllowedOrigins 校验并归一化一份 Origin 允许列表。
 *
 * 每个条目必须是 http(s)://host[:port] 形态；按归一化后的 host[:port]
 * 去重（http://a.example 与 https://a.example:443 归一后同键，只保留首次
 * 出现的写法）。空列表合法，语义为「只允许同源」。
 *
 * @param origins 待校验的 Origin 列表。
 * @return 归一化后的列表（保持输入顺序、已去重）；任一条目非法时返回错误。
 */
func NormalizeWebSocketAllowedOrigins(origins []string) ([]string, error) {
	out := make([]string, 0, len(origins))
	seen := make(map[string]struct{}, len(origins))
	for index, item := range origins {
		normalized, ok := normalizeWebSocketAllowedOrigin(item)
		if !ok {
			return nil, fmt.Errorf("websocket_allowed_origins[%d] must be scheme://host[:port]", index)
		}
		key, ok := NormalizeWebSocketOrigin(normalized)
		if !ok {
			return nil, fmt.Errorf("websocket_allowed_origins[%d] must be scheme://host[:port]", index)
		}
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, normalized)
	}
	return out, nil
}

/**
 * normalizeWebSocketAllowedOrigin 校验单个条目并重建其规范写法。
 *
 * 与 NormalizeWebSocketOrigin 的区别是保留 scheme 与端口写法，只把
 * scheme/host 转小写并去掉 path 尾斜杠，便于管理端回显与人工核对。
 *
 * @param raw 允许列表项原文。
 * @return 规范化后的 Origin；非法时第二个返回值为 false。
 */
func normalizeWebSocketAllowedOrigin(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", false
	}
	if _, ok := NormalizeWebSocketOrigin(raw); !ok {
		return "", false
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return "", false
	}
	return strings.ToLower(parsed.Scheme) + "://" + strings.ToLower(parsed.Host), true
}

/**
 * NormalizeWebSocketAllowedOriginsJSON 校验并规范化 JSON 数组文本。
 *
 * 供管理端绑定站点字段使用：输入可以是 JSON 数组文本，输出是规范化后的
 * JSON 数组文本（"[]" 表示显式空列表，与「继承全局」的 nil 区分）。
 *
 * @param raw JSON 数组文本。
 * @return 规范化后的 JSON 数组文本；非数组或含非法条目时返回错误。
 */
func NormalizeWebSocketAllowedOriginsJSON(raw string) (string, error) {
	var origins []string
	if err := json.Unmarshal([]byte(raw), &origins); err != nil || origins == nil {
		return "", errors.New("websocket_allowed_origins must be a JSON array")
	}
	normalized, err := NormalizeWebSocketAllowedOrigins(origins)
	if err != nil {
		return "", err
	}
	encoded, err := json.Marshal(normalized)
	if err != nil {
		return "", errors.New("websocket_allowed_origins must be a JSON array")
	}
	return string(encoded), nil
}

/**
 * ParseWebSocketAllowedOriginsJSON 解析站点级 JSON 数组覆盖值。
 *
 * 数据面合并配置时使用：持久化前的校验由管理端负责，这里对历史脏数据
 * 按空列表降级（仅同源），不阻断快照构建。
 *
 * @param raw JSON 数组文本。
 * @return 归一化后的允许列表；非法 JSON 时返回 nil。
 */
func ParseWebSocketAllowedOriginsJSON(raw string) []string {
	var origins []string
	if err := json.Unmarshal([]byte(raw), &origins); err != nil {
		return nil
	}
	normalized, err := NormalizeWebSocketAllowedOrigins(origins)
	if err != nil {
		return nil
	}
	return normalized
}
