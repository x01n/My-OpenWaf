package proxy

import (
	"github.com/cloudwego/hertz/pkg/app"
)

// forwardPathContextKey 是「本次请求发往上游的路径」上下文键。
//
// 站点路径转发规则命中后，数据面把剥离前缀的结果挂在这里；转发层只读取它，
// 客户端原始路径（WAF 检测、访问日志、缓存规则匹配）因此保持不变。
// 未挂载时转发层回退到原有 c.Request.URI().PathOriginal() 语义。
const forwardPathContextKey = "openwaf_forward_path"

/**
 * ContextWithForwardPath 设置本次请求发往上游的路径（已剥离转发前缀）。
 *
 * @param c Hertz 请求上下文。
 * @param path 发往上游的路径，必须以 / 开头。
 */
func ContextWithForwardPath(c *app.RequestContext, path string) {
	if c == nil || path == "" {
		return
	}
	c.Set(forwardPathContextKey, path)
}

/**
 * ForwardPath 返回本次请求发往上游的路径。
 *
 * @param c Hertz 请求上下文。
 * @return 路径与是否已由转发规则改写。
 */
func ForwardPath(c *app.RequestContext) (string, bool) {
	if c == nil {
		return "", false
	}
	value, exists := c.Get(forwardPathContextKey)
	if !exists {
		return "", false
	}
	path, _ := value.(string)
	if path == "" {
		return "", false
	}
	return path, true
}
