package security

import (
	"crypto/tls"
	"net"
	"net/http"
	"strings"

	"github.com/cloudwego/hertz/pkg/app"
)

var (
	forwardedProtoHTTPValues  = []string{"http"}
	forwardedProtoHTTPSValues = []string{"https"}
)

const trustedInboundHTTP3ContextKey = "security_trusted_inbound_http3"

// MarkTrustedInboundHTTP3 记录数据面已确认 HTTP/3 loopback 元数据可信。
func MarkTrustedInboundHTTP3(c *app.RequestContext) {
	if c != nil {
		c.Set(trustedInboundHTTP3ContextKey, true)
	}
}

func trustedInboundHTTP3(c *app.RequestContext) bool {
	if c == nil {
		return false
	}
	value, ok := c.Get(trustedInboundHTTP3ContextKey)
	marked, ok := value.(bool)
	return ok && marked
}

// RebuildOutboundForwardingHeaders 替换客户端自带的转发身份头。
func RebuildOutboundForwardingHeaders(headers http.Header, clientIP net.IP, origHost string, preserveOriginalHost bool, proto string) {
	for key := range headers {
		switch {
		case strings.EqualFold(key, "Forwarded"),
			strings.EqualFold(key, "X-Forwarded-For"),
			strings.EqualFold(key, "X-Forwarded-Host"),
			strings.EqualFold(key, "X-Forwarded-Proto"):
			delete(headers, key)
		}
	}

	if clientIP != nil {
		headers.Set("X-Forwarded-For", clientIP.String())
	}
	if proto != "" {
		// 必须交出独立切片：包级 forwardedProto*Values 会被多个并发请求共享，
		// 而下游净化器（proxy.sanitizeUpstreamHeaders）可能就地压缩头值切片。
		// 共享底层数组会让两个请求同时对同一地址读写，构成数据竞争。
		headers["X-Forwarded-Proto"] = append([]string(nil), forwardedProtoHeaderValues(proto)...)
	}
	if preserveOriginalHost && origHost != "" {
		headers.Set("X-Forwarded-Host", origHost)
	}
}

// TrustedInboundForwardedProto 报告客户端连接上协商出的 scheme。
func TrustedInboundForwardedProto(c *app.RequestContext) string {
	if trustedInboundHTTP3(c) {
		return "h3"
	}
	if c != nil {
		if conn := c.GetConn(); conn != nil {
			if tlsConn, ok := conn.(interface{ ConnectionState() tls.ConnectionState }); ok && tlsConn.ConnectionState().Version != 0 {
				return "https"
			}
		}
	}
	return "http"
}

// ApplyOutboundForwarding 重建转发身份头并设置出站 Host。
func ApplyOutboundForwarding(out *http.Request, clientIP net.IP, origHost string, preserveOriginalHost bool, upstreamHost string, proto string) {
	RebuildOutboundForwardingHeaders(out.Header, clientIP, origHost, preserveOriginalHost, proto)
	if upstreamHost != "" {
		out.Host = upstreamHost
	} else if origHost != "" && preserveOriginalHost {
		out.Host = origHost
	}
}

func forwardedProtoHeaderValues(proto string) []string {
	switch proto {
	case "http":
		return forwardedProtoHTTPValues
	case "https":
		return forwardedProtoHTTPSValues
	default:
		return []string{proto}
	}
}
