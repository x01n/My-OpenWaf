package app

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unsafe"

	"My-OpenWaf/internal/dataplane"
	dpmetrics "My-OpenWaf/internal/dataplane/metrics"
	"My-OpenWaf/internal/netcfg"
	snapshotpkg "My-OpenWaf/internal/snapshot"
	"My-OpenWaf/internal/upstream"
	"My-OpenWaf/internal/waf/bot/tlsfp"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

type HTTP3Server struct {
	server                  *http3.Server
	proxyTransport          *http.Transport
	proxyHTTP11Transport    *http.Transport
	bind                    string
	routeTable              http3RouteTable
	log                     *slog.Logger
	stopChan                chan struct{}
	stopOnce                sync.Once
	listenMu                sync.Mutex
	packetConn              net.PacketConn
	spinStarted             bool
	spinDone                chan struct{}
	spinDoneOnce            sync.Once
	startErrMu              sync.Mutex
	startErr                error
	activeLoopbackBodiesMu  sync.Mutex
	activeLoopbackBodies    map[*cancelableBody]struct{}
	activeLoopbackCancelsMu sync.Mutex
	activeLoopbackCancelSeq uint64
	activeLoopbackCancels   map[uint64]context.CancelFunc
}

type http3LoopbackRequestState struct {
	mu       sync.Mutex
	cancel   context.CancelFunc
	body     *cancelableBody
	stream   any
	quicConn *quic.Conn
}

type h3StreamResetter interface {
	CancelWrite(quic.StreamErrorCode)
}

func (s *http3LoopbackRequestState) SetCancel(cancel context.CancelFunc) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.cancel = cancel
	s.mu.Unlock()
}

func (s *http3LoopbackRequestState) SetStream(stream any) {
	if s == nil || stream == nil {
		return
	}
	s.mu.Lock()
	s.stream = stream
	s.mu.Unlock()
}

/**
 * SetQUICConn 记录承载该请求的 QUIC 连接，作为流级取消不可用时的兜底。
 *
 * 流对象可能因为 quic-go 内部 writer 形状变化而解析失败；此时关闭整条
 * QUIC 连接仍然满足「协议级终止」语义，客户端会收到 CONNECTION_CLOSE，
 * 而不是一个可读的 403/502 响应。
 *
 * @param conn 该请求所属的 QUIC 连接，可为 nil。
 */
func (s *http3LoopbackRequestState) SetQUICConn(conn *quic.Conn) {
	if s == nil || conn == nil {
		return
	}
	s.mu.Lock()
	s.quicConn = conn
	s.mu.Unlock()
}

/**
 * ResetFn 构造注册为 loopback 复位信号的闭包。
 *
 * 该闭包刻意不走 state 自身的 cancel 链：cancel() 会拆掉 loopback 请求上下文，
 * 而那是代理的另一侧；闭包只对配额所拥有的那条流执行
 * CancelWrite(H3 REQUEST_CANCELED)。
 *
 * 流对象不可用时退回连接级 CONNECTION_CLOSE：数据面 drop 必须始终有
 * 协议级终止通道，绝不能因为解析不到 quic-go 的私有字段就降级成
 * HTTP 拦截页。
 *
 * @return 复位闭包；stream 与 quicConn 都不可用时返回 nil。
 */
func (s *http3LoopbackRequestState) ResetFn() func() {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	stream := s.stream
	quicConn := s.quicConn
	s.mu.Unlock()
	if resetter, ok := stream.(h3StreamResetter); ok && resetter != nil {
		return func() {
			resetter.CancelWrite(quic.StreamErrorCode(http3.ErrCodeRequestCanceled))
		}
	}
	if quicConn != nil {
		return func() {
			_ = quicConn.CloseWithError(
				quic.ApplicationErrorCode(http3.ErrCodeRequestCanceled),
				"openwaf drop",
			)
		}
	}
	return nil
}

func (s *http3LoopbackRequestState) SetBody(body *cancelableBody) {
	if s == nil || body == nil {
		return
	}
	s.mu.Lock()
	s.body = body
	s.mu.Unlock()
}

func (s *http3LoopbackRequestState) Cancel() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	cancel := s.cancel
	body := s.body
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if body != nil {
		return body.Cancel()
	}
	return nil
}

func (s *HTTP3Server) registerLoopbackBody(body *cancelableBody) {
	if s == nil || body == nil {
		return
	}
	body.mu.Lock()
	defer body.mu.Unlock()
	if body.closed {
		return
	}
	s.activeLoopbackBodiesMu.Lock()
	if s.activeLoopbackBodies == nil {
		s.activeLoopbackBodies = make(map[*cancelableBody]struct{})
	}
	s.activeLoopbackBodies[body] = struct{}{}
	s.activeLoopbackBodiesMu.Unlock()
}

func (s *HTTP3Server) unregisterLoopbackBody(body *cancelableBody) {
	if s == nil || body == nil {
		return
	}
	s.activeLoopbackBodiesMu.Lock()
	delete(s.activeLoopbackBodies, body)
	s.activeLoopbackBodiesMu.Unlock()
}

func (s *HTTP3Server) registerLoopbackCancel(cancel context.CancelFunc) func() {
	if s == nil || cancel == nil {
		return func() {}
	}
	s.activeLoopbackCancelsMu.Lock()
	if s.activeLoopbackCancels == nil {
		s.activeLoopbackCancels = make(map[uint64]context.CancelFunc)
	}
	s.activeLoopbackCancelSeq++
	id := s.activeLoopbackCancelSeq
	s.activeLoopbackCancels[id] = cancel
	s.activeLoopbackCancelsMu.Unlock()

	return func() {
		s.activeLoopbackCancelsMu.Lock()
		delete(s.activeLoopbackCancels, id)
		s.activeLoopbackCancelsMu.Unlock()
	}
}

func (s *HTTP3Server) cancelActiveLoopbackRequests() {
	if s == nil {
		return
	}
	s.activeLoopbackCancelsMu.Lock()
	cancels := make([]context.CancelFunc, 0, len(s.activeLoopbackCancels))
	for _, cancel := range s.activeLoopbackCancels {
		cancels = append(cancels, cancel)
	}
	s.activeLoopbackCancelsMu.Unlock()

	for _, cancel := range cancels {
		cancel()
	}
}

func (s *HTTP3Server) closeActiveLoopbackBodies() error {
	if s == nil {
		return nil
	}
	s.activeLoopbackBodiesMu.Lock()
	bodies := make([]*cancelableBody, 0, len(s.activeLoopbackBodies))
	for body := range s.activeLoopbackBodies {
		bodies = append(bodies, body)
	}
	s.activeLoopbackBodiesMu.Unlock()

	var closeErr error
	for _, body := range bodies {
		closeErr = errors.Join(closeErr, body.Cancel())
	}
	return closeErr
}

type http3TLSFingerprintContextKey struct{}

type http3LoopbackCancelContextKey struct{}

type http3LoopbackRequestStateContextKey struct{}

type http3OriginalRequestContextKey struct{}

// http3ResolvedTCPBindContextKey 承载 handler 入口已解析出的回环 TCP 绑定。
//
// handler 必须先解析出 targetBind 才能决定 502 还是继续代理；proxy.Rewrite
// 随后又要用同一个绑定改写出站 URL。把结果放进 context 让 Rewrite 直接复用，
// 避免每请求重复执行 NormalizeMatchHost（含 net.ParseIP）与通配匹配。
type http3ResolvedTCPBindContextKey struct{}

// http3QUICConnContextKey 承载该连接对应的 *quic.Conn。
//
// 0-RTT（early data）状态只能从连接级读取：`Conn.ConnectionState().Used0RTT`
// 在 handler 执行时已确定，而 HTTP 请求本身不携带该信息。把连接存入 context
// 后，handler 与 Rewrite 都能按请求判定是否来自 early data。
type http3QUICConnContextKey struct{}

// http3QUICConnFromContext 取出连接级 *quic.Conn；不存在时返回 nil。
func http3QUICConnFromContext(ctx context.Context) *quic.Conn {
	if ctx == nil {
		return nil
	}
	conn, _ := ctx.Value(http3QUICConnContextKey{}).(*quic.Conn)
	return conn
}

// http3RequestUsedZeroRTT 报告该请求是否来自 0-RTT（early data）。
func http3RequestUsedZeroRTT(r *http.Request) bool {
	if r == nil {
		return false
	}
	conn := http3QUICConnFromContext(r.Context())
	if conn == nil {
		return false
	}
	return conn.ConnectionState().Used0RTT
}

// http3ZeroRTTMethodAllowed 决定 0-RTT 请求是否允许直接处理。
//
// RFC 9114 8.1 要求服务端对可能不安全的 0-RTT 请求执行重放防护。WAF 无法在
// 应用层证明任意方法的幂等性，因此只放行 RFC 9110 定义的安全方法；其余方法
// 一律回 425 Too Early，由客户端在握手完成后重发，天然消除重放窗口。
func http3ZeroRTTMethodAllowed(method string) bool {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodTrace:
		return true
	default:
		return false
	}
}

type http3LoopbackTransportSelector struct {
	h2     http.RoundTripper
	http11 http.RoundTripper
}

func (t *http3LoopbackTransportSelector) RoundTrip(req *http.Request) (*http.Response, error) {
	return t.h2.RoundTrip(req)
}

func http3LoopbackCancelFromContext(ctx context.Context) (context.CancelFunc, bool) {
	if ctx == nil {
		return nil, false
	}
	cancel, ok := ctx.Value(http3LoopbackCancelContextKey{}).(context.CancelFunc)
	return cancel, ok && cancel != nil
}

func http3LoopbackRequestStateFromContext(ctx context.Context) (*http3LoopbackRequestState, bool) {
	if ctx == nil {
		return nil, false
	}
	state, ok := ctx.Value(http3LoopbackRequestStateContextKey{}).(*http3LoopbackRequestState)
	return state, ok && state != nil
}

type http3HandshakeFingerprintStore struct {
	mu    sync.Mutex
	items map[string]http3HandshakeFingerprintEntry
}

type http3HandshakeFingerprintEntry struct {
	fingerprint tlsfp.TLSClientFingerprint
	createdAt   time.Time
}

const (
	http3HandshakeFingerprintTTL       = 2 * time.Minute
	http3LoopbackDialTimeout           = 5 * time.Second
	http3LoopbackTCPKeepAlive          = 30 * time.Second
	http3LoopbackTLSHandshakeTimeout   = 10 * time.Second
	http3LoopbackIdleConnTimeout       = 90 * time.Second
	http3LoopbackExpectContinueTimeout = time.Second
	http3LoopbackMaxConnsPerHost       = 100
)

type http3RouteTable struct {
	exact             map[string]string
	wildcard          map[string]string
	defaultTCPBind    string
	exactConflicts    []string
	wildcardConflicts []string
}

type http3RouteConflictDiagnostics struct {
	UDPBind       string
	ExactHosts    []string
	WildcardHosts []string
}

func (d http3RouteConflictDiagnostics) HasConflicts() bool {
	return len(d.ExactHosts) > 0 || len(d.WildcardHosts) > 0
}

func (d http3RouteConflictDiagnostics) Summary() string {
	if !d.HasConflicts() {
		return ""
	}
	var parts []string
	if len(d.ExactHosts) > 0 {
		parts = append(parts, "exact="+strings.Join(d.ExactHosts, ","))
	}
	if len(d.WildcardHosts) > 0 {
		parts = append(parts, "wildcard="+strings.Join(d.WildcardHosts, ","))
	}
	return strings.Join(parts, ";")
}

type cancelableBody struct {
	ctx       context.Context
	body      io.ReadCloser
	onCleanup func()
	cancelReq context.CancelFunc
	closed    bool
	mu        sync.Mutex
	stop      func() bool
}

/**
 * newCancelableBody 包装上游响应体，使请求上下文取消时自动关闭它。
 *
 * @param ctx 请求上下文；nil 或 Done() 为 nil 时不注册回调。
 * @param body 上游响应体。
 * @param onCleanup 关闭时的清理回调。
 * @param cancelReq 取消请求的函数。
 * @return 可取消的上游响应体。
 */
func newCancelableBody(ctx context.Context, body io.ReadCloser, onCleanup func(), cancelReq context.CancelFunc) *cancelableBody {
	b := &cancelableBody{ctx: ctx, body: body, onCleanup: onCleanup, cancelReq: cancelReq}
	if ctx != nil && ctx.Done() != nil {
		b.stop = context.AfterFunc(ctx, func() {
			_ = b.Cancel()
		})
	}
	return b
}

func (b *cancelableBody) Cancel() error {
	return b.close(true)
}

func (b *cancelableBody) Read(p []byte) (int, error) {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return 0, io.ErrClosedPipe
	}
	ctx := b.ctx
	body := b.body
	b.mu.Unlock()

	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
	}

	n, err := body.Read(p)
	if err != nil && err != io.EOF && ctx != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return n, ctxErr
		}
	}
	return n, err
}

func (b *cancelableBody) Close() error {
	return b.close(false)
}

func (b *cancelableBody) close(cancel bool) error {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return nil
	}
	b.closed = true
	stop := b.stop
	body := b.body
	onCleanup := b.onCleanup
	cancelReq := b.cancelReq
	b.mu.Unlock()

	if stop != nil {
		stop()
	}
	if onCleanup != nil {
		onCleanup()
	}
	var closeErr error
	if cancel && cancelReq != nil {
		cancelReq()
	}
	if body != nil {
		closeErr = errors.Join(closeErr, body.Close())
	}
	return closeErr
}

type http3FlushErrorer interface {
	FlushError() error
}

type http3CancelAwareResponseWriter struct {
	http.ResponseWriter
	cancel         context.CancelFunc
	cancelLoopback func() error
	started        chan struct{}
	done           chan struct{}
	startedOnce    sync.Once
	doneOnce       sync.Once
	mu             sync.Mutex
}

func newHTTP3CancelAwareResponseWriter(w http.ResponseWriter, cancel context.CancelFunc, cancelLoopback func() error) *http3CancelAwareResponseWriter {
	return &http3CancelAwareResponseWriter{
		ResponseWriter: w,
		cancel:         cancel,
		cancelLoopback: cancelLoopback,
		started:        make(chan struct{}),
		done:           make(chan struct{}),
	}
}

func (w *http3CancelAwareResponseWriter) WriteHeader(statusCode int) {
	w.markStarted()
	w.mu.Lock()
	defer w.mu.Unlock()
	w.ResponseWriter.WriteHeader(statusCode)
}

func (w *http3CancelAwareResponseWriter) Write(p []byte) (int, error) {
	w.markStarted()
	w.mu.Lock()
	n, err := w.ResponseWriter.Write(p)
	w.mu.Unlock()
	if err != nil {
		w.cancelRequest()
	}
	return n, err
}

func (w *http3CancelAwareResponseWriter) Flush() {
	_ = w.FlushError()
}

func (w *http3CancelAwareResponseWriter) FlushError() error {
	w.markStarted()
	w.mu.Lock()
	defer w.mu.Unlock()
	if flusher, ok := w.ResponseWriter.(http3FlushErrorer); ok {
		err := flusher.FlushError()
		if err != nil {
			w.cancelRequest()
		}
		return err
	}
	if flusher, ok := w.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
	return nil
}

func (w *http3CancelAwareResponseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func (w *http3CancelAwareResponseWriter) startStreamCancelWatch(ctx context.Context) {
	if w == nil || w.ResponseWriter == nil {
		return
	}
	streamCtx := contextOfH3Stream(http3ResponseStream(w.ResponseWriter))
	if streamCtx == nil {
		return
	}
	go func() {
		select {
		case <-streamCtx.Done():
			w.cancelRequest()
		case <-w.done:
		case <-ctx.Done():
			w.cancelRequest()
		}
	}()
}

// http3UnwrapDepthLimit 限制 ResponseWriter 解包链的遍历深度。
// 正常链只有 cancelAware → quic-go responseWriter 两层；设上限是为了让
// 任何异常包装器（自引用、环形引用、无限代理）都在常数步内终止。
const http3UnwrapDepthLimit = 8

/**
 * unwrapHTTP3ResponseWriter 沿 Unwrap() http.ResponseWriter 链下钻，
 * 返回链末端仍实现了 Unwrap 的那个包装器之下的对象。
 *
 * 终止条件有三重：深度达上限、当前对象未实现 Unwrap、或下一跳为空/与当前对象相同。
 *
 * @param w 起始 ResponseWriter。
 * @return 解包链终点；w 为 nil 时返回 nil。
 */
func unwrapHTTP3ResponseWriter(w http.ResponseWriter) http.ResponseWriter {
	for depth := 0; depth < http3UnwrapDepthLimit && w != nil; depth++ {
		unwrapper, ok := w.(interface{ Unwrap() http.ResponseWriter })
		if !ok {
			return w
		}
		next := unwrapper.Unwrap()
		if next == nil || next == w {
			return w
		}
		w = next
	}
	return w
}

/**
 * http3ResponseStream 从 ResponseWriter 中解析出承载 QUIC 流的对象
 * （quic-go 的 *http3.responseWriter 的 str 字段）。
 *
 * 解析前先走 Unwrap 链：生产传入的是 *http3CancelAwareResponseWriter，
 * 它嵌入 http.ResponseWriter 且无 str 字段，直接反射必然返回 nil，会让
 * h3 的流级取消静默失效（SetStream(nil) → ResetFn()==nil）。
 *
 * 形状不符（非指针、非结构体、缺 str 字段、str 为 nil）一律返回 nil，
 * 与既有契约一致；调用方对 nil 均已有安全处理。
 *
 * @param w 待解析的 ResponseWriter。
 * @return 承载 QUIC 流的对象；形状不符时为 nil。
 */
func http3ResponseStream(w http.ResponseWriter) any {
	w = unwrapHTTP3ResponseWriter(w)
	if w == nil {
		return nil
	}
	value := reflect.ValueOf(w)
	if value.Kind() != reflect.Ptr || value.IsNil() {
		return nil
	}
	elem := value.Elem()
	if !elem.IsValid() || elem.Kind() != reflect.Struct {
		return nil
	}
	field := elem.FieldByName("str")
	if !field.IsValid() || field.Kind() != reflect.Ptr || field.IsNil() {
		return nil
	}
	if !field.CanAddr() {
		return nil
	}
	field = reflect.NewAt(field.Type(), unsafe.Pointer(field.UnsafeAddr())).Elem()
	return field.Interface()
}

func contextOfH3Stream(stream any) context.Context {
	if stream == nil {
		return nil
	}
	if s, ok := stream.(interface{ Context() context.Context }); ok && s != nil {
		return s.Context()
	}
	return nil
}

func (w *http3CancelAwareResponseWriter) Close() {
	w.doneOnce.Do(func() {
		close(w.done)
	})
}

func (w *http3CancelAwareResponseWriter) startFlushWatch(ctx context.Context) {
	go func() {
		select {
		case <-w.started:
		case <-w.done:
			return
		case <-ctx.Done():
			return
		}

		ticker := time.NewTicker(100 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				if err := w.FlushError(); err != nil {
					w.cancelRequest()
					return
				}
			case <-w.done:
				return
			case <-ctx.Done():
				return
			}
		}
	}()
}

func (w *http3CancelAwareResponseWriter) markStarted() {
	w.startedOnce.Do(func() {
		close(w.started)
	})
}

func (w *http3CancelAwareResponseWriter) cancelRequest() {
	if w.cancel != nil {
		w.cancel()
	}
	if w.cancelLoopback != nil {
		_ = w.cancelLoopback()
	}
}

type http3ServerPlan struct {
	Bind       string
	Tag        string
	RouteTable http3RouteTable
	TLSConfig  *tls.Config
}

type http3SNICertificate struct {
	bind string
	cert *tls.Certificate
}

type http3RequestTrailerSyncReadCloser struct {
	body   io.ReadCloser
	source *http.Request
	target http.Header
	once   sync.Once
}

func (r *http3RequestTrailerSyncReadCloser) Read(p []byte) (int, error) {
	n, err := r.body.Read(p)
	if err == io.EOF || (r.source != nil && httpHeaderHasValues(r.source.Trailer)) {
		r.once.Do(r.syncTrailers)
	}
	return n, err
}

func (r *http3RequestTrailerSyncReadCloser) Close() error {
	return r.body.Close()
}

func (r *http3RequestTrailerSyncReadCloser) syncTrailers() {
	if r.source == nil || r.target == nil {
		return
	}
	copyHTTPHeaderInto(r.target, r.source.Trailer)
}

func httpHeaderHasValues(header http.Header) bool {
	for _, values := range header {
		if len(values) > 0 {
			return true
		}
	}
	return false
}

func copyHTTPHeaderInto(dst http.Header, src http.Header) {
	if dst == nil {
		return
	}
	for key := range dst {
		delete(dst, key)
	}
	for key, values := range src {
		if len(values) == 0 {
			dst[key] = nil
			continue
		}
		cloned := make([]string, len(values))
		copy(cloned, values)
		dst[key] = cloned
	}
}

type http3AltSvcAdvertisement struct {
	value      string
	tcpBind    string
	udpBind    string
	routeTable http3RouteTable
}

// defaultHTTP3MaxIncomingStreams 是未显式配置并发流上限时的历史默认值。
const defaultHTTP3MaxIncomingStreams = 256

type HTTP3ServerConfig struct {
	Bind       string
	RouteTable http3RouteTable
	TLSConfig  *tls.Config
	Log        *slog.Logger
	Allow0RTT  bool
	// NetworkParams 是全局网络参数中的 QUIC 服务端组（snapshot 装配注入）。
	// 零值表示使用包内默认（与配置化之前的历史硬编码完全一致），
	// 保证直连构造 NewHTTP3Server 的调用方与测试行为不变。
	NetworkParams netcfg.ServerQUICConfig
	// MaxIncomingStreams 与 h1/h2 的 HTTP2Config.MaxConcurrentStreams 对齐：
	// 同一站点经 h2 与 h3 的并发流上限必须一致，否则攻击者可择宽松协议
	// 增加单连接并发流并放大服务端资源占用。零值回退历史默认 256；正数一律
	// 钳到 snapshot.MaxHTTP2ConcurrentStreams（与 h2 同一硬顶）。
	MaxIncomingStreams int64
	// MaxHeaderBytes 与 h1/h2 的 HTTP2Config.MaxHeaderBytes 对齐，
	// 避免 h3 沿用 http.DefaultMaxHeaderBytes 造成同一站点不同协议的
	// 头部上限不一致（h3 更宽松时也无法被 WAF 规则前的解析层挡住）。
	MaxHeaderBytes int
	// IdleTimeout 是 HTTP/3 应用层空闲超时，与 h1/h2 的
	// HTTP2Config.IdleTimeoutSeconds 对齐。零值表示不超时。
	IdleTimeout time.Duration
	// Metrics 是可选的传输层计数器（h3 连接/流数、0-RTT 接受与拒绝）。
	// 为 nil 时全部计数为 no-op，不影响监听行为。
	Metrics *dpmetrics.Metrics
}

/**
 * newHTTP3ServerFromPlan 按快照构建一个 HTTP/3 监听。
 *
 * h3 的头部上限与空闲超时必须与 h1/h2 采用同一份 HTTP2Config：同一站点在
 * 不同协议下若上限不同，攻击者可以择宽松协议绕过 WAF 规则之前的解析层限制。
 *
 * @param plan    监听计划（bind、路由表、TLS 配置）。
 * @param sn      当前快照；nil 时使用默认 HTTP2 配置。
 * @param log     该监听的日志器。
 * @param metrics 进程级数据面指标，可为 nil（此时不统计传输层计数）。
 * @return 已注册监听计划的 HTTP/3 服务实例。
 */
/**
 * normalizeHTTP3ServerParams 把 QUIC 服务端参数组的零值字段填回默认，
 * 并把超出硬顶的并发流上限钳回合法范围。
 *
 * 快照装配路径已在 netcfg.LoadConfig 中完成「默认打底 + JSON 覆盖 + 截断」，
 * 此处覆盖的是直连构造 NewHTTP3Server 的调用方（测试等）：字段全零时其行为
 * 必须与配置化之前的历史硬编码一致；显式传入越界值时不能把 quic-go 暴露给
 * 事实上的无上限。
 *
 * @param p 配置的 QUIC 服务端参数组（可能全零）。
 * @return 填齐默认并钳制后的参数组。
 */
func normalizeHTTP3ServerParams(p netcfg.ServerQUICConfig) netcfg.ServerQUICConfig {
	defaults := netcfg.DefaultConfig().ServerQUIC
	if p.MaxIdleTimeoutSeconds <= 0 {
		p.MaxIdleTimeoutSeconds = defaults.MaxIdleTimeoutSeconds
	}
	if p.KeepAlivePeriodSeconds <= 0 || p.KeepAlivePeriodSeconds >= p.MaxIdleTimeoutSeconds {
		p.KeepAlivePeriodSeconds = defaults.KeepAlivePeriodSeconds
	}
	if p.MaxIncomingUniStreams <= 0 {
		p.MaxIncomingUniStreams = defaults.MaxIncomingUniStreams
	}
	if p.MaxIncomingUniStreams > netcfg.MaxServerIncomingStreams {
		p.MaxIncomingUniStreams = netcfg.MaxServerIncomingStreams
	}
	if p.InitialStreamReceiveWindow <= 0 {
		p.InitialStreamReceiveWindow = defaults.InitialStreamReceiveWindow
	}
	if p.MaxStreamReceiveWindow <= 0 {
		p.MaxStreamReceiveWindow = defaults.MaxStreamReceiveWindow
	}
	if p.InitialConnectionReceiveWindow <= 0 {
		p.InitialConnectionReceiveWindow = defaults.InitialConnectionReceiveWindow
	}
	if p.MaxConnectionReceiveWindow <= 0 {
		p.MaxConnectionReceiveWindow = defaults.MaxConnectionReceiveWindow
	}
	return p
}

func newHTTP3ServerFromPlan(plan http3ServerPlan, sn *snapshotpkg.Snapshot, log *slog.Logger, metrics *dpmetrics.Metrics) *HTTP3Server {
	http2cfg := effectiveHTTP2Config(sn)
	networkParams := netcfg.DefaultConfig().ServerQUIC
	if sn != nil {
		networkParams = sn.NetworkParams.ServerQUIC
	}
	return NewHTTP3Server(HTTP3ServerConfig{
		Bind:               plan.Bind,
		RouteTable:         plan.RouteTable,
		TLSConfig:          plan.TLSConfig,
		Log:                log,
		Allow0RTT:          h3Allow0RTT(sn),
		NetworkParams:      networkParams,
		MaxIncomingStreams: int64(http2cfg.MaxConcurrentStreams),
		MaxHeaderBytes:     http2cfg.MaxHeaderBytes,
		IdleTimeout:        time.Duration(http2cfg.IdleTimeoutSeconds) * time.Second,
		Metrics:            metrics,
	})
}

func NewHTTP3Server(cfg HTTP3ServerConfig) *HTTP3Server {
	var h3ServerState *HTTP3Server
	proxy := &httputil.ReverseProxy{}
	proxy.FlushInterval = -1
	proxy.ModifyResponse = func(resp *http.Response) error {
		if resp != nil && resp.Body != nil && resp.Request != nil {
			var body *cancelableBody
			var cancelReq context.CancelFunc
			if cancel, ok := http3LoopbackCancelFromContext(resp.Request.Context()); ok {
				cancelReq = cancel
			}
			body = newCancelableBody(resp.Request.Context(), resp.Body, func() {
				if cancelReq != nil {
					cancelReq()
				}
				if h3ServerState != nil {
					h3ServerState.unregisterLoopbackBody(body)
				}
			}, cancelReq)
			if state, ok := http3LoopbackRequestStateFromContext(resp.Request.Context()); ok {
				state.SetBody(body)
			}
			if h3ServerState != nil {
				h3ServerState.registerLoopbackBody(body)
			}
			resp.Body = body
		}
		contentType := strings.ToLower(resp.Header.Get("Content-Type"))
		contentEncoding := resp.Header.Get("Content-Encoding")
		if strings.Contains(contentType, "text/event-stream") || contentEncoding != "" {
			if resp.Request != nil && strings.EqualFold(resp.Request.Method, http.MethodHead) {
				return nil
			}
			resp.Header.Del("Content-Length")
			resp.ContentLength = -1
		}
		return nil
	}
	handshakeFingerprints := newHTTP3HandshakeFingerprintStore()
	proxyTransport := &http.Transport{
		TLSClientConfig:       http3LoopbackTLSConfig(),
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   100,
		MaxConnsPerHost:       http3LoopbackMaxConnsPerHost,
		IdleConnTimeout:       http3LoopbackIdleConnTimeout,
		TLSHandshakeTimeout:   http3LoopbackTLSHandshakeTimeout,
		ExpectContinueTimeout: http3LoopbackExpectContinueTimeout,
		DisableCompression:    true,
		DialContext: (&net.Dialer{
			Timeout:   http3LoopbackDialTimeout,
			KeepAlive: http3LoopbackTCPKeepAlive,
		}).DialContext,
	}
	proxyHTTP11TLSConfig := http3LoopbackTLSConfig()
	proxyHTTP11TLSConfig.NextProtos = []string{"http/1.1"}
	proxyHTTP11Transport := &http.Transport{
		TLSClientConfig:       proxyHTTP11TLSConfig,
		ForceAttemptHTTP2:     false,
		TLSNextProto:          map[string]func(string, *tls.Conn) http.RoundTripper{},
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   100,
		MaxConnsPerHost:       http3LoopbackMaxConnsPerHost,
		IdleConnTimeout:       http3LoopbackIdleConnTimeout,
		TLSHandshakeTimeout:   http3LoopbackTLSHandshakeTimeout,
		ExpectContinueTimeout: http3LoopbackExpectContinueTimeout,
		DisableCompression:    true,
		DialContext: (&net.Dialer{
			Timeout:   http3LoopbackDialTimeout,
			KeepAlive: http3LoopbackTCPKeepAlive,
		}).DialContext,
	}
	proxy.Transport = &http3LoopbackTransportSelector{h2: proxyTransport, http11: proxyHTTP11Transport}
	proxy.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) {
		// 上游真实故障（上下文未取消）保持 502 语义；drop 链路会先取消
		// QUIC 流并连带取消请求上下文，此时绝不能再写拦截/网关响应，
		// 否则等于把 drop 降级成客户端可读的 403/502。
		if r != nil && r.Context().Err() != nil {
			return
		}
		http.Error(w, "Bad Gateway", http.StatusBadGateway)
	}
	proxy.Rewrite = func(pr *httputil.ProxyRequest) {
		if pr == nil || pr.Out == nil {
			return
		}
		targetBind, ok := resolveHTTP3TCPBind(cfg.RouteTable, pr.In)
		if !ok {
			pr.Out.URL.Scheme = "https"
			pr.Out.URL.Host = ""
			return
		}
		// handler 已为同一请求解析过绑定，改用 context 里的结果，省掉一次
		// NormalizeMatchHost 与通配匹配（含 net.ParseIP）。
		if cached, ok := pr.In.Context().Value(http3ResolvedTCPBindContextKey{}).(string); ok && cached != "" {
			targetBind = cached
		}

		originalHost := pr.In.Host
		pr.Out.URL.Scheme = "https"
		pr.Out.URL.Host = loopbackTargetHost(targetBind)
		pr.Out.URL.RawQuery = pr.In.URL.RawQuery
		clearInternalHTTP3TLSHeaders(pr.Out.Header)
		pr.SetXForwarded()
		if originalHost != "" {
			pr.Out.Host = originalHost
			pr.Out.Header.Set("X-Forwarded-Host", originalHost)
		} else {
			pr.Out.Header.Del("X-Forwarded-Host")
		}
		pr.Out.Header.Set("X-Forwarded-Proto", "h3")
		pr.Out.Header.Set(dataplane.InternalHTTP3ProtoHeader, "h3")
		if strings.EqualFold(strings.TrimSpace(pr.Out.Method), http.MethodHead) && pr.Out.ContentLength <= 0 {
			pr.Out.Body = nil
			pr.Out.GetBody = nil
			pr.Out.ContentLength = 0
			pr.Out.TransferEncoding = nil
			pr.Out.Header.Del("Content-Length")
		}
		outCtx, cancelOut := context.WithCancel(pr.Out.Context())
		if state, ok := http3LoopbackRequestStateFromContext(pr.In.Context()); ok {
			state.SetCancel(cancelOut)
		}
		if h3ServerState != nil {
			unregisterCancel := h3ServerState.registerLoopbackCancel(cancelOut)
			context.AfterFunc(outCtx, unregisterCancel)
		}
		if token, unregister := dataplane.RegisterInternalHTTP3CancelSignal(outCtx.Done()); token != "" {
			pr.Out.Header.Set(dataplane.InternalHTTP3CancelTokenHeader, token)
			context.AfterFunc(outCtx, unregister)
		}
		if state, ok := http3LoopbackRequestStateFromContext(pr.In.Context()); ok {
			if resetFn := state.ResetFn(); resetFn != nil {
				if token := dataplane.RegisterInternalHTTP3ResetToken(resetFn); token != "" {
					pr.Out.Header.Set(dataplane.InternalHTTP3ResetTokenHeader, token)
					context.AfterFunc(outCtx, func() {
						dataplane.UnregisterInternalHTTP3ResetToken(token)
					})
				}
			}
		}
		outCtx = context.WithValue(outCtx, http3LoopbackCancelContextKey{}, cancelOut)
		pr.Out = pr.Out.WithContext(outCtx)

		if len(pr.In.Trailer) > 0 || len(pr.Out.Trailer) > 0 {
			pr.Out.Header.Set("TE", "trailers")
			if pr.Out.Body != nil {
				if pr.Out.Trailer == nil {
					pr.Out.Trailer = make(http.Header, len(pr.In.Trailer))
					for key := range pr.In.Trailer {
						pr.Out.Trailer[key] = nil
					}
				}
				source := pr.In
				if original, ok := pr.In.Context().Value(http3OriginalRequestContextKey{}).(*http.Request); ok && original != nil {
					source = original
				}
				pr.Out.Body = &http3RequestTrailerSyncReadCloser{
					body:   pr.Out.Body,
					source: source,
					target: pr.Out.Trailer,
				}
			}
		}
		applyHTTP3ProxyTLSHeaders(pr.Out)
		// 0-RTT 标记只能由真实连接状态写入。客户端伪造的同名头已在
		// clearInternalHTTP3TLSHeaders 中删除，这里再按连接状态设置。
		if http3RequestUsedZeroRTT(pr.In) {
			pr.Out.Header.Set(dataplane.InternalHTTP3ZeroRTTHeader, "1")
			// RFC 8470 §5.1：中间件把可能被重放的早期数据请求转发给下一跳时，
			// 必须带上 Early-Data: 1，除非请求已带同名字段（转发路径会原样保留
			// 客户端带来的值）。WAF 在这里是「终止 0-RTT 并向源站前转」的
			// 中间件；不发这个标记，源站就无从区分重放请求，0-RTT 防护在最后
			// 一跳断掉。上游若是 h3/h2/h1 都会按普通头转发。
			pr.Out.Header.Set("Early-Data", "1")
		}
	}

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 每条 h3 请求独占一条双向流，进入 handler 即代表流已建立并被受理。
		// 放在 0-RTT 判定之前：被 425 打回的早期请求同样占用过一条流，
		// 漏计会让 0-RTT rejected 与 streams 两个口径对不上。
		if cfg.Metrics != nil {
			cfg.Metrics.RecordH3Stream()
		}
		// RFC 9114 §8.1：0-RTT 数据可被重放，服务端必须自行防护。
		// 只放行 RFC 9110 定义的安全方法；其余方法在握手完成（1-RTT）前不处理，
		// 回 425 Too Early 让客户端重发，从根上消除重放窗口。
		if http3RequestUsedZeroRTT(r) {
			if !http3ZeroRTTMethodAllowed(r.Method) {
				if cfg.Metrics != nil {
					cfg.Metrics.RecordH3ZeroRTTRejected()
				}
				// 用 Debug 级别：攻击者可以用 0-RTT POST 刷这条日志，Warn 会变成
				// 日志放大面。真正需要统计时读 openwaf_dataplane_h3_0rtt_requests_total
				// 的 rejected 维度，以及客户端重发后落在访问日志里的正式请求。
				if cfg.Log != nil {
					cfg.Log.Debug("http3 0-RTT request rejected",
						slog.String("method", r.Method),
						slog.String("host", r.Host),
						slog.String("path", r.URL.Path))
				}
				w.Header().Set("Retry-After", "0")
				http.Error(w, "0-RTT request requires handshake completion", http.StatusTooEarly)
				return
			}
			if cfg.Metrics != nil {
				cfg.Metrics.RecordH3ZeroRTTAccepted()
			}
		}
		targetBind, ok := resolveHTTP3TCPBind(cfg.RouteTable, r)
		if !ok {
			http.Error(w, "no HTTP/3 route target", http.StatusBadGateway)
			return
		}
		ctx, cancel := context.WithCancel(r.Context())
		defer cancel()
		state := &http3LoopbackRequestState{}
		ctx = context.WithValue(ctx, http3OriginalRequestContextKey{}, r)
		ctx = context.WithValue(ctx, http3LoopbackRequestStateContextKey{}, state)
		ctx = context.WithValue(ctx, http3ResolvedTCPBindContextKey{}, targetBind)
		context.AfterFunc(ctx, func() {
			_ = state.Cancel()
		})
		cancelAware := newHTTP3CancelAwareResponseWriter(w, cancel, state.Cancel)
		cancelAware.startStreamCancelWatch(ctx)
		cancelAware.startFlushWatch(ctx)
		defer cancelAware.Close()
		state.SetStream(http3ResponseStream(cancelAware))
		state.SetQUICConn(http3QUICConnFromContext(r.Context()))
		w.Header().Set("Alt-Svc", fmt.Sprintf(`h3=":%s"; ma=%d`, extractPort(cfg.Bind), snapshotpkg.OneDaySeconds))
		request := r.WithContext(ctx)
		if isHTTP3WebSocketConnect(request) {
			if err := serveHTTP3WebSocketBridge(cancelAware, request, targetBind, h3ServerState, state); err != nil {
				// drop 链路会取消 QUIC 流并连带取消请求上下文；此时写 502
				// 等于把 drop 降级成网关错误响应，必须直接返回。
				if request.Context().Err() != nil {
					return
				}
				http.Error(w, "HTTP/3 WebSocket bridge failed", http.StatusBadGateway)
			}
			return
		}
		proxy.ServeHTTP(cancelAware, request)
	})

	tlsCfg := cfg.TLSConfig.Clone()
	instrumentHTTP3TLSConfig(tlsCfg, handshakeFingerprints)
	tlsCfg.NextProtos = []string{"h3"}
	if tlsCfg.MinVersion == 0 || tlsCfg.MinVersion < tls.VersionTLS13 {
		tlsCfg.MinVersion = tls.VersionTLS13
	}
	if tlsCfg.MaxVersion != 0 && tlsCfg.MaxVersion < tls.VersionTLS13 {
		tlsCfg.MaxVersion = tls.VersionTLS13
	}

	// 并发双向流上限对齐 HTTP2Config.MaxConcurrentStreams（经
	// newHTTP3ServerFromPlan 注入）；直接构造未设置时回退历史默认，
	// 避免 0 值（quic-go 语义为不接受任何流）破坏直连调用方。
	maxIncomingStreams := cfg.MaxIncomingStreams
	if cfg.NetworkParams.MaxIncomingStreams > 0 {
		maxIncomingStreams = cfg.NetworkParams.MaxIncomingStreams
	}
	if maxIncomingStreams <= 0 {
		maxIncomingStreams = defaultHTTP3MaxIncomingStreams
	}
	// 与 h2 的 SETTINGS_MAX_CONCURRENT_STREAMS 使用同一硬顶：配置层已归一化，
	// 这里再钳一次是为了覆盖直连构造 NewHTTP3Server 的调用方（测试、未来装配
	// 路径）。缺这一步时，任何绕过 netcfg 的调用都能把单连接并发流配成事实上
	// 的无上限——单个对端即可按流线性放大内存，正是注释里刻意避免的 DoS 面。
	if maxIncomingStreams > int64(snapshotpkg.MaxHTTP2ConcurrentStreams) {
		maxIncomingStreams = int64(snapshotpkg.MaxHTTP2ConcurrentStreams)
	}

	// 全局网络参数的 QUIC 服务端组：字段缺失（零值）时用包内默认填齐，
	// 与配置化之前 http3.go 的历史硬编码逐一相同。
	quicServerParams := normalizeHTTP3ServerParams(cfg.NetworkParams)

	// H3 入站连接上限：0 表示不限制（与配置化之前一致）。QUIC 无 accept 队列，
	// 只能在 ConnContext 里拒绝超限连接，详见 quicConnLimiter 的说明。
	inboundLimit := newQUICConnLimiter(quicServerParams.MaxConnections)

	h3Server := &http3.Server{
		Addr:      cfg.Bind,
		Handler:   handler,
		TLSConfig: tlsCfg,
		// EnableDatagrams 与 QUICConfig.EnableDatagrams 同时开启，
		// 让 h3 传输能力符合 RFC 9297（HTTP Datagrams / WebTransport 基础）。
		EnableDatagrams: quicServerParams.EnableDatagrams,
		MaxHeaderBytes:  cfg.MaxHeaderBytes,
		IdleTimeout:     cfg.IdleTimeout,
		QUICConfig: &quic.Config{
			// Allow0RTT 沿用站点会话票据开关，不强制开启：0-RTT 数据存在重放风险，
			// 是否接受由上层配置决定，此处仅透传。应用层还会对非安全方法回 425。
			Allow0RTT: cfg.Allow0RTT,
			// EnableDatagrams 开启 QUIC DATAGRAM 帧支持（RFC 9221）。
			EnableDatagrams: quicServerParams.EnableDatagrams,
			// 无活动连接超时回收，避免空闲 QUIC 连接长期占用（默认 30s，
			// 与 quic-go 默认一致）。
			MaxIdleTimeout: time.Duration(quicServerParams.MaxIdleTimeoutSeconds) * time.Second,
			// 周期性保活包（须小于 MaxIdleTimeout），维持长连接不被 NAT/对端
			// 超时断开，从而复用已建立的 QUIC 连接、减少重复握手。
			KeepAlivePeriod: time.Duration(quicServerParams.KeepAlivePeriodSeconds) * time.Second,
			// 单连接并发双向流上限。与 HTTP2Config.MaxConcurrentStreams 对齐；
			// 刻意不设为 -1（无上限）：那会让单个对端无限开流，
			// 内存仅受连接接收窗口约束，构成 DoS 面。
			MaxIncomingStreams: maxIncomingStreams,
			// 单向流只用于 H3 控制流等极少数场景，默认 100 已充足；
			// 显式写出以固定行为，避免依赖库默认值变化。
			MaxIncomingUniStreams: quicServerParams.MaxIncomingUniStreams,
			// 流接收窗口：初始 2MB，最大 6MB（quic-go 默认 512KB/6MB），
			// 反代场景大响应体受益于更大初始窗口避免流控暂停。
			InitialStreamReceiveWindow:     uint64(quicServerParams.InitialStreamReceiveWindow),
			MaxStreamReceiveWindow:         uint64(quicServerParams.MaxStreamReceiveWindow),
			InitialConnectionReceiveWindow: uint64(quicServerParams.InitialConnectionReceiveWindow),
			MaxConnectionReceiveWindow:     uint64(quicServerParams.MaxConnectionReceiveWindow),
			// 0 = 库默认（不去动它），>0 时为显式设置的初始数据报大小。
			InitialPacketSize: quicServerParams.InitialPacketSize,
		},
		ConnContext: func(ctx context.Context, conn *quic.Conn) context.Context {
			if conn == nil {
				return ctx
			}
			// 入站连接上限：ConnContext 对每条新建连接恰好调用一次，是 QUIC
			// 侧唯一的限流点（QUIC 没有 accept 队列）。超限连接立刻以
			// 应用层错误关闭，不进入请求处理，也不占用后续的指纹与指标记账。
			// 用应用层错误码而非传输层错误：传输层错误在 0-RTT 早期数据阶段
			// 无法回送，对端只会看到超时，应用层 CONNECTION_REFUSED 语义等价
			// 且在握手后立即可见。
			if inboundLimit != nil {
				if !inboundLimit.tryAcquire() {
					if cfg.Metrics != nil {
						cfg.Metrics.RecordInboundConnectionRejected()
					}
					// H3_EXCESSIVE_LOAD 是 HTTP/3 为「服务端过载、请稍后重试」
					// 定义的应用层错误码，比传输层错误在 0-RTT 早期数据阶段
					// 更可靠地回送给对端。
					_ = conn.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeExcessiveLoad), "inbound connection limit exceeded")
					return ctx
				}
				// 槽位必须由连接收盘释放：正常关闭、空闲超时、对端重置都走
				// conn.Context() 取消，因此不会泄漏配额。
				context.AfterFunc(conn.Context(), inboundLimit.release)
			}
			// 连接级状态（0-RTT）只能从 *quic.Conn 读取，必须在此保留引用。
			ctx = context.WithValue(ctx, http3QUICConnContextKey{}, conn)
			// 连接生命周期指标：ConnContext 每建立一条 QUIC 连接调用一次，
			// conn.Context() 在连接关闭时取消，用它配对 active gauge。
			if cfg.Metrics != nil {
				cfg.Metrics.RecordH3ConnectionOpened()
				context.AfterFunc(conn.Context(), cfg.Metrics.RecordH3ConnectionClosed)
			}
			if fp, ok := handshakeFingerprints.Take(conn.LocalAddr(), conn.RemoteAddr()); ok {
				ctx = contextWithHTTP3TLSFingerprint(ctx, fp)
			}
			return ctx
		},
	}

	h3ServerState = &HTTP3Server{
		server:                h3Server,
		proxyTransport:        proxyTransport,
		proxyHTTP11Transport:  proxyHTTP11Transport,
		bind:                  cfg.Bind,
		routeTable:            cfg.RouteTable,
		log:                   cfg.Log,
		stopChan:              make(chan struct{}),
		spinDone:              make(chan struct{}),
		activeLoopbackBodies:  make(map[*cancelableBody]struct{}),
		activeLoopbackCancels: make(map[uint64]context.CancelFunc),
	}
	return h3ServerState
}

func isHTTP3WebSocketConnect(r *http.Request) bool {
	return r != nil && r.Method == http.MethodConnect && r.Proto == "websocket"
}

func newHTTP3WebSocketLoopbackRequest(ctx context.Context, r *http.Request, targetBind string) (*http.Request, error) {
	if r == nil || r.URL == nil {
		return nil, errors.New("HTTP/3 WebSocket request is missing URL")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	requestURI := r.URL.RequestURI()
	if requestURI == "" {
		requestURI = "/"
	}
	out, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+loopbackTargetHost(targetBind)+requestURI, nil)
	if err != nil {
		return nil, fmt.Errorf("build HTTP/1.1 WebSocket loopback request: %w", err)
	}
	copyHTTP3WebSocketRequestHeaders(out.Header, r.Header)
	clearInternalHTTP3TLSHeaders(out.Header)
	out.Header.Del("X-Forwarded-For")
	out.Header.Del("X-Forwarded-Host")
	out.Header.Del("X-Forwarded-Proto")
	proxyRequest := &httputil.ProxyRequest{In: r, Out: out}
	proxyRequest.SetXForwarded()
	out.Host = r.Host
	if out.Host == "" {
		out.Host = r.URL.Host
	}
	if out.Host != "" {
		out.Header.Set("X-Forwarded-Host", out.Host)
	} else {
		out.Header.Del("X-Forwarded-Host")
	}
	out.Header.Set("X-Forwarded-Proto", "h3")
	out.Header.Set(dataplane.InternalHTTP3ProtoHeader, "h3")
	applyHTTP3ProxyTLSHeaders(out)

	var key [16]byte
	if _, err := rand.Read(key[:]); err != nil {
		return nil, fmt.Errorf("generate HTTP/1.1 WebSocket key: %w", err)
	}
	out.Header.Set("Connection", "Upgrade")
	out.Header.Set("Upgrade", "websocket")
	out.Header.Set("Sec-WebSocket-Key", base64.StdEncoding.EncodeToString(key[:]))
	out.Header.Set("Sec-WebSocket-Version", "13")
	return out, nil
}

func copyHTTP3WebSocketRequestHeaders(dst http.Header, src http.Header) {
	for key, values := range src {
		if isHTTP3WebSocketHopByHopHeader(key, src) ||
			strings.EqualFold(key, "Host") ||
			strings.EqualFold(key, "Content-Length") ||
			strings.EqualFold(key, "Sec-WebSocket-Key") ||
			strings.EqualFold(key, "Sec-WebSocket-Version") {
			continue
		}
		dst[http.CanonicalHeaderKey(key)] = append([]string(nil), values...)
	}
}

func copyHTTP3WebSocketResponseHeaders(dst http.Header, src http.Header, upgraded bool) {
	for key, values := range src {
		if isHTTP3WebSocketHopByHopHeader(key, src) ||
			(upgraded && strings.EqualFold(key, "Sec-WebSocket-Accept")) {
			continue
		}
		dst[http.CanonicalHeaderKey(key)] = append([]string(nil), values...)
	}
}

func isHTTP3WebSocketHopByHopHeader(key string, headers http.Header) bool {
	switch strings.ToLower(strings.TrimSpace(key)) {
	case "connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "proxy-connection", "te", "trailer", "transfer-encoding", "upgrade":
		return true
	}
	for _, value := range headers.Values("Connection") {
		for token := range strings.SplitSeq(value, ",") {
			if strings.EqualFold(strings.TrimSpace(token), key) {
				return true
			}
		}
	}
	return false
}

func serveHTTP3WebSocketBridge(w *http3CancelAwareResponseWriter, r *http.Request, targetBind string, server *HTTP3Server, state *http3LoopbackRequestState) error {
	if w == nil || r == nil || server == nil || server.proxyHTTP11Transport == nil {
		return errors.New("HTTP/3 WebSocket bridge is unavailable")
	}
	streamer, ok := w.Unwrap().(http3.HTTPStreamer)
	if !ok {
		return errors.New("HTTP/3 response writer does not expose its stream")
	}

	bridgeCtx, cancelBridge := context.WithCancel(r.Context())
	defer cancelBridge()
	if state != nil {
		state.SetCancel(cancelBridge)
	}
	unregisterLoopbackCancel := server.registerLoopbackCancel(cancelBridge)
	defer unregisterLoopbackCancel()

	out, err := newHTTP3WebSocketLoopbackRequest(bridgeCtx, r, targetBind)
	if err != nil {
		return err
	}
	if token, unregister := dataplane.RegisterInternalHTTP3CancelSignal(bridgeCtx.Done()); token != "" {
		out.Header.Set(dataplane.InternalHTTP3CancelTokenHeader, token)
		defer unregister()
	}
	if state != nil {
		if resetFn := state.ResetFn(); resetFn != nil {
			if token := dataplane.RegisterInternalHTTP3ResetToken(resetFn); token != "" {
				out.Header.Set(dataplane.InternalHTTP3ResetTokenHeader, token)
				defer dataplane.UnregisterInternalHTTP3ResetToken(token)
			}
		}
	}

	resp, err := server.proxyHTTP11Transport.RoundTrip(out)
	if err != nil {
		// drop 或客户端断开已经取消 bridgeCtx：流已终止，不能再写 502。
		if bridgeCtx.Err() != nil {
			return nil
		}
		return fmt.Errorf("round trip HTTP/1.1 WebSocket loopback request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusSwitchingProtocols {
		copyHTTP3WebSocketResponseHeaders(w.Header(), resp.Header, false)
		w.WriteHeader(resp.StatusCode)
		if resp.Body != nil {
			_, _ = io.Copy(w, resp.Body)
		}
		return nil
	}

	loopbackStream, ok := resp.Body.(io.ReadWriteCloser)
	if !ok {
		return errors.New("HTTP/1.1 WebSocket upgrade response is not bidirectional")
	}
	copyHTTP3WebSocketResponseHeaders(w.Header(), resp.Header, true)
	w.WriteHeader(http.StatusOK)
	h3Stream, err := streamer.HTTPStream()
	if err != nil {
		return fmt.Errorf("HTTP/3 response stream is unavailable: %w", err)
	}
	if h3Stream == nil {
		return errors.New("HTTP/3 response stream is unavailable")
	}
	defer h3Stream.Close()

	requestBody := r.Body
	if requestBody == nil {
		requestBody = http.NoBody
	}
	_ = bridgeHTTP3WebSocketStreams(bridgeCtx, requestBody, h3Stream, loopbackStream)
	return nil
}

func bridgeHTTP3WebSocketStreams(ctx context.Context, requestBody io.ReadCloser, h3Stream io.ReadWriteCloser, loopbackStream io.ReadWriteCloser) error {
	if requestBody == nil || h3Stream == nil || loopbackStream == nil {
		return errors.New("HTTP/3 WebSocket bridge stream is unavailable")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	stopCancelWatch := context.AfterFunc(ctx, func() {
		_ = requestBody.Close()
		_ = h3Stream.Close()
		_ = loopbackStream.Close()
	})
	defer stopCancelWatch()

	copyDone := make(chan error, 2)
	go func() {
		_, err := io.Copy(loopbackStream, requestBody)
		copyDone <- err
	}()
	go func() {
		_, err := io.Copy(h3Stream, loopbackStream)
		copyDone <- err
	}()

	firstErr := <-copyDone
	_ = requestBody.Close()
	_ = h3Stream.Close()
	_ = loopbackStream.Close()
	secondErr := <-copyDone
	return errors.Join(firstErr, secondErr)
}

func http3LoopbackTLSConfig() *tls.Config {
	cfg := upstream.HTTPSClientTLSConfig("", true)
	cfg.NextProtos = []string{"h2", "http/1.1"}
	return cfg
}

func http3LoopbackTLSCipherSuites() []uint16 {
	cfg := upstream.HTTPSClientTLSConfig("", true)
	if cfg == nil {
		return nil
	}
	return cfg.CipherSuites
}

func (s *HTTP3Server) Ready() bool {
	if s == nil {
		return false
	}
	s.listenMu.Lock()
	defer s.listenMu.Unlock()
	return s.packetConn != nil
}

func (s *HTTP3Server) Err() error {
	if s == nil {
		return errors.New("HTTP/3 server is nil")
	}
	s.startErrMu.Lock()
	defer s.startErrMu.Unlock()
	return s.startErr
}

func (s *HTTP3Server) setStartErr(err error) {
	s.startErrMu.Lock()
	s.startErr = err
	s.startErrMu.Unlock()
}

func (s *HTTP3Server) Spin() {
	s.listenMu.Lock()
	s.spinStarted = true
	s.listenMu.Unlock()
	defer s.markSpinDone()

	s.log.Info("HTTP/3 QUIC server starting",
		slog.String("udp_bind", s.bind),
		slog.String("targets", s.routeTable.targetSummary()),
	)
	select {
	case <-s.stopChan:
		return
	default:
	}
	packetConn, err := net.ListenPacket("udp", s.bind)
	if err != nil {
		select {
		case <-s.stopChan:
			return
		default:
			err := fmt.Errorf("HTTP/3 listener bind %s: %w", s.bind, err)
			s.setStartErr(err)
			s.log.Error("HTTP/3 server error", slog.Any("err", err))
			return
		}
	}
	if !s.setPacketConn(packetConn) {
		_ = packetConn.Close()
		return
	}
	defer func() {
		s.clearPacketConn(packetConn)
		_ = packetConn.Close()
	}()
	if err := s.server.Serve(packetConn); err != nil && err != http.ErrServerClosed {
		select {
		case <-s.stopChan:
		default:
			s.setStartErr(fmt.Errorf("HTTP/3 server: %w", err))
			s.log.Error("HTTP/3 server error", slog.Any("err", err))
		}
	}
}

func (s *HTTP3Server) Shutdown(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	var shutdownErr error
	s.stopOnce.Do(func() {
		close(s.stopChan)
		s.cancelActiveLoopbackRequests()
		shutdownErr = errors.Join(shutdownErr, s.closeActiveLoopbackBodies())
		if s.proxyTransport != nil {
			s.proxyTransport.CloseIdleConnections()
		}
		if s.proxyHTTP11Transport != nil {
			s.proxyHTTP11Transport.CloseIdleConnections()
		}
		shutdownErr = errors.Join(shutdownErr, s.server.Shutdown(ctx))
		if err := s.closePacketConn(); err != nil && !errors.Is(err, net.ErrClosed) {
			shutdownErr = errors.Join(shutdownErr, err)
		}
	})
	if done, ok := s.spinDoneIfStarted(); ok {
		select {
		case <-done:
		case <-ctx.Done():
			shutdownErr = errors.Join(shutdownErr, ctx.Err())
		}
	}
	return shutdownErr
}

func (s *HTTP3Server) setPacketConn(conn net.PacketConn) bool {
	s.listenMu.Lock()
	defer s.listenMu.Unlock()
	select {
	case <-s.stopChan:
		return false
	default:
	}
	s.packetConn = conn
	return true
}

func (s *HTTP3Server) clearPacketConn(conn net.PacketConn) {
	s.listenMu.Lock()
	defer s.listenMu.Unlock()
	if s.packetConn == conn {
		s.packetConn = nil
	}
}

func (s *HTTP3Server) closePacketConn() error {
	s.listenMu.Lock()
	conn := s.packetConn
	s.packetConn = nil
	s.listenMu.Unlock()
	if conn == nil {
		return nil
	}
	return conn.Close()
}

func (s *HTTP3Server) spinDoneIfStarted() (<-chan struct{}, bool) {
	s.listenMu.Lock()
	defer s.listenMu.Unlock()
	if !s.spinStarted || s.spinDone == nil {
		return nil, false
	}
	return s.spinDone, true
}

func (s *HTTP3Server) markSpinDone() {
	if s.spinDone == nil {
		return
	}
	s.spinDoneOnce.Do(func() {
		close(s.spinDone)
	})
}

func newHTTP3HandshakeFingerprintStore() *http3HandshakeFingerprintStore {
	return &http3HandshakeFingerprintStore{
		items: make(map[string]http3HandshakeFingerprintEntry),
	}
}

func contextWithHTTP3TLSFingerprint(ctx context.Context, fp tlsfp.TLSClientFingerprint) context.Context {
	if !fp.HasValue() {
		return ctx
	}
	return context.WithValue(ctx, http3TLSFingerprintContextKey{}, fp)
}

func http3TLSFingerprintFromContext(ctx context.Context) (tlsfp.TLSClientFingerprint, bool) {
	fp, ok := ctx.Value(http3TLSFingerprintContextKey{}).(tlsfp.TLSClientFingerprint)
	return fp, ok && fp.HasValue()
}

func instrumentHTTP3TLSConfig(tlsCfg *tls.Config, fingerprints *http3HandshakeFingerprintStore) {
	if tlsCfg == nil || fingerprints == nil {
		return
	}
	if tlsCfg.GetConfigForClient == nil && tlsCfg.GetCertificate == nil {
		tlsCfg.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			fingerprints.StoreFromClientHello(hello)
			return nil, nil
		}
		return
	}
	if previous := tlsCfg.GetConfigForClient; previous != nil {
		tlsCfg.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			fingerprints.StoreFromClientHello(hello)
			cfg, err := previous(hello)
			if cfg != nil {
				instrumentHTTP3TLSConfig(cfg, fingerprints)
			}
			return cfg, err
		}
	}
	if previous := tlsCfg.GetCertificate; previous != nil {
		tlsCfg.GetCertificate = func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			fingerprints.StoreFromClientHello(hello)
			return previous(hello)
		}
	}
}

func clearInternalHTTP3TLSHeaders(headers http.Header) {
	headers.Del(dataplane.InternalHTTP3ProtoHeader)
	headers.Del(dataplane.InternalHTTP3CancelTokenHeader)
	headers.Del(dataplane.InternalHTTP3ResetTokenHeader)
	headers.Del(dataplane.InternalHTTP3TLSVersionHeader)
	headers.Del(dataplane.InternalHTTP3TLSSNIHeader)
	headers.Del(dataplane.InternalHTTP3TLSALPNHeader)
	headers.Del(dataplane.InternalHTTP3TLSALPNRawHeader)
	headers.Del(dataplane.InternalHTTP3TLSJA3Header)
	headers.Del(dataplane.InternalHTTP3TLSJA3HashHeader)
	headers.Del(dataplane.InternalHTTP3TLSJA4Header)
	headers.Del(dataplane.InternalHTTP3TLSCipherSuitesHeader)
	headers.Del(dataplane.InternalHTTP3TLSExtensionsHeader)
	headers.Del(dataplane.InternalHTTP3TLSCurvesHeader)
	headers.Del(dataplane.InternalHTTP3TLSPointFormatsHeader)
	headers.Del(dataplane.InternalHTTP3ZeroRTTHeader)
}

func applyHTTP3ProxyTLSHeaders(r *http.Request) {
	if r == nil {
		return
	}
	fp := http3RequestTLSFingerprint(r)
	if fp.TLSVersion != "" {
		r.Header.Set(dataplane.InternalHTTP3TLSVersionHeader, fp.TLSVersion)
	}
	if fp.SNI != "" {
		r.Header.Set(dataplane.InternalHTTP3TLSSNIHeader, fp.SNI)
	}
	if len(fp.ALPN) > 0 && strings.TrimSpace(fp.ALPN[0]) != "" {
		r.Header.Set(dataplane.InternalHTTP3TLSALPNHeader, strings.TrimSpace(fp.ALPN[0]))
	}
	if declared := fp.DeclaredALPN(); len(declared) > 0 {
		r.Header.Set(dataplane.InternalHTTP3TLSALPNRawHeader, strings.Join(declared, ","))
	}
	if fp.JA3 != "" {
		r.Header.Set(dataplane.InternalHTTP3TLSJA3Header, fp.JA3)
	}
	if fp.JA3Hash != "" {
		r.Header.Set(dataplane.InternalHTTP3TLSJA3HashHeader, fp.JA3Hash)
	}
	if fp.JA4 != "" {
		r.Header.Set(dataplane.InternalHTTP3TLSJA4Header, fp.JA4)
	}
	if len(fp.CipherSuites) > 0 {
		r.Header.Set(dataplane.InternalHTTP3TLSCipherSuitesHeader, formatHTTP3Uint16List(fp.CipherSuites))
	}
	if len(fp.Extensions) > 0 {
		r.Header.Set(dataplane.InternalHTTP3TLSExtensionsHeader, formatHTTP3Uint16List(fp.Extensions))
	}
	if len(fp.Curves) > 0 {
		r.Header.Set(dataplane.InternalHTTP3TLSCurvesHeader, formatHTTP3Uint16List(fp.Curves))
	}
	if len(fp.PointFormats) > 0 {
		r.Header.Set(dataplane.InternalHTTP3TLSPointFormatsHeader, formatHTTP3Uint8List(fp.PointFormats))
	}
}

func http3RequestTLSFingerprint(r *http.Request) tlsfp.TLSClientFingerprint {
	if r == nil {
		return tlsfp.TLSClientFingerprint{}
	}
	fp, _ := http3TLSFingerprintFromContext(r.Context())
	if r.TLS != nil {
		if version := tlsVersionName(r.TLS.Version); version != "" {
			fp.TLSVersion = version
		}
		if sni := strings.TrimSpace(r.TLS.ServerName); sni != "" {
			fp.SNI = sni
		}
		// 只写协商结果；ALPNRaw 是 ClientHello 声明列表，保持只读。
		fp.SetNegotiatedALPN(strings.TrimSpace(r.TLS.NegotiatedProtocol))
	}
	return fp
}

func http3HandshakeFingerprintKey(localAddr net.Addr, remoteAddr net.Addr) string {
	if localAddr == nil || remoteAddr == nil {
		return ""
	}
	return localAddr.Network() + "\x00" + localAddr.String() + "\x00" + remoteAddr.Network() + "\x00" + remoteAddr.String()
}

func (s *http3HandshakeFingerprintStore) StoreFromClientHello(hello *tls.ClientHelloInfo) {
	if s == nil || hello == nil || hello.Conn == nil {
		return
	}
	s.Store(hello.Conn.LocalAddr(), hello.Conn.RemoteAddr(), tlsfp.TLSFingerprintFromClientHelloInfo(hello, 'q'))
}

func (s *http3HandshakeFingerprintStore) Store(localAddr net.Addr, remoteAddr net.Addr, fp tlsfp.TLSClientFingerprint) {
	if s == nil || !fp.HasValue() {
		return
	}
	key := http3HandshakeFingerprintKey(localAddr, remoteAddr)
	if key == "" {
		return
	}
	s.mu.Lock()
	s.pruneExpiredLocked(time.Now())
	s.items[key] = http3HandshakeFingerprintEntry{
		fingerprint: fp,
		createdAt:   time.Now(),
	}
	s.mu.Unlock()
}

func (s *http3HandshakeFingerprintStore) Take(localAddr net.Addr, remoteAddr net.Addr) (tlsfp.TLSClientFingerprint, bool) {
	if s == nil {
		return tlsfp.TLSClientFingerprint{}, false
	}
	key := http3HandshakeFingerprintKey(localAddr, remoteAddr)
	if key == "" {
		return tlsfp.TLSClientFingerprint{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneExpiredLocked(time.Now())
	entry, ok := s.items[key]
	if !ok {
		return tlsfp.TLSClientFingerprint{}, false
	}
	delete(s.items, key)
	return entry.fingerprint, entry.fingerprint.HasValue()
}

func (s *http3HandshakeFingerprintStore) pruneExpiredLocked(now time.Time) {
	for key, entry := range s.items {
		if now.Sub(entry.createdAt) > http3HandshakeFingerprintTTL {
			delete(s.items, key)
		}
	}
}

func formatHTTP3Uint16List(values []uint16) string {
	if len(values) == 0 {
		return ""
	}
	var builder strings.Builder
	builder.Grow(len(values) * 6)
	for i, value := range values {
		if i > 0 {
			builder.WriteByte(',')
		}
		builder.WriteString(strconv.FormatUint(uint64(value), 10))
	}
	return builder.String()
}

func formatHTTP3Uint8List(values []uint8) string {
	if len(values) == 0 {
		return ""
	}
	var builder strings.Builder
	builder.Grow(len(values) * 4)
	for i, value := range values {
		if i > 0 {
			builder.WriteByte(',')
		}
		builder.WriteString(strconv.FormatUint(uint64(value), 10))
	}
	return builder.String()
}

func resolveHTTP3TCPBind(routeTable http3RouteTable, r *http.Request) (string, bool) {
	if r != nil {
		if bind, ok := routeTable.Resolve(r.Host); ok {
			return bind, true
		}
		if r.TLS != nil {
			if bind, ok := routeTable.Resolve(r.TLS.ServerName); ok {
				return bind, true
			}
		}
	}
	return routeTable.Resolve("")
}

func (t http3RouteTable) Resolve(host string) (string, bool) {
	normalized := snapshotpkg.NormalizeMatchHost(host)
	if normalized == "" {
		if t.defaultTCPBind != "" {
			return t.defaultTCPBind, true
		}
		return "", false
	}

	if normalized != "*" {
		if bind, ok := t.exact[normalized]; ok {
			return bind, true
		}
		if net.ParseIP(normalized) == nil {
			if idx := strings.Index(normalized, "."); idx > 0 {
				if bind, ok := t.wildcard["*."+normalized[idx+1:]]; ok {
					return bind, true
				}
			}
		}
	}
	if bind, ok := t.exact["*"]; ok {
		return bind, true
	}
	return "", false
}

func (t http3RouteTable) targetSummary() string {
	seen := make(map[string]struct{})
	var binds []string
	for _, bind := range t.exact {
		if _, ok := seen[bind]; ok {
			continue
		}
		seen[bind] = struct{}{}
		binds = append(binds, bind)
	}
	for _, bind := range t.wildcard {
		if _, ok := seen[bind]; ok {
			continue
		}
		seen[bind] = struct{}{}
		binds = append(binds, bind)
	}
	if t.defaultTCPBind != "" {
		if _, ok := seen[t.defaultTCPBind]; !ok {
			binds = append(binds, t.defaultTCPBind)
		}
	}
	sort.Strings(binds)
	return strings.Join(binds, ",")
}

func (t http3RouteTable) conflictDiagnostics(udpBind string) http3RouteConflictDiagnostics {
	return http3RouteConflictDiagnostics{
		UDPBind:       strings.TrimSpace(udpBind),
		ExactHosts:    cloneHTTP3StringSlice(t.exactConflicts),
		WildcardHosts: cloneHTTP3StringSlice(t.wildcardConflicts),
	}
}

func buildHTTP3ServerPlans(sn *snapshotpkg.Snapshot) map[string]http3ServerPlan {
	plans := make(map[string]http3ServerPlan)
	if sn == nil {
		return plans
	}

	grouped := make(map[string][]snapshotpkg.SiteRuntime)
	for _, rt := range uniqueHTTP3SiteRuntimes(sn) {
		if !effectiveHTTP3Enabled(rt) {
			continue
		}
		udpBind := http3BindForSite(rt)
		if strings.TrimSpace(udpBind) == "" {
			// 每端口模式下地址只能来自 TCP bind，推导不出合法端口说明该站点的
			// bind 本身不可用，此时不能退回 rt.Bind——那会得到无端口的监听地址，
			// 让整个 UDP 监听绑定失败。
			if rt.NetworkDefaults.HTTP3PerPortEnabled {
				slog.Warn("skipping HTTP/3 per-port listener for site without usable TCP bind",
					slog.Uint64("site_id", uint64(rt.Site.ID)),
					slog.String("bind", rt.Bind),
				)
				continue
			}
			udpBind = rt.Bind
		}
		grouped[udpBind] = append(grouped[udpBind], rt)
	}

	var udpBinds []string
	for bind := range grouped {
		udpBinds = append(udpBinds, bind)
	}
	sort.Strings(udpBinds)

	for _, udpBind := range udpBinds {
		runtimes := grouped[udpBind]
		sort.Slice(runtimes, func(i, j int) bool {
			if runtimes[i].Bind != runtimes[j].Bind {
				return runtimes[i].Bind < runtimes[j].Bind
			}
			return runtimes[i].Site.ID < runtimes[j].Site.ID
		})
		routeTable := buildHTTP3RouteTable(runtimes)
		logHTTP3RouteTableConflicts(udpBind, routeTable)
		tlsCfg := buildHTTP3ServerTLSConfigWithRouteTable(udpBind, runtimes, routeTable, sn)
		if tlsCfg == nil {
			continue
		}
		plans[http3ListenerName(udpBind)] = http3ServerPlan{
			Bind:       udpBind,
			Tag:        http3ListenerFingerprint(udpBind, runtimes, routeTable, sn),
			RouteTable: routeTable,
			TLSConfig:  tlsCfg,
		}
	}
	return plans
}

func buildHTTP3AltSvcAdvertisement(siteRT snapshotpkg.SiteRuntime, sn *snapshotpkg.Snapshot) (http3AltSvcAdvertisement, bool) {
	return buildHTTP3AltSvcAdvertisementWithPlans(siteRT, sn, nil)
}

func buildHTTP3AltSvcAdvertisementWithPlans(siteRT snapshotpkg.SiteRuntime, sn *snapshotpkg.Snapshot, plans map[string]http3ServerPlan) (http3AltSvcAdvertisement, bool) {
	if !effectiveHTTP3Enabled(siteRT) {
		return http3AltSvcAdvertisement{}, false
	}
	udpBind := http3BindForSite(siteRT)
	if strings.TrimSpace(udpBind) == "" && !siteRT.NetworkDefaults.HTTP3PerPortEnabled {
		udpBind = siteRT.Bind
	}
	// 每端口模式下推导不出 UDP 地址时不能退回 siteRT.Bind：既有的
	// TestHTTP3AltSvcAdvertisementRequiresTLSHTTP3Plan 就依赖这一条——明文站点的
	// bind 恰好等于某个计划的键，退回会把本不该通告的站点接上那个计划。
	if strings.TrimSpace(udpBind) == "" {
		return http3AltSvcAdvertisement{}, false
	}
	if plans == nil {
		plans = buildHTTP3ServerPlans(sn)
	}
	plan, ok := plans[http3ListenerName(udpBind)]
	if !ok {
		return http3AltSvcAdvertisement{}, false
	}
	return http3AltSvcAdvertisement{
		value:      fmt.Sprintf(`h3=":%s"; ma=%d`, extractPort(plan.Bind), snapshotpkg.OneDaySeconds),
		tcpBind:    siteRT.Bind,
		udpBind:    plan.Bind,
		routeTable: plan.RouteTable,
	}, true
}

func (a http3AltSvcAdvertisement) valueForHost(host string) (string, bool) {
	bind, ok := a.routeTable.Resolve(host)
	if !ok || bind != a.tcpBind {
		return "", false
	}
	return a.value, true
}

func buildHTTP3RouteTable(runtimes []snapshotpkg.SiteRuntime) http3RouteTable {
	exact := make(map[string]string)
	wildcard := make(map[string]string)
	exactConflicts := make(map[string]struct{})
	wildcardConflicts := make(map[string]struct{})
	uniqueTCPBinds := make(map[string]struct{})

	for _, rt := range runtimes {
		uniqueTCPBinds[rt.Bind] = struct{}{}
		for _, rawHost := range splitHTTP3Hosts(rt.Site.Host) {
			host := snapshotpkg.NormalizeMatchHost(rawHost)
			if host == "" {
				continue
			}
			if strings.HasPrefix(host, "*.") {
				if bind, exists := wildcard[host]; exists && bind != rt.Bind {
					wildcardConflicts[host] = struct{}{}
					delete(wildcard, host)
					continue
				}
				if _, conflicted := wildcardConflicts[host]; !conflicted {
					wildcard[host] = rt.Bind
				}
				continue
			}
			if bind, exists := exact[host]; exists && bind != rt.Bind {
				exactConflicts[host] = struct{}{}
				delete(exact, host)
				continue
			}
			if _, conflicted := exactConflicts[host]; !conflicted {
				exact[host] = rt.Bind
			}
		}
	}

	defaultTCPBind := ""
	if len(uniqueTCPBinds) == 1 {
		for bind := range uniqueTCPBinds {
			defaultTCPBind = bind
		}
	}
	return http3RouteTable{
		exact:             exact,
		wildcard:          wildcard,
		defaultTCPBind:    defaultTCPBind,
		exactConflicts:    sortedHTTP3ConflictHosts(exactConflicts),
		wildcardConflicts: sortedHTTP3ConflictHosts(wildcardConflicts),
	}
}

func logHTTP3RouteTableConflicts(udpBind string, routeTable http3RouteTable) {
	diagnostics := routeTable.conflictDiagnostics(udpBind)
	if !diagnostics.HasConflicts() {
		return
	}
	slog.Warn("HTTP/3 route table host conflicts ignored",
		slog.String("udp_bind", diagnostics.UDPBind),
		slog.String("summary", diagnostics.Summary()),
		slog.Any("exact_hosts", diagnostics.ExactHosts),
		slog.Any("wildcard_hosts", diagnostics.WildcardHosts),
	)
}

func cloneHTTP3StringSlice(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	out := make([]string, len(values))
	copy(out, values)
	return out
}

func sortedHTTP3ConflictHosts(hosts map[string]struct{}) []string {
	if len(hosts) == 0 {
		return nil
	}
	out := make([]string, 0, len(hosts))
	for host := range hosts {
		out = append(out, host)
	}
	sort.Strings(out)
	return out
}

func buildHTTP3ServerTLSConfig(udpBind string, runtimes []snapshotpkg.SiteRuntime, sn *snapshotpkg.Snapshot) *tls.Config {
	return buildHTTP3ServerTLSConfigWithRouteTable(udpBind, runtimes, buildHTTP3RouteTable(runtimes), sn)
}

func buildHTTP3ServerTLSConfigWithRouteTable(udpBind string, runtimes []snapshotpkg.SiteRuntime, routeTable http3RouteTable, sn *snapshotpkg.Snapshot) *tls.Config {
	if sn == nil || len(runtimes) == 0 {
		return nil
	}

	allowedTCPBinds := make(map[string]struct{}, len(runtimes))
	defaultSiteCertByBind := make(map[string]*tls.Certificate, len(runtimes))
	for _, rt := range runtimes {
		allowedTCPBinds[rt.Bind] = struct{}{}
		if _, exists := defaultSiteCertByBind[rt.Bind]; exists {
			continue
		}
		if rt.TLSConfig != nil && len(rt.TLSConfig.Certificates) > 0 {
			cert := rt.TLSConfig.Certificates[0]
			defaultSiteCertByBind[rt.Bind] = &cert
			continue
		}
		if rt.Certificate != nil {
			cert, err := tls.X509KeyPair([]byte(rt.Certificate.CertPEM), []byte(rt.Certificate.KeyPEM))
			if err == nil {
				if staple, ok := snapshotpkg.ParseOCSPStaple(rt.Certificate.OCSPStaplePEM); ok {
					cert.OCSPStaple = staple
				}
				defaultSiteCertByBind[rt.Bind] = &cert
			}
		}
	}

	sniCertMap := make(map[string]http3SNICertificate)
	sniCertConflicts := make(map[string]struct{})
	for sniKey, cert := range sn.SiteTLSCertBySNI {
		for bind := range allowedTCPBinds {
			prefix := "sni:" + bind + "\x00"
			if !strings.HasPrefix(sniKey, prefix) {
				continue
			}
			sni := strings.TrimPrefix(sniKey, prefix)
			if _, conflicted := sniCertConflicts[sni]; conflicted {
				break
			}
			if existing, exists := sniCertMap[sni]; exists && existing.bind != bind {
				delete(sniCertMap, sni)
				sniCertConflicts[sni] = struct{}{}
				break
			}
			c := cert
			sniCertMap[sni] = http3SNICertificate{bind: bind, cert: &c}
			break
		}
	}

	if len(defaultSiteCertByBind) == 0 && len(sniCertMap) == 0 && selfSignedForBind(udpBind) == nil {
		return nil
	}

	curves := snapshotpkg.ParseCurvePreferences(sn.TLSDefaults.CurvePreferences)
	if len(curves) == 0 {
		curves = []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384}
	}

	cfg := &tls.Config{
		MinVersion:               tls.VersionTLS13,
		MaxVersion:               tls.VersionTLS13,
		NextProtos:               []string{"h3"},
		CurvePreferences:         curves,
		PreferServerCipherSuites: sn.TLSDefaults.PreferServerCipherSuites,
		SessionTicketsDisabled:   !sn.TLSDefaults.SessionTicketsEnabled,
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			sni := strings.ToLower(strings.TrimSpace(hello.ServerName))
			if sni == "" {
				if len(allowedTCPBinds) > 1 || sn.TLSDefaults.SelfSignedOnIP {
					return selfSignedForBind(udpBind), nil
				}
				for _, cert := range defaultSiteCertByBind {
					return cert, nil
				}
				return selfSignedForBind(udpBind), nil
			}
			routeBind, ok := routeTable.Resolve(sni)
			if !ok {
				return selfSignedForBind(udpBind), nil
			}
			if _, found := sn.MatchSite(routeBind, sni); !found {
				return selfSignedForBind(udpBind), nil
			}
			if state, found := sn.TLSCertificateStateForSNI(routeBind, sni); found {
				switch state {
				case snapshotpkg.TLSCertificateStateInvalid:
					return nil, fmt.Errorf("configured TLS certificate is unavailable")
				case snapshotpkg.TLSCertificateStateUnconfigured:
					return selfSignedForBind(udpBind), nil
				}
			}
			if cert, ok := http3SNICertForRoute(sniCertMap, sni, routeBind); ok {
				return cert, nil
			}
			if cert := defaultSiteCertByBind[routeBind]; cert != nil {
				return cert, nil
			}
			return selfSignedForBind(udpBind), nil
		},
	}
	// 与 h1/h2 共用同一进程级 ticket key：客户端从 TCP 升级到 h3（或反向
	// 回退）时已有 ticket 仍然有效，0-RTT 与会话恢复都能直接复用。
	applySharedSessionTicketKey(cfg)
	return cfg
}

func http3SNICertForRoute(sniCertMap map[string]http3SNICertificate, sni string, routeBind string) (*tls.Certificate, bool) {
	if cert, ok := http3SNICertEntryForRoute(sniCertMap, sni, routeBind); ok {
		return cert, true
	}
	if idx := strings.Index(sni, "."); idx > 0 {
		if cert, ok := http3SNICertEntryForRoute(sniCertMap, "*."+sni[idx+1:], routeBind); ok {
			return cert, true
		}
	}
	return http3SNICertEntryForRoute(sniCertMap, "*", routeBind)
}

func http3SNICertEntryForRoute(sniCertMap map[string]http3SNICertificate, key string, routeBind string) (*tls.Certificate, bool) {
	entry, ok := sniCertMap[key]
	if !ok || entry.cert == nil {
		return nil, false
	}
	if routeBind != "" && entry.bind != routeBind {
		return nil, false
	}
	return entry.cert, true
}

func uniqueHTTP3SiteRuntimes(sn *snapshotpkg.Snapshot) []snapshotpkg.SiteRuntime {
	if sn == nil {
		return nil
	}
	seen := make(map[string]struct{}, len(sn.Sites))
	items := make([]snapshotpkg.SiteRuntime, 0, len(sn.Sites))
	for _, rt := range sn.Sites {
		key := fmt.Sprintf("%d\x00%s", rt.Site.ID, rt.Bind)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		items = append(items, *rt)
	}
	return items
}

func splitHTTP3Hosts(raw string) []string {
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

/**
 * http3BindForSite 返回站点在 h3 监听计划中使用的 UDP 监听地址。
 *
 * @param rt 站点运行时。
 * @return UDP 监听地址；不可推导时为空串。
 */
func http3BindForSite(rt snapshotpkg.SiteRuntime) string {
	if rt.NetworkDefaults.HTTP3PerPortEnabled {
		if bind, ok := snapshotpkg.HTTP3BindFromTCPBind(rt.Bind); ok {
			return bind
		}
		return ""
	}
	if bind := strings.TrimSpace(rt.NetworkDefaults.HTTP3Bind); bind != "" {
		return bind
	}
	return strings.TrimSpace(rt.Bind)
}

func http3ListenerName(bind string) string {
	return "h3:" + bind
}

func http3ListenerFingerprint(udpBind string, runtimes []snapshotpkg.SiteRuntime, routeTable http3RouteTable, sn *snapshotpkg.Snapshot) string {
	h := sha256.New()
	fmt.Fprintf(h, "udp_bind=%s default_tcp_bind=%s", udpBind, routeTable.defaultTCPBind)

	exactHosts := make([]string, 0, len(routeTable.exact))
	for host := range routeTable.exact {
		exactHosts = append(exactHosts, host)
	}
	sort.Strings(exactHosts)
	for _, host := range exactHosts {
		fmt.Fprintf(h, " exact=%s->%s", host, routeTable.exact[host])
	}

	wildcardHosts := make([]string, 0, len(routeTable.wildcard))
	for host := range routeTable.wildcard {
		wildcardHosts = append(wildcardHosts, host)
	}
	sort.Strings(wildcardHosts)
	for _, host := range wildcardHosts {
		fmt.Fprintf(h, " wildcard=%s->%s", host, routeTable.wildcard[host])
	}

	for _, rt := range runtimes {
		site := rt.Site
		effectiveNetwork, effectiveALPN := snapshotpkg.EffectiveSiteNetwork(site.ALPN, site.Network, rt.NetworkDefaults)
		effectiveMinTLS, effectiveMaxTLS, effectiveCiphers := snapshotpkg.EffectiveSiteTLS(site.MinTLSVersion, site.MaxTLSVersion, site.CipherSuites, rt.TLSDefaults)
		fmt.Fprintf(h, " site=%d bind=%s host=%s tls=%v network=%s min=%s max=%s alpn=%s",
			site.ID,
			rt.Bind,
			strings.TrimSpace(site.Host),
			site.TLSEnabled,
			effectiveNetwork,
			effectiveMinTLS,
			effectiveMaxTLS,
			effectiveALPN,
		)
		fmt.Fprintf(h, " http3_enabled=%v http3_bind=%s http3_per_port=%v ciphers=%s curves=%s prefer_server_cipher_suites=%v session_tickets_enabled=%v allow_0rtt=%v self_signed_on_ip=%v",
			rt.NetworkDefaults.HTTP3Enabled,
			strings.TrimSpace(rt.NetworkDefaults.HTTP3Bind),
			rt.NetworkDefaults.HTTP3PerPortEnabled,
			effectiveCiphers,
			strings.TrimSpace(rt.TLSDefaults.CurvePreferences),
			rt.TLSDefaults.PreferServerCipherSuites,
			rt.TLSDefaults.SessionTicketsEnabled,
			rt.TLSDefaults.EffectiveAllow0RTT(),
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

	if sn != nil {
		relevantSNIKeys := make([]string, 0)
		allowedPrefixes := make([]string, 0, len(runtimes))
		seenPrefixes := make(map[string]struct{}, len(runtimes))
		for _, rt := range runtimes {
			prefix := "sni:" + rt.Bind + "\x00"
			if _, exists := seenPrefixes[prefix]; exists {
				continue
			}
			seenPrefixes[prefix] = struct{}{}
			allowedPrefixes = append(allowedPrefixes, prefix)
		}
		sort.Strings(allowedPrefixes)
		for sniKey := range sn.SiteTLSCertBySNI {
			for _, prefix := range allowedPrefixes {
				if strings.HasPrefix(sniKey, prefix) {
					relevantSNIKeys = append(relevantSNIKeys, sniKey)
					break
				}
			}
		}
		sort.Strings(relevantSNIKeys)
		for _, sniKey := range relevantSNIKeys {
			cert := sn.SiteTLSCertBySNI[sniKey]
			if len(cert.Certificate) > 0 {
				fmt.Fprintf(h, " sni=%s:material=%s", sniKey, tlsCertificateFingerprintMaterial(cert))
			} else {
				fmt.Fprintf(h, " sni=%s:material=%s", sniKey, tlsCertificateFingerprintMaterial(cert))
			}
		}
		relevantStateKeys := make([]string, 0)
		for stateKey := range sn.SiteTLSCertStateBySNI {
			for _, prefix := range allowedPrefixes {
				if strings.HasPrefix(stateKey, prefix) {
					relevantStateKeys = append(relevantStateKeys, stateKey)
					break
				}
			}
		}
		sort.Strings(relevantStateKeys)
		for _, stateKey := range relevantStateKeys {
			fmt.Fprintf(h, " sni=%s:state=%s", stateKey, sn.SiteTLSCertStateBySNI[stateKey])
		}
		// 全局网络参数参与指纹：QUIC 传输参数或 TCP 调优任一变化都触发
		// h3 监听重建（在途连接被优雅 Shutdown，属半热生效语义）。
		fmt.Fprintf(h, " network_params=%s", sn.NetworkParams.Fingerprint())
	}

	return hex.EncodeToString(h.Sum(nil))[:16]
}

func loopbackTargetHost(bind string) string {
	host, port, err := net.SplitHostPort(bind)
	if err == nil {
		host = strings.TrimSpace(host)
		switch host {
		case "", "0.0.0.0", "::":
			host = "127.0.0.1"
		}
		return net.JoinHostPort(host, port)
	}
	if strings.HasPrefix(bind, ":") {
		return "127.0.0.1" + bind
	}
	return bind
}

func extractPort(bind string) string {
	_, port, err := net.SplitHostPort(bind)
	if err != nil {
		if strings.HasPrefix(bind, ":") {
			return bind[1:]
		}
		return "443"
	}
	return port
}

func shouldEnableHTTP3(alpnStr string, defaults ...snapshotpkg.NetworkDefaults) bool {
	if len(defaults) > 0 && !defaults[0].HTTP3Enabled {
		return false
	}
	if strings.TrimSpace(alpnStr) == "" {
		if len(defaults) == 0 {
			alpnStr = snapshotpkg.DefaultNetworkDefaults().DefaultALPN
		} else {
			alpnStr = defaults[0].DefaultALPN
			if strings.TrimSpace(alpnStr) == "" {
				alpnStr = snapshotpkg.DefaultNetworkDefaults().DefaultALPN
			}
		}
	}
	return alpnIncludes(alpnStr, "h3")
}

func effectiveHTTP3Enabled(siteRT snapshotpkg.SiteRuntime) bool {
	if !siteRT.Site.TLSEnabled {
		return false
	}
	defaults := siteRT.NetworkDefaults
	if defaults == (snapshotpkg.NetworkDefaults{}) {
		defaults = snapshotpkg.DefaultNetworkDefaults()
	}
	_, effectiveALPN := snapshotpkg.EffectiveSiteNetwork(siteRT.Site.ALPN, siteRT.Site.Network, defaults)
	return shouldEnableHTTP3(effectiveALPN, defaults)
}
