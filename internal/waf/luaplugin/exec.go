package luaplugin

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"strings"
	"time"

	lua "github.com/yuin/gopher-lua"

	"My-OpenWaf/internal/pluginenv"
)

// handlerName 是脚本必须定义的入口函数名。
const handlerName = "handle"

// ErrNoHandler 表示脚本未定义入口函数。
var ErrNoHandler = errors.New("luaplugin: script must define a global function " + handlerName + "(ctx)")

/**
 * RequestView 是暴露给脚本的请求快照（只读）。
 *
 * 传值而非传指针：脚本拿到的是当次请求的副本视图，无法通过它改写 WAF 内部状态。
 * Headers 为已归一化的小写键映射。
 */
type RequestView struct {
	RequestID   string
	ClientIP    string
	Method      string
	Path        string
	// OriginalPath 是请求阶段插件改写 Path 之前的不可变入站路径；空串表示
	// 调用方未填充，语义上等于 Path。
	OriginalPath string
	RawQuery    string
	Host        string
	UserAgent   string
	SiteID      uint
	ContentType string
	Headers     map[string]string
	QueryParams map[string]string
	QueryValues map[string][]string
	Body        string
	TLSVersion  string
	TLSJA3      string
	TLSJA4      string
	TLSSNI      string
	// ContentLength 是请求体在传输层的声明长度；缺失时回退为已读取字节数。
	ContentLength int64
	// BodyTruncated 报告 Body 是否只是数据面截断后的样本。
	BodyTruncated bool
	// RawHeaders 保留请求头的原始大小写键名；Headers 为小写归一化视图。
	RawHeaders map[string]string
	// Env 是宿主注入的统一环境（站点/防护/TLS/Geo/IP 声誉/运行时）。
	Env pluginenv.Env
	// Phase/Action 是内置阶段的判定结果，post 与 response 阶段有值。
	//
	// 两者与 Verdict.Phase/Verdict.Action 同源，保留独立字段是为了兼容既有
	// 脚本：早期版本只有这两个字段，脚本直接读 ctx.phase 判断结论来源。
	Phase  string
	Action string
	// Verdict 是仅在 post / review / response 阶段注入的安全内置判定元数据。
	//
	// 响应阶段在代理之后执行，脚本按检测结论改写响应时必须能读到它；未命中
	// 时 Matched 为 false，与 post 阶段语义一致。
	Verdict VerdictView
	// ObserveHits 是本次请求全部「仅观察命中」的判定元数据，仅 post 阶段
	// 非空。脚本据多阶段命中做聚合判断（例如同类观察命中累计到一定条数
	// 后升级为拦截）时必须能一次看到全部命中，而不是只看到被内置终态
	// 覆盖的那一条。
	ObserveHits []VerdictView

	// Response 是可选的上游响应快照；pre 阶段通常为空。
	Response ResponseView
	// Config 是调用方可选注入的脚本级外部配置键值。
	Config map[string]string
	// Runtime 是由宿主注入的只读运行时参数。
	Runtime map[string]string
	// Metrics 是由宿主注入的只读指标快照。
	Metrics map[string]float64
	// Log/Debug 只允许写入宿主统一日志；nil 时对应 Lua API 为安全空操作。
	Log   func(level, message string)
	Debug func(message string)
}

/**
 * ResponseView 是可选的、受限的上游响应快照。
 *
 * Body 超过 MaxResponseStageBodyBytes 时只保留前缀，BodyTruncated 置为 true；
 * 脚本据此避免把截断样本当成完整响应做长度判断。
 */
type ResponseView struct {
	StatusCode  int
	ContentType string
	Headers     map[string]string
	Body        string
	// ContentLength 是上游声明的响应体长度；缺失时为 0。
	ContentLength int64
	// BodyTruncated 报告 Body 是否被截断。
	BodyTruncated bool
	// RawHeaders 保留响应头的原始大小写键名。
	RawHeaders map[string]string
	// RequestHost/RequestUserAgent 是触发本次响应的请求侧标识。
	RequestHost      string
	RequestUserAgent string
	// TLS/Geo 与请求视图同源，供响应阶段做与请求上下文相关的判断。
	TLS pluginenv.TLS
	Geo pluginenv.Geo
}

// VerdictView 是暴露给 post / review 脚本的内置判定安全子集。
type VerdictView struct {
	Matched   bool
	Phase     string
	Action    string
	Category  string
	RuleID    uint
	RuleIDStr string
	// RuleName / RuleDesc 是原规则的名称与说明，无注册表条目时为空。
	RuleName string
	RuleDesc string
	// MatchDesc 是原命中的说明文案；review 阶段用它做误报形态匹配。
	MatchDesc string
	// MatchSnippet 是触发命中的内容片段，已由规则侧截断。
	MatchSnippet string
	// MatchScore 是 OWASP 命中时的累计风险分值；0 表示不适用。脚本按分值
	// 阈值做二次决策时依赖该字段，见 pipeline.BlockedEvent 的同名字段。
	MatchScore int
	// MatchPart 是命中部位（url/body/header/cookie/all）。脚本识别「仅在
	// body 命中」这类误报形态时依赖该字段。
	MatchPart  string
	StatusCode int
	RedirectTo string
	Tags       []string
}

/**
 * SetRuntimeHooks 注入每次脚本调用可使用的受控观测回调。
 *
 * 回调只在当前请求执行期间使用，不会进入 Lua 全局状态。
 */
func (r *RequestView) SetRuntimeHooks(logFn func(string, string), debugFn func(string)) {
	if r == nil {
		return
	}
	r.Log = logFn
	r.Debug = debugFn
}

/**
 * scriptLogger 返回脚本日志的宿主落点：引擎 logger 加上脚本名与阶段。
 *
 * 脚本名与阶段由这个 logger 携带而不是通过 Lua 上下文传递——两者是脚本自身
 * 的属性，不是请求的属性；让脚本从 ctx 自己报出脚本名，等于把日志的溯源自证
 * 交给被观测方。
 */
func (e *Engine) scriptLogger(s *Script) *slog.Logger {
	if e == nil || s == nil {
		return nil
	}
	base := e.log
	if base == nil {
		base = slog.Default()
	}
	return base.With(slog.String("script", s.name), slog.String("stage", string(s.stage)))
}

/**
 * loggerToRuntimeHooks 把宿主 logger 适配成 ctx.log / ctx.debug 的回调。
 *
 * ctx.log 的 level 用词与 logger 的配置级别一致（debug/info/warn/error），
 * 无法识别的 level 按 info 记录：脚本的笔误不该让整条日志消失。
 *
 * 消息同时进入记录消息与 message 属性：项目的 pretty handler 只渲染记录消息，
 * 而 slog 的记录契约要求消息在 message 属性里，两者都写才不会在换 handler
 * 时丢内容。
 *
 * @param logger 宿主 logger，为 nil 时返回 nil 回调。
 * @return log 与 debug 两个回调。
 */
func loggerToRuntimeHooks(logger *slog.Logger) (func(string, string), func(string)) {
	if logger == nil {
		return nil, nil
	}
	logFn := func(level, message string) {
		message = sanitizeScriptLogMessage(message, maxScriptLogMessageBytes)
		switch strings.ToLower(strings.TrimSpace(level)) {
		case "debug":
			logger.Debug(message, slog.String("message", message))
		case "warn", "warning":
			logger.Warn(message, slog.String("message", message))
		case "error":
			logger.Error(message, slog.String("message", message))
		default:
			logger.Info(message, slog.String("message", message))
		}
	}
	debugFn := func(message string) {
		message = sanitizeScriptLogMessage(message, maxScriptLogMessageBytes)
		logger.Debug(message, slog.String("message", message))
	}
	return logFn, debugFn
}

/**
 * sanitizeScriptLogMessage 净化脚本写入的日志文本。
 *
 * 脚本能读到原始 Host 与请求头值，消息里因此可能带 CR/LF——条带化后才能交给
 * 宿主日志，否则一条脚本日志能伪造出多行日志条目。上限比 ctx.log 的 API 层
 * 截断更严：API 层限制的是单次调用的入参体积，这里限制的是最终落盘的行长。
 *
 * @param message 脚本给出的原始消息。
 * @param limit 最终落盘行长上限。
 * @return 截断并条带化后的消息；limit 非正时返回空串。
 */
func sanitizeScriptLogMessage(message string, limit int) string {
	if limit <= 0 {
		return ""
	}
	message = truncateString(message, limit)
	if strings.ContainsAny(message, "\r\n") {
		message = strings.NewReplacer("\r", " ", "\n", " ").Replace(message)
	}
	return message
}

/**
 * Run 执行脚本并返回判定。
 *
 * 失败语义一律为「不判定」（返回零值 Decision 且 err 非 nil），由调用方决定是否
 * 放行——自定义策略出错不应使站点整体不可用。
 *
 * @param ctx 调用方 context，其取消会中断脚本执行。
 * @param pool 状态机池。
 * @param req  请求视图。
 * @param kv   跨请求存储，可为 nil。
 * @return 判定结果与错误。
 */
func (s *Script) Run(ctx context.Context, pool *vmPool, req RequestView, kv KVBackend) (Decision, error) {
	start := time.Now()
	s.runs.Add(1)
	defer func() { s.totalNs.Add(int64(time.Since(start))) }()
	// 观测回调在进入状态机前定型：优先用视图自带的（试运行与测试的注入点），
	// 其次用脚本装载时派生的（线上路径）。两者皆无时保持 nil，ctx.log /
	// ctx.debug 回到安全空操作——直接调用 Script.Run 而未经引擎装载即此情形。
	if req.Log == nil && req.Debug == nil {
		req.SetRuntimeHooks(s.logFn, s.debugFn)
	}

	// 超时与指令上限双闸：context 负责挂钟超时，指令钩子兜住紧密循环
	// （紧密计算循环可能长时间不触发 context 检查点）。
	//
	// 排队等待与脚本执行必须用两份独立预算：早期实现把两者合进同一个
	// WithTimeout(ctx, s.timeout)，饱和时排队已经吃掉大部分预算，拿到状态机
	// 后 runCtx 立刻到期，脚本以「超时」失败并返回零值判定——策略静默失效，
	// 且失败原因被记成执行超时，与真实原因（排队）不符。现在排队只消耗
	// s.timeout（由 vmPool.get 内部计时），执行窗口在拿到状态机之后才开始计时。
	L := pool.get(ctx, s.timeout)
	if L == nil {
		s.failures.Add(1)
		if ctxErr := ctx.Err(); ctxErr != nil {
			return Decision{}, fmt.Errorf("luaplugin: %q aborted while waiting for a lua state: %w", s.name, ctxErr)
		}
		return Decision{}, errAcquireState
	}
	L.SetTop(0)
	defer func() {
		L.SetTop(0)
		pool.put(L)
	}()

	runCtx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()

	L.SetContext(runCtx)
	defer L.RemoveContext()

	dec, err := s.callHandler(L, runCtx, req, kv)
	if err == nil {
		if ctxErr := runCtx.Err(); ctxErr != nil {
			s.timeouts.Add(1)
			return Decision{}, fmt.Errorf("luaplugin: %q exceeded %s: %w", s.name, s.timeout, ctxErr)
		}
		return dec, nil
	}

	// gopher-lua 把 context 错误包装成 *lua.ApiError（形如 "x:1: context deadline
	// exceeded"），Unwrap 链已断，errors.Is 判不出来。改为直接看 context 自身状态：
	// 它是权威来源，且不依赖运行时的错误文案。
	if ctxErr := runCtx.Err(); ctxErr != nil {
		s.timeouts.Add(1)
		return Decision{}, fmt.Errorf("luaplugin: %q exceeded %s: %w", s.name, s.timeout, ctxErr)
	}

	s.failures.Add(1)
	return Decision{}, err
}

/**
 * callHandler 在受保护的环境中调用脚本入口，并把 panic 转为错误。
 *
 * gopher-lua 在栈溢出等情形下会 panic；不 recover 会直接打崩数据面。
 */
func (s *Script) callHandler(L *lua.LState, runCtx context.Context, req RequestView, kv KVBackend) (dec Decision, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("luaplugin: %q panicked: %v", s.name, r)
		}
	}()

	// 载入已编译原型并执行顶层代码（定义 handle 等）。
	L.Push(L.NewFunctionFromProto(s.proto))
	// 顶层 chunk 只负责定义 handler，丢弃其全部返回值，
	// 以免脚本上次的结果残留在 handler 调用之下。
	if err := L.PCall(0, 0, nil); err != nil {
		return Decision{}, fmt.Errorf("luaplugin: %q init failed: %w", s.name, err)
	}

	handler, ok := L.GetGlobal(handlerName).(*lua.LFunction)
	if !ok {
		return Decision{}, ErrNoHandler
	}

	ctxTable := buildContextTable(L, runCtx, req, kv, &apiBudget{})
	L.Push(handler)
	L.Push(ctxTable)
	if err := L.PCall(1, 1, nil); err != nil {
		return Decision{}, fmt.Errorf("luaplugin: %q handle() failed: %w", s.name, err)
	}

	ret := L.Get(-1)
	L.Pop(1)
	return decisionFromLua(ret)
}

/**
 * decisionFromLua 把脚本返回值转换为 Decision。
 *
 * 返回 nil / false 表示不判定；返回字符串等价于只给 action；
 * 返回表可携带 message / redirect_to / status_code / headers / response_body / tags。
 */
func decisionFromLua(v lua.LValue) (Decision, error) {
	switch val := v.(type) {
	case *lua.LNilType:
		return Decision{}, nil
	case lua.LBool:
		// false 表示不判定；true 无明确语义，同样视为不判定以免误拦。
		return Decision{}, nil
	case lua.LString:
		return Decision{Action: string(val)}, nil
	case *lua.LTable:
		return decisionFromTable(val)
	default:
		return Decision{}, fmt.Errorf("luaplugin: handle() returned unsupported type %s", v.Type())
	}
}

/**
 * luaFirstTableField 按给定顺序取出第一个表类型字段。
 *
 * 顶层判定表的 headers 与 set_headers 共用一套解析：headers 是 Lua 侧的写法，
 * set_headers 与 jsplugin 的请求计划对齐。类型不符的键不阻断后续键，与 Lua 侧
 * 「非法条目跳过」的整体语义一致——脚本把 headers 误写成字符串时，仍然接受
 * 紧接着的 set_headers，而不是让两者一起失效。
 *
 * @param tbl 判定表。
 * @param keys 候选键名，按优先级排列。
 * @return 命中的表与是否找到。
 */
func luaFirstTableField(tbl *lua.LTable, keys ...string) (*lua.LTable, bool) {
	for _, key := range keys {
		if value, ok := tbl.RawGetString(key).(*lua.LTable); ok {
			return value, true
		}
	}
	return nil, false
}

func decisionFromTable(tbl *lua.LTable) (Decision, error) {
	dec := Decision{}
	if s, ok := tbl.RawGetString("action").(lua.LString); ok {
		dec.Action = truncateString(string(s), maxDecisionActionBytes)
	}
	if s, ok := tbl.RawGetString("message").(lua.LString); ok {
		dec.Message = truncateString(string(s), maxDecisionMessageBytes)
	}
	if s, ok := tbl.RawGetString("redirect_to").(lua.LString); ok {
		dec.RedirectTo = safeRedirectTarget(truncateString(string(s), maxDecisionRedirectBytes))
	}
	if status, ok := responseStatusCodeFromTable(tbl); ok {
		// 顶层判定表与 response 子表共用同一套状态码解析：status_code 为准，
		// status 兜底（JS 请求阶段计划用 status 作别名）。
		dec.StatusCode = status
	}
	if s, ok := tbl.RawGetString("response_body").(lua.LString); ok {
		dec.ResponseBody = truncateString(string(s), maxResponseBody)
	}
	if hdrs, ok := luaFirstTableField(tbl, "headers", "set_headers"); ok {
		dec.SetHeaders = make(map[string]string, maxDecisionHeaders)
		entries := 0
		visited := 0
		hdrs.ForEach(func(k, val lua.LValue) {
			if entries >= maxDecisionHeaders || visited >= maxDecisionTableEntries {
				return
			}
			visited++
			ks, kok := k.(lua.LString)
			vs, vok := val.(lua.LString)
			if !kok || !vok || len(ks) == 0 || len(ks) > maxDecisionHeaderNameBytes {
				return
			}
			name := string(ks)
			value := string(vs)
			if !pluginenv.IsHTTPToken(name) || !allowedResponseHeader(name) ||
				!pluginenv.IsValidHeaderValue(value) {
				return
			}
			dec.SetHeaders[name] = truncateString(value, maxDecisionHeaderValueBytes)
			entries++
		})
		if len(dec.SetHeaders) == 0 {
			dec.SetHeaders = nil
		}
	}
	if tags, ok := tbl.RawGetString("tags").(*lua.LTable); ok {
		dec.Tags = make([]string, 0, maxDecisionTags)
		visited := 0
		tags.ForEach(func(_, val lua.LValue) {
			if len(dec.Tags) >= maxDecisionTags || visited >= maxDecisionTableEntries {
				return
			}
			visited++
			if s, isStr := val.(lua.LString); isStr {
				dec.Tags = append(dec.Tags, truncateString(string(s), maxDecisionTagBytes))
			}
		})
		if len(dec.Tags) == 0 {
			dec.Tags = nil
		}
	}
	// skip_phases 只接受字符串数组：白名单过滤统一交给 pluginenv，避免此处
	// 再维护一份阶段名清单。非法条目静默丢弃而不是报错——跳过是优化手段，
	// 不是安全边界，脚本写错阶段名不应让整份判定失效。
	if phases, ok := tbl.RawGetString("skip_phases").(*lua.LTable); ok {
		names := make([]string, 0, len(pluginenv.SkipPhaseWhitelist()))
		visited := 0
		phases.ForEach(func(_, val lua.LValue) {
			if visited >= maxDecisionTableEntries {
				return
			}
			visited++
			if s, isStr := val.(lua.LString); isStr {
				names = append(names, string(s))
			}
		})
		dec.SkipPhases = pluginenv.NormalizeSkipPhases(names)
	}
	// phase_order 是 skip_phases 中 order=... 指令的显式写法：归一化后追加到
	// 末尾，多个脚本合并时后执行者覆盖先前的顺序。
	if order, ok := tbl.RawGetString("phase_order").(*lua.LTable); ok {
		names := make([]string, 0, len(pluginenv.SkipPhaseWhitelist()))
		visited := 0
		order.ForEach(func(_, val lua.LValue) {
			if visited >= maxDecisionTableEntries {
				return
			}
			visited++
			if s, isStr := val.(lua.LString); isStr {
				names = append(names, string(s))
			}
		})
		if normalized := pluginenv.NormalizePhaseOrder(names); len(normalized) > 1 {
			dec.SkipPhases = append(dec.SkipPhases, pluginenv.FormatPhaseOrder(normalized))
		}
	}
	// phase_plan 是粘性顺序指令的显式写法：编码为 order! 指令追加到末尾，
	// 引擎除本次请求立即生效外，还会把它写入按站点/策略持久化的顺序计划，
	// 后续请求默认继承。空表是「清除已持久计划」的显式信号；有内容但全部
	// 非法时忽略，避免脚本笔误把已有计划误清空。
	if plan, ok := tbl.RawGetString("phase_plan").(*lua.LTable); ok {
		names := make([]string, 0, len(pluginenv.SkipPhaseWhitelist()))
		visited := 0
		plan.ForEach(func(_, val lua.LValue) {
			if visited >= maxDecisionTableEntries {
				return
			}
			visited++
			if s, isStr := val.(lua.LString); isStr {
				names = append(names, string(s))
			}
		})
		if visited == 0 {
			dec.SkipPhases = append(dec.SkipPhases, pluginenv.FormatStickyPhaseOrder(nil))
		} else if normalized := pluginenv.NormalizePhaseOrder(names); len(normalized) > 0 {
			dec.SkipPhases = append(dec.SkipPhases, pluginenv.FormatStickyPhaseOrder(normalized))
		}
	}
	// 请求与响应改写分别从 request / response 子表读取，互不影响：宿主按
	// 阶段决定消费哪一个（pre 用 request，post 用 response），另一个被忽略。
	if sub, ok := tbl.RawGetString("request").(*lua.LTable); ok {
		dec.RequestMutation = requestMutationFromTable(sub)
	}
	if sub, ok := tbl.RawGetString("response").(*lua.LTable); ok {
		dec.ResponseMutation = responseMutationFromTable(sub)
	}
	return dec, nil
}

func safeRedirectTarget(raw string) string {
	value := strings.TrimSpace(truncateString(raw, maxAPIStringBytes))
	if value == "" || strings.ContainsAny(value, "\r\n") || strings.HasPrefix(value, "//") {
		return ""
	}
	parsed, err := url.Parse(value)
	if err != nil {
		return ""
	}
	if parsed.IsAbs() && parsed.Scheme != "http" && parsed.Scheme != "https" {
		return ""
	}
	if !parsed.IsAbs() && !strings.HasPrefix(value, "/") {
		return ""
	}
	return value
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
