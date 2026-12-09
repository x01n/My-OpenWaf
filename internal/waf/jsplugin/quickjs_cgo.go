//go:build cgo && quickjs

package jsplugin

import (
	"container/list"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	goruntime "runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	quickjs "github.com/buke/quickjs-go"
	"github.com/tdewolff/parse/v2"
	"github.com/tdewolff/parse/v2/js"

	"My-OpenWaf/internal/store"
)

// RuntimeBackend 报告本二进制编译进的 JavaScript 执行器后端。
func RuntimeBackend() string { return BackendQuickJS }

// RuntimeAvailable 报告本构建能否创建 JavaScript 执行器。
func RuntimeAvailable() bool { return true }

// jsSlotWaitBudget 是执行槽全部饱和时的兜底软等待预算。
//
// 生产路径的等待预算取 EngineOptions.Timeout（默认 10ms），即「最多等一次
// 脚本执行的时间」：槽被占满说明正在执行的脚本大多会在一个超时窗口内结束，
// 等满窗口仍拿不到槽才返回 ErrNoSlot。该常量只在 Timeout 异常（<=0）时兜底，
// 正常装配不会用到；保留它是为了不把等待行为建立在「Timeout 一定被归一化」
// 这个隐含前提上。
const jsSlotWaitBudget = 2 * time.Millisecond

/**
 * Compile 编译校验一个 QuickJS 插件，返回不可变的脚本描述符。
 *
 * 编译期即拒绝空源码、超限源码、语法错误与缺少默认导出的模块，
 * 让配置错误在保存时暴露，而不是等到数据面请求才失败。
 *
 * @param name 脚本名；opts.Name 为空时作为兜底名称。
 * @param source 脚本源码，须是单个默认导出的 ES module。
 * @param opts 资源上限与站点作用域等运行选项。
 * @return 不可变的 Script；校验失败时返回错误。
 */
func Compile(name, source string, opts ScriptOptions) (*Script, error) {
	if opts.Name == "" {
		opts.Name = name
	}
	if len(source) == 0 {
		return nil, errors.New("jsplugin: script source is empty")
	}
	if len(source) > MaxScriptBytes {
		return nil, fmt.Errorf("jsplugin: script exceeds %d bytes", MaxScriptBytes)
	}
	requestedTimeout := opts.Timeout
	normalized, err := opts.normalized()
	if err != nil {
		return nil, err
	}
	transformed, err := transformedSource(source)
	if err != nil {
		return nil, err
	}
	if err := validateSource(source, transformed, normalized.MemoryLimit, normalized.StackLimit, normalized.ValidationTimeout); err != nil {
		return nil, err
	}
	siteIDs := make(map[uint]bool, len(normalized.SiteIDs))
	for _, id := range normalized.SiteIDs {
		siteIDs[id] = true
	}
	return &Script{
		name:            normalized.Name,
		source:          transformed,
		siteIDs:         siteIDs,
		memoryLimit:     normalized.MemoryLimit,
		stackLimit:      normalized.StackLimit,
		timeout:         normalized.Timeout,
		timeoutOverride: requestedTimeout != 0,
	}, nil
}

func validateSource(source, transformed string, memoryLimit, stackLimit uint64, validationTimeout time.Duration) error {
	var result error
	runOnThread(func() {
		// runOnThread 把全部原生句柄收拢到同一条固定 goroutine 上；库自带的
		// 调用栈属主检查在这里是多余的，且开销盖过了短执行本身。
		rt := quickjs.NewRuntime(
			quickjs.WithMemoryLimit(memoryLimit),
			quickjs.WithMaxStackSize(stackLimit),
			quickjs.WithModuleImport(false),
			quickjs.WithOwnerGoroutineCheck(false),
		)
		if rt == nil {
			result = errors.New("jsplugin: failed to create QuickJS runtime")
			return
		}
		defer rt.Close()
		ctx := rt.NewBareContext()
		if ctx == nil {
			result = errors.New("jsplugin: failed to create QuickJS context")
			return
		}
		defer ctx.Close()
		deadline := time.Now().Add(validationTimeout)
		timedOut := false
		rt.SetInterruptHandler(func() int {
			if time.Now().After(deadline) {
				timedOut = true
				return 1
			}
			return 0
		})
		if result = validateModuleSource(ctx, source); result == nil {
			var plugin *quickjs.Value
			plugin, result = evaluatePlugin(ctx, transformed)
			if result == nil {
				defer plugin.Free()
				result = validatePlugin(plugin)
			}
		}
		rt.ClearInterruptHandler()
		if timedOut {
			result = ErrScriptTimeout
		}
	})
	return result
}

func validateModuleSource(ctx *quickjs.Context, source string) error {
	result := ctx.Eval(
		source,
		quickjs.EvalFileName("<js-plugin>"),
		quickjs.EvalFlagModule(true),
		quickjs.EvalFlagCompileOnly(true),
	)
	if result == nil {
		return errors.New("jsplugin: QuickJS module compilation failed")
	}
	defer result.Free()
	if result.IsException() {
		if err := ctx.Exception(); err != nil {
			return fmt.Errorf("jsplugin: compile failed: %w", err)
		}
		return errors.New("jsplugin: compile failed")
	}
	return nil
}

func evaluatePlugin(ctx *quickjs.Context, source string) (*quickjs.Value, error) {
	plugin := ctx.Eval(source, quickjs.EvalFileName("<js-plugin>"))
	if plugin == nil {
		return nil, errors.New("jsplugin: QuickJS evaluation failed")
	}
	if plugin.IsException() {
		defer plugin.Free()
		if err := ctx.Exception(); err != nil {
			return nil, fmt.Errorf("jsplugin: plugin evaluation failed: %w", err)
		}
		return nil, errors.New("jsplugin: plugin evaluation failed")
	}
	return plugin, nil
}

func validatePlugin(plugin *quickjs.Value) error {
	if !plugin.IsObject() {
		return errors.New("jsplugin: default export must be an object")
	}
	fetch := plugin.Get("fetch")
	if fetch == nil {
		return errors.New("jsplugin: default export fetch is missing")
	}
	defer fetch.Free()
	if !fetch.IsFunction() {
		return errors.New("jsplugin: default export fetch must be a function")
	}
	return nil
}

func transformedSource(source string) (string, error) {
	ast, err := js.Parse(parse.NewInputString(source), js.Options{})
	if err != nil {
		return "", fmt.Errorf("jsplugin: parse module: %w", err)
	}

	var body strings.Builder
	var defaultExport *js.ExportStmt
	for _, statement := range ast.List {
		switch statement := statement.(type) {
		case *js.ImportStmt:
			return "", errors.New("jsplugin: imports are not supported")
		case *js.ExportStmt:
			if !statement.Default || statement.Decl == nil || len(statement.List) != 0 || statement.Module != nil {
				return "", errors.New("jsplugin: only a default export is supported")
			}
			if defaultExport != nil {
				return "", errors.New("jsplugin: script must contain exactly one default export")
			}
			defaultExport = statement
		default:
			statement.JS(&body)
			body.WriteByte('\n')
		}
	}
	if defaultExport == nil {
		return "", errors.New("jsplugin: script must export default")
	}

	var transformed strings.Builder
	transformed.WriteString("(function () {\n\"use strict\";\n")
	transformed.WriteString(body.String())
	transformed.WriteString("return ")
	defaultExport.Decl.JS(&transformed)
	transformed.WriteString(";\n}())")
	return transformed.String(), nil
}

/**
 * NewEngine 创建一个有界的、由属主 goroutine 独占的 QuickJS 执行槽池。
 *
 * @param opts 槽池大小、编译缓存容量与单脚本资源上限。
 * @return 就绪的 Engine；任一槽初始化失败时返回错误。
 */
func NewEngine(opts EngineOptions) (*Engine, error) {
	return NewEngineWithLogger(opts, nil)
}

/**
 * NewEngineWithLogger 与 NewEngine 相同，额外指定脚本失败日志的落点。
 *
 * logger 为 nil 时回退 slog 默认 logger；失败汇总表始终创建，管理端因此
 * 在任何装配路径下都能读到「脚本上次执行错误」。
 */
func NewEngineWithLogger(opts EngineOptions, log *slog.Logger) (*Engine, error) {
	normalized, err := opts.normalized()
	if err != nil {
		return nil, err
	}
	e := &Engine{opts: normalized, log: log, freed: make(chan struct{}, normalized.PoolSize)}
	e.slots = make([]*executionSlot, normalized.PoolSize)
	for i := range e.slots {
		slot := &executionSlot{requests: make(chan executionRequest, 1), ready: make(chan error, 1), stop: make(chan struct{}), done: make(chan struct{}), log: log, kv: normalized.KV, freed: e.freed}
		e.slots[i] = slot
		go slot.run(normalized)
	}
	for _, slot := range e.slots {
		if err := <-slot.ready; err != nil {
			e.Close()
			return nil, err
		}
	}
	return e, nil
}

/**
 * Engine 通过有界的 QuickJS 槽池执行脚本。
 *
 * 每个槽独占一条锁定 OS 线程，原生 QuickJS 句柄因此不跨 goroutine 共享。
 */
type Engine struct {
	opts      EngineOptions
	slots     []*executionSlot
	next      atomic.Uint64
	mu        sync.RWMutex
	closed    bool
	closeOnce sync.Once
	wait      sync.WaitGroup

	// log 是脚本失败日志的落点；nil 时回退 slog 默认 logger。
	log *slog.Logger

	// saturatedOnce 保证槽池饱和的告警进程内只写一次；饱和是容量问题而非
	// 脚本缺陷，按脚本记失败会把管理端的「脚本上次执行错误」污染成容量告警。
	saturatedOnce sync.Once

	// freed 在每个执行槽完成一个请求后收到信号，供饱和等待者立即重试。
	// 缓冲为槽数：信号只用于唤醒，丢失一个不影响正确性（等待者超时兜底）；
	// 用信号而不是定时轮询，是为了让饱和路径既不放大 CPU 也不制造固定延迟。
	freed chan struct{}

	// slotWait 覆盖槽饱和时的软等待预算；<=0 表示使用 jsSlotWaitBudget。
	// 只供同包测试放大或压缩窗口用，生产装配不设置这个字段，避免把内部
	// 排队策略暴露成用户可配项（它会改变请求尾延迟，不是业务语义）。
	slotWait time.Duration
}

type executionRequest struct {
	ctx         context.Context
	script      *Script
	reqJSON     string
	envJSON     string
	stage       string
	recordStats bool
	// allowKV 控制本次执行能否访问 ctx.kv。dry-run 与持久化校验必须为
	// false，否则预览/校验脚本会写入生产 Redis 状态。
	allowKV bool
	result  chan executionResult
}

type executionResult struct {
	reqPlan  MutationPlan
	respPlan ResponseMutationPlan
	err      error
}

type executionSlot struct {
	requests      chan executionRequest
	stop          chan struct{}
	ready         chan error
	done          chan struct{}
	freed         chan struct{}
	rt            *quickjs.Runtime
	ctx           *quickjs.Context
	compiled      map[*Script]compiledScript
	compiledOrder *list.List
	compiledLimit int
	// log 是脚本 ctx.log/ctx.debug 的落点；nil 时回退 slog 默认 logger。
	log *slog.Logger
	// kv 是脚本 ctx.kv 的跨请求存储；nil 表示未注入，读写全部降级。
	kv KVStore
}

type compiledScript struct {
	plugin  *quickjs.Value
	element *list.Element
}

func (s *executionSlot) run(opts EngineOptions) {
	goruntime.LockOSThread()
	defer goruntime.UnlockOSThread()
	// 槽 goroutine 终生独占这条锁定的 OS 线程，原生 QuickJS 访问因此
	// 不可能跨 goroutine 竞争。
	s.rt = quickjs.NewRuntime(
		quickjs.WithMemoryLimit(opts.MemoryLimit),
		quickjs.WithMaxStackSize(opts.StackLimit),
		quickjs.WithModuleImport(false),
		quickjs.WithOwnerGoroutineCheck(false),
	)
	if s.rt == nil {
		s.ready <- errors.New("jsplugin: failed to create QuickJS runtime")
		close(s.done)
		return
	}
	s.ctx = s.rt.NewBareContext()
	if s.ctx == nil {
		s.rt.Close()
		s.ready <- errors.New("jsplugin: failed to create QuickJS context")
		close(s.done)
		return
	}
	s.compiled = make(map[*Script]compiledScript)
	s.compiledOrder = list.New()
	s.compiledLimit = opts.CompiledCacheSize
	s.ready <- nil
	defer func() {
		for _, entry := range s.compiled {
			entry.plugin.Free()
		}
		s.ctx.Close()
		s.rt.Close()
		close(s.done)
	}()
	for {
		select {
		case <-s.stop:
			s.rejectQueued(ErrEngineClosed)
			return
		default:
		}
		select {
		case request := <-s.requests:
			// Close 可能与本槽接收排队请求竞争：槽一旦进入关闭状态，
			// 就绝不再启动新请求。
			select {
			case <-s.stop:
				request.result <- executionResult{err: ErrEngineClosed}
				s.rejectQueued(ErrEngineClosed)
				return
			default:
			}
			s.execute(request, opts)
			// 通知饱和等待者：本槽已完成一个请求，可能出现新的排队位。
			// 非阻塞发送：缓冲满说明已有足够的唤醒信号，丢弃本次不影响正确性。
			select {
			case s.freed <- struct{}{}:
			default:
			}
		case <-s.stop:
			s.rejectQueued(ErrEngineClosed)
			return
		}
	}
}

func (s *executionSlot) rejectQueued(err error) {
	for {
		select {
		case request := <-s.requests:
			request.result <- executionResult{err: err}
		default:
			return
		}
	}
}

func (s *executionSlot) execute(request executionRequest, opts EngineOptions) {
	if request.ctx != nil {
		select {
		case <-request.ctx.Done():
			request.result <- executionResult{err: request.ctx.Err()}
			return
		default:
		}
	}
	if request.recordStats {
		request.script.runs.Add(1)
	}
	started := time.Now()
	timeout := opts.Timeout
	if request.script.timeoutOverride {
		timeout = request.script.timeout
	}
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	deadline := time.Now().Add(timeout)
	var timedOut atomic.Bool
	s.rt.SetMemoryLimit(request.script.memoryLimit)
	s.rt.SetMaxStackSize(request.script.stackLimit)
	s.rt.SetInterruptHandler(func() int {
		if time.Now().After(deadline) {
			timedOut.Store(true)
			return 1
		}
		if request.ctx != nil {
			select {
			case <-request.ctx.Done():
				return 1
			default:
			}
		}
		return 0
	})
	defer s.rt.ClearInterruptHandler()
	var (
		reqPlan  MutationPlan
		respPlan ResponseMutationPlan
		err      error
	)
	switch request.stage {
	case store.JSStageResponse:
		respPlan, err = s.evaluateResponse(request.script, request.reqJSON, request.envJSON, request.allowKV)
	default:
		reqPlan, err = s.evaluate(request.script, request.reqJSON, request.envJSON, request.allowKV)
	}
	if timedOut.Load() {
		if request.recordStats {
			request.script.timeouts.Add(1)
		}
		err = ErrScriptTimeout
		reqPlan = MutationPlan{}
		respPlan = ResponseMutationPlan{}
	} else if err != nil {
		if request.recordStats {
			request.script.failures.Add(1)
		}
		reqPlan = MutationPlan{}
		respPlan = ResponseMutationPlan{}
	}
	if request.recordStats {
		request.script.totalNanos.Add(time.Since(started).Nanoseconds())
	}
	request.result <- executionResult{reqPlan: reqPlan, respPlan: respPlan, err: err}
}

func (s *executionSlot) loadCompiled(script *Script) (*quickjs.Value, bool) {
	entry, ok := s.compiled[script]
	if !ok {
		return nil, false
	}
	s.compiledOrder.MoveToFront(entry.element)
	return entry.plugin, true
}

func (s *executionSlot) storeCompiled(script *Script, plugin *quickjs.Value) {
	element := s.compiledOrder.PushFront(script)
	s.compiled[script] = compiledScript{plugin: plugin, element: element}
	if s.compiledOrder.Len() <= s.compiledLimit {
		return
	}
	oldest := s.compiledOrder.Back()
	oldestScript, ok := oldest.Value.(*Script)
	if !ok {
		panic("jsplugin: invalid compiled cache entry")
	}
	entry := s.compiled[oldestScript]
	delete(s.compiled, oldestScript)
	s.compiledOrder.Remove(oldest)
	entry.plugin.Free()
}

func (s *executionSlot) evaluate(script *Script, reqJSON, envJSON string, allowKV bool) (MutationPlan, error) {
	plugin, err := s.loadOrCompilePlugin(script)
	if err != nil {
		return MutationPlan{}, err
	}
	_, result, err := s.invokeFetch(script, plugin, plugin.Get("fetch"), reqJSON, envJSON, allowKV)
	if err != nil || result == nil {
		return MutationPlan{}, err
	}
	defer result.Free()
	if result.IsNull() || result.IsUndefined() {
		return MutationPlan{}, nil
	}
	if err := validateMutationPlanResultShape(result, false); err != nil {
		return MutationPlan{}, err
	}
	// 规范 JSON 是唯一抽取入口：它同时完成别名折叠与 delete_headers 的数组/对象
	// 折叠，结果可直接反序列化进规范结构。"unexpected end of JSON input"
	// 说明值无法 JSON 序列化（纯 BigInt 等），这与形状校验同属契约错误。
	encoded, err := canonicalizeMutationPlan(result.JSONStringify(), false)
	if err != nil {
		return MutationPlan{}, err
	}
	var plan MutationPlan
	if err := json.Unmarshal(encoded, &plan); err != nil {
		return MutationPlan{}, fmt.Errorf("jsplugin: invalid mutation plan: %w", err)
	}
	if err := validateMutationPlan(plan); err != nil {
		return MutationPlan{}, err
	}
	plan = mergePhaseOrderDirective(plan)
	return mergePhasePlanDirective(plan), nil
}

// evaluateResponse 与 evaluate 结构完全对称：同一 compiled 插件实例、
// 同一 Promise 处理，唯一区别是结果提取为 ResponseMutationPlan。
func (s *executionSlot) evaluateResponse(script *Script, respJSON, envJSON string, allowKV bool) (ResponseMutationPlan, error) {
	plugin, err := s.loadOrCompilePlugin(script)
	if err != nil {
		return ResponseMutationPlan{}, err
	}
	_, result, err := s.invokeFetch(script, plugin, plugin.Get("fetch"), respJSON, envJSON, allowKV)
	if err != nil || result == nil {
		return ResponseMutationPlan{}, err
	}
	defer result.Free()
	if result.IsNull() || result.IsUndefined() {
		return ResponseMutationPlan{}, nil
	}
	if err := validateMutationPlanResultShape(result, true); err != nil {
		return ResponseMutationPlan{}, err
	}
	encoded, err := canonicalizeMutationPlan(result.JSONStringify(), true)
	if err != nil {
		return ResponseMutationPlan{}, err
	}
	var plan ResponseMutationPlan
	if err := json.Unmarshal(encoded, &plan); err != nil {
		return ResponseMutationPlan{}, fmt.Errorf("jsplugin: invalid response mutation plan: %w", err)
	}
	if err := ValidateResponseMutationPlan(plan); err != nil {
		return ResponseMutationPlan{}, err
	}
	return plan, nil
}

// loadOrCompilePlugin 从 compiled 缓存解析插件的默认导出对象，或按需
// 编译并缓存；返回的 plugin 由缓存表持有，调用方不得 Free。
func (s *executionSlot) loadOrCompilePlugin(script *Script) (*quickjs.Value, error) {
	plugin, ok := s.loadCompiled(script)
	if !ok {
		compiled, err := evaluatePlugin(s.ctx, script.source)
		if err != nil {
			return nil, err
		}
		if err := validatePlugin(compiled); err != nil {
			compiled.Free()
			return nil, err
		}
		plugin = compiled
		s.storeCompiled(script, plugin)
	}
	return plugin, nil
}

// invokeFetch 以 plugin 为 this 执行 fetch(request, env, ctx) 并完成
// Promise 收敛。fetch 由 Get 获得的新引用在返回时无条件释放，调用方
// 只负责释放 result；result 或 fetch 为 nil 表示已经失败。
//
// envJSON 是统一环境模型的 JSON 序列化结果；空串按空对象处理，脚本因此
// 总能对 env 做属性访问而无需判空。ctx 提供 env/log/debug/kv 四项能力，其中
// ctx.env 与第二参数共享同一个 JS 对象，allowKV=false 时 ctx.kv 整体降级为
// 不可用，dry-run 与校验因此不会写状态。
func (s *executionSlot) invokeFetch(script *Script, plugin, fetch *quickjs.Value, snapshotJSON, envJSON string, allowKV bool) (*quickjs.Value, *quickjs.Value, error) {
	if fetch == nil {
		return nil, nil, errors.New("jsplugin: default export fetch is missing")
	}
	defer fetch.Free()
	snapshotValue := s.ctx.ParseJSON(snapshotJSON)
	if snapshotValue == nil {
		return fetch, nil, errors.New("jsplugin: snapshot parsing failed")
	}
	defer snapshotValue.Free()
	if snapshotValue.IsException() {
		if err := s.ctx.Exception(); err != nil {
			return fetch, nil, fmt.Errorf("jsplugin: snapshot parsing failed: %w", err)
		}
		return fetch, nil, errors.New("jsplugin: snapshot parsing failed")
	}
	env := s.parseEnvValue(envJSON)
	if env == nil {
		return fetch, nil, errors.New("jsplugin: env parsing failed")
	}
	defer env.Free()
	hostCtx := s.ctx.NewObject()
	defer hostCtx.Free()
	s.installScriptContext(hostCtx, script, allowKV, env)
	result := fetch.Execute(plugin, snapshotValue, env, hostCtx)
	if result == nil {
		return fetch, nil, errors.New("jsplugin: fetch invocation failed")
	}
	if result.IsPromise() {
		if result.PromiseState() == quickjs.PromisePending {
			result.Free()
			return fetch, nil, ErrAsyncPromise
		}
		awaited := s.ctx.Await(result)
		if awaited == nil {
			return fetch, nil, errors.New("jsplugin: failed to await Promise")
		}
		result = awaited
	}
	if result.IsException() {
		if err := s.ctx.Exception(); err != nil {
			return fetch, nil, err
		}
		return fetch, nil, errors.New("jsplugin: fetch raised an exception")
	}
	return fetch, result, nil
}

// parseEnvValue 把环境 JSON 解析为 QuickJS 对象；空串等价于空对象。
func (s *executionSlot) parseEnvValue(envJSON string) *quickjs.Value {
	if strings.TrimSpace(envJSON) == "" {
		envJSON = "{}"
	}
	value := s.ctx.ParseJSON(envJSON)
	if value == nil || value.IsException() {
		if value != nil {
			value.Free()
		}
		return nil
	}
	return value
}

/**
 * installScriptContext 为脚本构造最小宿主上下文 ctx。
 *
 * 暴露四类能力：
 *   - env：与 fetch 第二参数指向同一个对象，使 JS 与 Lua 的 ctx.env 形成
 *     对称读法；脚本无论走哪个入口读到的都是同一份数据，避免两套环境副本
 *     在脚本内互相漂移。
 *   - log(level, message) / debug(message)：写入宿主日志，便于用户定位脚本行为；
 *   - kv.get/set/delete/incr/available：跨请求存储，后端由装配层注入；未注入
 *     或后端不可用时读写分别降级为 null/false/0，脚本不需要为「KV 不可用」
 *     额外写分支，也不会抛错中断执行。
 *
 * 函数值在挂载后立即释放 Go 侧引用：属性持有 JS 引用，宿主只需保留对象本身。
 *
 * @param hostCtx 传给 fetch 的第三个参数对象。
 * @param script 当前脚本，用于日志归因。
 * @param allowKV 是否允许访问跨请求 KV；dry-run 与校验传 false。
 * @param env 已解析的环境对象；dry-run 传入零值环境的 JSON，因此始终非 nil
 *            且可索引，脚本不必为「环境缺失」写分支。
 */
func (s *executionSlot) installScriptContext(hostCtx *quickjs.Value, script *Script, allowKV bool, env *quickjs.Value) {
	if hostCtx == nil {
		return
	}
	// quickjs.Value.Set 底层是 JS_SetProperty：它接管传入值的引用，对象析构
	// 时统一释放。挂载后 Go 侧不得再调用 Free，否则会二次释放同一 JSValue。
	logFn := s.ctx.NewFunction(func(c *quickjs.Context, _ *quickjs.Value, args []*quickjs.Value) *quickjs.Value {
		level := scriptStringArg(args, 0)
		message := scriptStringArg(args, 1)
		if level == "" {
			level = "info"
			message = scriptStringArg(args, 0)
		}
		s.logScript(script, level, message)
		return c.Undefined()
	})
	hostCtx.Set("log", logFn)

	debugFn := s.ctx.NewFunction(func(c *quickjs.Context, _ *quickjs.Value, args []*quickjs.Value) *quickjs.Value {
		s.logScript(script, "debug", scriptStringArg(args, 0))
		return c.Undefined()
	})
	hostCtx.Set("debug", debugFn)

	// 用 SetValue 而不是 Set：SetValue 内部会 JS_DupValue，env 的原始引用
	// 仍归 invokeFetch 所有，由它的 defer env.Free() 释放；Set 会接管引用，
	// 与调用方已有的释放责任叠加成二次释放。共享同一个 JS 对象而非重新
	// 解析一份 JSON，保证脚本对 env 的改动在 ctx.env 上立即可见。
	if env != nil {
		key := s.ctx.NewString("env")
		if key != nil {
			hostCtx.SetValue(key, env, 0)
			key.Free()
		}
	}

	s.installCodec(hostCtx)
	s.installKV(hostCtx, allowKV)
}

/**
 * installCodec 在宿主上下文上挂载 ctx.base64 / ctx.hex / ctx.url_encode /
 * ctx.url_decode，以及扩展工具 ctx.crypto / ctx.time / ctx.regex /
 * ctx.random。
 *
 * 语义与 Lua 侧同名接口一致（luaplugin/codec.go、codec_ext.go）：非法输入
 * 降级为 null/false 而非抛异常。base64/hex/url 保持「输入按 16 KiB 截断」
 * 的既有合同；摘要、时间解析与正则匹配对输入长度敏感，超长时直接降级，
 * 不静默截断（截断摘要或截断文本上的匹配会返回错误结论）。
 *
 * 刻意不挂载 ctx.json：QuickJS 已提供 ECMAScript 内建的 JSON.parse /
 * JSON.stringify，脚本直接使用标准对象即可，重复挂载只会多一套不一致的
 * 语义（Lua 侧因沙箱没有 JSON 能力而单独挂载，见 luaplugin/codec_ext.go）。
 *
 * 纯计算不走 KV 预算，由脚本挂钟超时兜住放大；新接口同样不计预算，与
 * 既有 codec 保持一致。
 *
 * @param hostCtx 传给 fetch 的第三个参数对象。
 */
func (s *executionSlot) installCodec(hostCtx *quickjs.Value) {
	base64Obj := s.ctx.NewObject()
	base64Obj.Set("encode", s.ctx.NewFunction(func(c *quickjs.Context, _ *quickjs.Value, args []*quickjs.Value) *quickjs.Value {
		return c.NewString(base64EncodeScriptString(scriptStringArg(args, 0)))
	}))
	base64Obj.Set("decode", s.ctx.NewFunction(func(c *quickjs.Context, _ *quickjs.Value, args []*quickjs.Value) *quickjs.Value {
		decoded, ok := base64DecodeScriptString(scriptStringArg(args, 0))
		if !ok {
			return c.Null()
		}
		return c.NewString(decoded)
	}))
	hostCtx.Set("base64", base64Obj)

	hexObj := s.ctx.NewObject()
	hexObj.Set("encode", s.ctx.NewFunction(func(c *quickjs.Context, _ *quickjs.Value, args []*quickjs.Value) *quickjs.Value {
		return c.NewString(hexEncodeScriptString(scriptStringArg(args, 0)))
	}))
	hexObj.Set("decode", s.ctx.NewFunction(func(c *quickjs.Context, _ *quickjs.Value, args []*quickjs.Value) *quickjs.Value {
		decoded, ok := hexDecodeScriptString(scriptStringArg(args, 0))
		if !ok {
			return c.Null()
		}
		return c.NewString(decoded)
	}))
	hostCtx.Set("hex", hexObj)

	hostCtx.Set("url_encode", s.ctx.NewFunction(func(c *quickjs.Context, _ *quickjs.Value, args []*quickjs.Value) *quickjs.Value {
		return c.NewString(scriptURLEncode(scriptStringArg(args, 0)))
	}))
	hostCtx.Set("url_decode", s.ctx.NewFunction(func(c *quickjs.Context, _ *quickjs.Value, args []*quickjs.Value) *quickjs.Value {
		decoded, ok := scriptURLDecode(scriptStringArg(args, 0))
		if !ok {
			return c.Null()
		}
		return c.NewString(decoded)
	}))

	// textArg 与 Lua 侧 luaStringArg 对齐：只接受字符串与数字；缺失、
	// null、布尔、对象/数组一律 ok=false，由各接口降级为 null/false。
	// 既有 base64/hex/url 仍用 scriptStringArg，保持它们既有的宽松转换。
	textArg := func(args []*quickjs.Value, index int) (string, bool) {
		if !scriptArgPresent(args, index) {
			return "", false
		}
		value := args[index]
		if !value.IsString() && !value.IsNumber() {
			return "", false
		}
		return value.String(), true
	}

	cryptoObj := s.ctx.NewObject()
	cryptoObj.Set("sha256", s.ctx.NewFunction(func(c *quickjs.Context, _ *quickjs.Value, args []*quickjs.Value) *quickjs.Value {
		raw, ok := textArg(args, 0)
		if !ok {
			return c.Null()
		}
		digest, ok := scriptSHA256Hex(raw)
		if !ok {
			return c.Null()
		}
		return c.NewString(digest)
	}))
	cryptoObj.Set("md5", s.ctx.NewFunction(func(c *quickjs.Context, _ *quickjs.Value, args []*quickjs.Value) *quickjs.Value {
		raw, ok := textArg(args, 0)
		if !ok {
			return c.Null()
		}
		digest, ok := scriptMD5Hex(raw)
		if !ok {
			return c.Null()
		}
		return c.NewString(digest)
	}))
	cryptoObj.Set("hmac_sha256", s.ctx.NewFunction(func(c *quickjs.Context, _ *quickjs.Value, args []*quickjs.Value) *quickjs.Value {
		key, ok := textArg(args, 0)
		if !ok {
			return c.Null()
		}
		message, ok := textArg(args, 1)
		if !ok {
			return c.Null()
		}
		digest, ok := scriptHMACSHA256Hex(key, message)
		if !ok {
			return c.Null()
		}
		return c.NewString(digest)
	}))
	hostCtx.Set("crypto", cryptoObj)

	timeObj := s.ctx.NewObject()
	timeObj.Set("now", s.ctx.NewFunction(func(c *quickjs.Context, _ *quickjs.Value, _ []*quickjs.Value) *quickjs.Value {
		return c.NewInt64(scriptTimeNow())
	}))
	timeObj.Set("format", s.ctx.NewFunction(func(c *quickjs.Context, _ *quickjs.Value, args []*quickjs.Value) *quickjs.Value {
		seconds, isNumber := scriptNumberArg(args, 0)
		if !isNumber {
			return c.Null()
		}
		layout, ok := textArg(args, 1)
		if !ok {
			return c.Null()
		}
		formatted, ok := scriptTimeFormat(seconds, layout)
		if !ok {
			return c.Null()
		}
		return c.NewString(formatted)
	}))
	timeObj.Set("parse", s.ctx.NewFunction(func(c *quickjs.Context, _ *quickjs.Value, args []*quickjs.Value) *quickjs.Value {
		layout, ok := textArg(args, 0)
		if !ok {
			return c.Null()
		}
		text, ok := textArg(args, 1)
		if !ok {
			return c.Null()
		}
		unix, ok := scriptTimeParse(layout, text)
		if !ok {
			return c.Null()
		}
		return c.NewInt64(unix)
	}))
	hostCtx.Set("time", timeObj)

	regexObj := s.ctx.NewObject()
	regexObj.Set("match", s.ctx.NewFunction(func(c *quickjs.Context, _ *quickjs.Value, args []*quickjs.Value) *quickjs.Value {
		pattern, ok := textArg(args, 0)
		if !ok {
			return c.Bool(false)
		}
		text, ok := textArg(args, 1)
		if !ok {
			return c.Bool(false)
		}
		return c.Bool(scriptRegexMatch(pattern, text))
	}))
	regexObj.Set("find", s.ctx.NewFunction(func(c *quickjs.Context, _ *quickjs.Value, args []*quickjs.Value) *quickjs.Value {
		pattern, ok := textArg(args, 0)
		if !ok {
			return c.Null()
		}
		text, ok := textArg(args, 1)
		if !ok {
			return c.Null()
		}
		found, ok := scriptRegexFind(pattern, text)
		if !ok {
			return c.Null()
		}
		return c.NewString(found)
	}))
	hostCtx.Set("regex", regexObj)

	randomObj := s.ctx.NewObject()
	randomObj.Set("hex", s.ctx.NewFunction(func(c *quickjs.Context, _ *quickjs.Value, args []*quickjs.Value) *quickjs.Value {
		count, isNumber := scriptNumberArg(args, 0)
		if !isNumber {
			return c.Null()
		}
		encoded, ok := scriptRandomHex(count)
		if !ok {
			return c.Null()
		}
		return c.NewString(encoded)
	}))
	randomObj.Set("uuid", s.ctx.NewFunction(func(c *quickjs.Context, _ *quickjs.Value, _ []*quickjs.Value) *quickjs.Value {
		identifier, ok := scriptRandomUUID()
		if !ok {
			return c.Null()
		}
		return c.NewString(identifier)
	}))
	hostCtx.Set("random", randomObj)
}

/**
 * installKV 在宿主上下文上挂载 ctx.kv。
 *
 * 语义与 Lua 的 ctx.kv 一致：同一键前缀与体积/TTL 上限，后端不可用时
 * available() 返回 false、get()/incr() 返回 null、set() 返回 false、
 * delete() 为空操作；incr 的显式 TTL 必须是 1..86400 的整数，否则抛出
 * 脚本异常。单次执行最多 128 次 KV 调用，超预算静默降级，避免密集循环
 * 把同步 Redis 往返放大成请求级延迟。
 *
 * allowKV=false（dry-run、持久化校验）时不暴露后端能力，等价于「后端未
 * 注入」：预览脚本可以观察 kv API 的存在，但读写不会触达 Redis。
 *
 * @param hostCtx 传给 fetch 的第三个参数对象。
 * @param allowKV 是否允许访问后端。
 */
func (s *executionSlot) installKV(hostCtx *quickjs.Value, allowKV bool) {
	kv := s.ctx.NewObject()
	hostCtx.Set("kv", kv)

	store := s.kv
	available := allowKV && store != nil && store.Available()
	budget := &scriptKVBudget{remaining: maxKVCallsPerExecution}

	availableFn := s.ctx.NewFunction(func(c *quickjs.Context, _ *quickjs.Value, _ []*quickjs.Value) *quickjs.Value {
		return c.Bool(available)
	})
	kv.Set("available", availableFn)

	getFn := s.ctx.NewFunction(func(c *quickjs.Context, _ *quickjs.Value, args []*quickjs.Value) *quickjs.Value {
		if !available || !budget.allow() {
			return c.Null()
		}
		key, ok := scriptKVKey(scriptStringArg(args, 0))
		if !ok {
			return c.Null()
		}
		if value, found := store.Get(key); found {
			return c.NewString(string(value))
		}
		return c.Null()
	})
	kv.Set("get", getFn)

	setFn := s.ctx.NewFunction(func(c *quickjs.Context, _ *quickjs.Value, args []*quickjs.Value) *quickjs.Value {
		if !available || !budget.allow() {
			return c.Bool(false)
		}
		key, ok := scriptKVKey(scriptStringArg(args, 0))
		value := scriptStringArg(args, 1)
		if !ok || len(value) > kvMaxValueLen {
			return c.Bool(false)
		}
		ttl := kvDefaultTTL
		if seconds, isNumber := scriptNumberArg(args, 2); isNumber {
			ttl = kvTTLFromArg(seconds, true)
		}
		return c.Bool(store.Set(key, []byte(value), ttl) == nil)
	})
	kv.Set("set", setFn)

	deleteFn := s.ctx.NewFunction(func(c *quickjs.Context, _ *quickjs.Value, args []*quickjs.Value) *quickjs.Value {
		if !available || !budget.allow() {
			return c.Undefined()
		}
		if key, ok := scriptKVKey(scriptStringArg(args, 0)); ok {
			store.Delete(key)
		}
		return c.Undefined()
	})
	kv.Set("delete", deleteFn)

	incrFn := s.ctx.NewFunction(func(c *quickjs.Context, _ *quickjs.Value, args []*quickjs.Value) *quickjs.Value {
		// 显式传参就要严格校验：把「传了非数值」也当成 present，交给
		// kvIncrTTLFromArg 抛错，与 Lua 侧 strictIncrTTLFromArg 一致。
		seconds, isNumber := scriptNumberArg(args, 1)
		present := scriptArgPresent(args, 1)
		if present && !isNumber {
			seconds = 0
		}
		ttl, err := kvIncrTTLFromArg(seconds, present)
		if err != nil {
			return c.ThrowError(err)
		}
		if !available || !budget.allow() {
			return c.Null()
		}
		key, ok := scriptKVKey(scriptStringArg(args, 0))
		if !ok {
			return c.Null()
		}
		count, err := store.Incr(key, ttl)
		if err != nil {
			return c.Null()
		}
		return c.NewInt64(count)
	})
	kv.Set("incr", incrFn)
}

// scriptStringArg 读取第 index 个字符串参数；缺失或空值返回空串。
func scriptStringArg(args []*quickjs.Value, index int) string {
	if index < 0 || index >= len(args) || args[index] == nil {
		return ""
	}
	value := args[index]
	if value.IsNull() || value.IsUndefined() {
		return ""
	}
	return value.String()
}

// scriptArgPresent 报告第 index 个参数是否显式存在；null/undefined 视为缺失。
func scriptArgPresent(args []*quickjs.Value, index int) bool {
	if index < 0 || index >= len(args) || args[index] == nil {
		return false
	}
	return !args[index].IsNull() && !args[index].IsUndefined()
}

// scriptNumberArg 读取第 index 个数值参数；缺失或非数值返回 ok=false。
func scriptNumberArg(args []*quickjs.Value, index int) (float64, bool) {
	if !scriptArgPresent(args, index) || !args[index].IsNumber() {
		return 0, false
	}
	return args[index].Float64(), true
}

// logScript 把脚本日志写入宿主 logger，并带上脚本名与阶段便于溯源。
func (s *executionSlot) logScript(script *Script, level, message string) {
	logger := s.log
	if logger == nil {
		logger = slog.Default()
	}
	message = sanitizeScriptLog(message)
	attrs := []slog.Attr{slog.String("message", message)}
	if script != nil {
		attrs = append(attrs, slog.String("script", script.Name()), slog.String("stage", script.Stage()))
	}
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "debug":
		logger.LogAttrs(context.Background(), slog.LevelDebug, message, attrs...)
	case "warn", "warning":
		logger.LogAttrs(context.Background(), slog.LevelWarn, message, attrs...)
	case "error":
		logger.LogAttrs(context.Background(), slog.LevelError, message, attrs...)
	default:
		logger.LogAttrs(context.Background(), slog.LevelInfo, message, attrs...)
	}
}

/**
 * sanitizeScriptLog 截断并条带化脚本日志文本。
 *
 * 脚本能读到原始 Host 与请求头，消息里可能带 CR/LF；单条日志过长也会放大
 * 日志体积。截断上限与 Lua 侧保持一致，避免两套插件给出不同的日志形态。
 *
 * @param message 脚本给出的原始消息。
 * @return 最长 2 KiB、无 CR/LF 的消息。
 */
func sanitizeScriptLog(message string) string {
	const limit = 2 * 1024
	if len(message) > limit {
		message = message[:limit]
	}
	if strings.ContainsAny(message, "\r\n") {
		message = strings.NewReplacer("\r", " ", "\n", " ").Replace(message)
	}
	return message
}

func validateMutationPlanResultShape(result *quickjs.Value, isResponse bool) error {
	if result == nil || !result.IsObject() || result.IsArray() || result.IsFunction() {
		return errors.New("jsplugin: fetch result must be a MutationPlan object, null, or undefined")
	}
	propertyNames, err := result.PropertyNames()
	if err != nil {
		return fmt.Errorf("jsplugin: inspect mutation plan fields: %w", err)
	}
	for _, name := range propertyNames {
		if allowedMutationPlanField(name, isResponse) {
			continue
		}
		return fmt.Errorf("jsplugin: mutation plan contains unknown field %q", name)
	}
	return nil
}

// allowedMutationPlanField 见 plan_contract.go，与 mutationPlanAliases 同表同源。

// Execute 为 QuickJS 引擎实现 Executor 接口。
func (e *Engine) Execute(ctx context.Context, script *Script, req RequestSnapshot) (MutationPlan, error) {
	return e.Evaluate(ctx, script, req)
}

// Evaluate 执行一次请求执行；任何错误都返回空计划。
func (e *Engine) Evaluate(ctx context.Context, script *Script, req RequestSnapshot) (MutationPlan, error) {
	return e.evaluate(ctx, script, req, store.JSStageRequest, true, true, EnvView{})
}

/**
 * ExecuteWithEnv 为 QuickJS 引擎实现 EnvExecutor 接口。
 *
 * 与 Execute 的唯一差别是把统一环境注入 fetch 的第二个参数；脚本因此能在
 * 请求阶段读取站点、防护开关、TLS 指纹、Geo 与 IP 声誉。
 *
 * @param ctx 请求上下文。
 * @param script 已编译脚本。
 * @param req 请求快照。
 * @param env 统一环境快照。
 * @return 请求变更计划。
 */
func (e *Engine) ExecuteWithEnv(ctx context.Context, script *Script, req RequestSnapshot, env EnvView) (MutationPlan, error) {
	return e.evaluate(ctx, script, req, store.JSStageRequest, true, true, env)
}

// Validate 以生产限额执行已编译脚本，但不改动请求期运行统计。
// 快照期与管理端校验走这条路径；校验期间 ctx.kv 不可用，脚本无法通过
// 持久化校验顺带写入生产状态。
func (e *Engine) Validate(ctx context.Context, script *Script, req RequestSnapshot) (MutationPlan, error) {
	return e.evaluate(ctx, script, req, store.JSStageRequest, false, false, EnvView{})
}

/**
 * ValidatePost 以后置阶段入口执行装载期契约校验。
 *
 * 与 Validate 同源，只是阶段名为 post：快照装载与管理端校验必须按脚本真实
 * 阶段执行，否则 validateExecutionStage 会因阶段不匹配拒绝 post 脚本，导致
 * 已启用脚本永远无法进入快照（漏放）。校验期不记统计、KV 不可用。
 *
 * @param ctx 请求上下文。
 * @param script 已编译脚本。
 * @param req 契约校验请求快照。
 * @return 请求变更计划。
 */
func (e *Engine) ValidatePost(ctx context.Context, script *Script, req RequestSnapshot) (MutationPlan, error) {
	return e.evaluate(ctx, script, req, store.JSStagePost, false, false, EnvView{})
}

/**
 * ValidateReview 以复核阶段入口执行装载期契约校验。
 *
 * 理由同 ValidatePost：复核脚本此前因装载走 request 入口而被阶段校验拒绝，
 * 属长期漏放。校验期不记统计、KV 不可用。
 *
 * @param ctx 请求上下文。
 * @param script 已编译脚本。
 * @param req 契约校验请求快照。
 * @return 请求变更计划。
 */
func (e *Engine) ValidateReview(ctx context.Context, script *Script, req RequestSnapshot) (MutationPlan, error) {
	return e.evaluate(ctx, script, req, StageReview, false, false, EnvView{})
}

/**
 * ExecuteDryRun 以请求阶段入口执行管理端试运行脚本。
 *
 * 与 Execute 的唯一差别是 ctx.kv 不可用：dry-run 只用于观察脚本行为，
 * 不能把预览期间的 kv 写入带进生产 Redis 键空间。
 *
 * @param ctx 请求上下文。
 * @param script 已编译脚本。
 * @param req 样例请求快照。
 * @return 请求变更计划。
 */
func (e *Engine) ExecuteDryRun(ctx context.Context, script *Script, req RequestSnapshot) (MutationPlan, error) {
	return e.evaluate(ctx, script, req, store.JSStageRequest, false, false, EnvView{})
}

// ExecuteResponse 为 QuickJS 引擎实现 ResponseExecutor 接口。
func (e *Engine) ExecuteResponse(ctx context.Context, script *Script, resp ResponseSnapshot) (ResponseMutationPlan, error) {
	return e.EvaluateResponse(ctx, script, resp)
}

// EvaluateResponse 执行一次响应执行；任何错误都返回空计划。
func (e *Engine) EvaluateResponse(ctx context.Context, script *Script, resp ResponseSnapshot) (ResponseMutationPlan, error) {
	return e.evaluateResponse(ctx, script, resp, true, true, EnvView{})
}

/**
 * ExecuteResponseWithEnv 为 QuickJS 引擎实现 EnvResponseExecutor 接口。
 *
 * @param ctx 请求上下文。
 * @param script 已编译脚本。
 * @param resp 响应快照。
 * @param env 统一环境快照。
 * @return 响应变更计划。
 */
func (e *Engine) ExecuteResponseWithEnv(ctx context.Context, script *Script, resp ResponseSnapshot, env EnvView) (ResponseMutationPlan, error) {
	return e.evaluateResponse(ctx, script, resp, true, true, env)
}

// ValidateResponse 以生产限额执行已编译的响应脚本，但不改动请求期运行统计。
// 快照期与管理端校验走这条路径；校验期间 ctx.kv 不可用。
func (e *Engine) ValidateResponse(ctx context.Context, script *Script, resp ResponseSnapshot) (ResponseMutationPlan, error) {
	return e.evaluateResponse(ctx, script, resp, false, false, EnvView{})
}

/**
 * ExecuteResponseDryRun 以响应阶段入口执行管理端试运行脚本。
 *
 * 与 ExecuteResponse 的唯一差别是 ctx.kv 不可用，理由同 ExecuteDryRun。
 *
 * @param ctx 请求上下文。
 * @param script 已编译脚本。
 * @param resp 样例响应快照。
 * @return 响应变更计划。
 */
func (e *Engine) ExecuteResponseDryRun(ctx context.Context, script *Script, resp ResponseSnapshot) (ResponseMutationPlan, error) {
	return e.evaluateResponse(ctx, script, resp, false, false, EnvView{})
}

/**
 * EvaluateReview 以复核阶段入口执行一次脚本。
 *
 * 与请求阶段共用同一条执行路径（快照解析为 MutationPlan），差别只有阶段名：
 * review 脚本通常按 req.verdict 做正则匹配，返回 {action:"allow"} 表示放行。
 * 不要求 KV：复核发生在请求已被拦截之后，Redis 故障不应挡住误报放行。
 *
 * @param ctx 请求上下文。
 * @param script 已编译脚本。
 * @param req 请求快照（verdict 字段必须是原终态信息）。
 * @return 请求变更计划。
 */
func (e *Engine) EvaluateReview(ctx context.Context, script *Script, req RequestSnapshot) (MutationPlan, error) {
	return e.evaluate(ctx, script, req, StageReview, true, false, EnvView{})
}

/**
 * ExecuteReviewWithEnv 以复核阶段入口执行脚本，并注入统一环境。
 *
 * @param ctx 请求上下文。
 * @param script 已编译脚本。
 * @param req 请求快照（verdict 字段必须是原终态信息）。
 * @param env 统一环境快照。
 * @return 请求变更计划。
 */
func (e *Engine) ExecuteReviewWithEnv(ctx context.Context, script *Script, req RequestSnapshot, env EnvView) (MutationPlan, error) {
	return e.evaluate(ctx, script, req, StageReview, true, false, env)
}

/**
 * ExecuteReviewDryRun 以复核阶段入口执行管理端试运行脚本。
 *
 * 与 EvaluateReview 的唯一差别是 ctx.kv 不可用且不改动运行统计，理由同
 * ExecuteDryRun。
 *
 * @param ctx 请求上下文。
 * @param script 已编译脚本。
 * @param req 样例请求快照。
 * @return 请求变更计划。
 */
func (e *Engine) ExecuteReviewDryRun(ctx context.Context, script *Script, req RequestSnapshot) (MutationPlan, error) {
	return e.evaluate(ctx, script, req, StageReview, false, false, EnvView{})
}

/**
 * ExecutePost 以后置阶段入口执行一次脚本。
 *
 * 与请求阶段共用同一条执行路径（请求快照解析为 MutationPlan），差别只有阶段
 * 名：post 在全部内置检测之后执行，快照的 verdict 字段携带内置判定，脚本以
 * {action:"allow"} 推翻误报，或以终止动作在误报未命中时补充拦截。KV 不可用
 * 的理由同复核：内置已给出判定，后端故障不应挡住对误报的放行。
 *
 * @param ctx 请求上下文。
 * @param script 已编译脚本。
 * @param req 请求快照（verdict 字段必须是内置判定信息）。
 * @return 请求变更计划。
 */
func (e *Engine) ExecutePost(ctx context.Context, script *Script, req RequestSnapshot) (MutationPlan, error) {
	return e.evaluate(ctx, script, req, store.JSStagePost, true, false, EnvView{})
}

/**
 * ExecutePostWithEnv 以后置阶段入口执行脚本，并注入统一环境。
 *
 * @param ctx 请求上下文。
 * @param script 已编译脚本。
 * @param req 请求快照（verdict 字段必须是内置判定信息）。
 * @param env 统一环境快照。
 * @return 请求变更计划。
 */
func (e *Engine) ExecutePostWithEnv(ctx context.Context, script *Script, req RequestSnapshot, env EnvView) (MutationPlan, error) {
	return e.evaluate(ctx, script, req, store.JSStagePost, true, false, env)
}

/**
 * ExecutePostDryRun 以后置阶段入口执行管理端试运行脚本。
 *
 * 与 ExecutePost 的唯一差别是 ctx.kv 不可用且不改动运行统计，理由同
 * ExecuteDryRun。
 *
 * @param ctx 请求上下文。
 * @param script 已编译脚本。
 * @param req 样例请求快照。
 * @return 请求变更计划。
 */
func (e *Engine) ExecutePostDryRun(ctx context.Context, script *Script, req RequestSnapshot) (MutationPlan, error) {
	return e.evaluate(ctx, script, req, store.JSStagePost, false, false, EnvView{})
}

func (e *Engine) evaluate(ctx context.Context, script *Script, req RequestSnapshot, stage string, recordStats, allowKV bool, env EnvView) (MutationPlan, error) {
	return runExecution(e, ctx, script, req, stage, func(s RequestSnapshot) uint { return s.SiteID }, encodeRequestSnapshot, recordStats, allowKV, applyExecutionResult, env)
}

/**
 * withDefaultRuntimeStage 为空的环境阶段字段补当前执行点的默认值。
 *
 * 只填空值，不覆盖调用方显式注入的 stage/phase：数据面在请求阶段用
 * rules.WithPluginEnvStage 写入 request/js_request，测试也会显式注入其他
 * 词汇，覆盖它们会让同一份环境在不同入口下出现两种解释。
 *
 * @param env 调用方传入的环境。
 * @param stage 阶段名（request/post/response/review）。
 * @return 补齐阶段字段后的环境副本。
 */
func withDefaultRuntimeStage(env EnvView, stage string) EnvView {
	if env.Runtime.Stage == "" {
		switch stage {
		case store.JSStageResponse:
			env.Runtime.Stage = "response"
		case store.JSStagePost:
			env.Runtime.Stage = "post"
		case StageReview:
			env.Runtime.Stage = "review"
		default:
			env.Runtime.Stage = "request"
		}
	}
	if env.Runtime.Phase == "" {
		switch stage {
		case store.JSStageResponse:
			env.Runtime.Phase = "js_response"
		case store.JSStagePost:
			env.Runtime.Phase = "js_post"
		case StageReview:
			env.Runtime.Phase = "js_review"
		default:
			env.Runtime.Phase = "js_request"
		}
	}
	return env
}

func (e *Engine) evaluateResponse(ctx context.Context, script *Script, resp ResponseSnapshot, recordStats, allowKV bool, env EnvView) (ResponseMutationPlan, error) {
	return runExecution(e, ctx, script, resp, store.JSStageResponse, func(s ResponseSnapshot) uint { return s.SiteID }, encodeResponseSnapshot, recordStats, allowKV, applyResponseExecutionResult, env)
}

// runExecution 承载两个阶段的共性编排：nil 校验、阶段校验、站点适用性、
// 快照编码、轮转投递与结果提取；请求与响应阶段分别以 request/json 两个
// 维度参数化，执行 slot 内部再按 stage 字段分派两种提取路径。
//
// 环境里的 stage/phase 只在空值时补默认值：请求阶段通常由
// rules.WithPluginEnvStage 显式注入，响应阶段的 proxy 侧没有阶段注入点，
// 若不补，脚本读到的 env.runtime.stage 永远是空串，与 Lua 的语义不一致。
func runExecution[Snapshot any, Plan any](
	e *Engine,
	ctx context.Context,
	script *Script,
	snapshot Snapshot,
	wantStage string,
	siteID func(Snapshot) uint,
	encode func(Snapshot) (string, error),
	recordStats bool,
	allowKV bool,
	apply func(executionResult) (Plan, error),
	env EnvView,
) (Plan, error) {
	var zero Plan
	if ctx == nil {
		ctx = context.Background()
	}
	if e == nil || script == nil {
		return zero, errors.New("jsplugin: script is nil")
	}
	if err := validateExecutionStage(script, wantStage); err != nil {
		return zero, err
	}
	if !script.AppliesTo(siteID(snapshot)) {
		return zero, nil
	}
	env = withDefaultRuntimeStage(env, wantStage)
	// 宿主未注入时钟时补真实时间戳：unix_time 是脚本（尤其 Lua）唯一的时钟
	// 来源，数据面在 BuildPluginEnv 已填非零值不会被覆盖，此兜底只影响管理端
	// 校验/试运行等合成上下文，保证这些入口的脚本时间判断与线上同口径。
	if env.Runtime.UnixTime == 0 {
		env.Runtime.UnixTime = time.Now().Unix()
	}
	encodedReq, err := encode(snapshot)
	if err != nil {
		return zero, err
	}
	encodedEnv, err := json.Marshal(env)
	if err != nil {
		return zero, fmt.Errorf("jsplugin: env encoding failed: %w", err)
	}
	e.mu.RLock()
	if e.closed {
		e.mu.RUnlock()
		return zero, ErrEngineClosed
	}
	if len(e.slots) == 0 {
		e.mu.RUnlock()
		return zero, ErrNoSlot
	}
	if err := ctx.Err(); err != nil {
		e.mu.RUnlock()
		return zero, err
	}
	request := executionRequest{ctx: ctx, script: script, reqJSON: encodedReq, envJSON: string(encodedEnv), stage: wantStage, recordStats: recordStats, allowKV: allowKV, result: make(chan executionResult, 1)}
	start := int(e.next.Add(1) % uint64(len(e.slots)))
	queued := false
	for i := 0; i < len(e.slots); i++ {
		slot := e.slots[(start+i)%len(e.slots)]
		select {
		case <-ctx.Done():
			e.mu.RUnlock()
			return zero, ctx.Err()
		default:
		}
		select {
		case slot.requests <- request:
			queued = true
		case <-ctx.Done():
			e.mu.RUnlock()
			return zero, ctx.Err()
		default:
			continue
		}
		if queued {
			break
		}
	}
	if !queued {
		// 所有槽都处于「执行中 + 已排 1 个」的饱和状态。此时不再立即失败，
		// 而是在一个脚本执行窗口内软等待：任一槽完成当前请求就立即重试，
		// 仍拿不到才返回 ErrNoSlot，由脚本的 failure_mode 决定请求继续还是终止。
		//
		// 预算取 EngineOptions.Timeout（默认 10ms）：槽被占满说明正在执行的
		// 脚本通常会在一个超时窗口内结束；等满窗口仍无空位，才说明是持续容量
		// 不足而不是调度抖动。等待由槽完成信号唤醒，不做定时轮询，也不只盯
		// 起点槽——前者避免饱和时放大 CPU，后者避免单槽队头阻塞。
		budget := e.slotWait
		if budget <= 0 {
			budget = e.opts.Timeout
		}
		if budget <= 0 {
			budget = jsSlotWaitBudget
		}
		timer := time.NewTimer(budget)
		defer timer.Stop()
		for !queued {
			select {
			case <-e.freed:
			case <-ctx.Done():
				e.mu.RUnlock()
				return zero, ctx.Err()
			case <-timer.C:
				e.mu.RUnlock()
				return zero, ErrNoSlot
			}
			// 任一槽释放后重试全部槽：通道发送队列是 FIFO，多个等待者会被
			// 公平唤醒；只盯起点槽会在该槽被长脚本占用时制造队头阻塞。
			for i := 0; i < len(e.slots); i++ {
				slot := e.slots[(start+i)%len(e.slots)]
				select {
				case slot.requests <- request:
					queued = true
				default:
				}
				if queued {
					break
				}
			}
		}
	}
	e.mu.RUnlock()
	select {
	case result := <-request.result:
		return apply(result)
	case <-ctx.Done():
		return zero, ctx.Err()
	}
}

// applyExecutionResult 提取请求阶段执行结果。
func applyExecutionResult(result executionResult) (MutationPlan, error) {
	return result.reqPlan, result.err
}

// applyResponseExecutionResult 提取响应阶段执行结果。
func applyResponseExecutionResult(result executionResult) (ResponseMutationPlan, error) {
	return result.respPlan, result.err
}

/**
 * Close 停止所有执行槽并释放全部原生 QuickJS 句柄。
 *
 * 通过 closeOnce 保证只执行一次；对 nil 引擎调用是安全的空操作。
 */
func (e *Engine) Close() error {
	if e == nil {
		return nil
	}
	e.closeOnce.Do(func() {
		e.mu.Lock()
		e.closed = true
		for _, slot := range e.slots {
			close(slot.stop)
		}
		e.mu.Unlock()
		for _, slot := range e.slots {
			<-slot.done
		}
	})
	return nil
}

func runOnThread(fn func()) {
	goruntime.LockOSThread()
	defer goruntime.UnlockOSThread()
	fn()
}

func newScript(source string, opts ScriptOptions) *Script {
	normalized, _ := opts.normalized()
	return &Script{name: normalized.Name, source: source, memoryLimit: normalized.MemoryLimit, stackLimit: normalized.StackLimit, timeout: normalized.Timeout}
}
