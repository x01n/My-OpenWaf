//go:build !cgo || !quickjs

package jsplugin

import (
	"context"
	"log/slog"
	"sync"

	"My-OpenWaf/internal/store"
)

// RuntimeBackend 报告本二进制没有可执行的 JavaScript 后端。
func RuntimeBackend() string { return BackendUnavailable }

// RuntimeAvailable 报告本构建能否创建 JavaScript 执行器。
func RuntimeAvailable() bool { return false }

// Compile 在禁用 cgo 的构建中保留同一接口，但明确返回不可用错误。
func Compile(name, source string, opts ScriptOptions) (*Script, error) {
	return nil, ErrCGODisabled
}

// NewEngine 返回明确的 stub 错误。当前版本不接入 QuickJS 绑定。
func NewEngine(opts EngineOptions) (*Engine, error) {
	return nil, ErrCGODisabled
}

// NewEngineWithLogger 与 NewEngine 保持同一不可用语义。
func NewEngineWithLogger(opts EngineOptions, log *slog.Logger) (*Engine, error) {
	return nil, ErrCGODisabled
}

/**
 * Engine 是当前版本不可执行的占位类型。
 *
 * log 与真实后端同名同义：脚本失败的记录与日志路径在两种构建下共用同一份
 * 实现（recordFault 定义在 faults.go）。saturatedOnce 与 opts 同样如此：
 * recordSaturation 只在 !cgo/!quickjs 构建里被 recordFault 调用，字段缺失
 * 会让不带构建标签的 `go build ./...` 直接编译失败。
 */
type Engine struct {
	log           *slog.Logger
	saturatedOnce sync.Once
	opts          EngineOptions
}

// Execute 为不可用的 QuickJS 后端实现 Executor 接口。
func (e *Engine) Execute(ctx context.Context, script *Script, req RequestSnapshot) (MutationPlan, error) {
	return e.Evaluate(ctx, script, req)
}

// Evaluate 保留 API 形状并返回不可用错误。
func (e *Engine) Evaluate(ctx context.Context, script *Script, req RequestSnapshot) (MutationPlan, error) {
	if err := validateExecutionStage(script, store.JSStageRequest); err != nil {
		return MutationPlan{}, err
	}
	return MutationPlan{}, ErrCGODisabled
}

// Validate 报告同样的运行时不可用，且不改动统计。
func (e *Engine) Validate(ctx context.Context, script *Script, req RequestSnapshot) (MutationPlan, error) {
	if err := validateExecutionStage(script, store.JSStageRequest); err != nil {
		return MutationPlan{}, err
	}
	return MutationPlan{}, ErrCGODisabled
}

// ValidatePost 保留下置阶段装载校验入口并报告运行时不可用。
func (e *Engine) ValidatePost(ctx context.Context, script *Script, req RequestSnapshot) (MutationPlan, error) {
	if err := validateExecutionStage(script, store.JSStagePost); err != nil {
		return MutationPlan{}, err
	}
	return MutationPlan{}, ErrCGODisabled
}

// ValidateReview 保留复核阶段装载校验入口并报告运行时不可用。
func (e *Engine) ValidateReview(ctx context.Context, script *Script, req RequestSnapshot) (MutationPlan, error) {
	if err := validateExecutionStage(script, StageReview); err != nil {
		return MutationPlan{}, err
	}
	return MutationPlan{}, ErrCGODisabled
}

// ExecuteWithEnv 保留带环境注入的请求阶段入口，语义与 Execute 相同。
func (e *Engine) ExecuteWithEnv(ctx context.Context, script *Script, req RequestSnapshot, env EnvView) (MutationPlan, error) {
	return e.Execute(ctx, script, req)
}

// ExecuteDryRun 保留 dry-run 入口；不可用后端始终返回 ErrCGODisabled。
func (e *Engine) ExecuteDryRun(ctx context.Context, script *Script, req RequestSnapshot) (MutationPlan, error) {
	return e.Validate(ctx, script, req)
}

// ExecuteResponse 为不可用的 QuickJS 后端实现 ResponseExecutor 接口。
func (e *Engine) ExecuteResponse(ctx context.Context, script *Script, resp ResponseSnapshot) (ResponseMutationPlan, error) {
	return e.EvaluateResponse(ctx, script, resp)
}

// EvaluateResponse 保留响应阶段 API 形状并返回不可用错误。
func (e *Engine) EvaluateResponse(ctx context.Context, script *Script, resp ResponseSnapshot) (ResponseMutationPlan, error) {
	if err := validateExecutionStage(script, store.JSStageResponse); err != nil {
		return ResponseMutationPlan{}, err
	}
	return ResponseMutationPlan{}, ErrCGODisabled
}

// ValidateResponse 报告同样的运行时不可用，且不改动统计。
func (e *Engine) ValidateResponse(ctx context.Context, script *Script, resp ResponseSnapshot) (ResponseMutationPlan, error) {
	if err := validateExecutionStage(script, store.JSStageResponse); err != nil {
		return ResponseMutationPlan{}, err
	}
	return ResponseMutationPlan{}, ErrCGODisabled
}

// ExecuteResponseDryRun 保留响应 dry-run 入口；不可用后端始终返回 ErrCGODisabled。
func (e *Engine) ExecuteResponseDryRun(ctx context.Context, script *Script, resp ResponseSnapshot) (ResponseMutationPlan, error) {
	return e.ValidateResponse(ctx, script, resp)
}

// ExecuteResponseWithEnv 保留带环境注入的响应阶段入口，语义与 ExecuteResponse 相同。
func (e *Engine) ExecuteResponseWithEnv(ctx context.Context, script *Script, resp ResponseSnapshot, env EnvView) (ResponseMutationPlan, error) {
	return e.ExecuteResponse(ctx, script, resp)
}

// EvaluateReview 保留复核阶段 API 形状并返回不可用错误。
func (e *Engine) EvaluateReview(ctx context.Context, script *Script, req RequestSnapshot) (MutationPlan, error) {
	if err := validateExecutionStage(script, StageReview); err != nil {
		return MutationPlan{}, err
	}
	return MutationPlan{}, ErrCGODisabled
}

// ExecuteReviewWithEnv 保留带环境注入的复核阶段入口，语义与 EvaluateReview 相同。
func (e *Engine) ExecuteReviewWithEnv(ctx context.Context, script *Script, req RequestSnapshot, env EnvView) (MutationPlan, error) {
	return e.EvaluateReview(ctx, script, req)
}

// ExecuteReviewDryRun 保留复核 dry-run 入口；不可用后端始终返回 ErrCGODisabled。
func (e *Engine) ExecuteReviewDryRun(ctx context.Context, script *Script, req RequestSnapshot) (MutationPlan, error) {
	return e.EvaluateReview(ctx, script, req)
}

// ExecutePost 保留后置阶段 API 形状并返回不可用错误。
func (e *Engine) ExecutePost(ctx context.Context, script *Script, req RequestSnapshot) (MutationPlan, error) {
	if err := validateExecutionStage(script, store.JSStagePost); err != nil {
		return MutationPlan{}, err
	}
	return MutationPlan{}, ErrCGODisabled
}

// ExecutePostWithEnv 保留带环境注入的后置阶段入口，语义与 ExecutePost 相同。
func (e *Engine) ExecutePostWithEnv(ctx context.Context, script *Script, req RequestSnapshot, env EnvView) (MutationPlan, error) {
	return e.ExecutePost(ctx, script, req)
}

// ExecutePostDryRun 保留后置 dry-run 入口；不可用后端始终返回 ErrCGODisabled。
func (e *Engine) ExecutePostDryRun(ctx context.Context, script *Script, req RequestSnapshot) (MutationPlan, error) {
	return e.ExecutePost(ctx, script, req)
}

// Close 使调用方可以统一清理未来的真实实现和当前 stub。
func (e *Engine) Close() error {
	return nil
}

func newScript(source string, opts ScriptOptions) *Script {
	return &Script{name: opts.Name, source: source}
}
