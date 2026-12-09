package luaplugin

import (
	"bufio"
	"context"
	"strings"
	"time"

	lua "github.com/yuin/gopher-lua"
	"github.com/yuin/gopher-lua/parse"
)

// compileProto 把源码编译为可在多个状态机间共享的函数原型。
func compileProto(name, source string) (*lua.FunctionProto, error) {
	chunk, err := parse.Parse(bufio.NewReader(strings.NewReader(source)), name)
	if err != nil {
		return nil, err
	}
	return lua.Compile(chunk, name)
}

/**
 * allowedLibs 是允许注册的标准库。
 *
 * 刻意排除：
 *   - io / os：文件系统与环境访问，脚本绝不应触达
 *   - debug：可绕过一切沙箱限制（能改别人的函数、读局部变量）
 *   - package（require/loadlib）：可加载任意模块与 C 动态库
 *   - coroutine：与超时中断机制冲突——协程内的执行不受调用方 context 约束
 *
 * base 库虽保留，但其中的 dofile/loadfile/load/loadstring/require/collectgarbage
 * 会在 hardenState 中单独摘除：它们能从字符串动态构造代码，使脚本审计失去意义。
 */
var allowedLibs = []struct {
	name string
	fn   lua.LGFunction
}{
	{lua.BaseLibName, lua.OpenBase},
	{lua.TabLibName, lua.OpenTable},
	{lua.StringLibName, lua.OpenString},
	{lua.MathLibName, lua.OpenMath},
}

/**
 * bannedBaseFuncs 是需从 base 库摘除的函数。
 *
 * 前五个能从字符串动态构造并执行代码——保留它们等于允许脚本在运行时生成
 * 任意逻辑，静态审计与体积限制都将形同虚设。collectgarbage 则允许脚本
 * 主动触发 STW GC，是廉价的拒绝服务手段。
 */
var bannedBaseFuncs = []string{
	"dofile", "loadfile", "load", "loadstring", "require",
	"collectgarbage",
	// print 会写进程 stdout，绕过统一日志且可被用于刷日志。
	"print",
	// getmetatable/setmetatable 是实测可用的沙箱穿透入口：
	// getmetatable("").__index.upper = ... 能改写字符串方法，而字符串元表是
	// 状态机内的共享对象；若状态机被错误复用，会污染后续执行的所有脚本
	// （已由 TestScriptCannotEscapeViaMetatable 覆盖）。
	// rawset/rawget 绕过元方法直接操作表，同样可用于篡改共享结构。
	// 策略脚本只需读上下文、做字符串与数值判断，无需这些能力。
	"getmetatable", "setmetatable", "rawset", "rawget", "rawequal", "rawlen",
	// newproxy 可创建带元表的 userdata，是另一条构造共享可变状态的路径。
	"newproxy",
	// module 会写全局命名空间，与 package 一并禁用。
	"module",
}

/**
 * vmPool 管理一次执行一个的 Lua 状态机。
 *
 * 标准库和 _G 都是可变对象，无法在不遗漏嵌套表、函数或元表的前提下可靠复原。
 * 因此状态机绝不跨脚本或请求复用，执行结束立即关闭；已编译的函数原型仍由
 * compileProto 共享，避免重复解析和编译脚本源码。
 *
 * 由于不可复用，并发上限不能靠「复用池」实现，只能靠「创建闸门」：状态机
 * 创建是每个请求的固定成本（实测 55µs / 90KB / 374 次分配），高并发下无限
 * 创建会按 QPS 线性放大瞬时内存。capacity <= 0 时保持历史上的不限流行为，
 * 只有显式配置才启用闸门，避免给既有部署引入脚本被跳过的漏放风险。
 */
type vmPool struct {
	// capacity 是同时存活的脚本状态机上限；<=0 表示不限制。
	capacity int
	// slots 是闸门额度；capacity <= 0 时为 nil，热路径据此直接跳过。
	slots chan struct{}
	// freed 在每个状态机关闭后收到非阻塞信号，供饱和等待者立即重试。
	freed chan struct{}
	// slotWait 是饱和时的软等待预算；<=0 时由调用方给出的脚本超时决定，
	// 两者都非正时取 vmSlotWaitBudget。显式设置优先于脚本超时，与 jsplugin
	// 的 slotWait / EngineOptions.Timeout 优先级一致。
	slotWait time.Duration
}

// vmSlotWaitBudget 是状态机额度全部饱和时的兜底软等待预算。
//
// 正常情况下等待预算由脚本超时（Script.timeout）给出，与该脚本自身最长
// 执行窗口一致；该常量只在超时异常（<=0）时兜底。
const vmSlotWaitBudget = 2 * time.Millisecond

func newVMPool() *vmPool {
	return &vmPool{}
}

/**
 * newLimitedVMPool 创建带并发上限的状态机池。
 *
 * @param capacity 同时存活的状态机上限；<=0 时退化为不限流。
 * @param slotWait 饱和时的软等待预算；<=0 时改由调用方预算（脚本自身超时）
 *                 决定，两者都非正才回落到 vmSlotWaitBudget。
 * @return 状态机池。
 */
func newLimitedVMPool(capacity int, slotWait time.Duration) *vmPool {
	if capacity <= 0 {
		return newVMPool()
	}
	return &vmPool{
		capacity: capacity,
		slots:    make(chan struct{}, capacity),
		freed:    make(chan struct{}, capacity),
		slotWait: slotWait,
	}
}

/**
 * get 创建一个已沙箱化的全新状态机。
 *
 * 达到并发上限时不立即失败，而是在一个脚本执行窗口内软等待：任一状态机
 * 关闭就立即重试，等满窗口才返回 nil，由调用方按脚本错误语义决定放行。
 * 等待由关闭信号唤醒，不做定时轮询。
 *
 * 排队预算的优先级与 jsplugin 的槽池严格一致：装配期显式配置的 slotWait
 * 优先，其次取调用方给出的脚本超时，最后才回落到内置兜底。早期实现只读
 * 调用方预算、完全忽略 slotWait，SetExecutionConcurrency 的第二个参数
 * 因此是死配置。
 *
 * @param ctx  调用方 context，取消时立即放弃等待。
 * @param wait 调用方给出的软等待预算（脚本自身超时）；slotWait 为 0 时才使用。
 * @return 新状态机；取不到额度或创建失败时返回 nil。
 */
func (p *vmPool) get(ctx context.Context, wait time.Duration) *lua.LState {
	if p.slots != nil {
		acquired := false
		select {
		case p.slots <- struct{}{}:
			acquired = true
		default:
		}
		if !acquired {
			budget := p.slotWait
			if budget <= 0 {
				budget = wait
			}
			if budget <= 0 {
				budget = vmSlotWaitBudget
			}
			timer := time.NewTimer(budget)
			defer timer.Stop()
			for !acquired {
				select {
				case p.slots <- struct{}{}:
					acquired = true
				case <-p.freed:
				case <-timer.C:
					return nil
				case <-ctx.Done():
					return nil
				}
			}
		}
	}
	L := newSandboxedState()
	if L == nil && p.slots != nil {
		<-p.slots
		return nil
	}
	return L
}

/**
 * put 清空栈并关闭执行完毕的状态机，丢弃所有脚本可能改写的库表和全局状态。
 *
 * 关闭后立即归还额度并唤醒一个饱和等待者；唤醒失败（无等待者）不影响语义。
 */
func (p *vmPool) put(L *lua.LState) {
	if L != nil && !L.IsClosed() {
		L.SetTop(0)
		L.Close()
	}
	if p.slots != nil {
		<-p.slots
		select {
		case p.freed <- struct{}{}:
		default:
		}
	}
}

/**
 * 状态机的栈空间上限。
 *
 * RegistrySize 是初始数据栈容量，RegistryMaxSize 是允许增长到的上限。
 * 正常策略脚本的栈使用远低于 2048；上限只用于兜住异常脚本：超过时
 * gopher-lua 抛栈溢出，被 Script.callHandler 的 recover 转为脚本错误，
 * 不会把整个数据面带崩。Lua 没有 per-VM 堆配额，数据栈与调用栈是少数
 * 能在状态机创建时静态约束的资源。
 */
const (
	registrySize    = 2048
	registryMaxSize = 8192
)

// newSandboxedState 创建一个仅注册白名单库、且移除危险 base 函数的状态机。
func newSandboxedState() *lua.LState {
	L := lua.NewState(lua.Options{
		// 跳过默认的全量库注册，改为按白名单逐个开启。
		SkipOpenLibs: true,
		// 关闭调用栈追踪以省开销；脚本错误信息仍带行号。
		IncludeGoStackTrace: false,
		RegistrySize:        registrySize,
		RegistryMaxSize:     registryMaxSize,
	})

	for _, lib := range allowedLibs {
		L.Push(L.NewFunction(lib.fn))
		L.Push(lua.LString(lib.name))
		// 注册失败不应静默：直接关闭状态机，让调用方拿到空实现而非半沙箱。
		if err := L.PCall(1, 0, nil); err != nil {
			L.Close()
			return nil
		}
	}

	for _, name := range bannedBaseFuncs {
		L.SetGlobal(name, lua.LNil)
	}
	// gopher-lua 的 math.randomseed 使用进程级 math/rand 状态，不能允许脚本
	// 通过它影响其他 VM 或请求的随机序列。
	if mathLib, ok := L.GetGlobal(lua.MathLibName).(*lua.LTable); ok {
		mathLib.RawSetString("randomseed", lua.LNil)
	}

	return L
}
