package jsplugin

import (
	"fmt"
	"math"
	"time"
)

/**
 * KVStore 是 JavaScript 脚本 ctx.kv 的跨请求存储后端。
 *
 * 接口与 internal/waf/luaplugin.KVBackend 同形，进程装配层把同一个
 * cache.RedisKV 实例同时注入两个引擎，因此两个引擎共享同一份键空间、
 * 过期语义与「后端不可用时降级而不报错」的约定。jsplugin 不导入具体
 * 实现，避免把缓存/Redis 依赖带进脚本运行时。
 *
 * 所有方法都必须能安全并发调用；Available 为 false 时脚本侧的 kv.*
 * 调用返回空值而不是错误。
 */
type KVStore interface {
	Available() bool
	Get(key string) ([]byte, bool)
	Set(key string, value []byte, ttl time.Duration) error
	Delete(key string)
	Incr(key string, ttl time.Duration) (int64, error)
}

const (
	// kvKeyPrefix 与 Lua 脚本共用同一键空间：两个引擎共享跨阶段/跨请求
	// 状态，JS 写入的键 Lua 也能读到（反之亦然）。
	// 前缀同时隔离脚本键与 WAF 自身的缓存键（限速计数、挑战会话等）。
	kvKeyPrefix = "owaf:lua:"

	// kvMaxKeyLen / kvMaxValueLen 与 Lua 侧完全一致，避免同一份状态在
	// 两个引擎下出现不同的大小上限。
	kvMaxKeyLen   = 256
	kvMaxValueLen = 64 * 1024

	// kvMaxTTL 是脚本可设置的最长过期时间；kvDefaultTTL 用于未指定 ttl。
	kvMaxTTL     = 24 * time.Hour
	kvDefaultTTL = 5 * time.Minute

	// maxKVCallsPerExecution 限制单次脚本执行的 kv 调用次数。
	//
	// 与 Lua 的 API 调用预算（128 次）保持一致：kv 调用是同步 I/O，
	// 密集循环里的每次调用都可能是一次 Redis 往返，仅靠脚本超时无法
	// 在 Go 回调内部打断。
	maxKVCallsPerExecution = 128
)

// errKVIncrTTL 是 ctx.kv.incr 的 TTL 参数错误，转成脚本异常抛出。
var errKVIncrTTL = fmt.Errorf("jsplugin: ctx.kv.incr ttl must be an integer between 1 and %d seconds", int(kvMaxTTL/time.Second))

/**
 * scriptKVBudget 是单次脚本执行的 kv 调用预算。
 *
 * 每次 fetch 调用新建一份，跨请求不共享；超预算的调用静默降级为空值，
 * 与 Lua 侧「超预算返回空值」的语义一致。
 */
type scriptKVBudget struct {
	remaining int
}

// allow 消耗一次预算；预算耗尽时返回 false。
func (b *scriptKVBudget) allow() bool {
	if b == nil || b.remaining <= 0 {
		return false
	}
	b.remaining--
	return true
}

// scriptKVKey 校验并给脚本键加前缀；键为空或过长时返回 ok=false。
func scriptKVKey(raw string) (string, bool) {
	if raw == "" || len(raw) > kvMaxKeyLen {
		return "", false
	}
	return kvKeyPrefix + raw, true
}

/**
 * kvTTLFromArg 读取可选 TTL 参数（秒）并钳制到允许区间。
 *
 * 非数值、非正数、NaN/Inf 都回退默认 TTL，超过上限钳到上限；与 Lua 的
 * ttlFromArg 完全一致，脚本无需为「ttl 写错」额外分支。
 *
 * @param seconds 脚本给出的 TTL 秒数。
 * @param present 脚本是否显式传了该参数。
 * @return 归一化后的 TTL。
 */
func kvTTLFromArg(seconds float64, present bool) time.Duration {
	if !present || seconds <= 0 || math.IsNaN(seconds) || math.IsInf(seconds, 0) {
		return kvDefaultTTL
	}
	if seconds > float64(kvMaxTTL/time.Second) {
		return kvMaxTTL
	}
	ttl := time.Duration(math.Trunc(seconds)) * time.Second
	if ttl <= 0 {
		return kvDefaultTTL
	}
	return ttl
}

/**
 * kvIncrTTLFromArg 读取 ctx.kv.incr 的可选 TTL 参数（秒）。
 *
 * 省略参数沿用默认值；显式参数必须是 1..86400 的整数，否则返回错误由
 * 调用方转成脚本异常——与 Lua 侧抛错的行为一致，避免笔误被静默钳制。
 *
 * @param seconds 脚本给出的 TTL 秒数。
 * @param present 脚本是否显式传了该参数。
 * @return 归一化后的 TTL 或参数错误。
 */
func kvIncrTTLFromArg(seconds float64, present bool) (time.Duration, error) {
	if !present {
		return kvDefaultTTL, nil
	}
	maxSeconds := float64(kvMaxTTL / time.Second)
	if math.IsNaN(seconds) || math.IsInf(seconds, 0) || seconds < 1 || seconds > maxSeconds || seconds != float64(int64(seconds)) {
		return 0, errKVIncrTTL
	}
	return time.Duration(seconds) * time.Second, nil
}
