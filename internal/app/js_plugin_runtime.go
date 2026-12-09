package app

import (
	"fmt"

	"My-OpenWaf/internal/waf/jsplugin"
)

/**
 * ensureJSPluginEngine 在首次需要时创建进程级 QuickJS 执行器。
 *
 * 脚本代次为空时绝不关闭现有执行器：已经捕获了旧快照的请求仍要执行其中的脚本，
 * 提前销毁会让这些请求失去脚本能力。
 *
 * kv 是脚本 ctx.kv 的存储后端。执行器只在创建时接收该依赖，因此所有创建
 * 入口都必须注入同一个 RedisKV；否则一旦某个入口先创建了执行器，后续
 * 生产脚本将永远拿到 kv.available() == false。
 *
 * @param current 当前已持有的执行器。
 * @param scripts 本次快照编译出的脚本集合。
 * @param kv 脚本 KV 后端，nil 表示不启用。
 * @param poolSize QuickJS 执行槽数量；0 表示使用 jsplugin 内置默认值。
 * @return 可用的执行器。
 */
func ensureJSPluginEngine(current *jsplugin.Engine, scripts []*jsplugin.Script, kv jsplugin.KVStore, poolSize int) (*jsplugin.Engine, error) {
	if len(scripts) == 0 || current != nil {
		return current, nil
	}
	created, err := jsplugin.NewEngine(jsplugin.EngineOptions{KV: kv, PoolSize: poolSize})
	if err != nil {
		return nil, fmt.Errorf("create js plugin engine: %w", err)
	}
	return created, nil
}

/**
 * ensureJSPluginEngineForDryRun 为管理端 dry-run 端点惰性创建进程级执行器，
 * 即使当前快照里没有任何启用的脚本也要能跑。
 *
 * 执行器与生产路径使用同一份装配（含 KV 后端），因为管理端先访问
 * dry-run/validate 时创建的正是后续生产复用的那个实例；KV 隔离由
 * jsplugin 执行期的 dry-run 入口完成（ctx.kv 整体不可用），不靠这里
 * 省略后端实现。
 *
 * 调用方必须把创建过程与 reload、shutdown 串行化，否则会与热替换竞争。
 *
 * @param current 当前已持有的执行器。
 * @param kv 脚本 KV 后端，nil 表示不启用。
 * @param poolSize QuickJS 执行槽数量；0 表示使用 jsplugin 内置默认值。
 * @return 可用的 JS 插件执行器。
 */
func ensureJSPluginEngineForDryRun(current *jsplugin.Engine, kv jsplugin.KVStore, poolSize int) (*jsplugin.Engine, error) {
	if current != nil {
		return current, nil
	}
	created, err := jsplugin.NewEngine(jsplugin.EngineOptions{KV: kv, PoolSize: poolSize})
	if err != nil {
		return nil, fmt.Errorf("create js plugin engine for dry-run: %w", err)
	}
	return created, nil
}
