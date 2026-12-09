package engine

import "My-OpenWaf/internal/waf/bot/geoip"

/**
 * GeoResolver 返回当前挂载的 GeoIP 解析器，未配置时为 nil。
 *
 * 解析器同时是 bot 评分与脚本环境的数据源：两者必须看到同一份库与同一份
 * 热更新，否则同一请求在 bot 评分与脚本里会得到不同的国家/城市。读取走
 * 阶段依赖的原子快照，与请求路径上的使用方式一致。
 *
 * 该访问器只读，供数据面在请求早期构造脚本环境时取用；Engine 的其他字段
 * 仍保持封装，不因此扩大对外可变面。
 *
 * @return 已挂载的 GeoIP 解析器或 nil。
 */
func (e *Engine) GeoResolver() *geoip.MaxMindResolver {
	if e == nil {
		return nil
	}
	deps := e.loadPhaseDeps()
	if deps == nil {
		return nil
	}
	return deps.geoResolver
}
