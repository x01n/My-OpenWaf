package system

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/cloudwego/hertz/pkg/app"

	"My-OpenWaf/internal/netcfg"
	"My-OpenWaf/internal/store/repository"
)

// netParamsServerQUICUpdate 是 server_quic 组的部分更新体：指针字段区分
// 「未传」与「显式传零值」，组本身为 nil 表示整组不动。
type netParamsServerQUICUpdate struct {
	MaxIdleTimeoutSeconds          *int    `json:"max_idle_timeout_seconds"`
	KeepAlivePeriodSeconds         *int    `json:"keep_alive_period_seconds"`
	MaxIncomingUniStreams          *int64  `json:"max_incoming_uni_streams"`
	MaxIncomingStreams             *int64  `json:"max_incoming_streams"`
	MaxConnections                 *int    `json:"max_connections"`
	InitialStreamReceiveWindow     *int64  `json:"initial_stream_receive_window"`
	MaxStreamReceiveWindow         *int64  `json:"max_stream_receive_window"`
	InitialConnectionReceiveWindow *int64  `json:"initial_connection_receive_window"`
	MaxConnectionReceiveWindow     *int64  `json:"max_connection_receive_window"`
	EnableDatagrams                *bool   `json:"enable_datagrams"`
	InitialPacketSize              *uint16 `json:"initial_packet_size"`
}

// netParamsUpstreamQUICUpdate 是 upstream_quic 组的部分更新体。
type netParamsUpstreamQUICUpdate struct {
	MaxIdleTimeoutSeconds          *int   `json:"max_idle_timeout_seconds"`
	KeepAlivePeriodSeconds         *int   `json:"keep_alive_period_seconds"`
	InitialStreamReceiveWindow     *int64 `json:"initial_stream_receive_window"`
	MaxStreamReceiveWindow         *int64 `json:"max_stream_receive_window"`
	InitialConnectionReceiveWindow *int64 `json:"initial_connection_receive_window"`
	MaxConnectionReceiveWindow     *int64 `json:"max_connection_receive_window"`
	SessionCacheSize               *int   `json:"session_cache_size"`
}

// netParamsTCPUpdate 是 tcp 组的部分更新体。
type netParamsTCPUpdate struct {
	NoDelay                       *bool   `json:"no_delay"`
	Congestion                    *string `json:"congestion"`
	KeepAlive                     *bool   `json:"keep_alive"`
	MaxIncomingConnections        *int    `json:"max_incoming_connections"`
	MaxUpstreamConnectionsPerHost *int    `json:"max_upstream_conns_per_host"`
	MaxWebSocketConnections       *int    `json:"max_websocket_connections"`
}

// netParamsUpdate 是 POST /network-params 的请求体：三组均为可空指针，
// 缺省组保持现有配置不变。
type netParamsUpdate struct {
	ServerQUIC   *netParamsServerQUICUpdate   `json:"server_quic"`
	UpstreamQUIC *netParamsUpstreamQUICUpdate `json:"upstream_quic"`
	TCP          *netParamsTCPUpdate          `json:"tcp"`
}

// GetNetworkParams 读取 network_params 键并返回完整网络参数配置；
// 未配置或存储损坏时回退到与硬编码时代完全一致的默认值。
func GetNetworkParams(repo *repository.SystemSettingsRepo) app.HandlerFunc {
	return func(ctx context.Context, c *app.RequestContext) {
		val, err := repo.Get(netcfg.SettingKeyNetParams)
		if err != nil || val == "" {
			c.JSON(200, netcfg.DefaultConfig())
			return
		}
		c.JSON(200, netcfg.LoadConfig(val))
	}
}

// UpdateNetworkParams 接受部分覆盖 JSON，校验并归一化后写入 network_params
// 键，再触发热重载：监听器指纹变更 → 重建监听、新连接使用新参数。
func UpdateNetworkParams(repo *repository.SystemSettingsRepo, reload func() error) app.HandlerFunc {
	return func(ctx context.Context, c *app.RequestContext) {
		var req netParamsUpdate
		if err := c.BindJSON(&req); err != nil {
			c.JSON(400, map[string]string{"error": "请求体格式无效"})
			return
		}
		cfg := loadNetParams(repo)
		merged, err := applyNetParamsUpdate(cfg, req)
		if err != nil {
			c.JSON(400, map[string]string{"error": err.Error()})
			return
		}
		merged = netcfg.NormalizeConfig(merged)
		data, _ := json.Marshal(merged)
		if err := repo.Set(netcfg.SettingKeyNetParams, string(data)); err != nil {
			c.JSON(500, map[string]string{"error": err.Error()})
			return
		}
		if err := reload(); err != nil {
			c.JSON(500, map[string]interface{}{"error": "config applied but reload failed: " + err.Error(), "config": merged})
			return
		}
		c.JSON(200, merged)
	}
}

// loadNetParams 读取存储中的网络参数配置，缺失或损坏时回退默认值。
func loadNetParams(repo *repository.SystemSettingsRepo) netcfg.Config {
	val, err := repo.Get(netcfg.SettingKeyNetParams)
	if err != nil || val == "" {
		return netcfg.DefaultConfig()
	}
	return netcfg.LoadConfig(val)
}

// applyNetParamsUpdate 把请求中的部分覆盖合并到现有配置：
// 三组分别按指针字段就地覆盖；tcp.congestion 先归一为小写，
// 非法取值直接返回 400（错误信息带原始输入）；其余字段合并后
// 交给 netcfg.ValidateConfig 做严格校验（非法值整体拒绝，不落库）。
func applyNetParamsUpdate(cfg netcfg.Config, req netParamsUpdate) (netcfg.Config, error) {
	if req.ServerQUIC != nil {
		applyServerQUICUpdate(&cfg, req.ServerQUIC)
	}
	if req.UpstreamQUIC != nil {
		applyUpstreamQUICUpdate(&cfg, req.UpstreamQUIC)
	}
	if req.TCP != nil {
		if req.TCP.NoDelay != nil {
			cfg.TCP.NoDelay = *req.TCP.NoDelay
		}
		if req.TCP.Congestion != nil {
			raw := *req.TCP.Congestion
			normalized := netcfg.NormalizeTCPCongestion(raw)
			if normalized == "" {
				return cfg, fmt.Errorf("tcp.congestion must be one of cubic|reno|bbr, got %q", raw)
			}
			cfg.TCP.Congestion = normalized
		}
		if req.TCP.KeepAlive != nil {
			cfg.TCP.KeepAlive = *req.TCP.KeepAlive
		}
		if req.TCP.MaxIncomingConnections != nil {
			cfg.TCP.MaxIncomingConnections = *req.TCP.MaxIncomingConnections
		}
		if req.TCP.MaxUpstreamConnectionsPerHost != nil {
			cfg.TCP.MaxUpstreamConnectionsPerHost = *req.TCP.MaxUpstreamConnectionsPerHost
		}
		if req.TCP.MaxWebSocketConnections != nil {
			cfg.TCP.MaxWebSocketConnections = *req.TCP.MaxWebSocketConnections
		}
	}
	if err := netcfg.ValidateConfig(cfg); err != nil {
		return cfg, err
	}
	return cfg, nil
}

func applyServerQUICUpdate(p *netcfg.Config, u *netParamsServerQUICUpdate) {
	if u.MaxIdleTimeoutSeconds != nil {
		p.ServerQUIC.MaxIdleTimeoutSeconds = *u.MaxIdleTimeoutSeconds
	}
	if u.KeepAlivePeriodSeconds != nil {
		p.ServerQUIC.KeepAlivePeriodSeconds = *u.KeepAlivePeriodSeconds
	}
	if u.MaxIncomingUniStreams != nil {
		p.ServerQUIC.MaxIncomingUniStreams = *u.MaxIncomingUniStreams
	}
	if u.MaxIncomingStreams != nil {
		p.ServerQUIC.MaxIncomingStreams = *u.MaxIncomingStreams
	}
	if u.MaxConnections != nil {
		p.ServerQUIC.MaxConnections = *u.MaxConnections
	}
	if u.InitialStreamReceiveWindow != nil {
		p.ServerQUIC.InitialStreamReceiveWindow = *u.InitialStreamReceiveWindow
	}
	if u.MaxStreamReceiveWindow != nil {
		p.ServerQUIC.MaxStreamReceiveWindow = *u.MaxStreamReceiveWindow
	}
	if u.InitialConnectionReceiveWindow != nil {
		p.ServerQUIC.InitialConnectionReceiveWindow = *u.InitialConnectionReceiveWindow
	}
	if u.MaxConnectionReceiveWindow != nil {
		p.ServerQUIC.MaxConnectionReceiveWindow = *u.MaxConnectionReceiveWindow
	}
	if u.EnableDatagrams != nil {
		p.ServerQUIC.EnableDatagrams = *u.EnableDatagrams
	}
	if u.InitialPacketSize != nil {
		p.ServerQUIC.InitialPacketSize = *u.InitialPacketSize
	}
}

func applyUpstreamQUICUpdate(p *netcfg.Config, u *netParamsUpstreamQUICUpdate) {
	if u.MaxIdleTimeoutSeconds != nil {
		p.UpstreamQUIC.MaxIdleTimeoutSeconds = *u.MaxIdleTimeoutSeconds
	}
	if u.KeepAlivePeriodSeconds != nil {
		p.UpstreamQUIC.KeepAlivePeriodSeconds = *u.KeepAlivePeriodSeconds
	}
	if u.InitialStreamReceiveWindow != nil {
		p.UpstreamQUIC.InitialStreamReceiveWindow = *u.InitialStreamReceiveWindow
	}
	if u.MaxStreamReceiveWindow != nil {
		p.UpstreamQUIC.MaxStreamReceiveWindow = *u.MaxStreamReceiveWindow
	}
	if u.InitialConnectionReceiveWindow != nil {
		p.UpstreamQUIC.InitialConnectionReceiveWindow = *u.InitialConnectionReceiveWindow
	}
	if u.MaxConnectionReceiveWindow != nil {
		p.UpstreamQUIC.MaxConnectionReceiveWindow = *u.MaxConnectionReceiveWindow
	}
	if u.SessionCacheSize != nil {
		p.UpstreamQUIC.SessionCacheSize = *u.SessionCacheSize
	}
}
