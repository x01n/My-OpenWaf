package store

import (
	"time"

	"gorm.io/gorm"
)

// JS 插件的执行阶段。
//
// request 在 WAF 检测之前执行，可改写请求并短路检测；post 在全部内置检测
// 之后执行，能读到内置判定，核心用途是对误报放行与改写响应；response 在
// 上游响应到手后执行。三者共用同一份编译与执行语义，只有执行期入口不同。
const (
	JSStageRequest  = "request"
	JSStagePost     = "post"
	JSStageResponse = "response"
)

// JS 插件遇到执行错误时的处理模式。
const (
	JSFailureModeOpen   = "fail_open"
	JSFailureModeClosed = "fail_closed"
)

// JSPlugin 是一段用户自定义的 JavaScript 边缘脚本配置。
//
// 字段只描述持久化契约，不包含具体 JavaScript runtime 的执行语义。
// 默认值和字段取值校验由上层 handler 或运行时负责。
type JSPlugin struct {
	ID        uint           `gorm:"primaryKey" json:"id"`
	CreatedAt time.Time      `json:"created_at"`
	UpdatedAt time.Time      `json:"updated_at"`
	DeletedAt gorm.DeletedAt `gorm:"index" json:"-"`

	Name   string `gorm:"size:128;not null" json:"name"`
	Source string `gorm:"type:text;not null" json:"source"`

	Enabled  bool  `json:"enabled"`
	Priority int   `json:"priority"`
	SiteID   *uint `gorm:"index" json:"site_id"`

	Stage       string `gorm:"size:16;not null;index" json:"stage"`
	FailureMode string `gorm:"size:16;not null" json:"failure_mode"`
	TimeoutMS   int    `json:"timeout_ms"`
	Description string `gorm:"size:512" json:"description"`
}

func (JSPlugin) TableName() string { return "js_plugins" }
