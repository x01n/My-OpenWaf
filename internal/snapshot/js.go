package snapshot

import (
	"context"
	"fmt"
	"strconv"
	"time"

	"gorm.io/gorm"

	"My-OpenWaf/internal/store"
	"My-OpenWaf/internal/waf/jsplugin"
)

// loadJSPlugins 读取启用的 JavaScript 脚本并编译。
//
// fail-open 脚本的编译错误只记录诊断；fail-closed 脚本编译失败时载入固定失败守卫，
// 使其他脚本仍可随 snapshot 原子发布，同时确保该脚本命中的请求不会静默放行。
// 两个阶段使用同一守卫源码：执行期仍按阶段过滤脚本，错误的阶段永远不会被宿主调用。
const jsFailClosedBuildGuardSource = `export default {
  fetch() {
    throw new Error("jsplugin: fail-closed build guard")
  }
}`

const jsMaxTimeoutMS = 1000

// JSPluginErrorKey 返回 JSPluginErrors 使用的稳定脚本标识。
func JSPluginErrorKey(id uint) string {
	return strconv.FormatUint(uint64(id), 10)
}

func loadJSPlugins(db *gorm.DB) ([]*jsplugin.Script, map[string]string, error) {
	if !db.Migrator().HasTable(&store.JSPlugin{}) {
		return nil, nil, nil
	}
	var rows []store.JSPlugin
	if err := db.Where("enabled = ?", true).
		Order("stage ASC, priority ASC, id ASC").
		Find(&rows).Error; err != nil {
		return nil, nil, err
	}
	if len(rows) == 0 {
		return nil, nil, nil
	}
	var validationEngine *jsplugin.Engine
	if jsplugin.RuntimeAvailable() {
		var err error
		validationEngine, err = jsplugin.NewEngine(jsplugin.EngineOptions{PoolSize: 1})
		if err != nil {
			return nil, nil, fmt.Errorf("create JavaScript snapshot validation engine: %w", err)
		}
		defer validationEngine.Close()
	}

	scripts := make([]*jsplugin.Script, 0, len(rows))
	var errs map[string]string
	addError := func(id uint, message string) {
		if errs == nil {
			errs = make(map[string]string)
		}
		errs[JSPluginErrorKey(id)] = message
	}
	for i := range rows {
		row := &rows[i]
		// 阶段白名单由 jsplugin.ValidStage 统一判定：request/post/response
		// 之外，review（拦截复核）脚本同样搭载到快照供引擎的复核回调查找。
		if !jsplugin.ValidStage(row.Stage) {
			addError(row.ID, fmt.Sprintf("unsupported stage %s (want %s, %s, %s or review)", row.Stage, store.JSStageRequest, store.JSStagePost, store.JSStageResponse))
			continue
		}
		if row.FailureMode != store.JSFailureModeOpen && row.FailureMode != store.JSFailureModeClosed {
			addError(row.ID, fmt.Sprintf("unsupported failure mode %s (want %s or %s)", row.FailureMode, store.JSFailureModeOpen, store.JSFailureModeClosed))
			continue
		}
		options := jsplugin.ScriptOptions{Name: row.Name}
		if row.SiteID != nil {
			options.SiteIDs = []uint{*row.SiteID}
		}
		metadata := jsplugin.ScriptMetadata{
			ID:          row.ID,
			Stage:       row.Stage,
			Priority:    row.Priority,
			FailureMode: row.FailureMode,
			SiteID:      row.SiteID,
		}
		if row.TimeoutMS < 0 || row.TimeoutMS > jsMaxTimeoutMS {
			addError(row.ID, fmt.Sprintf("timeout_ms must be between 0 and %d", jsMaxTimeoutMS))
			if row.FailureMode == store.JSFailureModeClosed {
				guard, guardErr := jsplugin.CompileWithMetadata(row.Name, jsFailClosedBuildGuardSource, options, metadata)
				if guardErr != nil {
					return nil, errs, fmt.Errorf("compile fail-closed JavaScript plugin guard %d (%s): %w", row.ID, row.Name, guardErr)
				}
				scripts = append(scripts, guard)
			}
			continue
		}
		if row.TimeoutMS > 0 {
			options.Timeout = time.Duration(row.TimeoutMS) * time.Millisecond
		}
		script, err := jsplugin.CompileWithMetadata(row.Name, row.Source, options, metadata)
		if err == nil && validationEngine != nil {
			siteID := uint(0)
			if row.SiteID != nil {
				siteID = *row.SiteID
			}
			var requirementErr error
			switch row.Stage {
			case store.JSStageResponse:
				var respPlan jsplugin.ResponseMutationPlan
				respPlan, requirementErr = validationEngine.ValidateResponse(context.Background(), script, jsplugin.CanonicalValidationResponse(siteID))
				if requirementErr == nil {
					requirementErr = jsplugin.ValidateResponseMutationPlan(respPlan)
				}
			case store.JSStagePost:
				// post 与 request 共用请求快照与 MutationPlan 契约，但阶段名
				// 必须按真实值传入：用 request 入口会因阶段不匹配拒绝脚本，
				// 已启用的 post 脚本将永远进不了快照（漏放）。
				var plan jsplugin.MutationPlan
				plan, requirementErr = validationEngine.ValidatePost(context.Background(), script, jsplugin.CanonicalValidationRequest(siteID))
				if requirementErr == nil {
					requirementErr = jsplugin.ValidateMutationPlan(plan)
				}
			case jsplugin.StageReview:
				var plan jsplugin.MutationPlan
				plan, requirementErr = validationEngine.ValidateReview(context.Background(), script, jsplugin.CanonicalValidationRequest(siteID))
				if requirementErr == nil {
					requirementErr = jsplugin.ValidateMutationPlan(plan)
				}
			default:
				var plan jsplugin.MutationPlan
				plan, requirementErr = validationEngine.Validate(context.Background(), script, jsplugin.CanonicalValidationRequest(siteID))
				if requirementErr == nil {
					requirementErr = jsplugin.ValidateMutationPlan(plan)
				}
			}
			err = requirementErr
		}
		if err != nil {
			addError(row.ID, err.Error())
			if row.FailureMode == store.JSFailureModeClosed {
				guard, guardErr := jsplugin.CompileWithMetadata(row.Name, jsFailClosedBuildGuardSource, options, metadata)
				if guardErr != nil {
					return nil, errs, fmt.Errorf("compile fail-closed JavaScript plugin guard %d (%s): %w", row.ID, row.Name, guardErr)
				}
				scripts = append(scripts, guard)
			}
			continue
		}
		scripts = append(scripts, script)
	}
	return scripts, errs, nil
}
