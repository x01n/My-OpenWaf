package store

import (
	"fmt"
	"log/slog"

	"My-OpenWaf/internal/store/access"
	"My-OpenWaf/internal/store/approute"
	"My-OpenWaf/internal/store/auth"
	"My-OpenWaf/internal/store/cve"
	"My-OpenWaf/internal/store/falsepositive"
	"My-OpenWaf/internal/store/iplist"
	"My-OpenWaf/internal/store/luaplugin"
	"My-OpenWaf/internal/store/migrations"
	"My-OpenWaf/internal/store/owasp"
	"My-OpenWaf/internal/store/threatintel"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// AutoMigrate 为全部领域模型应用表结构。
func AutoMigrate(db *gorm.DB) error {
	// 先跑数据迁移
	if err := migrations.V2MigrateSingleSite(db); err != nil {
		return err
	}
	if err := migrations.V10MigrateSiteXFFModes(db); err != nil {
		return err
	}
	if err := migrations.V3MigrateLegacyRulePhases(db); err != nil {
		return err
	}
	if err := migrations.V4MigrateRecordedResourceQueryString(db); err != nil {
		return err
	}
	if err := migrations.V5MigrateSiteTLSInheritanceDefaults(db); err != nil {
		return err
	}
	if err := migrations.V6MigrateSiteTLSMinVersionInheritance(db); err != nil {
		return err
	}
	if err := migrations.V11MigrateSiteAntiReplayInheritance(db); err != nil {
		return err
	}
	// 必须在 AutoMigrate 之前：AutoMigrate 会创建 ux_recorded_res_dedup 唯一索引，
	// 而旧库的 dedup_key 尚未回填，先建索引会因重复值冲突而失败。
	if err := migrations.V8MigrateRecordedResourceDedupKey(db); err != nil {
		return err
	}

	// 再应用表结构迁移
	if err := db.AutoMigrate(
		&Certificate{},
		&Policy{},
		&Rule{},
		&Site{},
		&SiteListener{},
		&SystemSettings{},
		&auth.AdminAPIKey{},
		&ConfigRevision{},
		&auth.AdminAccount{},
		&auth.RefreshToken{},

		&iplist.IPListEntry{},
		&auth.TokenBlacklist{},
		&auth.LoginAttempt{},
		&auth.ActiveSession{},

		&owasp.OWASPRuleCatalog{},
		&owasp.PolicyOWASPRuleConfig{},
		&cve.CVERuleRecord{},
		&cve.CVERuleScopeOverride{},
		&cve.CVESyncLog{},
		&approute.ApplicationRouteRule{},
		&approute.RecordedResource{},

		&access.SiteAccessConfig{},
		&access.AccessProvider{},
		&access.AccessUser{},
		&access.AccessPathRule{},
		&access.AccessSession{},

		&threatintel.ThreatIntelFeed{},
		&threatintel.ThreatIntelSyncLog{},
		&falsepositive.FalsePositiveReport{},

		&luaplugin.LuaPlugin{},
		&JSPlugin{},
	); err != nil {
		return err
	}
	if err := migrations.V9EnsureDefaultPolicy(db); err != nil {
		return err
	}

	// cve_rules 由 cve.CVERuleModel（internal/waf/cve/feed.go）定义，不在
	// AutoMigrate 的模型清单里；启动期的 CVE catalog reconcile 会立刻写入
	// 该表，因此必须在 reconcile 之前补齐列。
	if err := migrations.V13MigrateCVERuleReferences(db); err != nil {
		return err
	}

	// 访问控制表的建表与索引补齐，均为新表，幂等执行。
	if err := migrations.V7MigrateAccessControl(db); err != nil {
		return err
	}

	// 规则级频次/验证码有效期三列：AutoMigrate 已经覆盖，这里补一次幂等
	// 修复，保证按历史顺序执行或跳过 AutoMigrate 步骤的库也能拿到列。
	if err := migrations.V15MigrateAPIKeyOwner(db); err != nil {
		return err
	}
	if err := migrations.V14MigrateRuleExecutionParams(db); err != nil {
		return err
	}

	// default_alpn 双写点合并：仅在 network_config 未显式设置时把
	// tls_default_config 的旧值前移。该字段已不再被数据面读取，失败只记录
	// 日志并继续启动，下次按幂等规则重跑。
	if err := migrations.V16MergeTLSDefaultALPNIntoNetwork(db); err != nil {
		slog.Warn("migrate tls default_alpn into network_config failed", slog.Any("err", err))
	}

	// V6 与 V11 同时依赖 legacy sites 表和 system_settings 标记表。
	// 在表结构迁移之后再跑一次，可覆盖那些在「表结构迁移之前的数据迁移」
	// 阶段还没有 system_settings 的旧库。
	if err := migrations.V6MigrateSiteTLSMinVersionInheritance(db); err != nil {
		return err
	}
	return migrations.V11MigrateSiteAntiReplayInheritance(db)
}

// AutoMigrateLogs 完成日志库结构迁移，并同步回填历史指纹摘要。
// 测试与小库使用该入口；生产启动请用 AutoMigrateLogsDeferred。
func AutoMigrateLogs(db *gorm.DB) error {
	return autoMigrateLogs(db, true)
}

/**
 * AutoMigrateLogsDeferred 与 AutoMigrateLogs 的结构迁移完全一致，但把历史
 * 指纹回填放到后台执行。
 *
 * 13GB / 1310 万行的日志库回填会持续数十秒，放在启动关键路径会把 readyz
 * 阻塞同样时长。回填幂等且带完成标记，进程中途退出后下次启动会续跑。
 *
 * @param db 日志库句柄。
 * @return 结构迁移错误；后台回填错误通过日志上报。
 */
func AutoMigrateLogsDeferred(db *gorm.DB) error {
	return autoMigrateLogs(db, false)
}

func autoMigrateLogs(db *gorm.DB, syncBackfill bool) error {
	if err := db.AutoMigrate(
		&SecurityEvent{},
		&AccessLog{},
		&DropEvent{},
		&BotScoreLog{},
	); err != nil {
		return err
	}
	// 列与索引的补齐是元数据操作，可放在启动关键路径。
	if err := migrations.V12EnsureAccessLogFingerprintKey(db); err != nil {
		return err
	}
	if err := migrations.V13MigrateSecurityEventRuleInfo(db); err != nil {
		return err
	}
	// 老库上残留的空闲索引只会放大写入成本，AutoMigrate 不会删除它们。
	if err := migrations.V14MigrateAccessLogIndexTrim(db); err != nil {
		return err
	}
	if syncBackfill {
		return migrations.V12BackfillAccessLogFingerprintKey(db)
	}
	// 回填排在全部结构迁移之后：后台 goroutine 与 GORM Migrator 共用同一
	// 会话会竞争 Statement，独立 Session 隔离两者的链式状态。
	background := db.Session(&gorm.Session{NewDB: true})
	migrations.V12StartAccessLogFingerprintBackfill(background, func(err error) {
		slog.Error("log fingerprint backfill failed", slog.Any("err", err))
	})
	return nil
}

func BumpRevision(db *gorm.DB) error {
	seed := ConfigRevision{ID: 1, Revision: 0}
	if err := db.Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "id"}},
		DoNothing: true,
	}).Create(&seed).Error; err != nil {
		return err
	}

	result := db.Model(&ConfigRevision{}).
		Where("id = ?", seed.ID).
		UpdateColumn("revision", gorm.Expr("revision + ?", 1))
	if result.Error != nil {
		return result.Error
	}
	if result.RowsAffected != 1 {
		return fmt.Errorf("config revision row %d was not updated", seed.ID)
	}
	return nil
}

func CurrentRevision(db *gorm.DB) (uint64, error) {
	var cr ConfigRevision
	if err := db.FirstOrCreate(&cr, ConfigRevision{ID: 1}).Error; err != nil {
		return 0, err
	}
	return cr.Revision, nil
}
