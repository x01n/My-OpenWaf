package migrations

import (
	"encoding/json"
	"fmt"
	"strings"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const (
	tlsDefaultALPNMergeMigrationKey = "migration_v16_tls_default_alpn_merge"
	migrateSettingKeyNetworkConfig  = "network_config"
	migrateSettingKeyTLSDefault     = "tls_default_config"
)

/**
 * V16MergeTLSDefaultALPNIntoNetwork 把旧版 tls_default_config.default_alpn 前移到
 * network_config.default_alpn。
 *
 * 旧版两个管理页都能写 default_alpn，但数据面只认 TLS 页的显式值，网络页的值
 * 会被静默压过。合并后 default_alpn 只在 network_config 保留一处：
 *   - 仅当 network_config 的值缺失或为空时才覆盖，避免压掉用户已写的网络值；
 *   - 迁移完成后删除 tls_default_config 中的旧字段，避免出现第二配置源；
 *   - 以 system_settings 标记行做一次性判定，重复执行不改变任何数据。
 *
 * 允许失败后重试：任何一步报错都不会写入标记，下次启动按同样的幂等规则重跑。
 *
 * @param db 主库句柄。
 * @return 迁移错误；调用方决定是否阻塞启动。
 */
func V16MergeTLSDefaultALPNIntoNetwork(db *gorm.DB) error {
	if !db.Migrator().HasTable(&migrationSystemSetting{}) {
		return nil
	}

	return db.Transaction(func(tx *gorm.DB) error {
		var marker migrationSystemSetting
		markerQuery := tx.Where(clause.Eq{
			Column: clause.Column{Name: "key"},
			Value:  tlsDefaultALPNMergeMigrationKey,
		}).Limit(1).Find(&marker)
		if markerQuery.Error != nil {
			return fmt.Errorf("failed to load tls default_alpn merge marker: %w", markerQuery.Error)
		}
		if markerQuery.RowsAffected > 0 {
			return nil
		}

		tlsRaw, err := loadMigrationSettingValue(tx, migrateSettingKeyTLSDefault)
		if err != nil {
			return err
		}
		if strings.TrimSpace(tlsRaw) != "" {
			if err := mergeTLSDefaultALPNSetting(tx, tlsRaw); err != nil {
				return err
			}
		}

		if err := tx.Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "key"}},
			DoNothing: true,
		}).Create(&migrationSystemSetting{
			Key:   tlsDefaultALPNMergeMigrationKey,
			Value: "true",
		}).Error; err != nil {
			return fmt.Errorf("failed to store tls default_alpn merge marker: %w", err)
		}
		return nil
	})
}

/**
 * mergeTLSDefaultALPNSetting 读取一份 tls_default_config JSON，完成值前移与旧字段清理。
 *
 * 存在 `default_alpn` 键就一定会删掉它，空白值同理，避免旧字段借空值继续存活；
 * 仅当 network_config 的值为空时才写入迁移值。
 */
func mergeTLSDefaultALPNSetting(tx *gorm.DB, tlsRaw string) error {
	tlsCfg := make(map[string]json.RawMessage)
	if err := json.Unmarshal([]byte(tlsRaw), &tlsCfg); err != nil {
		return fmt.Errorf("failed to decode tls_default_config: %w", err)
	}

	rawTLSALPN, hasTLSALPN := tlsCfg["default_alpn"]
	if !hasTLSALPN {
		return nil
	}
	tlsALPN := normalizeMigrationALPN(migrationJSONString(rawTLSALPN))

	networkRaw, err := loadMigrationSettingValue(tx, migrateSettingKeyNetworkConfig)
	if err != nil {
		return err
	}
	networkCfg := make(map[string]json.RawMessage)
	if strings.TrimSpace(networkRaw) != "" {
		if err := json.Unmarshal([]byte(networkRaw), &networkCfg); err != nil {
			return fmt.Errorf("failed to decode network_config: %w", err)
		}
	}

	if tlsALPN != "" && strings.TrimSpace(migrationJSONString(networkCfg["default_alpn"])) == "" {
		encoded, err := json.Marshal(tlsALPN)
		if err != nil {
			return fmt.Errorf("failed to encode network default_alpn: %w", err)
		}
		networkCfg["default_alpn"] = encoded
		if err := saveMigrationSettingValue(tx, migrateSettingKeyNetworkConfig, networkCfg); err != nil {
			return err
		}
	}

	delete(tlsCfg, "default_alpn")
	return saveMigrationSettingValue(tx, migrateSettingKeyTLSDefault, tlsCfg)
}

func loadMigrationSettingValue(tx *gorm.DB, key string) (string, error) {
	var row migrationSystemSetting
	query := tx.Where(clause.Eq{
		Column: clause.Column{Name: "key"},
		Value:  key,
	}).Limit(1).Find(&row)
	if query.Error != nil {
		return "", fmt.Errorf("failed to load system setting %q: %w", key, query.Error)
	}
	return row.Value, nil
}

func saveMigrationSettingValue(tx *gorm.DB, key string, value map[string]json.RawMessage) error {
	data, err := json.Marshal(value)
	if err != nil {
		return fmt.Errorf("failed to encode system setting %q: %w", key, err)
	}
	if err := tx.Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "key"}},
		DoUpdates: clause.Assignments(map[string]any{"value": string(data)}),
	}).Create(&migrationSystemSetting{Key: key, Value: string(data)}).Error; err != nil {
		return fmt.Errorf("failed to save system setting %q: %w", key, err)
	}
	return nil
}

// migrationJSONString 取出 JSON 字符串值；缺省、null 与非字符串一律按空串处理。
func migrationJSONString(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var value string
	if err := json.Unmarshal(raw, &value); err != nil {
		return ""
	}
	return value
}

/**
 * normalizeMigrationALPN 归一化 ALPN 列表（小写、去空白、去重、保序）。
 *
 * migrations 包不能 import internal/snapshot（snapshot 依赖 store，会形成循环），
 * 因此这里保留一份最小实现，只求与 snapshot.NormalizeALPNList 结果一致。
 */
func normalizeMigrationALPN(raw string) string {
	seen := make(map[string]struct{})
	out := make([]string, 0, 3)
	for _, item := range strings.Split(raw, ",") {
		proto := strings.ToLower(strings.TrimSpace(item))
		if proto == "" {
			continue
		}
		if _, ok := seen[proto]; ok {
			continue
		}
		seen[proto] = struct{}{}
		out = append(out, proto)
	}
	return strings.Join(out, ",")
}
