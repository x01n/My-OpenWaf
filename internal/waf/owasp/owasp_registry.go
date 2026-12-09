package owasp

import (
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"

	"My-OpenWaf/internal/store/owasp"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// OWASPRule 表示一条颗粒化的 OWASP 检测规则，拥有独立的 ID、类别与启停开关，
// 每条规则封装一个检测函数。
type OWASPRule struct {
	ID          string // 示例："OWASP-SQLI-001"
	Category    string // 示例："sqli"
	Name        string // 示例："SQL Union Injection"
	Description string
	Enabled     bool // 默认 true
	CheckFunc   func(input string) (score int, matched bool, desc string)
}

// OWASPRuleOverride 保存存放在 ProtectionConfig 中的规则级配置。
type OWASPRuleOverride struct {
	Enabled      *bool    `json:"enabled,omitempty"`
	Whitelist    []string `json:"whitelist,omitempty"`    // 路径白名单——命中的路径跳过本规则
	Action       string   `json:"action,omitempty"`       // 规则级动作覆盖（如 block、log、captcha、redirect 等）
	StatusCode   int      `json:"status_code,omitempty"`  // 规则级状态码覆盖
	RedirectTo   string   `json:"redirect_to,omitempty"`  //  规则级重定向覆盖
	CaptchaType  string   `json:"captcha_type,omitempty"` // 规则级 Captcha 类型覆盖
	Sensitivity  string   `json:"sensitivity,omitempty"`  // 规则级 OWASP 级别（如 strict、high、medium）
	CiscoASAMode string   `json:"cisco_asa_mode,omitempty"`
}

// OWASPRuleRegistry 是全部颗粒化 OWASP 规则的并发安全注册表。
type OWASPRuleRegistry struct {
	rules map[string]*OWASPRule
	mu    sync.RWMutex
}

// DefaultOWASPRegistry 是全局单例规则注册表。
var DefaultOWASPRegistry = &OWASPRuleRegistry{
	rules: make(map[string]*OWASPRule),
}

// Register 向注册表新增一条规则。
func (r *OWASPRuleRegistry) Register(rule *OWASPRule) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.rules[rule.ID] = rule
}

// Get 按 ID 返回规则。
func (r *OWASPRuleRegistry) Get(id string) (*OWASPRule, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	rule, ok := r.rules[id]
	return rule, ok
}

// All 返回全部已注册规则的快照。
func (r *OWASPRuleRegistry) All() []*OWASPRule {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]*OWASPRule, 0, len(r.rules))
	for _, rule := range r.rules {
		out = append(out, rule)
	}
	return out
}

// AllByCategory 返回指定类别下的全部规则。
func (r *OWASPRuleRegistry) AllByCategory(category string) []*OWASPRule {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var out []*OWASPRule
	for _, rule := range r.rules {
		if rule.Category == category {
			out = append(out, rule)
		}
	}
	return out
}

// Count 返回已注册规则总数。
func (r *OWASPRuleRegistry) Count() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.rules)
}

// IsRuleEnabled 按覆盖配置判断指定规则是否启用。
// 无覆盖配置时采用规则自身的 Enabled 默认值。
func IsRuleEnabled(ruleID string, overrides map[string]OWASPRuleOverride) bool {
	if ov, ok := overrides[ruleID]; ok && ov.Enabled != nil {
		return *ov.Enabled
	}
	// 回查注册表默认值
	if rule, ok := DefaultOWASPRegistry.Get(ruleID); ok {
		return rule.Enabled
	}
	return true // 未知规则默认启用
}

/**
 * maxWhitelistPathDecodeRounds 限制白名单匹配前的百分号解码轮数。
 * 请求路径（reqCtx.Path 来自 URI().PathOriginal()）保留原始百分号编码，
 * 若只做一次解码，%252e%252e 这类双重编码仍可绕过穿越检查。
 */
const maxWhitelistPathDecodeRounds = 3

/**
 * decodePathPercentOnce 就地解码一轮 %XX 序列，返回解码结果与是否发生过解码。
 * 与 url.PathUnescape 不同：遇到非法的 % 序列不报错、原样保留，
 * 因为白名单判定必须对畸形路径给出确定结论，而不是因解析失败而放行。
 */
func decodePathPercentOnce(p string) (string, bool) {
	if !strings.Contains(p, "%") {
		return p, false
	}
	var b strings.Builder
	b.Grow(len(p))
	changed := false
	for i := 0; i < len(p); i++ {
		if p[i] == '%' && i+2 < len(p) && isHexByte(p[i+1]) && isHexByte(p[i+2]) {
			hi := unhexNibble(p[i+1])
			lo := unhexNibble(p[i+2])
			b.WriteByte(hi<<4 | lo)
			i += 2
			changed = true
			continue
		}
		b.WriteByte(p[i])
	}
	return b.String(), changed
}

/**
 * unhexNibble 将单个十六进制字符转为数值，调用前必须已通过 isHexByte 校验。
 */
func unhexNibble(b byte) byte {
	switch {
	case b >= '0' && b <= '9':
		return b - '0'
	case b >= 'a' && b <= 'f':
		return b - 'a' + 10
	default:
		return b - 'A' + 10
	}
}

/**
 * pathEscapesWhitelistPrefix 判断路径在解码后是否含有可跳出白名单前缀的构造。
 * 白名单只应豁免它字面声明的子树；一旦路径里出现 ".." 段或 NUL 截断，
 * 前缀匹配就不再能证明请求真的落在该子树内，此时必须拒绝豁免。
 */
func pathEscapesWhitelistPrefix(decoded string) bool {
	if strings.IndexByte(decoded, 0) >= 0 {
		return true
	}
	// 反斜杠在部分上游（IIS/Windows 路径）等价于分隔符，一并按段切分。
	for _, seg := range strings.FieldsFunc(decoded, func(r rune) bool { return r == '/' || r == '\\' }) {
		// 去掉空白后若整段只由两个以上的 "." 组成，视为穿越。
		// 覆盖 ".."、".. "、"..."（部分上游会把尾随点丢弃后还原成 ".."）等变体。
		trimmed := strings.Trim(seg, " \t")
		if len(trimmed) >= 2 && strings.Trim(trimmed, ".") == "" {
			return true
		}
	}
	return false
}

/**
 * normalizePathForMatch 归一化路径/白名单条目用于比较：
 * 去空白、统一小写、补前导 "/"、去掉尾随 "/"（根路径保持 "/"）。
 * 大小写在两侧同时归一化，避免出现"条目大写不生效、请求大写却生效"的不对称。
 */
func normalizePathForMatch(p string) string {
	p = strings.ToLower(strings.TrimSpace(p))
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	if p == "/" {
		return p
	}
	return strings.TrimSuffix(p, "/")
}

/**
 * decodePathForMatch 反复解码百分号编码，返回用于白名单匹配的归一化路径，
 * 以及路径是否出现穿越/截断构造。任一解码轮次出现穿越即判定为穿越。
 */
func decodePathForMatch(path string) (normalized string, escapes bool) {
	current := path
	if pathEscapesWhitelistPrefix(current) {
		escapes = true
	}
	for i := 0; i < maxWhitelistPathDecodeRounds; i++ {
		decoded, changed := decodePathPercentOnce(current)
		if !changed {
			return normalizePathForMatch(current), escapes
		}
		current = decoded
		if pathEscapesWhitelistPrefix(current) {
			escapes = true
		}
	}
	// 解码轮数用尽仍能继续解码：无法证明剩余层级里没有穿越构造，
	// 因此按穿越处理（fail closed），拒绝带边界的白名单豁免。
	if _, changed := decodePathPercentOnce(current); changed {
		escapes = true
	}
	return normalizePathForMatch(current), escapes
}

/**
 * IsPathWhitelisted 判断请求路径是否命中某规则的路径白名单。
 *
 * 匹配语义（条目与请求路径均先归一化再比较）：
 *   - "*"：豁免全部路径，是唯一可跳过穿越检查的条目，因为它本就没有前缀边界。
 *   - 末尾带 "*"（如 "/static/*"）：前缀匹配，"/static/*" 同时命中 "/static" 自身。
 *   - 其余条目：精确匹配，不做隐式前缀扩展。
 *
 * 边界约束：
 *   - 空条目（"" 或纯空白）被忽略，不再退化成"豁免根路径"。
 *   - 请求路径先做多轮百分号解码；若解码后出现 ".." 段或 NUL 字节，
 *     则拒绝除 "*" 以外的一切豁免，防止 "/static/../admin" 借白名单绕过检测。
 */
func IsPathWhitelisted(ruleID, path string, overrides map[string]OWASPRuleOverride) bool {
	ov, ok := overrides[ruleID]
	if !ok || len(ov.Whitelist) == 0 {
		return false
	}
	return MatchPathList(path, ov.Whitelist)
}

/**
 * MatchPathList 判断请求路径是否命中路径条目列表。
 *
 * 匹配语义与边界约束与 IsPathWhitelisted 完全一致（见其文档注释），
 * 本函数是其纯匹配部分，供 IsPathWhitelisted 与按 phase 跳过检测复用，
 * 以免两处各自实现路径匹配而遗漏穿越防护。
 *
 * @param path    请求原始路径（保留原始百分号编码）。
 * @param entries 路径条目列表，空列表恒不命中。
 * @return 命中任一条目为 true。
 */
func MatchPathList(path string, entries []string) bool {
	if len(entries) == 0 {
		return false
	}
	np, escapes := decodePathForMatch(path)
	for _, wpRaw := range entries {
		wp := strings.TrimSpace(wpRaw)
		if wp == "" {
			// 空条目不表达任何路径，忽略以免误豁免根路径。
			continue
		}
		if wp == "*" {
			return true
		}
		if escapes {
			// 路径可跳出任何字面前缀，带边界的条目一律不豁免。
			continue
		}

		isWildcard := strings.HasSuffix(wp, "*")
		rawPrefix := strings.TrimSuffix(wp, "*")
		isTreeWildcard := isWildcard && strings.HasSuffix(strings.TrimSpace(rawPrefix), "/")
		prefix, entryEscapes := decodePathForMatch(rawPrefix)
		if entryEscapes {
			// 白名单自身包含穿越或截断构造时不产生豁免。
			continue
		}
		if isWildcard {
			// 保留 "/static/*" 与 "/static*" 的区别：前者只覆盖 /static 子树，
			// 后者是字面前缀，连 /static-public 也覆盖。
			if isTreeWildcard && prefix != "/" {
				prefix += "/"
			}
			if prefix == "/" {
				return true
			}
			if isTreeWildcard {
				if np == strings.TrimSuffix(prefix, "/") || strings.HasPrefix(np, prefix) {
					return true
				}
				continue
			}
			if strings.HasPrefix(np, prefix) {
				return true
			}
			continue
		}
		if np == prefix {
			return true
		}
	}
	return false
}

// ParseOWASPRulesConfig 把 JSON 字符串解析为覆盖映射。
func ParseOWASPRulesConfig(raw string) map[string]OWASPRuleOverride {
	if raw == "" || raw == "{}" {
		return nil
	}
	var m map[string]OWASPRuleOverride
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		return nil
	}
	return m
}

// SerializeOWASPRulesConfig 把覆盖映射序列化为 JSON 字符串。
func SerializeOWASPRulesConfig(m map[string]OWASPRuleOverride) string {
	if len(m) == 0 {
		return "{}"
	}
	b, err := json.Marshal(m)
	if err != nil {
		return "{}"
	}
	return string(b)
}

// ShouldSkipRule 合并「启用检查」与「路径白名单检查」。
// 若该规则对给定请求路径应被跳过则返回 true。
func ShouldSkipRule(ruleID, path string, overrides map[string]OWASPRuleOverride) bool {
	if !IsRuleEnabled(ruleID, overrides) {
		return true
	}
	if IsPathWhitelisted(ruleID, path, overrides) {
		return true
	}
	return false
}

func HitPassesOverrideSensitivity(hit OWASPHit, ov OWASPRuleOverride, catSens map[string]string) bool {
	s := strings.TrimSpace(ov.Sensitivity)
	if s == "" {
		return true
	}
	if catSens != nil && normalizeSensitivityLevel(catSens[string(hit.Category)]) == "off" {
		return false
	}
	th, enabled := CategoryThreshold(s, hit.Category)
	if !enabled {
		return false
	}
	return hit.Score >= th
}

// FilterHits 依据规则覆盖、路径白名单与可选的规则级敏感度覆盖过滤 OWASP 命中
// （后者需要 ProtectionConfig 提供的分类敏感度映射）。

// HitPassesFilters 判断单个命中是否通过覆盖/白名单/类别灵敏度过滤。
func HitPassesFilters(h OWASPHit, path string, overrides map[string]OWASPRuleOverride, catSens ...map[string]string) bool {
	if ShouldSkipRule(h.RuleID, path, overrides) {
		return false
	}
	if len(overrides) == 0 {
		return true
	}
	var cs map[string]string
	if len(catSens) > 0 {
		cs = catSens[0]
	}
	ov := RuleOverride(h.RuleID, overrides)
	if !HitPassesOverrideSensitivity(h, ov, cs) {
		return false
	}
	return true
}

// FilterFirstHit 返回第一个通过覆盖/白名单过滤的命中；无命中时 ok=false。
// 引擎路径只消费首个命中，避免 FilterHits 再分配 filtered slice。
func FilterFirstHit(hits []OWASPHit, path string, overrides map[string]OWASPRuleOverride, catSens ...map[string]string) (OWASPHit, bool) {
	if len(hits) == 0 {
		return OWASPHit{}, false
	}
	if len(overrides) == 0 {
		return hits[0], true
	}
	var cs map[string]string
	if len(catSens) > 0 {
		cs = catSens[0]
	}
	for _, h := range hits {
		if ShouldSkipRule(h.RuleID, path, overrides) {
			continue
		}
		ov := RuleOverride(h.RuleID, overrides)
		if !HitPassesOverrideSensitivity(h, ov, cs) {
			continue
		}
		return h, true
	}
	return OWASPHit{}, false
}

func FilterHits(hits []OWASPHit, path string, overrides map[string]OWASPRuleOverride, catSens ...map[string]string) []OWASPHit {
	if len(overrides) == 0 || len(hits) == 0 {
		return hits
	}
	var cs map[string]string
	if len(catSens) > 0 {
		cs = catSens[0]
	}
	filtered := make([]OWASPHit, 0, len(hits))
	for _, h := range hits {
		if ShouldSkipRule(h.RuleID, path, overrides) {
			continue
		}
		ov := RuleOverride(h.RuleID, overrides)
		if !HitPassesOverrideSensitivity(h, ov, cs) {
			continue
		}
		filtered = append(filtered, h)
	}
	return filtered
}

/**
 * EndpointHitPassesFilters 判断端点兜底命中是否通过覆盖、白名单、类别硬开关
 * 与规则级停用。
 *
 * @param hit                端点检查返回的命中。
 * @param path               请求原始路径，用于规则级白名单。
 * @param defaultSensitivity 站点生效的全局档位（ProtectionConfig.OWASPSensitivity）。
 * @param overrides          规则级覆盖表。
 * @param catSens            类别敏感度映射（EffectiveCategorySensitivity）。
 * @return 命中应发射时为 true。
 */
func EndpointHitPassesFilters(hit OWASPHit, path, defaultSensitivity string, overrides map[string]OWASPRuleOverride, catSens map[string]string) bool {
	if ShouldSkipRule(hit.RuleID, path, overrides) {
		return false
	}
	if _, enabled := CategoryThreshold(defaultSensitivity, hit.Category, catSens); !enabled {
		return false
	}
	return normalizeSensitivityLevel(RuleOverride(hit.RuleID, overrides).Sensitivity) != "off"
}

// RuleOverride 返回本次命中实际生效的规则级覆盖配置。
func RuleOverride(ruleID string, overrides map[string]OWASPRuleOverride) OWASPRuleOverride {
	if len(overrides) == 0 {
		return OWASPRuleOverride{}
	}
	return overrides[ruleID]
}

func init() {
	registerSQLiRules()
	registerXSSRules()
	registerCmdInjectionRules()
	registerSSRFRules()
	registerXXERules()
	registerLDAPRules()
	registerNoSQLiRules()
	registerSSTIRules()
	registerJNDIRules()
	registerCRLFRules()
	registerExprLangRules()
	registerDeserializationRules()
	registerGraphQLRules()
	registerWebshellRules()
	registerRevShellRules()
	registerPathTraversalRules()
}

func registerSQLiRules() {
	registerPatternRules(sqliPatterns, CatSQLi, "SQL 注入", "检测 SQL 注入攻击载荷")
}

func registerXSSRules() {
	registerPatternRules(xssPatterns, CatXSS, "XSS 跨站脚本", "检测跨站脚本（XSS）攻击载荷，包括事件处理器、伪协议、内联事件与富文本注入等向量")
}

func registerCmdInjectionRules() {
	registerPatternRules(cmdInjectPatterns, CatCmdInject, "命令注入", "检测操作系统命令注入载荷，包括管道符、反引号、子命令执行与 Shell 脚本片段")
}

func registerSSRFRules() {
	registerPatternRules(ssrfPatterns, CatSSRF, "服务端请求伪造", "检测服务端请求伪造（SSRF）攻击载荷，包括内网/回环地址、非标准编码与协议混淆")
}

func registerXXERules() {
	registerPatternRules(xxePatterns, CatXXE, "XML 外部实体注入", "检测 XML 外部实体注入（XXE）攻击，包括 SYSTEM 实体、参数实体与外部 DTD 引用")
}

func registerLDAPRules() {
	registerPatternRules(ldapiPatterns, CatLDAPI, "LDAP 注入", "检测 LDAP 注入攻击载荷，包括闭合括号、通配符与逻辑运算符滥用")
}

func registerNoSQLiRules() {
	registerPatternRules(nosqliPatterns, CatNoSQLi, "NoSQL 注入", "检测 NoSQL 数据库注入攻击，包括 MongoDB 操作符替换、$where 与 JavaScript 表达式滥用")
}

func registerSSTIRules() {
	registerPatternRules(tmplInjectPatterns, CatTmplInject, "模板注入", "检测服务端模板注入（SSTI）攻击载荷，覆盖 Jinja2、Twig、Freemarker、Smarty 等模板引擎")
}

func registerJNDIRules() {
	registerPatternRules(jndiPatterns, CatJNDI, "JNDI 注入", "检测 JNDI 注入攻击载荷，包括 LDAP/RMI 远程引用与 Log4Shell 类反序列化链")
}

func registerCRLFRules() {
	registerPatternRules(crlfPatterns, CatCRLF, "CRLF 注入", "检测回车换行注入（CRLF）攻击载荷，可用于响应头拆分、HTTP 响应走私与 XSS")
}

func registerExprLangRules() {
	registerPatternRules(exprLangPatterns, CatExprLang, "表达式语言注入", "检测表达式语言（EL/OGNL/SpEL）注入攻击载荷，可绕过沙箱执行任意代码")
}

func registerDeserializationRules() {
	registerPatternRules(deserialPatterns, CatDeserial, "反序列化攻击", "检测 Java/PHP/Python 反序列化攻击载荷，覆盖 ObjectInputStream、PHP serialize、pickle 协议")
}

func registerGraphQLRules() {
	registerPatternRules(graphqlPatterns, CatGraphQLi, "GraphQL 注入", "检测 GraphQL 注入与内省滥用攻击，可绕过字段级授权与暴露全 schema")
}

func registerWebshellRules() {
	registerPatternRules(webshellPatterns, CatWebshell, "WebShell 上传/通信", "检测 WebShell 上传或通信载荷，包括一句话木马、混淆 PHP/JSP/ASPX 与远程命令执行函数")
}

func registerRevShellRules() {
	registerPatternRules(revshellPatterns, CatRevShell, "反弹 Shell 通信", "检测反弹 Shell 通信载荷，包括 bash -i、nc mkfifo、python/c/perl/powershell 反向连接")
}

func registerPathTraversalRules() {
	registerPatternRules(pathTravPatterns, CatPathTrav, "路径穿越", "检测路径穿越（Path Traversal）攻击载荷，包括 ../、URL 编码、双重编码与空字节绕过")
}

/**
 * registerPatternRules 使用检测器真实的分值与快速特征生成逐规则备注。
 * builtinRuleMeta 中的人工说明优先；未登记规则也不会退化成完全相同的类别说明。
 */
func registerPatternRules(patterns []owaspPattern, category OWASPCategory, label, categoryDescription string) {
	for _, pattern := range patterns {
		name := label + " - " + pattern.id
		description := categoryDescription
		if meta, ok := builtinRuleMeta[pattern.id]; ok {
			name = meta.name
			description = meta.desc
		}
		hint := strings.TrimSpace(pattern.hint)
		if hint == "" {
			description = fmt.Sprintf("%s；规则编号 %s；风险分值 %d；使用复合特征匹配", description, pattern.id, pattern.score)
		} else {
			description = fmt.Sprintf("%s；规则编号 %s；风险分值 %d；快速匹配特征 %q", description, pattern.id, pattern.score, hint)
		}
		DefaultOWASPRegistry.Register(&OWASPRule{
			ID:          pattern.id,
			Category:    string(category),
			Name:        name,
			Description: description,
			Enabled:     true,
		})
	}
}

// ruleMeta 承载单条内置检测规则的可读元信息。
type ruleMeta struct {
	name string
	desc string
}

// mergeRuleMeta 把按类别拆分的元信息表合并到目标 map。
// 按类别拆分只为让每个 map 字面量保持可读；查找路径不变：
// registerPatternRules 只查询 builtinRuleMeta。
func mergeRuleMeta(dst map[string]ruleMeta, srcs ...map[string]ruleMeta) {
	for _, src := range srcs {
		for k, v := range src {
			dst[k] = v
		}
	}
}

// builtinRuleMeta 是内置检测规则中文元信息的唯一来源，键为检测器实际
// 发出的稳定 RuleID。registerPatternRules 直接读取本表填充
// DefaultOWASPRegistry 的 Name/Description，因此管理端规则目录展示的
// 名称与说明都来自这里，不存在第二份可漂移的映射。
//
// 若向任一 *Patterns 切片新增 pattern 而未在此登记，该规则会退化为
// 类别级描述 + 编号 + 分值的自动拼接；
// TestBuiltinRuleMetaCoversAllPatterns 会双向拦截缺失与失效条目。
//
// 本表底层按类别拆分为多个 xxxRuleMeta 字面量，运行时在此合并，
// 键查找路径保持不变。以下规则 ID 为硬编码发射点而非 patterns 切片
// 成员，其备注由 BuiltinRuleDefinitions 单独维护、不进入本表（deser:012 除外）：
// owasp:path:001-018（checkDangerousPath / checkConfigFileTraversal，
// owasp.go 与 pathtraversal_config.go；path:015 另在
// firstOWASPHitWithThresholds，path:018 由 checkDangerousPathWithMode 发射）、
// owasp:upload:001-007
// （checkFileUpload / checkRawMultipartFilenames / checkPathFileUpload，
// detectors_encoding.go 与 owasp.go 两处）、owasp:proto:001-010
// （checkProtocolViolation / checkMethodViolation，detectors_injection.go；
// owasp:proto:010 另在 firstOWASPHitWithThresholds，owasp.go），
// owasp:proto:011 仅在 firstOWASPHitWithThresholds（owasp.go）发射、
// owasp:crlf:005（firstOWASPHitWithThresholds 的路径 CR/LF 分支，owasp.go）、
// owasp:proto:011（firstOWASPHitWithThresholds 的 absolute-form 分支，owasp.go）、
// owasp:endpoint:001-288（CheckSensitiveEndpointPath，endpoints.go）。
// owasp:deser:012 虽在 firstOWASPHitWithThresholds（owasp.go）有硬编码发射点，
// 但它同时是 deserialPatterns 切片成员（detectors_encoding.go），必须在此登记。
// builtinDefaultObserveRules 登记「默认动作必须是 observe」的规则。
//
// 规则目录（OWASPRuleCatalog）的 DefaultAction 由本表覆盖，默认值为
// intercept。只有「命中即探测、但正常运维也会使用同一入口」的端点规则
// 才能登记在此：默认拦截会把合法管理流量一并 403，默认观察则保留可见性
// 并交出拦截决策权。
//
// iter26a 收敛：415/416/417、419/420/421、438-441、444-446、448、505/510 经
// blazehttp 白侧复核解除登记，动作回到 intercept；418（白侧
// /data/login/dologin.php 正常提交）与 288（白侧 /wp-json/wp/v2/users 正常
// 访问）经全请求行口径复核恢复登记，连同 237/434/581 与
// 422/435/436/437/442/443/447 维持观察。
var builtinDefaultObserveRules = map[string]string{
	// Cisco ASA 门户图标是真实门户页面的静态资源，白侧存在正常请求。
	"owasp:endpoint:263": "Cisco ASA 门户快捷方式图标是正常门户资源，默认仅观察",
	"owasp:endpoint:264": "Cisco ASA 门户 logo 是正常门户资源，默认仅观察",
	// RFC 9116 安全联系文件是站点公开信息，命中不等于攻击。
	"owasp:endpoint:266": ".well-known/security.txt 是公开的安全联系文件，默认仅观察",
	// Kibana 控制台入口与正常运维访问无法区分。
	"owasp:endpoint:267": "Kibana 控制台是合法运维入口，入口探测默认仅观察",
	// 站点地图与 robots.txt 是搜索引擎抓取入口，高防护档也保持观察。
	"owasp:endpoint:271": "站点地图是搜索引擎正常抓取入口，动作恒为观察",
	"owasp:endpoint:272": "robots.txt 是搜索引擎正常抓取入口，动作恒为观察",
	// analysis5 落地：422/435/436/437/442/443/447 保留观察（白侧存在同形
	// 正常请求）；418 因白侧存在 /data/login/dologin.php 正常提交、288 因
	// 白侧存在 /wp-json/wp/v2/users 正常访问，与 237/434 一并维持登记。
	// 237/434 是泛化公开入口：/nacos/ 运维页与 /api/login 正常登录同形
	// （守门测试锁定白侧反例），必须维持观察，不得随解除批次升级。
	"owasp:endpoint:237": "Nacos 控制台根路径是合法运维入口，/nacos/ 白侧存在运维页访问，默认仅观察",
	"owasp:endpoint:434": "API 登录端点是泛化公开入口，/api/login 正常登录同形，默认仅观察",
	"owasp:endpoint:418": "设备数据登录接口白侧存在正常提交（/data/login/dologin.php），默认仅观察",
	"owasp:endpoint:288": "WP REST 用户列表是公开 API，白侧存在 /wp-json/wp/v2/users 正常访问，默认仅观察",
	"owasp:endpoint:422": "Nacos 状态查询是 SDK 正常运维调用，默认仅观察",
	"owasp:endpoint:435": "WordPress 登录页为公开入口，登录语义默认仅观察",
	"owasp:endpoint:436": "OAuth 令牌端点为标准认证流程，令牌语义默认仅观察",
	"owasp:endpoint:437": "RDWeb 门户为合法远程桌面入口，登录语义默认仅观察",
	"owasp:endpoint:442": "用户注册为公开业务入口，注册语义默认仅观察",
	"owasp:endpoint:443": "XML-RPC 认证枚举与正常客户端调用同形，默认仅观察",
	"owasp:endpoint:447": "WordPress 公开 REST 课程内容，正常业务调用，默认仅观察",
	// analysis7 落地（500-588）：观察候选。两类原因：一是有白侧反例
	// （575/582/583/584/585/586，形态在真实站点上存在），二是动作语义
	// 为正常业务流（517/521/523/530/531/536/551/552/568，登录提交、
	// 密码重置、管理台访问与真实用户请求难区分）。硬拦都会产生误报，命中
	// 只保留可见性，交由频控/UA 画像类策略决策。505/510 经 iter26a
	// 全量复核解除登记；581 因白侧真实插件 readme 反例（elementor-pro、
	// akismet 等，白名单无法穷举真实插件目录）维持观察。
	"owasp:endpoint:517": "密码重置请求是正常业务动作，默认仅观察",
	"owasp:endpoint:521": "WordPress admin-post 是正常后台表单入口，默认仅观察",
	"owasp:endpoint:523": "密码重置校验页是公开找回入口，重置语义默认仅观察",
	"owasp:endpoint:530": "控制器登录提交为认证入口，登录语义默认仅观察",
	"owasp:endpoint:531": "改密页面是正常业务入口，默认仅观察",
	"owasp:endpoint:536": "登录处理脚本为认证入口，登录语义默认仅观察",
	"owasp:endpoint:551": "OpenAM 密码重置页是公开找回入口，默认仅观察",
	"owasp:endpoint:552": "OAS 认证接口为标准登录流程，默认仅观察",
	"owasp:endpoint:568": "密码重置令牌页是公开找回入口，默认仅观察",
	"owasp:endpoint:575": "错误日志末段形态白侧存在反例（/anchor/errors.log），默认仅观察",
	"owasp:endpoint:582": "Pulse Secure 登录表单提交白侧存在 6 条正常提交，默认仅观察",
	"owasp:endpoint:583": "Pulse Secure 登录 CGI 提交白侧存在 3 条正常提交，默认仅观察",
	"owasp:endpoint:584": "Pulse Secure 欢迎页白侧存在 33 条正常访问，默认仅观察",
	"owasp:endpoint:585": "根 favicon 是站点公开文件（白侧 76 条），默认仅观察",
	"owasp:endpoint:586": "tar 备份包直读白侧存在固件下载反例（2 条），默认仅观察",
	"owasp:endpoint:581": "WP 插件 readme 是公开文件，真实插件目录无法穷举（白名单只覆盖语料 6 个），默认仅观察",
}

// builtinDefaultAction 返回规则目录的默认动作。
func builtinDefaultAction(ruleID string) string {
	if _, ok := builtinDefaultObserveRules[ruleID]; ok {
		return "observe"
	}
	return "intercept"
}

var builtinRuleMeta = func() map[string]ruleMeta {
	m := make(map[string]ruleMeta, 340)
	mergeRuleMeta(m,
		sqliRuleMeta,
		xssRuleMeta,
		webshellRuleMeta,
		revshellRuleMeta,
		cmdInjectRuleMeta,
		ssrfRuleMeta,
		xxeRuleMeta,
		ldapRuleMeta,
		nosqliRuleMeta,
		sstiRuleMeta,
		jndiRuleMeta,
		crlfRuleMeta,
		elRuleMeta,
		deserRuleMeta,
		graphqlRuleMeta,
		pathTravRuleMeta,
	)
	return m
}()

var sqliRuleMeta = map[string]ruleMeta{
	// SQL 注入
	"owasp:sqli:001": {"SQL UNION 联合查询注入", "使用 UNION SELECT 追加攻击者控制的返回结果集"},
	"owasp:sqli:002": {"SQL 引号布尔注入", "引号闭合后接 OR/AND 与数值型操作数的注入"},
	"owasp:sqli:003": {"SQL 时间型盲注", "使用 SLEEP、BENCHMARK、WAITFOR DELAY 或 PG_SLEEP 等延时函数"},
	"owasp:sqli:004": {"SQL 多语句堆叠注入", "分号后接 SELECT/DROP/ALTER/CREATE/TRUNCATE/DELETE/UPDATE/INSERT"},
	"owasp:sqli:005": {"SQL 注释截断", "字面量或数字后接行内或行注释以截断原始 SQL"},
	"owasp:sqli:006": {"SQL 引号分号注入", "引号闭合后接分号与新语句关键字的注入"},
	"owasp:sqli:007": {"SQL 字符编码函数", "使用 CHR、UNHEX 或 CONV 重组字符串绕过输入过滤"},
	"owasp:sqli:008": {"SQL 十六进制字面量载荷", "在操作符或参数位置出现的长十六进制字面量"},
	"owasp:sqli:009": {"SQL 元数据枚举", "访问 INFORMATION_SCHEMA、SYSOBJECTS 或 sys.*tables 元数据"},
	"owasp:sqli:010": {"SQL 数值恒等式", "OR/AND 与常量数值等式如 1=1"},
	"owasp:sqli:011": {"SQL 字符串恒等式", "OR/AND 与常量字符串等式如 'a'='a'"},
	"owasp:sqli:012": {"SQL 语句截断", "分号后紧接行注释截断 SQL 语句"},
	"owasp:sqli:013": {"SQL 文件读写函数", "通过 LOAD_FILE、OUTFILE 或 DUMPFILE 访问文件系统"},
	"owasp:sqli:014": {"SQL Server 变量探测", "通过 @@version、@@hostname、@@datadir 或 @@basedir 读取服务器信息"},
	"owasp:sqli:015": {"SQL XML 报错数据外带", "使用 EXTRACTVALUE 或 UPDATEXML 通过 XML 错误回显数据"},
	"owasp:sqli:016": {"SQL GROUP_CONCAT 数据汇聚", "使用 GROUP_CONCAT 将多行结果合并到单一返回字段"},
	"owasp:sqli:017": {"SQL INTO OUTFILE 数据外带", "使用 INTO OUTFILE 或 INTO DUMPFILE 将查询结果写入磁盘"},
	"owasp:sqli:018": {"SQL CASE WHEN 时间盲注", "CASE WHEN ... THEN 分支中嵌入延时函数"},
	"owasp:sqli:019": {"SQL ORDER BY 列探测", "ORDER BY 顺序字段后接注释或语句终止符"},
	"owasp:sqli:020": {"MySQL 版本注释注入", "使用 MySQL /*!...*/ 可执行注释包裹 SQL 关键字"},
	"owasp:sqli:021": {"SQL 子串提取", "使用 SUBSTR、SUBSTRING 或 MID 配合偏移与长度参数"},
	"owasp:sqli:022": {"SQL 条件型盲注", "IF() 的判断条件为 SELECT、ORD、ASCII、SUBSTR、LENGTH、COUNT 或 VERSION"},
	"owasp:sqli:023": {"SQL 位运算符注入", "在引号操作数间使用按位 XOR、AND 或移位运算"},
	"owasp:sqli:024": {"SQL Server 扩展存储过程滥用", "调用 xp_cmdshell、xp_regread、xp_regwrite 等 xp_ 系列过程"},
	"owasp:sqli:025": {"MySQL PROCEDURE ANALYSE 滥用", "使用 PROCEDURE ANALYSE 进行基于报错的数据提取"},
	"owasp:sqli:026": {"Oracle PL/SQL 包滥用", "调用 UTL_HTTP、UTL_FILE、DBMS_PIPE 或 DBMS_OUTPUT 等包"},
	"owasp:sqli:027": {"SQL HAVING 恒等式", "HAVING 子句中的常量数值等式"},
	"owasp:sqli:028": {"SQL 等值子查询注入", "数值与嵌套 SELECT 子查询的等值比较"},
	"owasp:sqli:029": {"SQL LIKE 通配符注入", "引号闭合后接 LIKE 通配符操作数"},
	"owasp:sqli:030": {"SQL LIMIT 子句注入", "LIMIT offset,count 后接注释或语句分隔符"},
	"owasp:sqli:031": {"SQL IN 子查询注入", "等值或 IN 操作符后接嵌套 SELECT"},
	"owasp:sqli:032": {"SQL GROUP BY 顺序注入", "GROUP BY 顺序字段列表后接注释或分隔符"},
	"owasp:sqli:033": {"PostgreSQL LIMIT OFFSET 注入", "LIMIT ... OFFSET 组合后接注释或分隔符"},
	"owasp:sqli:034": {"SQL Server EXEC 过程调用", "堆叠的 EXEC 调用 xp_、sp_ 或 master.. 系列过程"},
	"owasp:sqli:035": {"SQL Server WAITFOR DELAY 注入", "使用 WAITFOR DELAY 引号时间间隔进行时间型盲注"},
	"owasp:sqli:036": {"SQL 空字符串恒等式", "OR/AND 比较两个空字符串的恒等式"},
	"owasp:sqli:037": {"PostgreSQL COPY TO PROGRAM 命令执行", "COPY ... TO PROGRAM 通过数据库执行操作系统命令"},
	"owasp:sqli:038": {"SQL SELECT FROM 注入", "SELECT ... FROM 表后接注释、恒等式或 UNION"},
	"owasp:sqli:039": {"SQL 布尔子查询注入", "AND/OR 的操作数为括号包裹的 SELECT"},
	"owasp:sqli:040": {"SQL SELECT CASE WHEN 注入", "SELECT 投影中嵌入 CASE WHEN 条件分支"},
	"owasp:sqli:041": {"SQL CAST/CONVERT 注入", "SELECT 中使用 CAST 或 CONVERT 进行类型混淆数据提取"},
	"owasp:sqli:043": {"SQL CHR 拼接混淆", "链式 CHR() 调用拼接以重组字符串字面量"},
	"owasp:sqli:044": {"Oracle UTL_INADDR 带外通道", "使用 UTL_INADDR.GET_HOST_* 进行带外 DNS 数据外带"},
	"owasp:sqli:045": {"SQL Server xp_ 过程执行", "EXEC 或 EXECUTE 调用 xp_dirtree、xp_cmdshell、xp_regread、xp_fileexist 或 xp_subdirs"},
	"owasp:sqli:046": {"SQL 嵌套 SELECT 注入", "SELECT 后紧接括号包裹的嵌套 SELECT"},
	"owasp:sqli:047": {"SQL 通配符表转储", "SELECT * FROM 表用于完整表数据转储"},
	"owasp:sqli:048": {"SQL Server master 数据库访问", "通过 EXEC master.. 进入 master 数据库访问"},
	"owasp:sqli:049": {"SQL 全角字符绕过", "SQL 关键字前出现一段全角字符"},
	"owasp:sqli:050": {"SQL 嵌套注释混淆", "嵌套 /* */ 注释块用于拆分关键字"},
	"owasp:sqli:051": {"MySQL 条件注释注入", "MySQL /*!NNNNN 关键字*/ 五位数版本条件注释"},
	"owasp:sqli:052": {"MySQL 行内注释关键字", "MySQL /*! 注释 */ 包裹 UNION、SELECT、CONCAT 或 GROUP_CONCAT"},
	"owasp:sqli:053": {"SQL 全角 SELECT 关键字", "使用全角字符拼写 SELECT 以绕过关键字匹配"},
	"owasp:sqli:054": {"SQL 双重 URL 编码绕过", "双重编码的引号、分号或注释序列如 %2527"},
	"owasp:sqli:055": {"SQL JSON 文档函数注入", "json_extract( 等 JSON 文档函数在查询载荷中的调用量"},
	"owasp:sqli:057": {"SQL boolean 盲注的数字比较形态", "and/or 后接数字字面量再与 like|in 子查询比较（如 and 1859 like (select count(*)...)）"},
	"owasp:sqli:058": {"SQL boolean 盲注的构造函数比较形态", "and/or 后接数字字面量与 like concat()/benchmark() 等字符串构造函数比较"},
	"owasp:sqli:059": {"SQL REGEXP 子查询盲注", "MySQL rlike 关键字后直接接 select 子查询"},
	"owasp:sqli:060": {"SQL 关键字内插绕过", "在 union/select/and 关键字中间插入尖括号拆字（如 un<>ion、a<>nd）"},
	"owasp:sqli:061": {"SQL SELECT 算术表达式", "select 后直接跟数字算术表达式（如 select 547653*865674 as id），常见于报表类注入点"},
	"owasp:sqli:062": {"SQL SELECT 敏感函数调用", "select 后直接调用 md5/concat/version 等函数，正常搜索词不会出现该形态"},
	"owasp:sqli:063": {"SQL MySQL 报错注入函数", "GTID_SUBSET/GTID_SUBTRACT 报错注入模板专属函数，正常业务查询不会调用"},
	"owasp:sqli:064": {"SQL MySQL JSON_KEYS 报错注入", "JSON_KEYS 函数在报错注入模板中的调用"},
	"owasp:sqli:065": {"SQL 布尔盲注 - where 数值恒等式", "where 子句后紧跟数字=数字比较，sqlmap/WordPress 扫描器的随机变量布尔盲注特征"},
	"owasp:sqli:066": {"SQL 布尔盲注 - 关键字常量", "引号或括号闭合后接 and/or true|false，sqli:002 只认数字、010/011 只认等值比较，均覆盖不到该形态"},
	"owasp:sqli:067": {"SQL 布尔盲注 - 反引号等值比较", "反引号包裹列名的 or `x`=`y` 等值比较，绕过只认引号/数字的布尔等值规则"},
	"owasp:sqli:068": {"SQL 堆叠查询 - select 函数调用", "分号后直接跟 select( 函数调用（如 id;select(md5(1))），sqli:004 的尾部空白断言覆盖不到左括号形态"},
}

var xssRuleMeta = map[string]ruleMeta{
	// XSS 跨站脚本
	"owasp:xss:001": {"XSS - script 标签注入", "出现 <script> 标签起始标记，可直接执行脚本的经典向量"},
	"owasp:xss:002": {"XSS - 内联事件处理器", "HTML 属性位置绑定 onload/onclick/onerror 等大量内联事件处理器"},
	"owasp:xss:003": {"XSS - javascript 伪协议", "URL 位置出现 javascript: 伪协议可直接执行代码"},
	"owasp:xss:004": {"XSS - img src 空值触发 onerror", "<img> 源码置空后借 onerror 立即执行脚本的向量"},
	"owasp:xss:005": {"XSS - iframe 内嵌", "出现 <iframe> 标签起始标记，用于嵌入恶意页面"},
	"owasp:xss:006": {"XSS - document 敏感属性", "脚本直接引用 document.cookie、location 或 write 窃取/改写页面"},
	"owasp:xss:007": {"XSS - SVG 元素注入", "出现 <svg> 标签起始标记，SVG 上下文可承载脚本与事件"},
	"owasp:xss:008": {"XSS - MathML 元素注入", "出现 <math> 标签起始标记，math 命名空间可承载事件向量"},
	"owasp:xss:009": {"XSS - data 文本 HTML 载荷", "使用 data:text/html 数据 URI 嵌入完整 HTML 文档"},
	"owasp:xss:010": {"XSS - window 对象操纵", "脚本引用 window.location、name 或 open 改变导航行为"},
	"owasp:xss:011": {"XSS - 字符串动态执行", "eval/setTimeout/setInterval 首位参数以字符串开头，动态执行代码"},
	"owasp:xss:012": {"XSS - innerHTML 赋值", "对 innerHTML 赋值注入 HTML，常见 DOM 型 XSS 汇点"},
	"owasp:xss:013": {"XSS - HTML 实体编码 script", "实体编码的 < 或 &#60 开头后接 script，绕过输入过滤"},
	"owasp:xss:014": {"XSS - 标签属性内联事件", "任意 HTML 标签属性区内出现 on* 事件处理器绑定"},
	"owasp:xss:015": {"XSS - embed/object 外部资源", "<embed>/<object> 标签带 data 或 src 加载外部可控资源"},
	"owasp:xss:016": {"XSS - form action 伪协议", "<form> 的 action 指向 javascript: 伪协议执行代码"},
	"owasp:xss:017": {"XSS - fromCharCode 字符串混淆", "使用 String.fromCharCode 拼装字符串绕过过滤"},
	"owasp:xss:018": {"XSS - base href 伪协议", "<base> 的 href 指向 javascript: 伪协议篡改基准 URL"},
	"owasp:xss:019": {"XSS - fetch/XHR 跨域外带", "fetch 或 XMLHttpRequest 以 http(s) URL 将数据外带到远端"},
	"owasp:xss:020": {"XSS - vbscript 伪协议", "URL 位置出现 vbscript: 伪协议（旧版 IE 执行向量）"},
	"owasp:xss:021": {"XSS - expression 表达式调用", "expression() 中引用 document、window 或 eval（旧版 IE 向量）"},
	"owasp:xss:022": {"XSS - iframe srcdoc 注入", "iframe 的 srcdoc 属性承载内联 HTML 文档"},
	"owasp:xss:023": {"XSS - 模板原型链探测", "模板插值中访问 constructor、__proto__ 或 __defineGetter__"},
	"owasp:xss:024": {"XSS - document.write 调用", "脚本调用 document.write/writeln 将字符串写入文档"},
	"owasp:xss:025": {"XSS - location 跳转伪协议", "location.href、assign 或 window.open 指向 javascript: 伪协议"},
	"owasp:xss:026": {"XSS - details ontoggle 触发", "<details open> 配合 ontoggle 事件在展开时自动执行"},
	"owasp:xss:027": {"XSS - input autofocus 触发 onfocus", "<input autofocus> 配合 onfocus 事件在聚焦时自动执行"},
	"owasp:xss:028": {"XSS - link 标签导入资源", "<link rel=\"import\"> 加载外部 HTML 资源"},
	"owasp:xss:029": {"XSS - 元素 name 覆盖 DOM 属性", "img/input 等的 name 属性覆盖 document、body 等 DOM 引用（DOM Clobbering）"},
	"owasp:xss:030": {"XSS - 方括号属性访问", "window/self/top 等对象以方括号加字符串访问属性绕过过滤"},
	"owasp:xss:031": {"XSS - 方括号索引危险函数", "方括号中拼出 alert、eval、fetch 等敏感全局函数的名称"},
	"owasp:xss:032": {"XSS - 正则 source 提取", "从正则的字面量取 .source 拼装字符串回收过滤后的字符"},
	"owasp:xss:033": {"XSS - JSFuck 无字母混淆", "!([])/+{} 等 JSFuck 风格构造，不用字母数字拼出代码"},
	"owasp:xss:034": {"XSS - 代数运算混淆", "+A1- 形式的代数运算构造，JSFuck 式字符合成技巧"},
	"owasp:xss:035": {"XSS - constructor.prototype 索引", "constructor.prototype 加方括号访问原型链属性"},
	"owasp:xss:036": {"XSS - param 插件参数注入", "<param> 的 name 为 url、src、data、movie 等插件资源参数"},
	"owasp:xss:037": {"XSS - 元素 background 注入", "body/table/td 等元素的 background 属性引用外部资源"},
	"owasp:xss:038": {"XSS - base target 函数载荷", "<base> 的 target 属性值内带有括号调用的可疑载荷"},
	"owasp:xss:039": {"XSS - meta refresh 跳转注入", "<meta> 的 http-equiv 为 refresh、content-type 或 set-cookie"},
	"owasp:xss:040": {"XSS - embed code 参数注入", "<embed> 的 code 属性指向外部程序代码"},
	"owasp:xss:041": {"XSS - SVG use href 引用", "<use> 元素通过 href 或 xlink:href 引用外部资源"},
	"owasp:xss:042": {"XSS - SVG 动画资源引用", "SVG animate/set 元素的 href 或 xlink:href 加载外部资源"},
	"owasp:xss:043": {"XSS - onafterscriptexecute 事件", "绑定 onafterscriptexecute 事件处理器借脚本执行时机触发"},
	"owasp:xss:044": {"XSS - document 方括号属性访问", "document[字符串形式访问 cookie、domain、write 等敏感成员"},
	"owasp:xss:045": {"XSS - 弹窗函数直接调用", "alert/confirm/prompt 以数字或引号参数直接调用证明注入成立"},
	"owasp:xss:046": {"XSS - constructor 链式调用", "constructor.constructor() 恢复 Function 构造器执行任意代码"},
	"owasp:xss:047": {"XSS - a 标签 download 属性", "<a download> 强制浏览器下载引用资源"},
	"owasp:xss:048": {"XSS - 正则 source 拼接", "方括号内拼接两个正则的 .source 拼出危险字符串"},
	"owasp:xss:049": {"XSS - atob 解码后 eval", "eval 或 function 包裹 atob() 解码执行 Base64 载荷"},
	"owasp:xss:050": {"XSS - 命名空间前缀 script", "带命名空间前缀的标签如 <x:script> 在 HTML 解析时落为脚本标签"},
	"owasp:xss:051": {"XSS - SVG 图片数据 URI", "data:image/svg+xml 数据 URI 内可嵌入可执行 SVG 内容"},
	"owasp:xss:052": {"XSS - 对象方括号运算符索引", "window 等对象以方括号加运算符拼装属性名绕过过滤"},
	"owasp:xss:053": {"XSS - 原型链属性覆写", "constructor.prototype 加属性名赋值向原型链注入属性"},
	"owasp:xss:054": {"XSS - base href 劫持", "<base href> 不改写协议也能劫持后续相对 URL 的解析目标"},
	"owasp:xss:055": {"XSS - download 指定文件名", "<a download> 携带带扩展名的文件名强制另存为"},
	"owasp:xss:056": {"XSS - 空白分隔伪协议", "字母间插入空白的 j a v a s c r i p t: 伪协议变体"},
	"owasp:xss:057": {"XSS - 背景属性站外引用", "background 属性引用 // 或 http(s) 站外地址加载资源"},
	"owasp:xss:058": {"XSS - DOM Clobbering 元素命名", "form/input/img/a 等元素的 name 或 id 覆盖 window/document 等 DOM 对象"},
	"owasp:xss:059": {"XSS - name 覆盖原型对象", "a/area 元素的 name 设为 __proto__ 覆写原型链对象"},
	"owasp:xss:060": {"XSS - 低解析标签内容突变", "noscript/noembed/noframes 内嵌 script/img 等标签利用解析突变逃逸（mXSS）"},
	"owasp:xss:061": {"XSS - 命名空间混淆 shell", "math/svg 内嵌 style/mglyph 等元素利用命名空间混淆执行（mXSS）"},
	"owasp:xss:062": {"XSS - SVG foreignObject 嵌入", "SVG 的 foreignObject 将 HTML 内容嵌入 SVG 上下文执行脚本"},
	"owasp:xss:063": {"XSS - SVG 动画事件", "SVG animate/set 元素绑定 onbegin、onend 等动画事件处理器"},
	"owasp:xss:064": {"XSS - xlink:href 伪协议", "SVG 的 xlink:href 指向 javascript: 伪协议执行代码"},
	"owasp:xss:065": {"XSS - 净化器探测载荷", "标签或属性区出现 sanitize/purify/dompurify 字样，疑似探测净化配置"},
	"owasp:xss:066": {"XSS - 模板字符串插值", "反引号模板字符串内 ${...} 引用 document、alert、fetch 等敏感对象"},
	"owasp:xss:067": {"XSS - 弹窗函数借调/直连调用", "alert/confirm/prompt 以 call/apply 借调或 )( 括号直连调用绕过过滤"},
	"owasp:xss:069": {"XSS - 反引号模板实参调用", "alert/prompt/confirm 以反引号字符串作实参的模板字符串型直连调用"},
	"owasp:xss:070": {"XSS - 可选链直连调用", "alert?.(document?.cookie) 等 ES2020 可选链调用形态绕过普通括号检测"},
	"owasp:xss:071": {"XSS - 双尖括号 script 标签", "<<script 形态（HTML 解析器容错把多余的 < 当文本）绕过单尖括号检测"},
	"owasp:xss:068": {"XSS - Function 构造器", "new Function(\"字符串\") 构造器把字符串编译为可执行函数体"},
}

var webshellRuleMeta = map[string]ruleMeta{
	// WebShell
	"owasp:webshell:001": {"WebShell - PHP 命令执行函数", "eval、assert、system、exec 等 PHP 危险函数被直接调用"},
	"owasp:webshell:002": {"WebShell - base64_decode 解码", "调用 base64_decode 还原被编码的载荷，常见于一句话木马"},
	"owasp:webshell:003": {"WebShell - PHP 代码片段", "出现 <?php 起始标记，请求中嵌入可执行 PHP 代码"},
	"owasp:webshell:004": {"WebShell - Java 运行时命令执行", "链式调用 Runtime.getRuntime().exec 执行系统命令"},
	"owasp:webshell:005": {"WebShell - 系统解释器引用", "载荷引用 cmd.exe、powershell.exe 或 /bin/sh 等系统解释器"},
	"owasp:webshell:006": {"WebShell - PHP 超全局取值", "$_GET、$_POST、$_REQUEST 等超全局数组被取出后执行"},
	"owasp:webshell:007": {"WebShell - preg_replace e 修饰符", "preg_replace 使用已废弃的 /e 修饰符把替换串当作代码执行"},
	"owasp:webshell:008": {"WebShell - Python 进程调用", "调用 subprocess 或 os.system 等 Python 进程执行接口"},
	"owasp:webshell:009": {"WebShell - 对象 exec 方法调用", "对象以 .exec() 形式调用命令执行方法（JSP/Groovy 等）"},
	"owasp:webshell:010": {"WebShell - 解释器带命令参数", "system/exec/open 等调用以 cmd、bash、nc 等命令字面量开头"},
	"owasp:webshell:011": {"WebShell - ASP 输出与执行接口", "调用 Response.Write、Server.Execute 等 ASP/ASPX 服务端接口"},
	"owasp:webshell:012": {"WebShell - create_function 动态函数", "create_function 以字符串参数动态创建函数，等价于 eval"},
	"owasp:webshell:013": {"WebShell - PHP 混淆包装函数", "gzinflate、str_rot13、hex2bin 等包装函数还原混淆载荷"},
	"owasp:webshell:014": {"WebShell - call_user_func 动态调用", "call_user_func 以 system、exec 等敏感函数为回调动态执行"},
	"owasp:webshell:015": {"WebShell - Drupal 渲染数组注入", "载荷构造 #post_render、#type 等 Drupal 渲染数组键触发 RCE"},
	"owasp:webshell:016": {"WebShell - Java 对象序列化标签", "出现 <java.*> 标签包裹的 Java 对象序列化/XStream 载荷"},
	"owasp:webshell:017": {"WebShell - invokefunction 链调用", "ThinkPHP invokefunction 与 call_user_func 组合的远程调用链"},
	"owasp:webshell:018": {"WebShell - ThinkPHP 控制器引用", "引用 \think\app、request 等 ThinkPHP 命名空间类，框架类 RCE 前奏"},
	"owasp:webshell:019": {"WebShell - ASP/JSP 脚本标记", "<% eval、<%execute 等 ASP/JSP 脚本片段嵌入请求"},
	"owasp:webshell:020": {"WebShell - PHP 文件读写串联", "file_put_contents 与 file_get_contents 串联实现文件落地"},
	"owasp:webshell:021": {"WebShell - 参数名写文件绕过", "name 参数值通过 > 重定向拼接可执行扩展名写入文件"},
	"owasp:webshell:022": {"WebShell - PHP 文件路径写入", "file_put_contents 朝向 .php 结尾的路径写入恶意代码"},
	"owasp:webshell:023": {"WebShell - PHP 短标签代码", "<? 短开标签后紧跟 echo、include、eval 等 PHP 代码"},
	"owasp:webshell:024": {"WebShell - PHP 流包装器", "使用 php://input、php://filter 等流包装器获读请求体或代码"},
	"owasp:webshell:025": {"WebShell - data 文本载荷", "data://text/plain 数据 URI 承载可执行文本载荷"},
	"owasp:webshell:026": {"WebShell - 远程文件包含", "include/require 引用 http(s) 远程 URL，实现远程文件包含"},
	"owasp:webshell:027": {"WebShell - Python 反射导入执行", "__import__ 导入 os/subprocess 等危险模块，常见于 Jinja2/SSTI 载荷"},
	"owasp:webshell:028": {"WebShell - shell_exec 裸词", "参数名或参数值直接出现 shell_exec，等待被拼接执行的命令执行函数"},
	"owasp:webshell:029": {"WebShell - AntSword 连接标识", "0x[]=androxgh0st 是蚁剑默认连接标识，正常业务参数不会出现该串"},
}

var revshellRuleMeta = map[string]ruleMeta{
	// 反弹 Shell
	"owasp:revshell:001": {"反弹 Shell - bash 交互式反向连接", "bash -i 配合 >&/dev/tcp 建立交互式反向连接"},
	"owasp:revshell:002": {"反弹 Shell - dev/tcp 伪设备", "载荷引用 /dev/tcp/<数字> 伪设备建立 TCP 反向通道"},
	"owasp:revshell:003": {"反弹 Shell - netcat 带 -e 参数", "nc/ncat 以 -e 参数启动反向连接并直接派生 shell"},
	"owasp:revshell:004": {"反弹 Shell - Python socket 脚本", "python -c 内联脚本引用 socket 模块建立反向连接"},
	"owasp:revshell:005": {"反弹 Shell - PowerShell 下载执行", "Invoke-Expression/IEX 包裹 New-Object 或 DownloadString 远程执行"},
	"owasp:revshell:006": {"反弹 Shell - 下载管道执行", "curl/wget 下载的内容经管道直接交给 sh/bash 执行"},
	"owasp:revshell:007": {"反弹 Shell - mkfifo 管道", "在 /tmp 下创建命名管道 mkfifo 搭建反向通道"},
	"owasp:revshell:008": {"反弹 Shell - Perl socket 脚本", "perl -e 内联脚本引用 socket 建立反向连接"},
	"owasp:revshell:009": {"反弹 Shell - socat exec 派生", "socat 后接目标地址并带 exec: 派生 shell 反向连接"},
	"owasp:revshell:010": {"反弹 Shell - socat TCP 目标", "socat 的参数中携带 tcp 与四段式 IPv4 地址"},
	"owasp:revshell:011": {"反弹 Shell - telnet 反向会话", "telnet 直接连接公网 IP 与端口建立反向会话"},
	"owasp:revshell:012": {"反弹 Shell - Ruby/Node socket 脚本", "ruby 或 node 以 -r/-e 参数内联 socket 脚本反向连接"},
}

var cmdInjectRuleMeta = map[string]ruleMeta{
	// 命令注入
	"owasp:cmd:001": {"命令注入 - 分隔符衔接命令", "分号、管道或 & 后紧跟 ls、cat、whoami 等系统命令"},
	"owasp:cmd:002": {"命令注入 - 反引号命令替换", "反引号内包裹 cat、ls、whoami 等系统命令"},
	"owasp:cmd:003": {"命令注入 - 美元括号命令替换", "$(...) 内包裹 cat、ls 等系统命令做子命令替换"},
	"owasp:cmd:004": {"命令注入 - 输出重定向系统路径", "> 或 >> 将输出重定向到 /etc、/tmp 等系统目录"},
	"owasp:cmd:005": {"命令注入 - wget/curl 远程下载", "分隔符位置的 wget 或 curl 直接下载远程 URL"},
	"owasp:cmd:006": {"命令注入 - 空字节换行截断", "%00 空字节或 %0a/%0d 换行截断命令上下文"},
	"owasp:cmd:007": {"命令注入 - 探测命令加分号", "id、uname、whoami 等探测命令后紧跟分号"},
	"owasp:cmd:008": {"命令注入 - 管道衔接命令", "管道符 | 后紧跟 cat、ls 等系统命令"},
	"owasp:cmd:009": {"命令注入 - IFS 空白替代", "使用 ${IFS} 替代空格拆分命令参数绕过过滤"},
	"owasp:cmd:010": {"命令注入 - 环境变量前缀命令", "VAR=val 环境变量赋值后紧跟 cat、id 等系统命令"},
	"owasp:cmd:011": {"命令注入 - 逻辑符衔接命令", "&& 或 || 后紧跟 cat、ls、rm 等系统命令"},
	"owasp:cmd:012": {"命令注入 - 花括号展开", "{cat,/etc/passwd} 花括号展开绕过空格检测"},
	"owasp:cmd:013": {"命令注入 - here-string 注入", "bash、python 等解释器后接 <<< 传入内联命令串"},
	"owasp:cmd:014": {"命令注入 - ANSI-C 引号转义", "$' 后跟 \\x 十六进制或 \\0 八进制转义（$'\\x61'）拼出命令字符"},
	"owasp:cmd:015": {"命令注入 - 解码管道执行", "base64 -d、dd 或 tee 的输出经管道送给 shell 执行"},
	"owasp:cmd:016": {"命令注入 - 换行衔接命令", "换行或回车符后紧跟 cat、ls 等系统命令"},
	"owasp:cmd:017": {"命令注入 - SSI 服务端包含", "<!--#exec、#include 等 SSI 服务端包含指令执行命令"},
	"owasp:cmd:018": {"命令注入 - 反引号拆分命令名", "wh``oami 等用空反引号拆分命令名绕过检测"},
	"owasp:cmd:019": {"命令注入 - touch/rm 路径操作", "分隔符后对 / 开头的路径执行 touch 或 rm 作为 RCE 证明"},
	"owasp:cmd:020": {"命令注入 - Git 参数注入", "--open-files-in-pager、--exec 等 Git 分支参数注入执行命令"},
	"owasp:cmd:021": {"命令注入 - 精确 IFS 写法", "${ifs} 小写精确写法替换空格拆分命令参数"},
	"owasp:cmd:022": {"命令注入 - 参数上下文子命令", "$(...) 形式的子命令替换出现在参数值上下文中"},
	"owasp:cmd:023": {"命令注入 - 词内反引号拆分", "命令词中间插入反引号对（wh``oami）拆字绕过检测"},
	"owasp:cmd:024": {"命令注入 - 反引号起始命令执行", "反引号后紧跟 ping、curl、whoami 等系统命令执行"},
	"owasp:cmd:025": {"命令注入 - 特殊变量拆分命令名", "who$@ami、c$@at 等在命令词内插入 $@ 绕过词匹配"},
	"owasp:cmd:026": {"命令注入 - IFS 切词接目标", "cat${IFS}/etc/passwd、ls${ifs}-la 用字段分隔符变量替代空格"},
	"owasp:cmd:027": {"命令注入 - bash 函数导出", "export -f 导出 shell 函数后紧跟分号调用注入命令"},
	"owasp:cmd:028": {"命令注入 - env 清空环境执行", "env -i 清空环境变量后启动 sh、bash、python 等解释器"},
	"owasp:cmd:029": {"命令注入 - 引号反斜杠拆字", "w'h'o'a'm'i、c\\a\\t 引号或反斜杠逐字符拆分命令名"},
	"owasp:cmd:030": {"命令注入 - 无协议本地下载", "curl/wget 直接指向 localhost、127.0.0.1 或脚本文件名下载执行"},
	"owasp:cmd:031": {"命令注入 - 绝对路径子命令", "$(/bin/cat ...) 或 $(busybox wget ...) 绝对路径封装的子命令替换"},
	"owasp:cmd:032": {"命令注入 - ANSI-C 连续转义串", "$'\\x63\\x61\\x74' ANSI-C 引号内三组以上十六进制转义拼装命令"},
	"owasp:cmd:033": {"命令注入 - 执行包装词衔接解释器", "xargs sh -c、timeout bash -c、nohup python -c 等包装词启动解释器"},
	"owasp:cmd:034": {"命令注入 - Windows 命令启动器", "cmd.exe /c、powershell -enc、pwsh -c 显式启动 Windows 命令解释器"},
	"owasp:cmd:035": {"命令注入 - cmd set 算术表达式", "set /a 批处理算术表达式形态，常配合管道符外带计算证明 RCE"},
	"owasp:cmd:036": {"命令注入 - PHP 变量函数调用", "${@函数(实参)} PHP 变量函数调用语法，常用于无回显 RCE 证明计算"},
	"owasp:cmd:037": {"命令注入 - 参数值裸命令词", "cmd=whoami、mdc=uname 等参数值直接使用探测命令词，正常业务取值极少出现"},
	"owasp:cmd:038": {"命令注入 - 参数值命令带实参", "cmd=cat /etc/passwd、ppp=uname -a 等参数值以命令词 + 参数开头"},
	"owasp:cmd:039": {"命令注入 - 解释器执行绝对路径", "bash /tmp/x、sh /tmp/jaws 直接以系统解释器执行绝对路径脚本"},
	"owasp:cmd:040": {"命令注入 - 哈希/编码回显管道", "echo -n 999|md5sum 等管道输出哈希或 base64，用于无回显 RCE 结果验证"},
	"owasp:cmd:041": {"命令注入 - SCM 客户端写文件", "SCM=Subversion 的 client 参数以 echo 内容 // > ../../ 形式重定向写入 webshell"},
	"owasp:cmd:042": {"命令注入 - 可执行文件参数指向 shell", "exePath/executable 等参数直接指向 /bin/bash、cmd.exe 等系统 shell（TeamCity CVE-2024-27198 类）"},
	"owasp:cmd:043": {"命令注入 - 引号包裹分号命令链", "参数值为 ';ifconfig;' 等引号包裹的分号命令链（Netgear account_mgr.cgi 类）"},
	"owasp:cmd:044": {"命令注入 - 执行参数即命令词", "command/mdc 参数值直接是 cd、id、wget 等单个 shell 命令词（CGI 直接交给 popen）"},
	"owasp:cmd:045": {"命令注入 - 可执行文件路径参数", "exePath 参数直接指定要执行的程序（Nexus CVE-2019-7238）"},
	"owasp:cmd:046": {"命令注入 - echo base64 落盘", "参数值为 echo 加长 base64 串，是 webshell 落盘写入的固定构造"},
	"owasp:cmd:047": {"命令注入 - Node 原型污染 RCE", "process.mainModule.require( 链是 Node.js 沙箱逃逸后拉起子进程的固定构造"},
	"owasp:cmd:048": {"命令注入 - chmod 加执行位落盘", "chmod +x /tmp/x 给 /tmp 下文件加执行位，是「先落盘、再执行」链的固定一环"},
	"owasp:cmd:049": {"命令注入 - wget 静默下载到 /tmp", "wget -qO /tmp/x 以静默模式把远程内容下载到 /tmp，准备后续执行"},
	"owasp:cmd:051": {"命令注入 - 参数值 sleep 延时", "sysCmd/cmd 参数值直接是 sleep N，是时间型命令注入的探测步骤"},
	"owasp:cmd:052": {"命令注入 - busybox 子命令执行", "busybox wget/ftpget/tftp/sh 等子命令用单二进制提供下载与执行能力，绕开独立可执行文件检测"},
	"owasp:cmd:053": {"命令注入 - 命令输出重定向上级目录", "ls>../xxx 等把探测命令输出写到当前目录之外，是 CGI 命令注入的固定外带写法"},
}

var ssrfRuleMeta = map[string]ruleMeta{
	// SSRF
	"owasp:ssrf:001": {"SSRF - 云元数据地址段", "访问 169.254.169.254 链路本地地址，指向 AWS/Azure/GCP 元数据服务"},
	"owasp:ssrf:002": {"SSRF - GCP 元数据域名", "访问 metadata.google.internal 解析 GCP 内部元数据服务"},
	"owasp:ssrf:003": {"SSRF - 阿里云元数据地址", "访问 100.100.100.200 阿里云内部元数据服务地址"},
	"owasp:ssrf:004": {"SSRF - 10 段私网地址", "URL 或路径中引用 10.x 私网地址段访问内网"},
	"owasp:ssrf:005": {"SSRF - 172.16 段私网地址", "URL 或路径中引用 172.16-31 私网地址段访问内网"},
	"owasp:ssrf:006": {"SSRF - 192.168 段私网地址", "URL 或路径中引用 192.168.x 私网地址段访问内网"},
	"owasp:ssrf:007": {"SSRF - 回环地址请求", "URL 引用 127.x 或 localhost 回环地址访问本机服务"},
	"owasp:ssrf:008": {"SSRF - IPv6 回环与零地址", "URL 引用 [::1]、[::] 或 0.0.0.0 回环与零地址"},
	"owasp:ssrf:009": {"SSRF - 十六进制 IP 编码", "URL 中以 0x 十六进制整数形式编码 IP 地址绕过过滤"},
	"owasp:ssrf:010": {"SSRF - 危险协议 scheme", "使用 file://、gopher://、dict://、expect:// 等危险协议 scheme"},
	"owasp:ssrf:011": {"SSRF - 十进制 IP 编码", "URL 中以 8-10 位十进制整数编码 IP 如 2130706433"},
	"owasp:ssrf:012": {"SSRF - IPv6 映射私网 IPv4", "::ffff: 前缀映射 127./10./192.168. 等私网 IPv4 地址"},
	"owasp:ssrf:013": {"SSRF - IMDSv2 令牌头", "出现 x-aws-ec2-metadata-token 头，SSRF 获取令牌的攻击链"},
	"owasp:ssrf:014": {"SSRF - Unix 套接字路径", "unix: 前缀引用长路径 Unix 套接字访问本机服务"},
	"owasp:ssrf:015": {"SSRF - IMDS 实例元数据", "169.254.169.254 后跟 /metadata/instance 获取云实例元数据"},
	"owasp:ssrf:016": {"SSRF - GCP 元数据 API", "metadata.google.internal 后跟 computeMetadata 或 v1/ 元数据 API"},
	"owasp:ssrf:017": {"SSRF - IMDSv2 令牌申请", "PUT 请求携带 169.254.169.254 并指向 /api/token 申请访问令牌"},
	"owasp:ssrf:018": {"SSRF - DigitalOcean 元数据", "169.254.169.254 后跟 /metadata/v1 获取 DigitalOcean 元数据"},
	"owasp:ssrf:019": {"SSRF - Oracle 云元数据", "169.254.169.254 后跟 opc/v1 或 v2 获取 OCI 元数据"},
	"owasp:ssrf:020": {"SSRF - 八进制 IP 编码", "URL 中以 0177.0.0.1 形式八进制编码 IP 绕过过滤"},
	"owasp:ssrf:021": {"SSRF - 重绑定域名后缀", "内网 IP 拼配 .nip.io/.xip.io/.sslip.io 域名做 DNS 重绑定"},
	"owasp:ssrf:022": {"SSRF - URL 内 IPv6 映射", "URL 中以 [::ffff:1.2.3.4] 形式承载映射后的 IPv4 地址"},
	"owasp:ssrf:023": {"SSRF - 九位十进制 IP", "URL 中以 9-10 位十进制整数编码 IP 如 2130706433"},
	"owasp:ssrf:024": {"SSRF - 裸括号 IPv6 回环", "无 scheme 前缀的 [::1] 括号 IPv6 回环地址（JSON 字段值、路径参数等上下文）"},
	"owasp:ssrf:025": {"SSRF - 交互式带外回连域名", "interact.sh/oast.*/burpcollaborator.net/dnslog.cn/ceye.io 只承载带外数据外带与回连确认，正常业务不会访问"},
}

var xxeRuleMeta = map[string]ruleMeta{
	// XXE
	"owasp:xxe:001": {"XXE - 内联 DTD 声明", "<!DOCTYPE 声明内带 [ 内联 DTD 子集，可声明外部实体"},
	"owasp:xxe:002": {"XXE - SYSTEM 外部实体", "<!ENTITY 后接 SYSTEM 关键字引用外部资源"},
	"owasp:xxe:003": {"XXE - PUBLIC 外部实体", "<!ENTITY 后接 PUBLIC 关键字引用外部资源"},
	"owasp:xxe:004": {"XXE - 参数实体引用", "%-字符-; 形式的参数实体引用，用于二次展开与带外回传"},
	"owasp:xxe:005": {"XXE - SYSTEM 危险协议", "SYSTEM 声明的 URI 使用了 file、http、expect 等危险协议"},
	"owasp:xxe:006": {"XXE - 盲注参数实体", "<!ENTITY % 声明的参数实体，用于盲注外部实体外带"},
	"owasp:xxe:007": {"XXE - XInclude 注入", "<xi:include> 后带 href 属性引用外部文档内容"},
	"owasp:xxe:008": {"XXE - xsi schemaLocation 注入", "xsi:schemaLocation 或 noNamespaceSchemaLocation 属性指向站外 schema 资源"},
	"owasp:xxe:009": {"XXE - 参数实体引用链", "两个以上参数实体引用连续外带（%pe;%xx;），递归展开放大器形态"},
	"owasp:xxe:010": {"XXE - XSD schema 外部载荷", "xs:include、xs:import 或 xs:schemaLocation 引入外部 XSD 资源"},
	"owasp:xxe:011": {"XXE - 外部 DTD 声明", "DOCTYPE 声明带 SYSTEM 外部标识符引入外部 DTD 资源"},
	"owasp:xxe:012": {"XXE - PUBLIC 外部 DTD 声明", "DOCTYPE 声明带 PUBLIC 双标识符且系统标识符指向外部 URL，引入攻击者可控 DTD"},
}

var ldapRuleMeta = map[string]ruleMeta{
	// LDAP 注入
	"owasp:ldap:001": {"LDAP 注入 - 括号闭合 OR 分支", ")(| 闭合原过滤器括号并追加 OR 分支放宽查询"},
	"owasp:ldap:002": {"LDAP 注入 - objectClass 通配探测", "*)(objectclass= 闭合后注入 objectClass 通配枚举条目"},
	"owasp:ldap:003": {"LDAP 注入 - 括号闭合 AND 分支", ")(& 闭合原过滤器括号并追加 AND 分支改写语义"},
	"owasp:ldap:004": {"LDAP 注入 - OR 通配枚举", "(|(attr=*)) 形式的 OR 分支以通配符枚举全部条目"},
	"owasp:ldap:005": {"LDAP 注入 - admin 通配探测", "admin*)( 闭合后以通配符探测 admin 前缀条目"},
	"owasp:ldap:006": {"LDAP 注入 - 括号闭合 NOT 分支", ")(!( 闭合原过滤器并追加 NOT 分支取反条件"},
	"owasp:ldap:007": {"LDAP 注入 - uid 通配枚举", "(|(uid=*)) 多层 OR 分支以 uid 通配符枚举条目"},
	"owasp:ldap:008": {"LDAP 注入 - 属性拼接 mail 枚举", "attr=* 后接 (mail=*) 把通配枚举扩展到 mail 属性"},
	"owasp:ldap:011": {"LDAP 注入 - 属性 OID 定位", "2.5.13.18 等 LDAP 属性 OID 定位 userPassword 等敏感属性"},
}

var nosqliRuleMeta = map[string]ruleMeta{
	// NoSQL 注入
	"owasp:nosql:001": {"NoSQL 注入 - $where 操作符", "出现 MongoDB 的 $where 操作符，可执行 JavaScript 表达式"},
	"owasp:nosql:002": {"NoSQL 注入 - $ne 操作符", "使用 $ne 不等操作符改写查询条件绕过过滤"},
	"owasp:nosql:003": {"NoSQL 注入 - $gt 操作符", "使用 $gt 大于操作符改写查询条件枚举数据"},
	"owasp:nosql:004": {"NoSQL 注入 - $regex 操作符", "使用 $regex 正则操作符注入正则检索条件"},
	"owasp:nosql:005": {"NoSQL 注入 - $or 数组注入", "$or 后接数组结构注入多条备选查询条件"},
	"owasp:nosql:006": {"NoSQL 注入 - $exists 操作符", "使用 $exists 操作符探测字段存在性枚举结构"},
	"owasp:nosql:007": {"NoSQL 注入 - $lookup 聚合注入", "$lookup 后接对象注入聚合管道联表操作"},
	"owasp:nosql:008": {"NoSQL 注入 - this 字段比较", "以 this.字段 加等值比较的形式在表达式里探测字段"},
	"owasp:nosql:009": {"NoSQL 注入 - $function 函数注入", "$function 后接对象注入服务端 JavaScript 函数执行"},
	"owasp:nosql:010": {"NoSQL 注入 - $accumulator 聚合注入", "$accumulator 后接对象注入聚合累加器函数"},
	"owasp:nosql:011": {"NoSQL 注入 - CouchDB 视图入口", "访问 /_all_docs、/_find 或 /_view/ CouchDB 内部 API"},
	"owasp:nosql:012": {"NoSQL 注入 - Redis EVAL 脚本", "EVAL/EVALSHA 后接引号脚本，Redis 协议注入执行 Lua"},
	"owasp:nosql:013": {"NoSQL 注入 - CQL 条件放行", "出现 ALLOW FILTERING 放宽 Cassandra CQL 查询限制"},
	"owasp:nosql:014": {"NoSQL 注入 - 字段级操作符对象", "字段名后接 { $ne、$gt 等对象值注入操作符条件"},
	"owasp:nosql:015": {"NoSQL 注入 - 方括号操作符参数", "查询参数以 key[$ne] 等形式在方括号中注入操作符"},
	"owasp:nosql:016": {"NoSQL 注入 - $match 聚合注入", "$match 后接对象注入聚合流水线过滤条件"},
	"owasp:nosql:017": {"NoSQL 注入 - $where 代码载荷", "$where 值内携带 sleep、function、return 或 this. 代码片段"},
	"owasp:nosql:018": {"NoSQL 注入 - $where 比较值", "$where 引号值内的运算/比较形态绕过 $where 单词边界"},
	"owasp:nosql:019": {"NoSQL 注入 - JS 注入 API 调用", "injection.insert/remove/update 等 JS 注入测试桩的数据库操作调用"},
	"owasp:nosql:020": {"NoSQL 注入 - 时间盲注忙等", "do{...}while(new Date) 时间盲注忙等循环与 var date 计时代码"},
	"owasp:nosql:021": {"NoSQL 注入 - $where 内嵌 $function", "$where 查询体内嵌 $function 操作符实现 JS 执行"},
	"owasp:nosql:022": {"NoSQL 注入 - 引号闭合后 $or 数组", "注入闭合字符串后的 $or 操作符数组注入形态"},
	"owasp:nosql:023": {"NoSQL 注入 - $or 数组内嵌操作符", "$or 数组元素内嵌 $ 操作符的查询体注入形态"},
	"owasp:nosql:024": {"NoSQL 注入 - $or 空对象数组", "$or 数组元素为空对象或裸花括号的绕过形态"},
	"owasp:nosql:025": {"NoSQL 注入 - 操作符对象认证绕过", "字段值被替换为 $gt/$ne 等操作符且取值为 0/null/空串，匹配任意记录"},
}

var sstiRuleMeta = map[string]ruleMeta{
	// 模板注入（SSTI）
	"owasp:ssti:001": {"SSTI - 双花括号算术探测", "{{ 数字 运算符 数字 }} 算术表达式用于探测 Jinja2/Django 上下文"},
	"owasp:ssti:002": {"SSTI - Jinja2 config 对象读取", "{{ config. 读取 Jinja2 全局 config 对象中的配置数据"},
	"owasp:ssti:003": {"SSTI - 字符串 __class__ 遍历", "{{ 'x'.__class__ }} 从字符串对象出发遍历 Python 类层级"},
	"owasp:ssti:004": {"SSTI - 美元花括号算术探测", "${ 数字 运算符 数字 } 算术表达式探测 FreeMarker/Velocity 上下文"},
	"owasp:ssti:005": {"SSTI - getClass 反射遍历", "${...getClass()} 从对象反射出发遍历 Java 类层级"},
	"owasp:ssti:006": {"SSTI - ERB/JSP 表达式标记", "<%= ... %> 表达式输出标记直接执行服务端模板代码"},
	"owasp:ssti:007": {"SSTI - Smarty php 标签", "{php}...{/php} Smarty 标签直接执行 PHP 代码"},
	"owasp:ssti:008": {"SSTI - Python dunder 属性", "__subclasses__、__builtins__ 等双下划线属性遍历实现 RCE"},
	"owasp:ssti:009": {"SSTI - Pebble 反射调用", "{{...getClass/forName 等调用触及 Pebble 模板的反射接口"},
	"owasp:ssti:010": {"SSTI - JSON 键原型污染", "JSON 键名直接使用 __proto__ 污染对象原型链"},
	"owasp:ssti:011": {"SSTI - JSON 键 constructor 污染", "{\"constructor\":{\"prototype\":...}} 形式污染构造器原型"},
	"owasp:ssti:012": {"SSTI - EJS 服务端代码", "<% 标记内引用 process.env、require() 或 global 访问 Node 环境"},
	"owasp:ssti:013": {"SSTI - Handlebars 助手函数", "{{lookup、{{with、{{each 等 Handlebars 助手被用于上下文访问"},
	"owasp:ssti:014": {"SSTI - Tornado/Mako self 模块", "${self.module 等形式访问 Tornado/Mako 模板内部模块"},
	"owasp:ssti:015": {"SSTI - ThinkPHP 标签调用", "{xx/xx:xx( 形式调用 ThinkPHP 模板的函数标签"},
	"owasp:ssti:016": {"SSTI - 通用标签函数调用", "{a_b:c_d(...)} 通用模板标签后带函数调用的注入形式"},
	"owasp:ssti:017": {"SSTI - DedeCMS runphp 标签", "{dede:标签中携带 runphp 属性在织梦模板中执行 PHP"},
	"owasp:ssti:018": {"SSTI - 井号花括号算术探测", "#{ 数字 运算符 数字 } 算术表达式探测 JEXL/SpEL 类模板上下文"},
	"owasp:ssti:019": {"SSTI - 美元花括号函数调用", "${ 变量( 动态函数调用形式执行模板上下文中的函数"},
	"owasp:ssti:020": {"SSTI - 美元花括号紧凑调用", "${fn( 无空白紧凑函数调用形式绕过模板插值过滤"},
	"owasp:ssti:021": {"SSTI - 嵌套参数展开混淆", "${${ 两层以上参数展开混淆模板插值（展开后常指向远程 JNDI 回调地址）"},
	"owasp:ssti:022": {"SSTI - Solr Velocity 模板指令", "#set($var= 是 Velocity 变量赋值指令，Solr CVE-2019-17558 的利用特征"},
	"owasp:ssti:023": {"SSTI - XWiki 服务端脚本宏", "请求参数中以 {{groovy}}/{{velocity}}/{{python}}/{{ruby}} 注入 XWiki 渲染宏"},
	"owasp:ssti:024": {"SSTI - PbootCMS 单冒号标签", "{pboot:if(/php(/sql( 是 PbootCMS 模板标签，ssti:015 的两段冒号形态覆盖不到"},
	"owasp:ssti:025": {"SSTI - vBulletin 模板条件注入", "<vb:if condition= 与 replaceAdTemplate 路由是 vBulletin 模板注入与广告模板持久化 RCE 的固定构造"},
	"owasp:ssti:026": {"SSTI - 长数字算术表达式", "${ 五位以上数字 + 运算符/空格 + 数字 } 模板算术探测，覆盖归一化后空格分隔与长数字形态"},
}

var jndiRuleMeta = map[string]ruleMeta{
	// JNDI 注入
	"owasp:jndi:001": {"JNDI 注入 - 远程查找协议", "${jndi:ldap/rmi/... 前缀直接发起远程 JNDI 查找"},
	"owasp:jndi:002": {"JNDI 注入 - 查找修饰键", "${lower:、${upper:、${env: 等 Log4j 查找修饰键被引用"},
	"owasp:jndi:003": {"JNDI 注入 - 嵌套查找占位符", "查找内再嵌 ${${...}} 嵌套占位符逐层解析出 JNDI 键"},
	"owasp:jndi:004": {"JNDI 注入 - env/sys 查找", "${env: 或 ${sys: 查找读取环境变量与系统属性"},
	"owasp:jndi:005": {"JNDI 注入 - 字符拆分混淆", "${j${::-n}d${::-i}: 拆分 jndi 字母穿插占位符绕过过滤"},
	"owasp:jndi:006": {"JNDI 注入 - URL 编码载荷", "%24%7Bjndi%3A 百分号编码后的 JNDI 前缀"},
	"owasp:jndi:007": {"JNDI 注入 - Unicode 转义载荷", "\\u0024\\u007b 形式 Unicode 转义书写的 ${jndi 前缀"},
}

var crlfRuleMeta = map[string]ruleMeta{
	// CRLF 注入
	"owasp:crlf:001": {"CRLF 注入 - 裸换行响应头注入", "裸 CRLF 后紧跟 Set-Cookie、Location 等响应头名实现响应拆分"},
	"owasp:crlf:002": {"CRLF 注入 - 编码换行响应头注入", "%0d%0a 后紧跟 Set-Cookie、Location 或 Content-Type 头名"},
	"owasp:crlf:003": {"CRLF 注入 - 双重编码换行", "%0d%0a%0d%0a 连续两个编码换行结束头部区开启响应体"},
	"owasp:crlf:004": {"CRLF 注入 - 裸双换行", "\\r\\n\\r\\n 连续两个裸换行结束头部区开启响应体"},
	"owasp:crlf:007": {"CRLF 注入 - 乱序编码换行对", "%0a%0d、%0d%0a 等乱序百分号编码换行对拆分响应头"},
	"owasp:crlf:009": {"CRLF 注入 - 单层编码换行接响应头", "单层残余编码 %0a/%0d 后紧跟 Set-Cookie 等响应头名"},
	"owasp:crlf:008": {"CRLF 注入 - 邮件头/协议命令注入", "换行后紧跟 to:、cc:、RCPT TO: 等邮件头或 V1xx 协议命令实现邮件注入"},
	"owasp:crlf:010": {"CRLF 注入 - 折叠空白后的协议命令", "解码载荷经空白折叠后残余的 V100 CAPABILITY、RCPT TO 等邮件协议命令注入"},
}

var elRuleMeta = map[string]ruleMeta{
	// 表达式语言注入（EL/OGNL/SpEL）
	"owasp:el:001": {"表达式注入 - SpEL T() 类型引用", "#{T(java.lang.xxx)} SpEL 的 T() 运算符引用 Java 类"},
	"owasp:el:002": {"表达式注入 - ${T()} 类型引用", "${T(java.lang.xxx)} 花括号形式引用 Java 类"},
	"owasp:el:003": {"表达式注入 - OGNL getClass 调用", "%{...getClass()} OGNL 表达式反射获取类对象"},
	"owasp:el:004": {"表达式注入 - OGNL Runtime 绑定", "(#rt=@java.lang.runtime) 把 Runtime 静态对象绑定到变量"},
	"owasp:el:005": {"表达式注入 - Java 危险类引用", "引用 java.lang.Runtime、ProcessBuilder、Class、System 等关键类"},
	"owasp:el:006": {"表达式注入 - Runtime exec 链", "getRuntime().exec() 反射链调用系统命令"},
	"owasp:el:007": {"表达式注入 - Struts2 context 访问", "%{#context[ 访问 Struts2 OGNL 的 context 对象栈"},
	"owasp:el:008": {"表达式注入 - redirect/action 前缀", "redirect: 或 action: 前缀后跟 ${ 表达式触发求值"},
	"owasp:el:009": {"表达式注入 - OGNL 静态方法调用", "@java.xxx.xxx@xxx 静态方法调用语法直接引用 Java 类"},
	"owasp:el:010": {"表达式注入 - new 实例化 Java 类", "new java.xxx 直接实例化 Java 类对象"},
	"owasp:el:011": {"表达式注入 - OGNL 对象引用", "#request、#session、#context 等 OGNL 预置对象被引用"},
	"owasp:el:012": {"表达式注入 - 反射调用链", "getDeclaredMethods 后接 .invoke() 反射链调用任意方法"},
	"owasp:el:013": {"表达式注入 - forName 类加载", "getClass().forName() 或 Class.forName() 动态加载类"},
	"owasp:el:014": {"表达式注入 - YAML 反序列化载荷", "!!python、!!javax 等 YAML 标签头，PyYAML/SnakeYAML 反序列化 RCE 前奏"},
	"owasp:el:015": {"表达式注入 - Spring4Shell 数据绑定链", "class.module.classLoader.resources 属性链，Spring4Shell（CVE-2022-22965）写入 Tomcat AccessLogValve 的前置形态"},
	"owasp:el:016": {"表达式注入 - OGNL memberAccess 提权", "#_memberAccess=@ognl.OgnlContext@DEFAULT_MEMBER_ACCESS 打开静态方法调用，是 Struts2 S2-045/S2-016 的固定前置"},
}

var deserRuleMeta = map[string]ruleMeta{
	// 反序列化攻击
	"owasp:deser:001": {"反序列化 - Java 序列化魔数", "出现 AC ED 00 05 原始 Java 对象序列化魔数字节"},
	"owasp:deser:002": {"反序列化 - PHP 对象序列化", "o:数字:\"类名\" PHP 序列化对象字面量"},
	"owasp:deser:003": {"反序列化 - Python pickle 系统调用", "pickle 字节流中引用 os/posix 的 system 或 popen 内置函数"},
	"owasp:deser:004": {"反序列化 - ViewState ysoserial", "__VIEWSTATE 与 ysoserial 载荷同时出现"},
	"owasp:deser:005": {"反序列化 - Ruby Marshal 魔数", "x04 x08 后跟类型字节的 Ruby Marshal 序列化前缀"},
	"owasp:deser:006": {"反序列化 - .NET LosFormatter 魔数", "AAEAAAD 开头 Base64 编码的 .NET BinaryFormatter 载荷"},
	"owasp:deser:007": {"反序列化 - Node serialize RCE", "{\"rce\":\"_$$ND_FUNC$$_ 序列化键标识 Node 远程代码执行载荷"},
	"owasp:deser:008": {"反序列化 - 十六进制 Java 魔数", "存在 aced0005 十六进制形式的 Java 序列化魔数"},
	"owasp:deser:009": {"反序列化 - PHP 键值对序列化", "s:数字:\"...\";s:数字: 成对出现的 PHP 序列化字符串"},
	"owasp:deser:010": {"反序列化 - Base64 Java 魔数", "存在 rO0AB Base64 编码的 Java 序列化魔数前缀"},
	"owasp:deser:011": {"反序列化 - Faces ViewState 魔数", "javax.faces.ViewState 参数值为 rO0AB 开头的序列化载荷"},
	"owasp:deser:012": {"反序列化 - 编码 Java 魔数", "百分号或十六进制编码的 AC ED 00 05 Java 序列化魔数"},
	"owasp:deser:013": {"反序列化 - XStream 链类名", "<sorted-set>、<java.util.*> 等 XStream 别名包装的 gadget 链"},
	"owasp:deser:014": {"反序列化 - ObjectInputStream 引用", "提及 ObjectInputStream 类，用于反序列化不可信数据"},
	"owasp:deser:015": {"反序列化 - Apache Xalan 链", "引用 com.sun.org.apache.xalan 类，CVE-2022-34169 一类链"},
	"owasp:deser:016": {"反序列化 - Commons Collections 链", "引用 org.apache.commons.collections，最常被利用的链"},
	"owasp:deser:017": {"反序列化 - HashMap 序列化上下文", "java.util.HashMap 与序列化、readObject 等标记同时出现"},
	"owasp:deser:018": {"反序列化 - Guzzle FnStream gadget", "GuzzleHttp\\Psr7\\FnStream 类名出现在载荷中（Craft CMS CVE-2023-41892 一族）"},
	"owasp:deser:019": {"反序列化 - ThinkPHP 构造器方法", "表单值恰为 __construct，配合 _method 触发过滤器注入"},
	"owasp:deser:020": {"反序列化 - .NET ObjectDataProvider 链", "JSON 的 __type 指向 ObjectDataProvider/PresentationFramework/System.Windows 命名空间，配合 ObjectInstance 调用任意方法"},
}

var graphqlRuleMeta = map[string]ruleMeta{
	// GraphQL 内省/注入
	"owasp:graphql:001": {"GraphQL - query __schema 内省", "query 查询体内引用 __schema 内省字段枚举完整模式"},
	"owasp:graphql:002": {"GraphQL - query __type 内省", "query 查询体内引用 __type 内省字段获取类型明细"},
	"owasp:graphql:003": {"GraphQL - introspectionQuery 变量", "出现名为 IntrospectionQuery 的内省查询变量"},
	"owasp:graphql:004": {"GraphQL - 直连 __schema 字段", "查询体以 { 直接引用 __schema 字段绕过 query 关键字检查"},
	"owasp:graphql:005": {"GraphQL - 直连 __type 字段", "查询体以 { 直接引用 __type 字段绕过 query 关键字检查"},
	"owasp:graphql:006": {"GraphQL - 批量操作数组", "请求为 [{\"query\":...}] 数组形式批量执行多个操作"},
	"owasp:graphql:007": {"GraphQL - @skip/@include 变量注入", "@skip 或 @include 指令以 $变量 作为 if 条件注入"},
	"owasp:graphql:008": {"GraphQL - subscription 订阅滥用", "subscription 关键字发起订阅操作常驻通道探测变更"},
}

var pathTravRuleMeta = map[string]ruleMeta{
	// 路径穿越
	"owasp:path_traversal:001": {"路径穿越 - 连续上级目录", "../ 连续两层以上跳出当前目录层级"},
	"owasp:path_traversal:002": {"路径穿越 - 系统敏感文件", "引用 etc/passwd、win.ini 等系统敏感文件路径"},
	"owasp:path_traversal:003": {"路径穿越 - 部分编码上级目录", "%2e%2e 编码形式书写 ../ 或 ..\\ 序列"},
	"owasp:path_traversal:004": {"路径穿越 - 双上级目录段", "../.. 两段上级目录跨越两级文件系统路径"},
	"owasp:path_traversal:005": {"路径穿越 - 分号上级目录", "..; 分号形式上级目录序列跨越路径"},
	"owasp:path_traversal:006": {"路径穿越 - proc 自身入口", "引用 /proc/self/environ、cmdline 等进程自身入口"},
	"owasp:path_traversal:007": {"路径穿越 - 空字节截断", "..%00 形式上级目录后接空字节截断路径"},
	"owasp:path_traversal:008": {"路径穿越 - Windows 系统文件", ".. 后引用 windows/system32、cmd.exe 等系统文件"},
	"owasp:path_traversal:009": {"路径穿越 - 长点序列", "四个以上连续点号模拟上级目录序列"},
	"owasp:path_traversal:010": {"路径穿越 - 绝对敏感路径", "/../ 后接 etc、proc 等路径起点构建绝对路径穿越"},
	"owasp:path_traversal:011": {"路径穿越 - 双重编码序列", "%252e、%252f 双重百分号编码的穿越字符序列"},
	"owasp:path_traversal:012": {"路径穿越 - 反斜杠上级目录", "..\\ 连续两层以上的 Windows 风格穿越序列"},
	"owasp:path_traversal:013": {"路径穿越 - Java Web 配置", "跨出目录并引用 WEB-INF、web.xml 等 Java Web 配置"},
	"owasp:path_traversal:014": {"路径穿越 - 直接 web.xml 引用", "以 web-inf 或 meta-inf 目录直接拼 web.xml 路径"},
	"owasp:path_traversal:015": {"路径穿越 - 源码与配置外带", "引用 .git、.env、.htpasswd、config.php 等敏感文件路径"},
	"owasp:path_traversal:016": {"路径穿越 - 越权管理目录", ".. 后接 admin、config、manager 等管理目录路径"},
	"owasp:path_traversal:017": {"路径穿越 - 躯干点段序列", "以斜杠分隔的整段仅由三个以上点号构成（.../），对齐白名单侧尾随点丢弃等价检测"},
	"owasp:path_traversal:018": {"路径穿越 - 点空白斜杠序列", ".. 与斜杠间夹空白（.. /、..\\space）的穿越序列变异"},
	"owasp:path_traversal:019": {"路径穿越 - UNC 管理共享", "\\\\host\\c$、\\\\host\\admin$ 等 Windows UNC 管理共享路径访问"},
	"owasp:path_traversal:020": {"路径穿越 - 点段前缀访问敏感路径", "././/WEB-INF、/./etc/passwd 等点段前缀绕过后访问 Java 配置或系统文件"},
	"owasp:path_traversal:021": {"路径穿越 - Qlik Sense 管理 API", "经 resources 静态目录的上级目录跳转到 QRS ReloadTask 管理 API"},
	"owasp:path_traversal:022": {"路径穿越 - 报表服务文件参数", "Seeyon ReportServer 的 file_path/filePath 参数携带上级目录序列"},
	"owasp:path_traversal:023": {"路径穿越 - FortiGate fgt_lang 配置读取", "lang 参数以上级目录形式指向 data/config 下的设备配置文件"},
	"owasp:path_traversal:024": {"敏感文件访问 - .env 配置（根目录）", "根目录直接访问 .env 及其备份/生产后缀（.bak/.old/.production 等），获取数据库与密钥配置"},
	"owasp:path_traversal:025": {"敏感文件访问 - Git 元数据", "直接访问 .git/config、.git/HEAD、.git/index 获取源码仓库信息"},
	"owasp:path_traversal:026": {"敏感文件访问 - SSH 密钥", "直接访问 .ssh/id_rsa、authorized_keys 等私钥与授权文件"},
	"owasp:path_traversal:027": {"敏感文件访问 - 站点备份归档", "直接下载 backup/www/db/dump 等备份归档（.zip/.tar.gz/.sql）"},
	"owasp:path_traversal:028": {"路径穿越 - 纯点段参数值", "参数值整体由两段以上上级目录组成（DedeCMS code=../../），不指向合法文件"},
	"owasp:path_traversal:029": {"路径穿越 - Ivanti 门户脚本目录", "经 /vpn/../vpns/portal/scripts/ 访问或写入门户 CGI 脚本"},
	"owasp:path_traversal:030": {"敏感文件访问 - Subversion 元数据", "直接访问 .svn/entries、.svn/wc.db 获取仓库路径与提交者信息"},
	"owasp:path_traversal:031": {"敏感文件访问 - .env 配置（一级目录）", "一级目录下直接访问 .env 及其备份后缀（/config/.env、/api/.env.bak）"},
}

// BuiltinRuleDefinitions 返回检测器实际发出的每个稳定 RuleID 的完整元信息清单。
func BuiltinRuleDefinitions() []owasp.OWASPRuleCatalog {
	definitions := make(map[string]owasp.OWASPRuleCatalog)
	patterns := CollectRulePatterns()
	for _, rule := range DefaultOWASPRegistry.All() {
		info := patterns[rule.ID]
		definitions[rule.ID] = owasp.OWASPRuleCatalog{
			RuleID: rule.ID, Category: rule.Category, Name: rule.Name, Description: rule.Description,
			Pattern: info.Pattern, Score: info.Score,
			DefaultEnabled: rule.Enabled, DefaultAction: builtinDefaultAction(rule.ID), BuiltinVersion: "1", Active: true,
		}
	}
	add := func(ruleID, category, name, description string) {
		if _, exists := definitions[ruleID]; exists {
			return
		}
		definitions[ruleID] = owasp.OWASPRuleCatalog{
			RuleID: ruleID, Category: category, Name: name, Description: description,
			DefaultEnabled: true, DefaultAction: builtinDefaultAction(ruleID), BuiltinVersion: "1", Active: true,
		}
	}
	add("owasp:upload:001", string(CatFileUpload), "上传文件名空字节", "检测文件名或路径中的空字节截断；风险分值 6")
	add("owasp:upload:002", string(CatFileUpload), "上传双扩展名", "检测可执行扩展名后追加伪装扩展名；风险分值 5")
	add("owasp:upload:003", string(CatFileUpload), "危险文件扩展名", "检测 PHP、JSP、ASP 等服务端可执行文件扩展名；风险分值 5")
	add("owasp:upload:004", string(CatFileUpload), "htaccess 覆写上传", "检测 .htaccess 覆写尝试；风险分值 5")
	add("owasp:upload:005", string(CatFileUpload), "图片 Content-Type 不匹配", "检测图片扩展名与声明 Content-Type 不一致；风险分值 3")
	add("owasp:upload:006", string(CatFileUpload), "上传文件名路径穿越", "检测上传文件名中的 ../ 或反斜杠路径穿越；风险分值 6")
	add("owasp:upload:007", string(CatFileUpload), "可执行文件伪装图片", "检测可执行扩展名配合 image/* Content-Type 的绕过；风险分值 5")
	add("owasp:upload:008", string(CatFileUpload), "压缩包内文件名穿越", "检测上传 zip 归档内的本地文件头文件名含连续上级目录（zip slip）；风险分值 6")

	// owasp:client:001 是硬编码发射点（user_agent.go 的 CheckMaliciousUserAgent），
	// 不属于任何 *Patterns 切片，因此在此登记。
	add("owasp:client:001", string(CatMaliciousClient), "恶意攻击工具 User-Agent", "检测攻击工具自报的 User-Agent 标识，如 sqlmap、nuclei、openvas、目录爆破与 OAST 回连域名；风险分值 8")

	add("owasp:proto:001", string(CatProtoViol), "CL/TE 请求走私", "检测 Content-Length 与 chunked Transfer-Encoding 冲突；风险分值 6")
	add("owasp:proto:002", string(CatProtoViol), "重复 Content-Length", "检测多个 Content-Length 值；风险分值 5")
	add("owasp:proto:003", string(CatProtoViol), "超长请求头", "检测单个请求头名称和值超过协议安全边界；风险分值 4")
	add("owasp:proto:004", string(CatProtoViol), "TRACE/TRACK 方法", "检测 TRACE 或 TRACK 危险 HTTP 方法；风险分值 5")
	add("owasp:proto:005", string(CatProtoViol), "CONNECT 隧道方法", "检测 CONNECT 隧道请求；风险分值 5")
	add("owasp:proto:006", string(CatProtoViol), "DEBUG 诊断方法", "检测 ASP.NET DEBUG 诊断方法；风险分值 5")
	add("owasp:proto:007", string(CatProtoViol), "WebDAV 方法", "检测 PROPFIND、PROPPATCH、MKCOL、COPY、MOVE、LOCK、UNLOCK；风险分值 4")
	add("owasp:proto:008", string(CatProtoViol), "PATCH 非常用方法", "检测需要显式评估的 PATCH 请求；风险分值 3")
	add("owasp:proto:009", string(CatProtoViol), "非 CORS OPTIONS", "检测缺少 Origin 或 Access-Control-Request-Method 的 OPTIONS 请求；风险分值 3")
	add("owasp:proto:010", string(CatProtoViol), "不透明编码请求体", "检测无 Content-Type 的高风险不透明编码请求体；风险分值 5")
	add("owasp:proto:011", string(CatProtoViol), "absolute-form 请求行直连源站", "检测请求行以 http:// 或 https:// 开头的 absolute-form 请求目标——代理场景合法，直连源站发送是扫描器与僵尸网络特征；风险分值 5")

	pathRules := []struct {
		id, category, name, description string
	}{
		{"owasp:path:001", string(CatCmdInject), "F5 BIG-IP RCE 端点", "检测 F5 BIG-IP 管理命令执行端点；风险分值 6"},
		{"owasp:path:002", string(CatDeserial), "Liferay JSONWS 反序列化", "检测 Liferay JSONWS invoke 反序列化端点；风险分值 6"},
		{"owasp:path:004", string(CatDeserial), "Apache OFBiz WebTools RCE", "检测 Apache OFBiz XML-RPC/SOAP 远程代码执行端点；风险分值 6"},
		{"owasp:path:005", string(CatExprLang), "Confluence OGNL 注入", "检测 Confluence TinyMCE 宏预览 OGNL 注入端点；风险分值 6"},
		{"owasp:path:006", string(CatPathTrav), "Cisco ASA 路径穿越", "检测 +CSCOE+ / +CSCOT+ 路径穿越；风险分值 5"},
		{"owasp:path:007", string(CatWebshell), "ThinkPHP invokefunction RCE", "检测 ThinkPHP invokefunction 远程代码执行端点；风险分值 6"},
		{"owasp:path:008", string(CatSSRF), "Atlassian Gadgets SSRF", "检测 /gadgets/makeRequest 服务端请求伪造端点；风险分值 5"},
		{"owasp:path:009", string(CatCmdInject), "Nexus CoreUI RCE", "检测 Nexus Repository Manager CoreUI 远程代码执行端点；风险分值 5"},
		{"owasp:path:010", string(CatPathTrav), "Coremail 配置泄露", "检测 Coremail /mailsms/ 配置泄露路径；风险分值 5"},
		{"owasp:path:011", string(CatPathTrav), ".git 目录访问", "检测暴露的 .git 版本控制目录；风险分值 5"},
		{"owasp:path:012", string(CatCmdInject), "Jenkins Script Security RCE", "检测 Jenkins SecurityRealm descriptor 远程代码执行端点；风险分值 5"},
		{"owasp:path:013", string(CatXXE), "OFS XXE 端点", "检测 OFS XML 外部实体相关端点；风险分值 5"},
		{"owasp:path:014", string(CatPathTrav), "分号路径参数绕过", "检测 Swagger、Actuator、Admin、Console、Manager 的分号路径绕过；风险分值 5"},
		{"owasp:path:015", string(CatPathTrav), "Joomla API 配置泄露", "检测 Joomla v1 config API 信息泄露路径及 Cisco translation-table 变体；风险分值 5"},
		{"owasp:path:016", string(CatCmdInject), "Nexus Repository API", "检测 Nexus Repository Manager 高风险仓库 API 路径；风险分值 5"},
		{"owasp:path:017", string(CatCmdInject), "ExtDirect RCE 端点", "检测 /service/extdirect 远程代码执行端点；风险分值 5"},
		{"owasp:path:018", string(CatPathTrav), "穿越指向应用配置文件", "检测穿越序列后紧跟应用配置文件（web.config、LocalConfiguration.php 等），或使用多重编码分隔符（%252f、%25252f）的穿越形态；风险分值 5"},
		{"owasp:path:019", string(CatCmdInject), "OFBiz ProgramExport 点段绕过", "检测经 forgotPassword 前缀与 ./、../ 点段绕过访问的 OFBiz ProgramExport Groovy 执行端点；风险分值 6"},
		{"owasp:path:020", string(CatCmdInject), "Nexus 匿名方法调用端点", "检测 /api/v1/method.callAnon/<action> 匿名方法调用，攻击者用它触发 sendForgotPasswordEmail 等敏感动作；风险分值 6"},
	}
	for _, rule := range pathRules {
		add(rule.id, rule.category, rule.name, rule.description)
	}
	// iter27ActionSemantics 记录第 27 轮 E 方向新增端点规则的默认动作说明。
	//
	// 这些规则来自 iter30 基线 status=200 漏报样本的零覆盖簇，且全部通过
	// 白侧 76680 个 .white.gz 的全请求行复核（命中数 0），因此默认动作一律
	// 为 intercept（命中即拦截），不登记 builtinDefaultObserveRules。
	// 动作语义写进规则目录描述，避免「默认动作」只存在于动作字段而在管理端
	// 不可解释；既有规则的描述不受影响。
	var iter27ActionSemantics = map[string]string{
		"owasp:endpoint:590": "默认动作拦截（Tomcat 文本部署列表探测，白侧 0 命中）",
		"owasp:endpoint:591": "默认动作拦截（ONVIF 快照 HEAD 弱凭据探测，白侧 0 命中）",
		"owasp:endpoint:592": "默认动作拦截（设备安装向导表单提交，白侧 0 命中）",
		"owasp:endpoint:593": "默认动作拦截（Jira 渲染器用户枚举，白侧 0 命中）",
		"owasp:endpoint:594": "默认动作拦截（Stalker Portal 握手表单，白侧 0 命中）",
		"owasp:endpoint:595": "默认动作拦截（GitHub Actions 工作流文件探测，白侧 0 命中）",
		"owasp:endpoint:600": "默认动作拦截（Webmin 命令注入，白侧 0 命中）",
		"owasp:endpoint:601": "默认动作拦截（华为 HG532 命令注入，白侧 0 命中）",
		"owasp:endpoint:602": "默认动作拦截（TOTOLINK 命令注入，白侧 0 命中）",
		"owasp:endpoint:603": "默认动作拦截（致远 BeanShell 代码执行，白侧 0 命中）",
		"owasp:endpoint:604": "默认动作拦截（Smartbi 代码执行，白侧 0 命中）",
		"owasp:endpoint:605": "默认动作拦截（泛微 logreport 文件写入，白侧 0 命中）",
		"owasp:endpoint:606": "默认动作拦截（Duplicator 备份安装器探测，白侧 0 命中）",
		"owasp:endpoint:607": "默认动作拦截（文件管理器权限改写，白侧 0 命中）",
		"owasp:endpoint:608": "默认动作拦截（JBoss invoker GET 变体，白侧 0 命中）",
		"owasp:endpoint:609": "默认动作拦截（F5 tmui 序列化载荷，白侧 0 命中）",
		"owasp:endpoint:610": "默认动作拦截（大华 emap SOAP 文件写入，白侧 0 命中）",
		"owasp:endpoint:612": "默认动作拦截（wollarob 后门路径，白侧 0 命中）",
	}

	// 敏感端点规则是硬编码发射点（endpoints.go 的 CheckSensitiveEndpointPath），
	// 不属于任何 *Patterns 切片，因此与 owasp:path:001-018 同一模式在此登记：
	// 名称与说明取自规则表本身，避免第二份可漂移的映射。
	for i := range sensitiveEndpointRules {
		rule := &sensitiveEndpointRules[i]
		description := rule.desc + "；风险分值 " + strconv.Itoa(rule.score)
		if note, ok := iter27ActionSemantics[rule.id]; ok {
			description = rule.desc + "；" + note + "；风险分值 " + strconv.Itoa(rule.score)
		}
		add(rule.id, string(rule.category), rule.desc, description)
	}
	// owasp:endpoint:209 是末段后缀判定（endpoints.go 的 matchBackupSensitiveFile）
	// 的硬编码发射点：判据不是段序列，无法放进 sensitiveEndpointRules 表。
	add("owasp:endpoint:209", string(CatPathTrav), sensitiveBackupFileDesc,
		sensitiveBackupFileDesc+"（.sql/.sqlite/.db/.bak/.tar/.tgz/.7z/.rar/.zip，仅 GET/HEAD）；风险分值 6")
	// 224/225/226 与 209 同为零件：末段字面量判定，无法放进
	// sensitiveEndpointRules 的段序列表。
	add("owasp:endpoint:224", string(CatPathTrav), sensitiveHtpasswdFileDesc,
		sensitiveHtpasswdFileDesc+"（根目录或一级目录的 .htpasswd）；风险分值 6")
	add("owasp:endpoint:225", string(CatPathTrav), sensitiveWPConfigFileDesc,
		sensitiveWPConfigFileDesc+"（wp-config.php/.inc 及 -backup/-bak/-old/_backup/_bak/_old/~ 与 backup.wp-config.php）；风险分值 6")
	add("owasp:endpoint:226", string(CatPathTrav), sensitiveWebConfigFileDesc,
		sensitiveWebConfigFileDesc+"（精确末段 web.config，不含 .i18n.ashx 等后缀形态）；风险分值 6")
	// 269/270/272/273/274/288 是 matchResidualEndpointProbe 的硬编码发射点：
	// 判据依赖段内 IP 形态、头缺失、query 参数边界与尾斜杠，无法放进
	// sensitiveEndpointRules 的段序列表。
	add("owasp:endpoint:269", string(CatCmdInject), residualRTPProbeDesc,
		"检测 GET /rtp/<ipv4>[:port] 且无 query、无 traceparent/baggage 的组播中转路径探测；默认拦截，可覆盖为观察；风险分值 6")
	add("owasp:endpoint:270", string(CatCmdInject), residualUDPProbeDesc,
		"检测 GET /udp/<ipv4>[:port] 且 IP 落在 239./225.1.8. 组播段的路径探测；默认拦截，可覆盖为观察；风险分值 6")
	add("owasp:endpoint:272", string(CatPathTrav), residualRobotsProbeDesc,
		"检测 GET /robots.txt 且无 cookie/referer 的扫描探测；动作恒为观察；风险分值 4")
	add("owasp:endpoint:273", string(CatCmdInject), residualEchoProbeDesc,
		"检测 GET / 且 query 含 echo+ 参数的 GoAhead 命令注入探测；风险分值 6")
	add("owasp:endpoint:274", string(CatCmdInject), residualXiaotianProbeDesc,
		"检测 GET / 且携带 xiaotian 请求头的命令执行探测；风险分值 6")
	add("owasp:endpoint:288", string(CatPathTrav), residualWPUsersProbeDesc,
		"检测 GET /wp-json/wp/v2/users/ 的 WordPress REST 用户列表枚举；风险分值 5")
	// 611 是 matchResidualEndpointProbe 的硬编码发射点：判据是路径含 PoC
	// 文件名指纹，与段序列无关。
	add("owasp:endpoint:611", string(CatPathTrav), residualQlikPoCDesc,
		"检测 GET 且路径含 cve-2023-41265 的 Qlik Sense 路径穿越 PoC 文件探测；默认动作拦截（白侧 0 命中），可覆盖为观察；风险分值 8")
	// 613 是 matchIPLookupBackupProbe 的硬编码发射点：判据是末段内的横线
	// 点分 IP 或云厂商 PTR 域名片段，与段序列表无关。
	add("owasp:endpoint:613", string(CatPathTrav), ipLookupBackupDesc,
		"检测 GET/HEAD 且末段含四段横线点分 IP 或 linodeusercontent 的 IP 反查域名备份爆破探测；默认动作拦截（全量语料黑 470 / 白 0），可覆盖为观察；风险分值 6")
	// 614/615/616/617 是 matchKnownCVEExploitProbe 的硬编码发射点：判据由
	// 端点 + query 参数组合 + 方法构成，段序列表无法表达。
	add("owasp:endpoint:614", string(CatCmdInject), cveCactiPolldataDesc,
		"检测 GET/HEAD remote_agent.php 且 query 同时含 action=polldata、poller_id、host_id 的 Cacti 未授权命令执行探测（CVE-2022-46169）；默认动作拦截（全量语料黑 6 / 白 0）；风险分值 8")
	add("owasp:endpoint:615", string(CatCmdInject), cveZTEExportLogDesc,
		"检测 GET/HEAD 首段 export_log 且 query 含 /etc/passwd 的中兴设备路径注入探测；默认动作拦截（全量语料黑 8 / 白 0）；风险分值 8")
	add("owasp:endpoint:616", string(CatPathTrav), cveEOfficeAuthMobiDesc,
		"检测 GET/HEAD auth_mobi.php 且 query 含 isAvatar=1 与 uid= 的泛微 e-office 未授权会话获取探测；默认动作拦截（全量语料黑 2 / 白 0）；风险分值 6")
	add("owasp:endpoint:617", string(CatCmdInject), cveXXLJobRunDesc,
		"检测 POST 末段 run 的 XXL-Job 执行器未授权任务提交；默认动作拦截（全量语料黑 25 / 白 0），可覆盖为观察；风险分值 8")
	add("owasp:endpoint:618", string(CatPathTrav), sensitivePHPInfoBackupDesc,
		"检测末段以 phpinfo 开头且带 .save/.inc/.backup/.temp/.bak/.old 后缀的环境信息文件备份变体直读；默认动作拦截（全量语料黑 13 / 白 0），可覆盖为观察；风险分值 6")
	// 619/620 是 matchCIAndAppConfigFile 与 matchUnresolvedScannerPlaceholder
	// 的硬编码发射点：判据是精确末段集合与路径子串，段序列表无法表达。
	add("owasp:endpoint:619", string(CatPathTrav), ciAndAppConfigFileDesc,
		"检测末段精确等于 swagger.yml/keys.yml/appsettings.yml/application-{dev,prod,test}.yml/stages.yml/application.ini/conf.py/credentials.yml/_temp_view/development.yml/settings.yml/local.yml/serverless.yml/docker-compose.{dev,override}.yml/env.backup/wp-config/db.yml/db.config/access.log/nginx.conf/httpd.conf/bitbucket-pipelines.yml/env.test.ini/env.config/routes.ini 的配置、CI、编排、日志与路由文件直链下载；默认动作拦截（全量子请求回放黑 396、白侧总条数 0；其中 64 条此前未被任何规则命中），可覆盖为观察；风险分值 6")
	add("owasp:endpoint:620", string(CatPathTrav), unresolvedPlaceholderDesc,
		"检测路径含 %RAND% 字面量的扫描器未替换占位符探测；默认动作拦截（全量子请求回放黑 39 / 白 0），可覆盖为观察；风险分值 6")
	// 621 是 matchKnownWebshellToolFile 的硬编码发射点：判据是末段精确等于
	// JexBoss / 常见 JSP Webshell 工具生成的文件名，段序列表无法表达。
	// 全量语料黑 50 条、白侧总条数 0；其中 16 条此前未被任何规则命中。
	add("owasp:endpoint:621", string(CatWebshell), webshellToolFileDesc,
		"检测末段精确等于 jexws.jsp/jexws3.jsp/jexws4.jsp/jexinv.jsp/jexinv3.jsp/jexinv4.jsp/fxcodeshell.jsp 的已知 Webshell 工具固定文件名访问；默认动作拦截（全量子请求回放黑 50 / 白 0），可覆盖为观察；风险分值 8")
	// 622/623 是 matchCircleCIConfigDirProbe 与 matchWPTinyMCEAssetPrefix 的
	// 硬编码发射点：判据是「首段固定目录 + 末段扩展名」与「固定多段路径后缀」，
	// 段序列表无法表达（段数不固定）。
	add("owasp:endpoint:622", string(CatPathTrav), circleCIConfigDirDesc,
		"检测 GET/HEAD 且首段为 .circleci、末段以 .yml/.yaml 结尾的 CircleCI 流水线配置与上下文密钥文件直读；默认动作拦截（全量子请求回放黑 20 / 白 0），可覆盖为观察；风险分值 6")
	add("owasp:endpoint:623", string(CatPathTrav), wpTinyMCEAssetPrefixDesc,
		"检测 GET 且路径以 /wp-includes/js/tinymce/wp-tinymce.js.gz 结尾、前面带任意目录前缀的 WordPress tinymce 脚本版本枚举；默认动作拦截（全量子请求回放黑 37 / 白 0，本体 22 条由 520 归因），可覆盖为观察；风险分值 6")
	// 624 是段序列表规则，判据为 POST /actuator/gateway/refresh 的精确段序列。
	add("owasp:endpoint:624", string(CatCmdInject), actuatorGatewayRefreshDesc,
		"检测 POST /actuator/gateway/refresh 的 Spring Boot Actuator 网关路由刷新调用（CVE-2022-22947 利用链最后一步）；默认动作拦截（全量子请求回放黑 7 / 白 0，白侧同前缀仅 /actuator/gateway/routes/<随机串>），可覆盖为观察；风险分值 8")
	add("owasp:endpoint:310", string(CatCmdInject), residualLuciCmdDesc,
		"检测 GET /cgi-bin/luci/;stok=/locale 且 query 含 form=country 的 OpenWrt 国家码命令注入；风险分值 6")
	add("owasp:endpoint:319", string(CatCmdInject), residualTemplateInjectDesc,
		"检测 GET / 且 query 含 %00{. 的 HFS 模板注入探测；风险分值 6")
	add("owasp:endpoint:320", string(CatPathTrav), residualGraphAPIDesc,
		"检测路径含 /apps/graphapi/vendor/microsoft/microsoft-graph/tests/GetPhpInfo.php 的 ownCloud 环境变量泄露端点访问；风险分值 6")
	add("owasp:endpoint:321", string(CatPathTrav), residualEvoxSummaryDesc,
		"检测 GET /evox/equipment/installedSummary 且无 Referer 的设备信息未授权访问；风险分值 5")
	add("owasp:endpoint:322", string(CatCmdInject), residualAnyConnectDesc,
		"检测 POST / 且请求体同时含 config-auth 与 type=\"init\" 的 Cisco AnyConnect 初始化登录提交；部署在 ASA VPN 网关前时应按站点覆盖为观察；风险分值 6")
	// 625 是 matchResidualAdminProbe 的硬编码发射点：169 只覆盖 /xmlrpc.php
	// 端点，Nmap 的 http-xmlrpc 脚本把同一信封盲打到根路径，端点规则无法归因。
	add("owasp:endpoint:625", string(CatCmdInject), rootXMLRPCMethodDesc,
		"检测 POST / 且请求体含 <methodName>system. 的 XML-RPC 方法枚举盲打载荷（Nmap http-xmlrpc 脚本形态）；默认动作拦截（全量子请求回放黑 45 / 白 0），可覆盖为观察；风险分值 6")
	add("owasp:endpoint:376", string(CatCmdInject), residualISAPIPictureDesc,
		"检测 GET /isapi/streaming/channels/<数字>/picture 且无 Referer/Range/Icy-Metadata 三个头的海康 ISAPI 通道抓图未授权访问；风险分值 5")
	// 406/451 是 matchResidualAdminProbe 的硬编码发射点：406 单段 41 字节
	// 超出段表上限，451 第三段含逗号且逾 64 字节，均无法放进段序列表。
	add("owasp:endpoint:406", string(CatPathTrav), residualJiraInsightDesc,
		residualJiraInsightDesc+"（单段 41 字节超出段表上限，末段字面量判定）；风险分值 5")
	add("owasp:endpoint:451", string(CatCmdInject), residualTplusAjaxProDesc,
		residualTplusAjaxProDesc+"（逗号连接类名段，query 含 method=CheckMutex 且 body 含 functionTag）；风险分值 8")
	// analysis7 落地的 8 条兜底发射点：574/586 是末段后缀判定（复合 SQL 备份
	// 与 tar 归档），575/587 是末段日志文件 + 首段 host:port 判定，576/577/578
	// 是路径前缀/段形态判定，580 是 HEAD + /udp/ 前缀 + 无 query 判定；均无法
	// 放进 sensitiveEndpointRules 的段序列表。
	add("owasp:endpoint:574", string(CatPathTrav), compositeSQLBackupDesc,
		compositeSQLBackupDesc+"（.sql.gz/.sql.bz2/.sql.tar.gz/.sql.tar.bz2/.sql.7z/.sql.rar/.sql.zip，仅 GET/HEAD）；风险分值 8")
	add("owasp:endpoint:575", string(CatPathTrav), residualErrorLogProbeDesc,
		residualErrorLogProbeDesc+"（末段 error.log/errors.log，白侧存在 1 条反例）；动作恒为观察；风险分值 1")
	add("owasp:endpoint:586", string(CatPathTrav), tarArchiveBackupDesc,
		tarArchiveBackupDesc+"（.tar.gz/.tar.bz2，白侧存在固件下载反例）；动作恒为观察；风险分值 1")
	add("owasp:endpoint:587", string(CatPathTrav), residualErrorLogHostPortDesc,
		residualErrorLogHostPortDesc+"（首段含 ':' 且末段 error.log/errors.log，仅 GET）；风险分值 6")
	add("owasp:endpoint:576", string(CatSSRF), residualCDNImageProxyDesc,
		"检测 GET /cdn-cgi/image/ 前缀且路径含 :// 的 Cloudflare 图片代理外部 URL 抓取探测；风险分值 8")
	add("owasp:endpoint:577", string(CatSSRF), residualOASTDomainDesc,
		"检测 GET /service/<纯数字>/<任意段> 三段形态的 OAST 外带域名服务探测；风险分值 8")
	add("owasp:endpoint:578", string(CatPathTrav), residualUIBaseTraversalDesc,
		"检测 GET /ui_base/js/ 前缀且路径含 ..%2f 或 %2e%2e 穿越标记的设备 UI 资源探测；风险分值 8")
	add("owasp:endpoint:580", string(CatCmdInject), residualUDPHeadProbeDesc,
		"检测 HEAD /udp/ 前缀且无 query 的 UDP 组播地址探测（270 只收 GET 的扩展形态）；风险分值 5")
	add("owasp:deser:012", string(CatDeserial), "URL 编码 Java 序列化魔数", "检测 URL 编码或十六进制形式的 AC ED 00 05 Java 序列化魔数；风险分值 5")
	add("owasp:crlf:005", string(CatCRLF), "URL 路径裸 CR/LF", "检测 URL 路径中的裸回车或换行字符；风险分值 5")
	// owasp:crlf:006 是硬编码发射点（checkCRLF 的 RFC-2047 编码头检查），
	// 不属于 crlfPatterns 切片，因此只能在此登记，不能写进 builtinRuleMeta。
	add("owasp:crlf:006", string(CatCRLF), "RFC-2047 编码头内嵌换行", "检测 RFC-2047 编码字（=?charset?B/Q?...?=）内部嵌入的换行符；风险分值 3")
	// owasp:sqli:056 是硬编码发射点（firstOWASPHitWithThresholds 的
	// query 字面判据），与上述两处同一模式在此登记。
	add("owasp:sqli:056", string(CatSQLi), "SQL WordPress 插件接口时间盲注", "检测 rest_route=/notificationx/v1/analytics 与 nx_id=sleep(6)-- x 组合的时间盲注；风险分值 6")
	// owasp:cmd:050 是硬编码发射点（cmd_header_gzip.go 的
	// CheckCmdHeaderGzipBody）：判据是「cmd 请求头 + gzip 请求体」的
	// 跨字段组合，无法表达为单目标串正则，故不进入 cmdInjectPatterns。
	add("owasp:cmd:050", string(CatCmdInject), "命令注入 - cmd 头携带 gzip 载荷", "cmd 请求头非空且请求体为 gzip 流，对应 UFIDA NC CacheInvokeServlet 的压缩命令载荷；风险分值 8")

	items := make([]owasp.OWASPRuleCatalog, 0, len(definitions))
	for _, item := range definitions {
		items = append(items, item)
	}
	// map 遍历顺序随机，必须显式排序：调用方（目录对账、管理端列表测试）依赖稳定顺序。
	// RuleID 形如 owasp:xxx:NNN，同前缀内三位补零，字典序即编号序。
	sort.Slice(items, func(i, j int) bool { return items[i].RuleID < items[j].RuleID })
	return items
}

// ReconcileBuiltinCatalog 更新现有元信息，并停用本版本不再发出的规则定义。
func ReconcileBuiltinCatalog(db *gorm.DB) error {
	definitions := BuiltinRuleDefinitions()
	return db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Model(&owasp.OWASPRuleCatalog{}).Where("active = ?", true).Update("active", false).Error; err != nil {
			return err
		}
		for i := range definitions {
			item := definitions[i]
			if err := tx.Clauses(clause.OnConflict{
				Columns:   []clause.Column{{Name: "rule_id"}},
				DoUpdates: clause.AssignmentColumns([]string{"category", "name", "description", "pattern", "score", "default_enabled", "default_action", "default_sensitivity", "builtin_version", "active", "updated_at"}),
			}).Create(&item).Error; err != nil {
				return err
			}
		}
		return nil
	})
}

type patternRuleGroup struct {
	name     string
	patterns []owaspPattern
}

func allPatternRuleGroups() []patternRuleGroup {
	return []patternRuleGroup{
		{"sqliPatterns", sqliPatterns},
		{"xssPatterns", xssPatterns},
		{"cmdInjectPatterns", cmdInjectPatterns},
		{"ssrfPatterns", ssrfPatterns},
		{"xxePatterns", xxePatterns},
		{"ldapiPatterns", ldapiPatterns},
		{"nosqliPatterns", nosqliPatterns},
		{"tmplInjectPatterns", tmplInjectPatterns},
		{"jndiPatterns", jndiPatterns},
		{"crlfPatterns", crlfPatterns},
		{"exprLangPatterns", exprLangPatterns},
		{"deserialPatterns", deserialPatterns},
		{"graphqlPatterns", graphqlPatterns},
		{"webshellPatterns", webshellPatterns},
		{"revshellPatterns", revshellPatterns},
		{"pathTravPatterns", pathTravPatterns},
	}
}

// rulePatternInfo 聚合单条规则的展示快照：合并后的正则文本与风险分值。
type rulePatternInfo struct {
	Pattern string
	Score   int
}

/**
 * CollectRulePatterns 汇总全部 *Patterns 切片成员的展示信息，键为规则 ID。
 *
 * 每个 pattern 是独立的正则，多个 pattern 共享同一规则 ID 时按给定顺序
 * 以换行分隔聚合为多行文本：每行格式为 `regex=<re.String()> score=<n>`，
 * 与同一 ID 中分值不同的成员互不掩盖。这是目录展示专用的快照，不是
 * 运行时可执行的定义，也不会回读参与检测。
 *
 * 硬编码发射点（path/upload/proto/crlf 等非切片规则）在结果中不存在，
 * 调用方须自行处理缺项。返回值是独立构建的纯快照，可安全并发读取。
 */
func CollectRulePatterns() map[string]rulePatternInfo {
	return CollectRulePatternsFrom(allPatternRuleGroups())
}

/**
 * CollectRulePatternsFrom 是 CollectRulePatterns 的可注入版本，测试用它
 * 校验收集结果与 DefaultOWASPRegistry 的双向对应关系。
 */
func CollectRulePatternsFrom(groups []patternRuleGroup) map[string]rulePatternInfo {
	ordering := make(map[string]struct {
		items []string
		score int
	}, 128)
	for _, group := range groups {
		for _, pattern := range group.patterns {
			slot := ordering[pattern.id]
			slot.items = append(slot.items, "regex="+pattern.re.String()+" score="+strconv.Itoa(pattern.score))
			slot.score = pattern.score
			ordering[pattern.id] = slot
		}
	}
	keys := make([]string, 0, len(ordering))
	for id := range ordering {
		keys = append(keys, id)
	}
	sort.Strings(keys)
	collected := make(map[string]rulePatternInfo, len(keys))
	for _, id := range keys {
		slot := ordering[id]
		collected[id] = rulePatternInfo{Pattern: strings.Join(slot.items, "\n"), Score: slot.score}
	}
	return collected
}
