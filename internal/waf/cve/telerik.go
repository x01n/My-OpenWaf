package cve

import (
	"archive/zip"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"strings"
)

// 本文件收录 Progress Telerik Report Server 的两条注册表规则：
//   - CVE-2024-4358：/Startup/Register 认证绕过，攻击者创建后门账户；
//   - CVE-2024-1800：/api/reportserver/report 反序列化 RCE，攻击者上传
//     扩展名为 .trdp/.trbp 的报表包，definition.xml 内是 .NET gadget。
//
// 两条攻击的原始请求都不含 hasCVESuspiciousContent 依赖的高风险标点：认证
// 绕过是普通表单提交，反序列化是 JSON + base64 报表包。这类结构化 API 入口
// 由 detector.go 的 hasStructuredCVEAPIEndpoint 放行到规则层，本文件的判据
// 负责真正区分攻击与正常业务。

const (
	// telerikRegisterPath 是 Telerik Report Server 的初始注册端点，也是
	// CVE-2024-4358 创建后门账户的唯一入口。
	telerikRegisterPath = "/startup/register"
	// telerikReportAPI 是报表创建 API，CVE-2024-1800 通过它上传恶意报表包。
	telerikReportAPI = "/api/reportserver/report"
	// telerikMaxReportB64 限制参与判定的 base64 长度，避免对超大载荷做无意义
	// 的解码；正常报表包远小于该上限。
	telerikMaxReportB64 = 8 << 20
	// telerikMaxDefinitionBytes 限制 definition.xml 的读取量，防止压缩炸弹。
	telerikMaxDefinitionBytes = 256 << 10
)

// telerikDeserializationMarkers 是 .NET 反序列化 gadget 的类型名（小写）。
//
// 合法 .trdp/.trbp 报表包的 definition.xml 是 Telerik.Reporting 命名空间下的
// 报表定义 XML，不会出现这些类型；一旦出现即说明是可执行的反序列化载荷。
var telerikDeserializationMarkers = [...]string{
	"objectdataprovider",
	"expandedwrapper",
	"textformattingrunproperties",
	"typeconfusedelegate",
	"activitysurrogateselector",
	"assemblyinstaller",
	"binaryformatter",
	"netdatacontractserializer",
	"system.windows.data",
}

func init() {
	globalCVERuleRegistry.Register(&CVERule{
		ID:          "cve-2024-4358-telerik-reportserver-register",
		Name:        "Telerik Report Server 认证绕过注册后门",
		Description: "POST /Startup/Register 携带 Telerik 注册表单字段创建后门账户（CVE-2024-4358）；首次初始化同形，默认仅记录",
		CVE:         "CVE-2024-4358",
		Severity:    "critical",
		Category:    "cve_general",
		Enabled:     true,
		CheckFunc: func(uri, body, ua string, headers map[string]string) *CVEMatch {
			if !cvePathIs(uri, telerikRegisterPath) {
				return nil
			}
			lower := strings.ToLower(body)
			// 四个字段是 Telerik 注册表单的必要字段组合：Sitecore 等同路径的
			// 初始化表单不含 ConfirmPassword，靠该字段可把两者区分开。
			if !strings.Contains(lower, "username=") ||
				!strings.Contains(lower, "password=") ||
				!strings.Contains(lower, "confirmpassword=") ||
				!strings.Contains(lower, "email=") {
				return nil
			}
			return &CVEMatch{
				CVEID:       "CVE-2024-4358",
				Category:    "cve_general",
				Severity:    "critical",
				Description: "Telerik Report Server /Startup/Register 认证绕过：使用注册表单创建后门账户",
				MatchedPart: "body",
				Pattern:     "telerik-reportserver-register",
				// 合法首次初始化与本请求完全同形，WAF 无法从请求本身区分，
				// 因此默认只记录；运维可在规则目录把动作覆盖为 drop。
				Action: "log",
			}
		},
	})

	globalCVERuleRegistry.Register(&CVERule{
		ID:          "cve-2024-1800-telerik-reportserver-deserialization",
		Name:        "Telerik Report Server 报表包反序列化",
		Description: "POST /api/reportserver/report 上传的 .trdp/.trbp 报表包内 definition.xml 含 .NET 反序列化 gadget（CVE-2024-1800）",
		CVE:         "CVE-2024-1800",
		Severity:    "critical",
		Category:    "cve_general",
		Enabled:     true,
		CheckFunc: func(uri, body, ua string, headers map[string]string) *CVEMatch {
			if !cvePathIs(uri, telerikReportAPI) {
				return nil
			}
			var payload struct {
				ReportContent string `json:"reportContent"`
				Extension     string `json:"extension"`
			}
			if err := json.Unmarshal([]byte(body), &payload); err != nil {
				return nil
			}
			ext := strings.ToLower(strings.TrimSpace(payload.Extension))
			if ext != ".trdp" && ext != ".trbp" {
				return nil
			}
			if payload.ReportContent == "" || len(payload.ReportContent) > telerikMaxReportB64 {
				return nil
			}
			raw, err := base64.StdEncoding.DecodeString(payload.ReportContent)
			if err != nil {
				return nil
			}
			if !hasTelerikDeserializationGadget(raw) {
				return nil
			}
			return &CVEMatch{
				CVEID:       "CVE-2024-1800",
				Category:    "cve_general",
				Severity:    "critical",
				Description: "Telerik Report Server 报表包 definition.xml 含 .NET 反序列化 gadget，命中 CVE-2024-1800 利用链",
				MatchedPart: "body",
				Pattern:     "telerik-reportserver-deserialization",
				Action:      "drop",
			}
		},
	})
}

/**
 * cvePathIs 判断请求 uri 的路径部分是否等于 want（大小写不敏感）。
 *
 * 注册表规则的 uri 形如 `DecodedPath + "?" + DecodedQuery`，这里剥掉查询串
 * 与尾斜杠后按 ASCII 折叠比较，避免 `/Startup/Register/` 这类等价写法漏判。
 *
 * @param uri  规则收到的 uri（已多轮解码）
 * @param want 期望的路径字面量（小写）
 * @return 路径相等返回 true
 */
func cvePathIs(uri, want string) bool {
	if i := strings.IndexByte(uri, '?'); i >= 0 {
		uri = uri[:i]
	}
	for len(uri) > 1 && uri[len(uri)-1] == '/' {
		uri = uri[:len(uri)-1]
	}
	return strings.EqualFold(uri, want)
}

/**
 * hasTelerikDeserializationGadget 判断报表包内是否存在可执行的反序列化载荷。
 *
 * 只解析 ZIP 中央目录并读取名字以 definition.xml 结尾的条目，读取量由
 * telerikMaxDefinitionBytes 截断；命中任一 .NET gadget 类型名即返回 true。
 * 合法报表定义 XML 不含这些类型，因此该判据不会命中正常报表保存。
 *
 * @param raw 报表包的原始字节（已 base64 解码）
 * @return 存在反序列化 gadget 返回 true
 */
func hasTelerikDeserializationGadget(raw []byte) bool {
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		return false
	}
	for _, entry := range zr.File {
		if !strings.HasSuffix(strings.ToLower(entry.Name), "definition.xml") {
			continue
		}
		rc, err := entry.Open()
		if err != nil {
			return false
		}
		data, readErr := io.ReadAll(io.LimitReader(rc, telerikMaxDefinitionBytes))
		_ = rc.Close()
		if readErr != nil {
			return false
		}
		lower := strings.ToLower(string(data))
		for _, marker := range telerikDeserializationMarkers {
			if strings.Contains(lower, marker) {
				return true
			}
		}
		return false
	}
	return false
}
