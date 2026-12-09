package owasp

import (
	"encoding/base64"
	"net/url"
	"regexp"
	"strings"
)

type sensitiveEndpointRule struct {
	id       string
	category OWASPCategory
	score    int
	desc     string
	method   string
	segs     []string
}

var sensitiveEndpointRules = []sensitiveEndpointRule{
	{"owasp:endpoint:001", CatCmdInject, 6, "Palo Alto GlobalProtect 登录端点提交", "POST", []string{"global-protect", "login.esp"}},
	{"owasp:endpoint:002", CatCmdInject, 5, "Palo Alto GlobalProtect HIP 上报端点探测", "POST", []string{"ssl-vpn", "hipreport.esp"}},
	{"owasp:endpoint:003", CatPathTrav, 5, "F5 iControl REST 认证端点探测", "POST", []string{"mgmt", "shared", "authn", "login"}},
	{"owasp:endpoint:004", CatPathTrav, 5, "Citrix NetScaler 网关版本文件探测", "GET", []string{"dana-na", "nc", "nc_gina_ver.txt"}},
	{"owasp:endpoint:005", CatPathTrav, 5, "Citrix NetScaler 主机检查器安装包探测", "GET", []string{"dana-cached", "hc", "hostcheckerinstaller.osx"}},
	{"owasp:endpoint:006", CatCmdInject, 5, "WatchGuard SSLVPN 登录 CGI 探测", "POST", []string{"wgcgi.cgi"}},
	{"owasp:endpoint:007", CatCmdInject, 6, "Spring Boot Actuator 网关路由删除操作", "DELETE", []string{"actuator"}},
	{"owasp:endpoint:008", CatCmdInject, 6, "Docker Engine API 未授权容器创建", "POST", []string{"v1.24", "containers", "create"}},
	{"owasp:endpoint:009", CatCmdInject, 6, "Docker Engine API 容器内命令执行", "POST", []string{"v1.24", "containers", "bash", "exec"}},
	{"owasp:endpoint:010", CatCmdInject, 5, "Jenkins crumbIssuer XML 接口探测", "GET", []string{"crumbissuer", "api", "xml"}},
	{"owasp:endpoint:011", CatCmdInject, 5, "Jenkins 脚本命令行状态端点探测", "GET", []string{"jkstatus"}},
	{"owasp:endpoint:012", CatPathTrav, 5, "CouchDB 数据库列表探测", "GET", []string{"_all_dbs"}},
	{"owasp:endpoint:013", CatPathTrav, 5, "Elasticsearch 快照仓库写入", "PUT", []string{"_snapshot"}},
	{"owasp:endpoint:014", CatCmdInject, 5, "Cobbler XML-RPC 接口探测", "", []string{"cobbler_api"}},
	{"owasp:endpoint:015", CatCmdInject, 5, "Apache Druid 采样器反序列化端点探测", "POST", []string{"druid", "indexer", "v1", "sampler"}},
	{"owasp:endpoint:016", CatCmdInject, 5, "JBoss JMX 控制台 HtmlAdaptor 探测", "", []string{"jmx-console", "htmladaptor"}},
	{"owasp:endpoint:017", CatPathTrav, 6, "路由器配置备份文件下载", "GET", []string{"cgi-bin", "downloadcfg", "routercfm.cfg"}},
	{"owasp:endpoint:018", CatCmdInject, 5, "设备管理 CGI machine.cgi 探测", "GET", []string{"cgi-bin", "nobody", "machine.cgi"}},
	{"owasp:endpoint:019", CatCmdInject, 5, "设备管理 CGI sc_mgr.cgi 探测", "GET", []string{"cgi-bin", "sc_mgr.cgi"}},
	{"owasp:endpoint:020", CatCmdInject, 5, "设备管理 CGI admin.cgi 探测", "GET", []string{"cgi-bin", "admin.cgi"}},
	{"owasp:endpoint:021", CatPathTrav, 5, "D-Link 设备描述文件探测", "", []string{"picsdesc.xml"}},
	{"owasp:endpoint:022", CatCmdInject, 5, "D-Link device.rsp 命令端点探测", "", []string{"device.rsp"}},
	{"owasp:endpoint:023", CatPathTrav, 5, "Synology DSM 设备描述文件探测", "GET", []string{"ssdp", "desc-dsm-eth0.xml"}},
	{"owasp:endpoint:024", CatCmdInject, 5, "Hikvision 地理服务 SOAP 端点探测", "POST", []string{"emap", "webservice", "gis", "soap", "bitmap"}},
	{"owasp:endpoint:025", CatCmdInject, 5, "Synology 认证 CGI 探测", "GET", []string{"webapi", "auth.cgi"}},
	{"owasp:endpoint:026", CatCmdInject, 5, "TOTOLINK 设备页面探测", "GET", []string{"bsw_cxttongr.htm"}},
	{"owasp:endpoint:027", CatCmdInject, 5, "路由器 WAN 配置页面探测", "GET", []string{"wan.htm"}},
	{"owasp:endpoint:028", CatCmdInject, 5, "设备热点 Logo 上传端点探测", "POST", []string{"config", "saveuploadedhotspotlogofile"}},
	{"owasp:endpoint:029", CatCmdInject, 5, "RD Web Access 登录端点探测", "POST", []string{"rdweb", "pages", "en-us", "login.aspx"}},
	{"owasp:endpoint:030", CatCmdInject, 5, "Amazon WorkSpaces 客户端端点探测", "GET", []string{"lwa", "webpages", "lwaclient.aspx"}},
	{"owasp:endpoint:031", CatCmdInject, 5, "Exchange OWA 脚本路径探测", "GET", []string{"owa", "auth", "x.js"}},
	{"owasp:endpoint:032", CatWebshell, 6, "WebShell 管理界面端点访问", "GET", []string{"manage", "webshell", "u"}},
	{"owasp:endpoint:033", CatWebshell, 6, "文件管理器后端 makefile 端点访问", "POST", []string{"file-manager", "backend", "makefile"}},
	{"owasp:endpoint:034", CatCmdInject, 6, "Laravel Ignition 远程代码执行端点探测", "POST", []string{"_ignition", "execute-solution"}},
	{"owasp:endpoint:035", CatCmdInject, 6, "Atlassian Crowd 插件上传端点探测", "POST", []string{"crowd", "admin", "uploadplugin.action"}},
	{"owasp:endpoint:036", CatDeserial, 6, "WebLogic wls-wsat 反序列化端点探测", "POST", []string{"wls-wsat", "coordinatorporttype"}},
	{"owasp:endpoint:037", CatCmdInject, 5, "Confluence dologin 认证端点探测", "POST", []string{"dologin.action"}},
	{"owasp:endpoint:038", CatCmdInject, 5, "Apache Axis2 管理控制台探测", "POST", []string{"axis2", "axis2-admin"}},
	{"owasp:endpoint:039", CatCmdInject, 5, "GoAnywhere 许可接受端点探测", "POST", []string{"goanywhere", "lic", "accept"}},
	{"owasp:endpoint:040", CatCmdInject, 5, "Sophos XG 访客访问端点探测", "POST", []string{"guestaccess.aspx"}},
	{"owasp:endpoint:041", CatCmdInject, 5, "Liferay 门户脚本探测", "GET", []string{"c", "portal.php"}},
	{"owasp:endpoint:042", CatCmdInject, 5, "致远 OA 接口探测", "GET", []string{"yyoa"}},
	{"owasp:endpoint:043", CatCmdInject, 5, "浪潮 MICS 日志服务端点探测", "POST", []string{"mics", "services", "micslogservice"}},
	{"owasp:endpoint:044", CatCmdInject, 5, "Oracle EBS BneViewerXMLService 端点探测", "POST", []string{"oa_html", "bneviewerxmlservice"}},
	{"owasp:endpoint:045", CatCmdInject, 5, "JeecgBoot 用户查询接口探测", "GET", []string{"jeecg-boot", "sys", "user", "querysysuser"}},
	{"owasp:endpoint:046", CatCmdInject, 5, "PHP 探针脚本探测", "GET", []string{"php", "ping.php"}},
	{"owasp:endpoint:047", CatCmdInject, 5, "SPIP 密码重置端点编码绕过探测", "POST", []string{"spip.ph%70"}},
	{"owasp:endpoint:048", CatCmdInject, 5, "A2Billing 管理备份脚本探测", "GET", []string{"a2billing", "admin", "public", "a2b_entity_backup.php"}},
	{"owasp:endpoint:049", CatCmdInject, 5, "设备凭据恢复端点探测", "GET", []string{"passwordrecovered.cgi"}},
	{"owasp:endpoint:050", CatCmdInject, 5, "Hedwig CGI 端点探测", "POST", []string{"hedwig.cgi"}},
	{"owasp:endpoint:051", CatCmdInject, 5, "云平台 Widget 渲染端点探测", "POST", []string{"ajax", "render", "widget_tabbedcontainer_tab_panel"}},
	{"owasp:endpoint:052", CatCmdInject, 5, "WordPress 安装配置端点探测", "GET", []string{"wp-admin", "setup-config.php"}},
	{"owasp:endpoint:053", CatPathTrav, 5, "Cacti Weathermap 编辑器探测", "GET", []string{"plugins", "weathermap", "editor.php"}},
	{"owasp:endpoint:054", CatPathTrav, 6, "Zabbix 日志泄露端点探测", "GET", []string{"tool", "log", "c.php"}},
	{"owasp:endpoint:055", CatPathTrav, 5, "CUPS/IPP 打印服务端点探测", "POST", []string{"ipp", "print"}},
	{"owasp:endpoint:056", CatCmdInject, 5, "WFO 控制台登录端点探测", "GET", []string{"wfo", "control", "signin"}},
	{"owasp:endpoint:057", CatCmdInject, 5, "SonicWall 设备上下文切换端点探测", "GET", []string{"esp", "cms_changedevicecontext.esp"}},
	{"owasp:endpoint:058", CatCmdInject, 5, "SonicWall admingui 服务器配置端点探测", "GET", []string{"admingui", "version", "serverconfigurationsgeneral"}},
	{"owasp:endpoint:059", CatCmdInject, 5, "SonicWall admingui 任务配置端点探测", "GET", []string{"admingui", "version", "servertasksgeneral"}},
	{"owasp:endpoint:060", CatPathTrav, 6, "ownCloud graphapi 依赖目录越权访问", "GET", []string{"owncloud", "apps", "graphapi", "vendor"}},
	{"owasp:endpoint:061", CatPathTrav, 5, "暴露的 SFTP 部署配置访问", "GET", []string{".vscode", "sftp.json"}},
	{"owasp:endpoint:062", CatPathTrav, 5, "phpunit 依赖目录内的环境变量文件访问", "GET", []string{"vendor", ".env"}},
	{"owasp:endpoint:063", CatCmdInject, 5, "GitLab 项目浏览路径穿越探测", "GET", []string{"explore", "projects"}},
	{"owasp:endpoint:064", CatCmdInject, 5, "Stalker Portal IPTV 服务端点探测", "GET", []string{"stalker_portal", "server", "load.php"}},
	{"owasp:endpoint:065", CatCmdInject, 5, "Discord API 礼品码端点探测", "GET", []string{"api", "v9", "entitlements", "gift-codes"}},
	{"owasp:endpoint:066", CatCmdInject, 5, "SonicWall 管理 API 探测", "", []string{"api", "sonicos"}},
	{"owasp:endpoint:067", CatCmdInject, 5, "华为设备接口添加端点探测", "POST", []string{"api", "interface", "add"}},
	{"owasp:endpoint:068", CatCmdInject, 5, "Ivanti Connect Secure 客户端访问统计端点探测", "POST", []string{"api", "v1", "cav", "client", "visits"}},
	{"owasp:endpoint:069", CatCmdInject, 5, "Fortinet 配置库接口写入", "PUT", []string{"api", "v2", "cmdb", "system"}},
	{"owasp:endpoint:070", CatCmdInject, 5, "JMeter 会话属性端点探测", "GET", []string{"api", "session", "properties"}},
	{"owasp:endpoint:071", CatCmdInject, 5, "Magento 访客购物车接口探测", "POST", []string{"rest", "v1", "guest-carts"}},
	{"owasp:endpoint:072", CatCmdInject, 5, "设备文件服务端点写入", "PUT", []string{"fileserver"}},
	{"owasp:endpoint:073", CatCmdInject, 6, "越权路径下的 ztp_gate 后门探测", "GET", []string{"unauth", "%252e%252e", "php", "ztp_gate.php"}},
	{"owasp:endpoint:074", CatCmdInject, 6, "WordPress 插件 age-verification 代码执行端点探测", "POST", []string{"wp-content", "plugins", "age-verification", "age-verification.php"}},
	{"owasp:endpoint:075", CatCmdInject, 6, "WordPress 插件 delightful-downloads 资源目录探测", "POST", []string{"wp-content", "plugins", "delightful-downloads", "assets"}},
	{"owasp:endpoint:076", CatCmdInject, 6, "WordPress 插件 duplicator 文件目录越权访问", "GET", []string{"wp-content", "plugins", "duplicator", "files"}},
	{"owasp:endpoint:077", CatCmdInject, 6, "WordPress 插件 dhtmlxspreadsheet 目录越权访问", "GET", []string{"wp-content", "plugins", "dhtmlxspreadsheet", "codebase"}},
	{"owasp:endpoint:078", CatCmdInject, 6, "WordPress 插件 adminimize 页面独有端点探测", "GET", []string{"wp-content", "plugins", "adminimize", "adminimize_page.php"}},
	{"owasp:endpoint:079", CatCmdInject, 5, "泛微 e-cology 系统信息外部接口探测", "POST", []string{"api", "external", "7.0", "system.system.get_infos"}},
	{"owasp:endpoint:080", CatCmdInject, 6, "致远 OA htmlofficeservlet 文件上传端点探测", "POST", []string{"seeyon", "htmlofficeservlet"}},
	{"owasp:endpoint:081", CatCmdInject, 6, "WebLogic 管理控制台上传端点探测", "POST", []string{"ws_utc", "resources", "setting", "keystore"}},
	{"owasp:endpoint:082", CatCmdInject, 6, "JBoss invoker 只读端点探测", "POST", []string{"invoker", "readonly"}},
	{"owasp:endpoint:083", CatCmdInject, 5, "移动端插件 JSP 页面探测", "POST", []string{"mobile", "plugin", "browser.jsp"}},
	{"owasp:endpoint:084", CatCmdInject, 5, "设备管理脚本路径穿越探测", "GET", []string{"resource=", "etc", "passwd"}},
	{"owasp:endpoint:085", CatCmdInject, 5, "Fortinet SSL-VPN 登录校验端点提交", "POST", []string{"logincheck"}},
	{"owasp:endpoint:086", CatCmdInject, 5, "Boa 路由器管理登录端点提交", "POST", []string{"boaform", "admin", "formlogin"}},
	// 087-090 是「路径 ∪ 请求体私有字段」的合取规则：这四个端点的路径与
	// 方法在语料黑白两侧都出现，只有请求体字段能把设备的完整登录表单与
	{"owasp:endpoint:087", CatCmdInject, 5, "SonicWall SSL-VPN 登录端点完整表单提交", "POST", []string{"cgi-bin", "userlogin"}},
	{"owasp:endpoint:088", CatCmdInject, 5, "Cisco ASA WebVPN 门户登录表单提交", "POST", []string{"+webvpn+", "index.html"}},
	{"owasp:endpoint:089", CatCmdInject, 5, "Fortinet SSL-VPN 登录校验接口提交", "POST", []string{"remote", "logincheck"}},
	{"owasp:endpoint:090", CatCmdInject, 5, "Citrix NetScaler 登录端点完整表单提交", "POST", []string{"cgi", "login"}},
	// 091-141 覆盖「URL 参数由服务端发起请求（SSRF/开放重定向）」与
	// 「文件上传/任意文件写入」两类产品专属端点。收录口径与 001-090 相同：
	// 端点在正常业务里没有用途，命中即探测；判据只用路径段，不看方法之外的
	// 任何请求内容。每条都在全语料 140572 条首请求行上验证过白侧命中数为 0
	{"owasp:endpoint:091", CatSSRF, 6, "Cacti pictureproxy 图片代理端点（url 参数由服务端发起请求）", "", []string{"pictureproxy.php"}},
	{"owasp:endpoint:092", CatSSRF, 6, "Liferay 短链生成端点（url 参数触发服务端抓取）", "", []string{"rest", "sharelinks", "1.0", "link"}},
	{"owasp:endpoint:093", CatSSRF, 5, "WordPress oEmbed 代理端点（url 参数触发服务端抓取）", "", []string{"wp-json", "oembed", "1.0", "embed"}},
	{"owasp:endpoint:094", CatSSRF, 5, "WordPress 子目录站点 oEmbed 代理端点（url 参数）", "", []string{"blog", "wp-json", "oembed", "1.0", "embed"}},
	{"owasp:endpoint:095", CatSSRF, 5, "WordPress 子目录站点 oEmbed 代理端点（url 参数）", "", []string{"sito", "wp-json", "oembed", "1.0", "embed"}},
	{"owasp:endpoint:096", CatSSRF, 5, "Jellyfin 远程图片搜索端点（ImageURL 参数触发服务端抓取）", "", []string{"items", "remotesearch", "image"}},
	{"owasp:endpoint:097", CatSSRF, 5, "Drupal Babel 翻译模块跳转端点（newurl 参数）", "", []string{"modules", "babel", "redirect.php"}},
	{"owasp:endpoint:098", CatSSRF, 5, "SonarQube 项目选择跳转端点（url 参数）", "", []string{"select_project.php"}},
	{"owasp:endpoint:099", CatSSRF, 5, "openwin.php 弹窗跳转端点（redirurl 参数）", "", []string{"openwin.php"}},
	{"owasp:endpoint:100", CatSSRF, 5, "SAFVC 单点登录登出端点（successURL 参数）", "", []string{"ssoadapter", "logoutaction.do"}},
	{"owasp:endpoint:101", CatSSRF, 5, "站点图标抓取端点（host 参数由服务端发起请求）", "", []string{"getfavicon"}},
	{"owasp:endpoint:102", CatSSRF, 5, "Novius OS 后台登录跳转端点（redirect 参数）", "", []string{"novius-os", "admin", "nos", "login"}},
	{"owasp:endpoint:103", CatSSRF, 6, "Magnolia CMS JSONP 服务端代理端点（websiteproxy 与 url 参数）", "", []string{"api", "v1", "core", "proxy", "jsonprequest"}},
	{"owasp:endpoint:104", CatSSRF, 5, "Kaseya VSA 本地代理端点（url 参数）", "", []string{"vsapres", "web20", "core", "localproxy.ashx"}},
	{"owasp:endpoint:105", CatSSRF, 5, "Composer 邮件发送端点（url 参数触发服务端抓取）", "", []string{"composer", "send_email"}},
	{"owasp:endpoint:106", CatSSRF, 5, "PMB 图书馆系统抓取端点（url 参数）", "", []string{"pmb", "opac_css", "pmb.php"}},
	{"owasp:endpoint:107", CatSSRF, 5, "后台清理缓存跳转端点（previousUrl 参数）", "", []string{"backend", "admin", "common", "clearcache"}},
	{"owasp:endpoint:108", CatSSRF, 5, "OpenX 广告点击跳转端点（dest 参数）", "", []string{"openx", "www", "delivery", "lg.php"}},
	{"owasp:endpoint:109", CatSSRF, 5, "adserve 广告点击跳转端点（dest 参数）", "", []string{"adserve", "www", "delivery", "lg.php"}},
	{"owasp:endpoint:110", CatSSRF, 5, "adserver 广告点击跳转端点（dest 参数）", "", []string{"adserver", "www", "delivery", "lg.php"}},
	{"owasp:endpoint:111", CatSSRF, 5, "Brandfolder 插件回调端点（wp_abspath 参数）", "", []string{"wp-content", "plugins", "brandfolder", "callback.php"}},
	{"owasp:endpoint:112", CatSSRF, 5, "find_v2 点击跳转端点（_t_redirect 参数）", "", []string{"find_v2", "_click"}},
	{"owasp:endpoint:113", CatSSRF, 5, "OpenCms jsonapi 抓取端点（uri 参数）", "", []string{"system", "modules", "alkacon.mercury.template.jsondemo", "elements", "jsonapi.jsp"}},
	{"owasp:endpoint:114", CatSSRF, 5, "StageShow 插件跳转端点（url 参数）", "", []string{"wp-content", "plugins", "stageshow", "stageshow_redirect.php"}},
	{"owasp:endpoint:115", CatSSRF, 5, "Bitrix 跳转端点（goto 参数）", "", []string{"bitrix", "redirect.php"}},
	{"owasp:endpoint:116", CatSSRF, 5, "Bitrix 广告点击跳转端点（goto 参数）", "", []string{"bitrix", "rk.php"}},
	{"owasp:endpoint:117", CatSSRF, 5, "回显服务探测页请求（用于验证服务端出网）", "", []string{"echo-server.html"}},
	{"owasp:endpoint:118", CatSSRF, 5, "supportLoad 抓取端点（urlToLoad 参数）", "", []string{"inc", "supportload.asp"}},
	{"owasp:endpoint:119", CatSSRF, 5, "PhastPress 远端资源抓取端点（src 参数）", "", []string{"wp-content", "plugins", "phastpress", "phast.php"}},
	{"owasp:endpoint:120", CatSSRF, 5, "WebP Converter 插件直通抓取端点（src 参数）", "", []string{"wp-content", "plugins", "webp-converter-for-media"}},
	{"owasp:endpoint:121", CatSSRF, 5, "海思 IPC 摄像头参数 CGI（cururl 参数触发服务端抓取）", "", []string{"web", "cgi-bin", "hi3510", "param.cgi"}},
	{"owasp:endpoint:122", CatWebshell, 6, "wp-file-manager 文件管理器连接器端点", "", []string{"wp-content", "plugins", "wp-file-manager"}},
	{"owasp:endpoint:123", CatWebshell, 6, "致远 OA dataDir 配置写入端点", "", []string{"admin", "datadir.html"}},
	{"owasp:endpoint:124", CatWebshell, 5, "AIM 设备映射文件上传端点", "", []string{"aim", "equipmap", "accept.jsp"}},
	{"owasp:endpoint:125", CatWebshell, 5, "OAapp 通用文件上传端点", "", []string{"oaapp", "jsp", "upload.jsp"}},
	{"owasp:endpoint:126", CatWebshell, 6, "OAapp 文件编辑上传端点", "", []string{"oaapp", "htpages", "app", "module", "trace", "component", "fileedit", "ntkoupload.jsp"}},
	{"owasp:endpoint:127", CatWebshell, 5, "pdf_maker 文件生成端点（可写入任意文件）", "", []string{"inter", "pdf_maker.php"}},
	{"owasp:endpoint:128", CatWebshell, 5, "uploadControl 文件上传端点", "", []string{"mp", "uploadcontrol", "uploadfile"}},
	{"owasp:endpoint:129", CatWebshell, 5, "变量导入端点（varimport）", "", []string{"variable", "varimport"}},
	{"owasp:endpoint:130", CatWebshell, 6, "编码穿越指向 CGI 脚本的路径", "", []string{"images", "..%2fcgi", "cgi_i_filter.js"}},
	{"owasp:endpoint:131", CatWebshell, 6, "泛微 C6 任意文件下载端点（filename 参数）", "", []string{"c6", "jhsoft.web.module", "testbill", "dj", "download.asp"}},
	{"owasp:endpoint:132", CatWebshell, 5, "viral-optins 插件文件上传端点", "", []string{"wp-content", "plugins", "viral-optins", "api", "uploader", "file-uploader.php"}},
	{"owasp:endpoint:133", CatWebshell, 5, "畅捷通 T+ 上传端点", "", []string{"tplus", "sm", "setupaccount", "upload.aspx"}},
	{"owasp:endpoint:134", CatWebshell, 5, "exportImport 上传操作端点", "", []string{"page", "exportimport", "uploadoperation.jsp"}},
	{"owasp:endpoint:135", CatWebshell, 5, "开发服务器元数据上传端点", "POST", []string{"developmentserver", "metadatauploader"}},
	{"owasp:endpoint:136", CatCmdInject, 6, "storagemgmt apply 端点（data[host] 参数内嵌命令）", "", []string{"collector", "storagemgmt", "apply"}},
	{"owasp:endpoint:137", CatCmdInject, 6, "JetBrains YouTrack 调试进程执行端点（exePath 参数）", "", []string{"app", "rest", "debug", "processes"}},
	{"owasp:endpoint:138", CatCmdInject, 6, "mesh.cgi 升级端点（key 参数内嵌命令）", "", []string{"cgi-bin", "mesh.cgi"}},
	{"owasp:endpoint:139", CatDeserial, 6, "Adobe BlazeDS AMF 反序列化端点", "", []string{"flex2gateway", "amf"}},
	{"owasp:endpoint:140", CatSSRF, 5, "服务端图片抓取端点（imageUrl 参数由服务端发起请求）", "", []string{"images", "remote"}},
	{"owasp:endpoint:141", CatSSRF, 5, "头像图标抓取端点（url 参数由服务端发起请求）", "", []string{"v1", "avatars", "favicon"}},
	{"owasp:endpoint:142", CatCmdInject, 6, "WebShell 落地脚本 Dsks.php 上传端点", "POST", []string{"tmp", "dsks.php"}},
	{"owasp:endpoint:143", CatCmdInject, 6, "GameAPI ExecuteShell 远程命令执行接口", "POST", []string{"gameapi"}},
	{"owasp:endpoint:144", CatCmdInject, 6, "设备管理登录 CGI LoginPC.cgi 提交", "POST", []string{"loginpc.cgi"}},
	{"owasp:endpoint:145", CatCmdInject, 6, "TOTOLINK 固件上传 quick.cgi 命令注入端点", "", []string{"cgi-bin", "quick", "quick.cgi"}},
	{"owasp:endpoint:146", CatCmdInject, 6, "路由器 ping 诊断 webctrl.cgi 命令注入端点", "GET", []string{"cgi-bin", "webctrl.cgi"}},
	{"owasp:endpoint:147", CatCmdInject, 6, "设备菜单 CGI guiw 命令注入端点", "GET", []string{"menu", "guiw"}},
	{"owasp:endpoint:148", CatCmdInject, 6, "Fortinet 主机检查校验端点提交", "POST", []string{"remote", "hostcheck_validate"}},
	{"owasp:endpoint:149", CatCmdInject, 6, "popen.cgi 命令执行端点探测", "GET", []string{"cgi-bin", "popen.cgi"}},
	{"owasp:endpoint:150", CatCmdInject, 6, "设备协议配置接口 index.php 注入端点", "POST", []string{"protocol", "index.php"}},
	{"owasp:endpoint:151", CatCmdInject, 6, "Boa formPing6 诊断命令注入端点", "POST", []string{"boaform", "admin", "formping6"}},
	{"owasp:endpoint:152", CatCmdInject, 6, "运维脚本执行端点 run_commands.sh", "", []string{"utility", "run_commands.sh"}},
	{"owasp:endpoint:153", CatCmdInject, 6, "固件配置上传 cvmcfgupload 命令注入端点", "", []string{"cgi-bin", "mainfunction.cgi", "cvmcfgupload"}},
	{"owasp:endpoint:154", CatCmdInject, 6, "phpMyAdmin PMD 设计器目录探测", "POST", []string{"pmd", "index.php"}},
	// /shell 是 Mirai 系僵尸网络的标准载荷落地路径：黑侧 93/93 全为该形态
	// （GET 79、HEAD 14，91 条带 `cd /tmp;rm -rf *;wget ...;chmod 777` 一类
	// query），全语料白侧命中 0。段序列只有一段，`/shell.jsp`、
	// `/sitecore/shell/...` 等同含 shell 的正常路径都不命中。
	{"owasp:endpoint:155", CatCmdInject, 6, "根路径 shell 载荷落地命令执行探测", "", []string{"shell"}},
	// 156：NCCHR 考勤系统的脚本执行接口。黑侧 1/1 为
	// `POST /ncchr/attendScript/internal/runScript`，body 为
	// `key=1&script=select 1,111*333,user,4,5,6,7,8,9,10 from dual`
	// （`select` 与 `from` 之间夹了逗号列表，既有 sqli:001/006 因缺少
	// 词边界外的结构全放行）。全语料 140572 条白侧命中 0；`/ncchr/` 单段
	// 前缀另有 1 条白侧命中，故取完整三段以收窄。
	{"owasp:endpoint:156", CatSQLi, 6, "NCCHR 考勤系统脚本执行接口探测", "POST", []string{"ncchr", "attendscript", "internal", "runscript"}},
	// 157：CMS 分页接口被用作时间盲注载体。黑侧 4/4 的 query 为
	// `id=(sleep(6))`——无引号、无注释符，`sleep(` 前是 `(` 而非
	// 赋值/布尔上下文，正是既有 sqli:003 抑制器判为 JavaScript 误报的形态。
	// 路径三段（admin/ajax/pages.php）在全语料白侧命中 0，黑侧 4 条全落此路径。
	{"owasp:endpoint:157", CatSQLi, 6, "CMS 分页接口时间盲注端点探测", "GET", []string{"admin", "ajax", "pages.php"}},
	// 158：DNS over HTTPS 专用端点。黑侧 708 条全部为 `/dns-query`，并且
	// 携带 `application/dns-message` 头或 `dns=` 查询参数；全语料白侧 0 条。
	// 仅按首段收录，覆盖 GET 查询和 POST 二进制 DNS 报文两种 DoH 形态。
	{"owasp:endpoint:158", CatCmdInject, 6, "DNS over HTTPS 查询端点探测", "", []string{"dns-query"}},
	// 159：WinRM/WS-Man SOAP 端点。黑侧 242 条均为 POST，Content-Type 为
	// application/soap+xml 或 text/xml；白侧 0 条。请求头闸门排除白侧裸路径
	// 与 multipart/encrypted 的正常 WinRM 会话续传请求。
	{"owasp:endpoint:159", CatCmdInject, 6, "WinRM WS-Man SOAP 端点探测", "POST", []string{"wsman"}},
	// 160：D-Link HNAP1 SOAP 管理端点。黑侧 160 条均为 POST，SOAPAction 与
	// body 命名空间均指向 purenetworks.com/HNAP1/；白侧 0 条。GET/HEAD
	// 设备识别探测与空 SOAPAction 的正常请求不收录。
	{"owasp:endpoint:160", CatCmdInject, 6, "D-Link HNAP1 SOAP 管理端点探测", "POST", []string{"hnap1"}},
	// 161-164：Nacos 管理/配置高风险接口。四条完整路径黑侧分别为
	// `/nacos/v1/cs/ops/derby` 19、`/nacos/v1/ns/operator/servers` 12、
	// `/nacos/v1/cs/configs` 11、`/nacos/v1/auth/login` 11；全语料白侧均为 0。
	{"owasp:endpoint:161", CatCmdInject, 6, "Nacos Derby 数据库操作端点探测", "", []string{"nacos", "v1", "cs", "ops", "derby"}},
	{"owasp:endpoint:162", CatCmdInject, 6, "Nacos 服务节点运维端点探测", "", []string{"nacos", "v1", "ns", "operator", "servers"}},
	{"owasp:endpoint:163", CatCmdInject, 6, "Nacos 配置写入端点探测", "", []string{"nacos", "v1", "cs", "configs"}},
	{"owasp:endpoint:164", CatCmdInject, 6, "Nacos 认证登录端点探测", "", []string{"nacos", "v1", "auth", "login"}},
	// 165：Jenkins CLI 协议通道。黑侧 86 条均为 POST /cli?remoting=false，
	// 带 Side: upload/download 与 Session 头；另 2 条黑侧是 GET /cli/.env。
	// POST /cli 的全语料白侧为 0，故用 Side 头方法约束收录协议通道。
	{"owasp:endpoint:165", CatCmdInject, 6, "Jenkins CLI 远程协议通道探测", "POST", []string{"cli"}},
	// 166-174：本批全部带协议级闸门（query 参数、Basic 凭据解码内容、请求体
	// 协议标记），收录口径与 158-165 相同——每条都在全语料 140572 条的任一
	// 请求上验证过白侧命中数为 0。黑白同端点的登录/取流形态全部落在闸门之外。
	// 166：Ministra TV 中间件握手端点。黑侧 712 条 query 均以 type=stb 起始
	// （action=handshake/get_profile），白侧 1 条为 type=account_info，闸门排除。
	{"owasp:endpoint:166", CatCmdInject, 6, "Ministra TV 中间件握手端点探测", "", []string{"server", "load.php"}},
	// 167：Ministra TV 门户握手端点。黑侧 208 条 query 均带 type=stb，
	// 白侧 2 条为 type=account_info 与 type=itv，闸门排除。
	{"owasp:endpoint:167", CatCmdInject, 6, "Ministra TV 门户握手端点探测", "", []string{"portal.php"}},
	// 168：开放注册接口批量注册。黑侧 272 条均为 POST JSON
	// {"email","password","username"}（邮箱为 interact.sh 出网回连探针）；
	// 端点全语料白侧 0 条。
	{"owasp:endpoint:168", CatCmdInject, 6, "开放注册接口批量注册探测", "POST", []string{"api", "user", "reg"}},
	// 169：XML-RPC system.* 方法枚举。黑侧 POST 139 条中 109 条 body 为
	// system.listMethods/system.multicall 枚举载荷；白侧 POST 仅 1 条且为
	// wp.newTerm 表单，不带 system.* 标记。
	{"owasp:endpoint:169", CatCmdInject, 6, "XML-RPC system 方法枚举探测", "POST", []string{"xmlrpc.php"}},
	// 170：僵尸网络统计回传端点。黑侧 80 条均为 POST 且 body 以 '_' 字段
	// 携带 base64 回传数据；端点全语料白侧 0 条。
	{"owasp:endpoint:170", CatCmdInject, 6, "僵尸网络统计回传端点探测", "POST", []string{"bot", "statistic"}},
	// 171：VOS3000 软交换指纹图标。黑侧 74 条 GET 同一图标路径；
	// 端点全语料白侧 0 条。
	{"owasp:endpoint:171", CatCmdInject, 6, "VOS3000 软交换指纹图标探测", "", []string{"images", "vos3000.ico"}},
	// 172：ONVIF 摄像头快照弱凭据探测。黑侧 122 条 auth 参数 base64 解码
	// 均为 admin: 开头的凭据；白侧 1 条解码非标准 base64，闸门排除。
	{"owasp:endpoint:172", CatCmdInject, 6, "ONVIF 摄像头快照弱凭据探测", "GET", []string{"onvif-http", "snapshot"}},
	// 173：Tomcat Manager Basic 凭据爆破。黑侧 90 条精确 /manager/html
	// 全部携带 Authorization: Basic；白侧 3 条精确路径无该头，另有 3 条
	// /manager/html/manager 含 Python-urllib Basic 头（爬虫对 Manager 的
	// 深度探测），用「次段为末端」的精确匹配排除。
	{"owasp:endpoint:173", CatCmdInject, 6, "Tomcat Manager Basic 凭据爆破探测", "GET", []string{"manager", "html"}},
	// 174：VERM 电动窗帘控制器 SQL 注入。黑侧 566 条 Authorization: Basic
	// 解码后均为 goolicker', '', (SELECT …));# 形态的注入载荷；白侧 1 条
	// 同端点请求无 Authorization 头，闸门排除。
	{"owasp:endpoint:174", CatSQLi, 6, "VERM 控制器 Basic 凭据 SQL 注入探测", "GET", []string{"verm", "verm_ajax_functions.php"}},
	// 175-191：本批全部以「全语料 140572 条按段前缀/精确段重算」为收录口径，
	// 逐条在请求级（一条样本可含 1~6 个请求）确认白侧命中 0；黑侧数字为
	// r87 基线上仍漏报（fn）的样本数，已剔除 status!=200 的不可挽回项。
	// 175-177：配置文件直接暴露。黑侧为 /.env → /aws.yml → /config/aws.yml 的
	// 固定探测序列（同一批多请求样本里连续出现），白侧 0。
	{"owasp:endpoint:175", CatPathTrav, 6, "AWS 访问密钥配置文件探测", "GET", []string{"aws.yml"}},
	{"owasp:endpoint:176", CatPathTrav, 6, "配置目录下的 AWS 密钥文件探测", "GET", []string{"config", "aws.yml"}},
	{"owasp:endpoint:177", CatPathTrav, 6, "配置目录下的 Spring Boot 配置文件探测", "GET", []string{"config", "application.yml"}},
	// 178：Atlassian Crowd 安装向导的创建管理员提交。黑侧 51 条全为 POST 且带
	// X-Atlassian-Token: no-check；白侧 0。方法约束已把同端点的 GET 探测排除。
	{"owasp:endpoint:178", CatCmdInject, 6, "Atlassian Crowd 安装向导创建管理员端点", "POST", []string{"setup", "setupadministrator.action"}},
	// 179：DotNetNuke 的 Access/Setup 安装向导。黑侧 44 条全为 GET 且 query 为
	// Action=createadministrator&adminusername=…；白侧 0。
	{"owasp:endpoint:179", CatCmdInject, 6, "DotNetNuke 安装向导创建管理员端点", "GET", []string{"admin", "access", "setup", "default.aspx"}},
	// 180：Grafana 插件目录回溯读取主配置。黑侧 41 条固定十段路径；白侧同形态
	// 38 条使用的是自带插件名（knightss27-weathermap-panel 等），不是 alertlist，
	// 因此只收精确段序列，避免把「任意插件名 + 穿越」泛化成规则。
	{"owasp:endpoint:180", CatPathTrav, 6, "Grafana 插件目录回溯读取主配置", "GET", []string{"public", "plugins", "alertlist", "..", "..", "..", "..", "..", "conf", "defaults.ini"}},
	// 181：public 目录下的 .env。黑侧 50 条（GET 49 / POST 1，POST 也是同一批扫描的
	// 变体，故不约束方法）；白侧精确两段 0。
	{"owasp:endpoint:181", CatPathTrav, 6, "发布目录下的环境变量文件探测", "", []string{"public", ".env"}},
	// 182：OFBiz webtools 的 Groovy 程序导出端点（RCE）。黑侧 42 条全为 POST，
	// 请求体 groovyProgram=；白侧同端点 2 条为 HEAD/GET 的目录探测，方法排除。
	{"owasp:endpoint:182", CatCmdInject, 6, "OFBiz Groovy 程序导出端点命令执行", "POST", []string{"webtools", "control", "main", "programexport"}},
	// 183-190：.env 备份/分环境变体族。判据是「首段即该文件名」的单段形态
	// （`/.env.old`、`/.env.swp`…），不含子目录。这一层收窄来自白侧实测：
	// 白侧末段为 .env 的请求 2833 条（359 个样本），其中 2753 条（289 个样本）
	// 是 `/flask/.env`、`/config/database/.env` 这类子目录形态的整站扫描流量，
	// 只有 80 条落在根路径；把规则放宽成「任意深度末段匹配」等于把这批
	// 扫描流量整体变成误报。
	// 逐条白侧命中数为 0；`.env.bak`（白侧 1 条 `/.env.BAK`）与 `.env.dist`
	// （白侧 1 条 `//.env.dist`）不收录。
	{"owasp:endpoint:183", CatPathTrav, 6, "环境变量文件备份变体探测", "", []string{".env.old"}},
	{"owasp:endpoint:184", CatPathTrav, 6, "环境变量文件交换变体探测", "", []string{".env.swp"}},
	{"owasp:endpoint:185", CatPathTrav, 6, "环境变量文件备份副本探测", "", []string{".env.backup"}},
	{"owasp:endpoint:186", CatPathTrav, 6, "环境变量文件另存变体探测", "", []string{".env.save"}},
	{"owasp:endpoint:187", CatPathTrav, 6, "环境变量文件生产环境变体探测", "", []string{".env.prod"}},
	{"owasp:endpoint:188", CatPathTrav, 6, "环境变量文件生产环境全称变体探测", "", []string{".env.production"}},
	{"owasp:endpoint:189", CatPathTrav, 6, "环境变量文件本地生产变体探测", "", []string{".env.production.local"}},
	{"owasp:endpoint:190", CatPathTrav, 6, "环境变量文件配置变体探测", "", []string{".env.config"}},
	// 191：ThinkPHP 的 s 参数任意文件读取。黑侧 80 条 query 均带 `s=/index/qrcode/
	// download/url/<base64>` 或 `s=/index/\think\app/invokefunction`；白侧同端点 3 条为
	// /public/index.php/material/… 与 /home/… 的正常图片下载，不带 s 参数，由
	// query 闸门排除。闸门只判「参数是否存在」——该参数的值形态由路由决定，
	// 没有稳定字面量可比对。
	{"owasp:endpoint:191", CatPathTrav, 6, "ThinkPHP s 参数任意文件读取端点", "GET", []string{"public", "index.php"}},
	// 192-201：WordPress 插件目录下的文件级落点，与 074-078 同一收录口径——
	// 全语料 140572 条按段前缀重算，白侧任一请求命中 0；黑侧数字是 r91 基线上
	// 仍漏报（fn）的首请求样本数。这批的形态与 074-078 的差别：判据落在
	// 「插件漏洞利用链的直接落点」上（版本文件、任意文件读取参数、上传目录里
	// 的落地脚本），不是插件内的通用目录。
	//
	// 192-194 是 readme.txt 版本探测。黑侧 25/17/13 条均为 GET 且不带 query。
	// 白侧全语料有 8 条同形态请求，落在 wp-planet、woocommerce-pdf-invoices-
	// packing-slips 等真实站点自带插件上，插件名与本批不重叠——这正是不能写成
	// 「wp-content/plugins/*/readme.txt」通配的原因：那会把 8 条正常请求变成误报。
	{"owasp:endpoint:192", CatPathTrav, 5, "WordPress 插件 elementor 版本文件探测", "GET", []string{"wp-content", "plugins", "elementor", "readme.txt"}},
	{"owasp:endpoint:193", CatPathTrav, 5, "WordPress 插件 hash-form 版本文件探测", "GET", []string{"wp-content", "plugins", "hash-form", "readme.txt"}},
	{"owasp:endpoint:194", CatPathTrav, 5, "WordPress 插件 wp-statistics 版本文件探测", "GET", []string{"wp-content", "plugins", "wp-statistics", "readme.txt"}},
	// 195：Backup Migration 插件的 backup-heart.php 代码注入（CVE-2023-6553）。
	// 黑侧该路径共 20 条请求全为 POST 空 body，其中 19 条样本在 r91 基线上仍
	// 漏报；白侧 0。
	{"owasp:endpoint:195", CatCmdInject, 6, "WordPress 插件 backup-backup 代码注入端点", "POST", []string{"wp-content", "plugins", "backup-backup", "includes", "backup-heart.php"}},
	// 196：Sniplets 插件的 syntax_highlight.php 任意文件包含。黑侧 18 条 GET 均带
	// libpath=../../../../wp-config.php；白侧同端点 1 条为 HEAD 探测，方法排除。
	{"owasp:endpoint:196", CatPathTrav, 6, "WordPress 插件 sniplets 任意文件包含端点", "GET", []string{"wp-content", "plugins", "sniplets", "modules", "syntax_highlight.php"}},
	// 197：Ebook Download 插件的 filedownload.php 任意文件下载。黑侧 14 条 GET 均带
	// ebookdownloadurl=../../../wp-config.php；白侧 0。
	{"owasp:endpoint:197", CatPathTrav, 6, "WordPress 插件 ebook-download 任意文件下载端点", "GET", []string{"wp-content", "plugins", "ebook-download", "filedownload.php"}},
	// 198：W3 Total Cache 的 pub/sns.php SNS 消息注入（CVE-2019-6715）。黑侧 14 条
	// 全为 PUT，body 为 AWS SNS SubscriptionConfirmation 且 SubscribeURL 指向
	// 攻击方采集域名；白侧同端点 0。PUT 是该端点的调用约定，方法约束已足够。
	{"owasp:endpoint:198", CatSSRF, 6, "WordPress 插件 w3-total-cache SNS 消息注入端点", "PUT", []string{"wp-content", "plugins", "w3-total-cache", "pub", "sns.php"}},
	// 199：Simple File List 的 ee-downloader.php 任意文件下载。黑侧 13 条 GET 均带
	// eeFile=%2e%2e%2f%2e%2e%2f…；白侧 0。
	{"owasp:endpoint:199", CatPathTrav, 6, "WordPress 插件 simple-file-list 任意文件下载端点", "GET", []string{"wp-content", "plugins", "simple-file-list", "includes", "ee-downloader.php"}},
	// 200：Adaptive Images 的 adaptive-images-script.php 任意文件包含。黑侧 13 条
	// GET 均带 adaptive-images-settings[source_file]=../../../wp-config.php
	// （12 条裸方括号、1 条 %5B/%5D 编码）；白侧 0。
	{"owasp:endpoint:200", CatPathTrav, 6, "WordPress 插件 adaptive-images 任意文件包含端点", "GET", []string{"wp-content", "plugins", "adaptive-images", "adaptive-images-script.php"}},
	// 201：Import XML Feed 插件的 uploads 目录被写入落地脚本后回连。黑侧 22 条 GET
	// 均为 /uploads/<27 位十六进制>.php?cmd=ping+<随机>.oast.me；末段是随机文件名，
	// 无法枚举，故只收前四段。matchEndpointSegmentsFold 是前缀语义——读完 want
	// 即返回，不要求路径在那里结束，因此四段本身就是「列目录」。
	{"owasp:endpoint:201", CatWebshell, 6, "WordPress 插件 import-xml-feed 上传目录落地脚本探测", "GET", []string{"wp-content", "plugins", "import-xml-feed", "uploads"}},
	// 202：Docker Engine API 的容器 exec。黑侧 824 条全为
	// POST /<版本>/containers/<容器 ID>/exec，body 含 "Cmd" 键（启动命令数组）；
	// 版本段（v1.24 823 条、v1.29 1 条）与容器 ID 都不可枚举，故首段与第三段
	// 用通配哨兵 endpointWildcardSegment。
	//
	// 白侧代价是这条规则只能用「末段 exec + 请求体标记」收窄：白侧在同形的
	// /v1.24/containers/<id>/ 下有 200 条 POST restart、各 1 条 start/kill/attach，
	// 全部落在末段 exec 之外；另有 2 条 HEAD exec 被方法约束排除。闸门后白侧 0。
	// 不要把它放宽成 containers 前缀——那 200 条 restart 会整体变成误报。
	//
	// 与 009（[]string{"v1.24","containers","bash","exec"}）的关系：009 覆盖
	// 「容器名恰为 bash」这一具体形态，本规则覆盖任意容器 ID。两者不冲突，
	// 009 挂在两级索引上、先于通配列表被遍历，因此更具体的形态仍报 009。
	{"owasp:endpoint:202", CatCmdInject, 6, "Docker Engine API 容器 exec 命令执行", "POST", []string{endpointWildcardSegment, "containers", endpointWildcardSegment, "exec"}},
	// 203：VMware vCenter 的 /sdk SOAP 端点。黑侧 80 条全为 POST /sdk，body 以
	// <soap:Envelope> 起始（operationID 00000001-00000001 + urn:internalvim25）。
	// 白侧同端点 1 条 POST /sdk/vimService 是 gSOAP 客户端的正常调用，前缀为
	// SOAP-ENV:，由请求体标记闸门排除；另有 HEAD /sdk 3 条、GET /sdk 1 条由方法
	// 约束排除。单段规则前缀匹配会同时命中 /sdk/vimService，闸门不可省。
	{"owasp:endpoint:203", CatCmdInject, 6, "VMware vCenter SDK SOAP 端点探测", "POST", []string{"sdk"}},
	// 204：Supervisord 的 XML-RPC 远程控制端点。黑侧 22 条全为 POST /RPC2，body
	// 恒为 methodCall，methodName 走 Python 对象遍历链
	// supervisor.supervisord.options.warnings.linecache.os.system（把 os.system
	// 取出来当可调用对象用）。合法 supervisord 客户端调用的是
	// supervisor.getState / getAllProcessInfo 一类命名方法，不会遍历到 os.system，
	// 因此判别力全部来自请求体标记，路径本身只是收窄入口。
	//
	// 白侧全语料该标记 0 条（首请求 / 任一子请求 / 全部子请求三口径均为 0），
	// 白侧 /RPC2 路径本身也是 0 条。裸路径规则不可取：小写 /rpc2、带尾斜杠等
	// 扩展形态会一并命中，闸门是唯一把这条规则和「普通 XML-RPC 服务」分开的依据。
	{"owasp:endpoint:204", CatDeserial, 7, "Supervisord XML-RPC 对象遍历命令执行", "POST", []string{"rpc2"}},
	// 205：Jira 用户组选择器的未授权用户枚举（CVE-2019-8449）。黑侧 19 条全为
	// GET /rest/api/latest/groupuserpicker，query 逐字节恒为
	// `query=1&maxResults=50000&showAvatar=true`；全语料白侧 0 条。
	//
	// 白侧确实有 Jira 流量（`/jira/secure/Dashboard.jspa`、`/rest/api/2/screens`、
	// `/rest/api/latest/repos`），但都在 `/rest/api/v2/…` 或别的 product 路径下，
	// 没有一个落在 `latest/groupuserpicker`。因此本规则不能放宽到 `/rest/api/`
	// 前缀——那会把正常的 Jira REST 调用整体打成误报。
	//
	// 闸门取 maxResults=50000：这个取值不是正常 UI 会产生的大小（Jira 的组选择器
	// 默认分页 20），全语料只有这 19 条黑样本带该值，白侧 0 条。
	{"owasp:endpoint:205", CatCmdInject, 5, "Jira 用户组选择器未授权用户枚举", "GET", []string{"rest", "api", "latest", "groupuserpicker"}},
	// IP 摄像头/视频设备接口的 URL 明文凭据探测：正常访问不会把账号密码
	// 放进查询串，黑侧 videostream.cgi 216/218、snapshot.cgi 69/81 都带凭据，
	// 白侧同端点分别只有 2 条（且同样为明文凭据）。
	{"owasp:endpoint:206", CatCmdInject, 6, "摄像头视频流接口明文凭据探测", "", []string{"videostream.cgi"}},
	{"owasp:endpoint:207", CatCmdInject, 6, "摄像头快照接口明文凭据探测", "", []string{"snapshot.cgi"}},
	// 海康 ISAPI 认证接口本身即设备管理面探测：黑侧 53/53 命中，白侧 1 条
	// 为 MSIE 6.0 探测流量。该接口的凭据在请求体/Authorization 中，故不加
	// 查询串闸门。
	{"owasp:endpoint:208", CatCmdInject, 5, "海康 ISAPI 认证接口探测", "", []string{"isapi", "security", "usercheck"}},
	// 210：D-Link 系网关的 gw.cgi 把整段 XML 塞进查询串，账号密码以
	// `<rpermission usr="..." pwd="...">` 形式随 URL 传输。黑侧 277 条子请求
	// pwd 非空（其中 19 条已因 `;telnet` 命令注入被主扫描拦截），白侧 0 条
	// 命中；pwd 为空是正常的状态读取，不拦。
	{"owasp:endpoint:210", CatCmdInject, 6, "网关管理接口 URL 内 XML 明文凭据", "GET", []string{"cgi-bin", "gw.cgi"}},
	// 211/212：Nacos 用户管理接口的未授权访问（CVE-2021-29441 一类）。
	// 全部 Nacos 接口默认关闭鉴权、用户管理接口可匿名增删用户；两个判据互不
	// 覆盖，必须各占一条规则：
	//   211 收「服务端身份伪造」——请求头 User-Agent: Nacos-Server 是 Nacos
	//   1.x 鉴权过滤器用来识别内部调用的标记，攻击者伪造它即可绕过鉴权。黑侧
	//   9 GET + 9 POST 全部带该指纹，白侧同端点 0 条（白侧唯一一条该 UA 的
	//   请求是 /nacos/v1/cs/ops/data/removal 的集群数据同步，路径不同）。
	//   212 收「GET 用户列表」——该接口的 GET 语义是批量枚举（pageNo+
	//   pageSize，或带 accessToken）。全语料白侧对该路径的 GET 为 0 条（白侧
	//   只有 3 条 DELETE 精确用户名、1 条空 POST 探测），故 GET 恒为未授权
	//   枚举。注意不可用「是否带 accessToken」放行：黑侧 GET 样本多数带
	//   伪造 token，token 在无鉴权配置下不具任何信任效力。
	// exact 为 true：精确匹配本体路径，避免把 /nacos/v1/auth/users/login
	// （登录页，白侧正常访问）误当用户列表枚举。
	{id: "owasp:endpoint:211", category: CatCmdInject, score: 6, desc: "Nacos 用户管理接口服务端身份伪造", segs: []string{"nacos", "v1", "auth", "users"}},
	{id: "owasp:endpoint:212", category: CatCmdInject, score: 6, desc: "Nacos 用户管理接口用户列表枚举", method: "GET", segs: []string{"nacos", "v1", "auth", "users"}},
	// 213：WebLogic wls-wsat 组件的 SOAP 反序列化端点（CVE-2017-10271 一族）。
	// 036 只收 CoordinatorPortType，RegistrationRequesterPortType 是该组件的
	// 另一个入口。黑侧 17 条全部 POST + text/xml 的 SOAP 信封，白侧全语料 0 条。
	{id: "owasp:endpoint:213", category: CatDeserial, score: 6, desc: "WebLogic wls-wsat 注册请求反序列化端点探测", method: "POST", segs: []string{"wls-wsat", "registrationrequesterporttype"}},
	// 214：Zain.php 是公开 webshell 后门的固定文件名。黑侧 17 条 POST 携带
	// 命令参数（如 `yokyokyok=uname -a`），白侧全语料 0 条。
	{id: "owasp:endpoint:214", category: CatCmdInject, score: 6, desc: "Zain 后门脚本探测", segs: []string{"zain.php"}},
	// 215/216：前端资源目录下的 .env 探测。子目录形态的 /x/.env 在语料里存在
	// 大量白侧标记的整站扫描流量，故不收通用「任意子目录 + .env」；这里只收
	// 实测白侧 0 的两个固定前缀。黑侧 js/.env 18 条、lib/.env 45 条。
	{id: "owasp:endpoint:215", category: CatPathTrav, score: 6, desc: "前端资源目录下的环境变量文件探测", method: "GET", segs: []string{"js", ".env"}},
	{id: "owasp:endpoint:216", category: CatPathTrav, score: 6, desc: "库目录下的环境变量文件探测", method: "GET", segs: []string{"lib", ".env"}},
	// 217：群晖 DSM 的 SSDP 设备描述文件。该文件只在同一网段的 SSDP 发现
	// 流程中由设备主动广播，正常 Web 访问不会直接请求；黑侧 18 条 GET，
	// 白侧全语料 0 条。
	{id: "owasp:endpoint:217", category: CatPathTrav, score: 5, desc: "群晖 DSM SSDP 设备描述文件探测", method: "GET", segs: []string{"ssdp", "desc-dsm-eth1.xml"}},
	// 218：帆软 FineReport 的报表服务 Servlet 未授权访问（CVE-2018-1000636
	// 一族）。黑侧 34 条 GET，白侧全语料 0 条。
	{id: "owasp:endpoint:218", category: CatCmdInject, score: 6, desc: "帆软报表服务未授权访问探测", segs: []string{"webreport", "reportserver"}},
	// 219：交互式外带（interactsh）域名的回连探测，路径整体为 `//域名` 形式。
	// 正常业务不会把外部交互平台域名作为路径请求，黑侧 18 条 GET，白侧 0 条。
	{id: "owasp:endpoint:219", category: CatSSRF, score: 6, desc: "交互式外带域名回连探测", method: "GET", segs: []string{"www.interact.sh"}},
	// 220：DVR/NVR 的 EXCU_SHELL 命令执行端点。判别力来自请求头 `Cmdnum`：
	// 黑侧 23 条全部携带该头（值形如 `;ls`），白侧唯一一条同路径请求是
	// 普通浏览器 GET，不带该头。
	{id: "owasp:endpoint:220", category: CatCmdInject, score: 6, desc: "DVR 命令执行外壳端点探测", method: "GET", segs: []string{"excu_shell"}},
	// 221：Craft CMS 的 ConditionsController 反序列化 RCE（CVE-2023-41892）。
	// 黑侧 18 条 POST 表单全部带 action=conditions/render 与 Guzzle gadget
	// 链，白侧全语料 0 条。
	{id: "owasp:endpoint:221", category: CatDeserial, score: 6, desc: "Craft CMS 条件构造器反序列化端点探测", method: "POST", segs: []string{"conditionscontroller.php"}},
	// 222：某分析平台的遥测上报接口（ph/api/hyper/send）被用于注入探测。
	// 黑侧 17 条 POST 全部发往该六段路径，白侧全语料 0 条。
	{id: "owasp:endpoint:222", category: CatCmdInject, score: 5, desc: "遥测上报接口注入探测", method: "POST", segs: []string{"analytics", "telemetry", "ph", "api", "hyper", "send"}},
	// 223：UserSelect 用户选择接口的注入探测。黑侧 17 条 GET，白侧 0 条。
	{id: "owasp:endpoint:223", category: CatCmdInject, score: 5, desc: "用户选择接口注入探测", method: "GET", segs: []string{"userselect"}},
	// ---- 227~236：datacon 全量语料验证的利用链端点组合 ----
	//
	// 这批规则的共同形态是「固定端点 + 参数特征」：路径本身可能是正常业务
	// 入口，判别力全部来自参数。闸门不满足时由调用方继续看后续候选，因此
	// 同路径可以并存多条规则（如 spip.php 的 query 与 body 两种形态）。
	//
	// 227：Jenkins XPath 注入（CVE-2018-1000861 利用链的 crumb 获取步骤）。
	// 黑侧 111 条全为 GET /api/xml?xpath=concat(，白侧全语料 0 条。
	{id: "owasp:endpoint:227", category: CatPathTrav, score: 8, desc: "Jenkins XPath 注入 API 调用", method: "GET", segs: []string{"api", "xml"}},
	// 228：Synology DSM 登录接口凭据爆破。黑侧 133 条全为 /auth.cgi 且带
	// SYNO.API.Auth，白侧 0 条。endpoint:025 要求 webapi 前缀，覆盖不到裸路径。
	{id: "owasp:endpoint:228", category: CatCmdInject, score: 6, desc: "Synology DSM 登录接口凭据提交", method: "GET", segs: []string{"auth.cgi"}},
	// 229/230：SPIP 密码重置表单滥用（可导致账号接管）。黑侧 query 形式 89 条、
	// body 形式 5 条，白侧 0 条。两条规则按形态拆分，因为闸门只能表达 AND。
	{id: "owasp:endpoint:229", category: CatCmdInject, score: 7, desc: "SPIP 密码重置表单提交", method: "POST", segs: []string{"spip.php"}},
	{id: "owasp:endpoint:230", category: CatCmdInject, score: 7, desc: "SPIP 密码重置表单提交", method: "POST", segs: []string{"spip.php"}},
	// 231：WordPress admin-ajax 回调函数注入 RCE（callback=phpinfo 等）。
	// 黑侧 18 条，白侧 0 条。
	{id: "owasp:endpoint:231", category: CatCmdInject, score: 8, desc: "WordPress admin-ajax 回调函数注入", method: "POST", segs: []string{"wp-admin", "admin-ajax.php"}},
	// 232：WordPress ARM 插件改密接口滥用。黑侧 26 条，白侧 0 条。
	{id: "owasp:endpoint:232", category: CatCmdInject, score: 7, desc: "WordPress ARM 插件改密请求", method: "POST", segs: []string{"wp-admin", "admin-ajax.php"}},
	// 233：WordPress kc_get_thumbn 缩略图 SSRF。黑侧 5 条，白侧 0 条。
	{id: "owasp:endpoint:233", category: CatSSRF, score: 7, desc: "WordPress 缩略图接口 SSRF", method: "GET", segs: []string{"wp-admin", "admin-ajax.php"}},
	// 234：WordPress Duplicator 插件任意文件下载。黑侧 6 条，白侧 0 条。
	{id: "owasp:endpoint:234", category: CatPathTrav, score: 8, desc: "WordPress Duplicator 任意文件下载", method: "GET", segs: []string{"wp-admin", "admin-ajax.php"}},
	// 235：WordPress Payeezy 插件 donate.php 任意文件读取。黑侧 10 条，白侧 0 条。
	{id: "owasp:endpoint:235", category: CatPathTrav, score: 8, desc: "WordPress Payeezy 插件任意文件读取", method: "POST", segs: []string{"wp-content", "plugins", "wp-payeezy-pay", "donate.php"}},
	// 236：WordPress EasyCart 插件 phpinfo 信息泄露文件直读。黑侧 4 条，白侧 0 条。
	{id: "owasp:endpoint:236", category: CatPathTrav, score: 5, desc: "WordPress EasyCart 插件 phpinfo 文件直读", method: "GET", segs: []string{"wp-content", "plugins", "wp-easycart", "inc", "admin", "phpinfo.php"}},
	// 237：Nacos 控制台根路径探测（CVE-2021-29441 一族的入口枚举）。仅收
	// 精确本体路径 /nacos 与 /nacos/——子路径 /nacos/v1/... 是正常 API 流量，
	// 由 211/212 的专项判据处理。全量语料黑 196 / 白 0（iter15 fn 169 条，
	// GET 166 / HEAD 3，全部无 query）。
	//
	// iter26a 升级：blazehttp 全量白侧复核（76680 样本）根路径命中 0 条，
	// 解除 observe 登记，默认动作回到 intercept；运维若发现本地控制台入口
	// 被误伤，可在规则目录把 action 覆盖为 observe。
	{id: "owasp:endpoint:237", category: CatCmdInject, score: 6, desc: "Nacos 控制台根路径未授权探测", segs: []string{"nacos"}},
	// 238：ColdFusion CKEditor filemanager 插件的 iedit.cfc。该组件允许
	// 匿名调用 wizardHash 并以 _variables 传入序列化对象，最终指向
	// lib/password.properties（CVE-2023-26360 一族的任意文件读取/RCE 入口）。
	// 正常业务不会请求该深层插件脚本；全量语料黑 7 / 白 0（白侧的
	// //CFIDE/wizards/common/utils.cfc 不含 cf_scripts 路径段，不命中）。
	{id: "owasp:endpoint:238", category: CatCmdInject, score: 6, desc: "ColdFusion CKEditor filemanager 探测", segs: []string{"cf_scripts", "scripts", "ajax", "ckeditor", "plugins", "filemanager", "iedit.cfc"}},
	// 239：Mock 服务路径探测。白侧 49 条全部是 HEAD（Android UA、无 cookie），
	// 黑侧 608 条全部是 GET；限定 GET 后白侧 0、黑侧 608。默认拦截。
	{id: "owasp:endpoint:239", category: CatCmdInject, score: 5, desc: "Mock 服务路径探测", method: "GET", segs: []string{"mock", "161"}},
	// 240：Elasticsearch _cat/indices 未授权索引枚举。白侧 3 条都不带
	// format=json（无 query 或 v=true），黑侧 32 条（GET 25 + HEAD 7）全部带
	// format=json；精确路径 + 该查询参数后白侧 0。方法不限：HEAD 也是枚举探测。
	{id: "owasp:endpoint:240", category: CatPathTrav, score: 5, desc: "Elasticsearch 索引列表枚举", segs: []string{"_cat", "indices"}},
	// 241：VoipMonitor /evox/about 版本与设备信息泄露。白侧 2 条全是 HEAD，
	// 黑侧 89 条全部是 GET；限定 GET 后白侧 0。
	{id: "owasp:endpoint:241", category: CatPathTrav, score: 5, desc: "VoipMonitor 设备信息端点探测", method: "GET", segs: []string{"evox", "about"}},
	// 242：Cisco Finesse /api/v1/cav/client/visits 端点。白侧 0，黑侧 148 条
	// （POST 98 + GET 36 + HEAD 14）；POST 的规整形态先由 068 归因，本规则
	// 补齐 GET/HEAD 与重复路径前缀形态。
	{id: "owasp:endpoint:242", category: CatCmdInject, score: 5, desc: "Cisco Finesse 客户端访问端点探测", segs: []string{"api", "v1", "cav", "client", "visits"}},
	// 243：海康 ISAPI 图像通道枚举。白侧 0，黑侧 15 条 GET。注意
	// /ISAPI/Streaming/Channels 有白侧 2 条正常取流，不并入本规则。
	{id: "owasp:endpoint:243", category: CatPathTrav, score: 5, desc: "海康 ISAPI 图像通道枚举", method: "GET", segs: []string{"isapi", "image", "channels"}},
	// 244：快照接口探测。白侧 0，黑侧 59 条（POST 42 + GET 17，GET 形态为
	// /api/snapshots/:key）。方法不限：POST 创建与 GET 读取都是同一攻击面。
	{id: "owasp:endpoint:244", category: CatCmdInject, score: 5, desc: "快照接口探测", segs: []string{"api", "snapshots"}},
	// 245：dashboardUser 账户枚举。白侧 0，黑侧 24 条 GET。
	{id: "owasp:endpoint:245", category: CatPathTrav, score: 5, desc: "dashboardUser 账户枚举", method: "GET", segs: []string{"dashboarduser"}},
	// 246：aj.html 设备调试接口探测。白侧 0，黑侧 21 条 GET，query 恒为
	// a=devi；精确参数后白侧 0。
	{id: "owasp:endpoint:246", category: CatCmdInject, score: 5, desc: "设备调试接口 aj.html 探测", method: "GET", segs: []string{"aj.html"}},
	// 247：订阅者接口探测。白侧 0，黑侧 18 条 GET。
	{id: "owasp:endpoint:247", category: CatPathTrav, score: 5, desc: "订阅者接口探测", method: "GET", segs: []string{"api", "subscriber"}},
	// 248：设备信息接口探测。白侧 0，黑侧 17 条 GET。
	{id: "owasp:endpoint:248", category: CatPathTrav, score: 5, desc: "设备信息接口探测", method: "GET", segs: []string{"api", "system", "deviceinfo"}},
	// 249：设备 UI 认证接口探测。白侧 0，黑侧 16 条 POST。
	{id: "owasp:endpoint:249", category: CatCmdInject, score: 5, desc: "设备 UI 认证接口探测", method: "POST", segs: []string{"ui", "api", "v1", "ui", "auth", "login"}},
	// 250：设备配置导出脚本探测。白侧 0，黑侧 16 条 GET。
	{id: "owasp:endpoint:250", category: CatPathTrav, score: 6, desc: "设备配置导出脚本探测", method: "GET", segs: []string{"cgi-bin", "config.exp"}},
	// 251：SharePoint BlobHandler 代理端点探测（Url 参数为 SSRF 载体）。
	// 白侧 0，黑侧 16 条 GET，query 恒带 Url=。
	{id: "owasp:endpoint:251", category: CatSSRF, score: 6, desc: "SharePoint BlobHandler 代理端点探测", method: "GET", segs: []string{"catalog", "blobhandler.ashx"}},
	// 252：设备初始化页面探测。白侧 0，黑侧 14 条 GET（12 条带 r=52300）。
	{id: "owasp:endpoint:252", category: CatCmdInject, score: 5, desc: "设备初始化页面探测", method: "GET", segs: []string{"sysinit.shtml"}},
	// 253：设备标识页面探测。白侧 0，黑侧 14 条 GET。
	{id: "owasp:endpoint:253", category: CatPathTrav, score: 5, desc: "设备标识页面探测", method: "GET", segs: []string{"html", "device-id"}},
	// 254：controlcenter.php 任意文件读取。白侧 0，黑侧 14 条 GET，query 恒为
	// opt=contents/Files 且指向 /etc/passwd。
	{id: "owasp:endpoint:254", category: CatPathTrav, score: 6, desc: "controlcenter.php 任意文件读取", method: "GET", segs: []string{"controlcenter.php"}},
	// 255：设备详情接口探测。白侧 0，黑侧 14 条 GET。
	{id: "owasp:endpoint:255", category: CatPathTrav, score: 5, desc: "设备详情接口探测", method: "GET", segs: []string{"api", "get_device_details"}},
	// 256：NetScaler pcidss 报告接口认证绕过探测。白侧 0，黑侧 19 条 POST，
	// query 恒带 type=allprofiles 与 username=nsroot。
	{id: "owasp:endpoint:256", category: CatCmdInject, score: 6, desc: "NetScaler pcidss 报告接口探测", method: "POST", segs: []string{"pcidss", "report"}},
	// 257：Kylin 管理配置接口探测。白侧 0，黑侧 18 条 GET。
	{id: "owasp:endpoint:257", category: CatPathTrav, score: 6, desc: "Kylin 管理配置接口探测", method: "GET", segs: []string{"kylin", "api", "admin", "config"}},
	// 258 不新增：/shell 端点已由 owasp:endpoint:155（segs {"shell"}、不限
	// 方法、无闸门）全覆盖，任何 query 形态都先命中 155；新增带 query 闸门
	// 的规则既不会改变首命中，也不产生净收益。
	// 259：打印机 IPP 接口命令注入探测。白侧 0，黑侧 12 条 POST。
	{id: "owasp:endpoint:259", category: CatCmdInject, score: 6, desc: "打印机 IPP 接口命令注入探测", method: "POST", segs: []string{"ipp", "printer"}},
	// 260：PagerMaid 命令执行端点。白侧 0，黑侧 7 条 GET（cmd=id/ls 等）。
	{id: "owasp:endpoint:260", category: CatCmdInject, score: 8, desc: "PagerMaid 命令执行端点探测", method: "GET", segs: []string{"pagermaid", "api", "run_sh"}},
	// 261：SonicWall SSL-VPN 登录页探测。白侧 0，黑侧 17 条 GET；前缀同时
	// 覆盖 /sslvpn_logon.shtml/scripts/general.js 一类拼接探测。
	{id: "owasp:endpoint:261", category: CatPathTrav, score: 5, desc: "SonicWall SSL-VPN 登录页探测", method: "GET", segs: []string{"sslvpn_logon.shtml"}},
	// 262：Jenkins AuditTrail 插件正则注入端点。白侧 0，黑侧 13 条 GET，
	// query 恒为 value=*j<h1>sample。首段是 descriptorByName，与
	// owasp:path:012 的 securityRealm 前缀不重叠。
	{id: "owasp:endpoint:262", category: CatCmdInject, score: 6, desc: "Jenkins AuditTrail 正则注入端点", method: "GET", segs: []string{"descriptorbyname", "audittrailplugin", "regexcheck"}},
	// 263：Cisco ASA 门户快捷方式图标探测。白侧 2 条真实门户资源请求，
	// 黑侧 45 条（GET 38 + HEAD 7）；白侧非零，默认仅观察。
	{id: "owasp:endpoint:263", category: CatPathTrav, score: 4, desc: "Cisco ASA 门户图标探测", segs: []string{"themes", "img", "icon", "cisco_shortcut.png"}},
	// 264：Cisco ASA 门户 logo 图标探测。白侧 0，黑侧 15 条（GET 11 + HEAD 4）；
	// 与 263 同族，保持默认仅观察以统一门户资源策略。
	{id: "owasp:endpoint:264", category: CatPathTrav, score: 4, desc: "Cisco ASA 门户 logo 探测", segs: []string{"themes", "img", "icon", "cisco_logo.png"}},
	// 265 不新增：/security.txt 黑侧 0 条（白侧 2 条），无净收益；
	// .well-known/security.txt 的探测由 266 覆盖。
	// 266：.well-known/security.txt 探测。白侧 4 条、黑侧 55 条，默认仅观察。
	{id: "owasp:endpoint:266", category: CatPathTrav, score: 3, desc: ".well-known security.txt 探测", method: "GET", segs: []string{".well-known", "security.txt"}},
	// 267：Kibana 控制台入口探测。白侧 1 条是 /app/kibana/ 正常入口，
	// 黑侧 54 条是无尾斜杠探测；精确路径后仍会命中白侧 1 条，默认仅观察。
	{id: "owasp:endpoint:267", category: CatPathTrav, score: 4, desc: "Kibana 控制台入口探测", method: "GET", segs: []string{"app", "kibana"}},
	// 268：Cisco Finesse __api__ 登录凭据提交。白侧 2 条（1 个标签噪声样本）、
	// 黑侧 403 条；路径中 64 字符的登录挑战 ID 用通配段表达。analysis8 语料
	// 复核（黑侧 400 条、白侧 0 条）确认黑侧样本充足，动作升级为拦截，
	// 不再登记 builtinDefaultObserveRules。
	{id: "owasp:endpoint:268", category: CatCmdInject, score: 6, desc: "Cisco Finesse __api__ 登录提交", method: "POST", segs: []string{"__api__", "v1", "logon", endpointWildcardSegment, "authenticate"}},
	// 271：压缩站点地图探测。白侧 0，黑侧 124 条 GET（99 个样本）。该资源是
	// 搜索引擎的正常抓取入口，动作恒为 observe：即使目录动作改成 intercept，
	// lowrisk.go 的 forced-observe 分支仍会降级。sitemap.xml（未压缩）白侧
	// 含 16 条真实 bingbot 形态，不收。
	{id: "owasp:endpoint:271", category: CatPathTrav, score: 3, desc: "压缩站点地图探测", method: "GET", segs: []string{"sitemap.xml.gz"}},
	// ---- 275~287：全量语料复核补充的敏感端点规则 ----
	//
	// 记录口径与前述各批一致：全量语料逐条请求按 endpoints.go 的真实段匹配
	// 语义重算，白/黑数字为实测请求数；白侧 0 表示整份语料零命中。
	//
	// 275：Atlassian Crowd 插件上传端点，上传的插件在容器内直接执行。
	// 判据是 POST + 精确三段路径；白侧 0，黑侧 33。035 已用同一段序列的
	// 前缀语义收录，本条只把本体路径收窄为精确匹配。
	{id: "owasp:endpoint:275", category: CatCmdInject, score: 6, desc: "Atlassian Crowd 插件上传执行端点", method: "POST", segs: []string{"crowd", "admin", "uploadplugin.action"}},
	// 276：Sitecore 初始化注册端点，用于创建首个管理员。判据是 POST +
	// 精确两段路径；白侧仅 1 条 HEAD，被方法闸门排除，黑侧 30。
	{id: "owasp:endpoint:276", category: CatCmdInject, score: 6, desc: "Sitecore 初始化管理员注册端点", method: "POST", segs: []string{"startup", "register"}},
	// 277：TeamCity 调试进程执行端点（CVE-2023-42793）。判据是 POST +
	// 精确四段路径 + query 含 exePath=；白侧 0，黑侧 57。137 已用同一段
	// 序列的无闸门判据收录，本条只在其上追加 exePath= 约束。
	{id: "owasp:endpoint:277", category: CatCmdInject, score: 6, desc: "TeamCity 调试进程命令执行端点", method: "POST", segs: []string{"app", "rest", "debug", "processes"}},
	// 278：Symfony 应用级参数配置文件泄露。判据是 GET + 精确三段路径；
	// 白侧 0，黑侧 4。
	{id: "owasp:endpoint:278", category: CatPathTrav, score: 6, desc: "Symfony 应用参数配置文件泄露", method: "GET", segs: []string{"app", "config", "parameters.yml"}},
	// 279：Rails 数据库配置文件泄露。判据是 GET + 精确两段路径；
	// 白侧 0，黑侧 9。
	{id: "owasp:endpoint:279", category: CatPathTrav, score: 6, desc: "Rails 数据库配置文件泄露", method: "GET", segs: []string{"config", "database.yml"}},
	// 280：Rails ActionCable 配置文件泄露。判据是 GET + 精确两段路径；
	// 白侧 0，黑侧 4。
	{id: "owasp:endpoint:280", category: CatPathTrav, score: 6, desc: "Rails ActionCable 配置文件泄露", method: "GET", segs: []string{"config", "cable.yml"}},
	// 281：Symfony 根级参数配置文件泄露。判据是 GET + 精确两段路径；
	// 白侧 0，黑侧 3。
	{id: "owasp:endpoint:281", category: CatPathTrav, score: 6, desc: "Symfony 根级参数配置文件泄露", method: "GET", segs: []string{"config", "parameters.yml"}},
	// 282：Rails ActiveStorage 配置文件泄露。判据是 GET + 精确两段路径；
	// 白侧 0，黑侧 2。
	{id: "owasp:endpoint:282", category: CatPathTrav, score: 6, desc: "Rails ActiveStorage 配置文件泄露", method: "GET", segs: []string{"config", "storage.yml"}},
	// 283：根目录通用 YAML 配置文件泄露。判据是 GET + 精确单段路径；
	// 白侧 0，黑侧 2。
	{id: "owasp:endpoint:283", category: CatPathTrav, score: 6, desc: "根目录通用 YAML 配置文件泄露", method: "GET", segs: []string{"config.yml"}},
	// 284：配置目录通用 INI 文件泄露。判据是 GET + 精确两段路径；
	// 白侧 0，黑侧 1。
	{id: "owasp:endpoint:284", category: CatPathTrav, score: 6, desc: "配置目录通用 INI 文件泄露", method: "GET", segs: []string{"config", "config.ini"}},
	// 285：Sphinx 搜索引擎配置文件泄露。判据是 GET + 精确两段路径；
	// 白侧 0，黑侧 1。
	{id: "owasp:endpoint:285", category: CatPathTrav, score: 6, desc: "Sphinx 搜索引擎配置文件泄露", method: "GET", segs: []string{"configs", "sphinx.conf"}},
	// 286：设备配置读取端点。判据是 GET + 精确两段路径 + query 含 index=；
	// 白侧 0，黑侧 5。
	{id: "owasp:endpoint:286", category: CatPathTrav, score: 6, desc: "设备配置读取端点探测", method: "GET", segs: []string{"config", "getuser"}},
	// 287：PHP 配置文件泄露。判据是 GET + 精确两段路径；白侧 0，黑侧 19。
	// /nacos/config/php.ini 是三段路径，不在本条判据内。
	{id: "owasp:endpoint:287", category: CatPathTrav, score: 6, desc: "PHP 配置文件泄露", method: "GET", segs: []string{"config", "php.ini"}},
	// ---- 289~318：剩余漏报簇复核补充的敏感端点规则 ----
	//
	// 记录口径与 275~287 一致：全量语料逐条请求按 endpoints.go 的真实段匹配
	// 语义重算。所有规则均要求精确段数，避免把子路径或同名备份文件并入。
	//
	// 289：Citrix ADC 会话管理器入口。白侧唯一 1 条同路径请求不带 Cookie，
	// 黑侧 27 条全部携带已登录会话（利用会话管理器做未授权内网访问）。
	// 无 Cookie 的裸访问是正常登录入口，保持不变。
	{id: "owasp:endpoint:289", category: CatCmdInject, score: 5, desc: "Citrix 会话管理器已登录会话探测", method: "GET", segs: []string{"client", "index.php"}},
	// 290：Citrix 会话管理器的 SAML SSO 回调接口。黑侧 3 条 query 恒为
	// command=samlSso；白侧全语料 0 条。
	{id: "owasp:endpoint:290", category: CatCmdInject, score: 5, desc: "Citrix 会话管理器 SAML 回调探测", method: "POST", segs: []string{"client", "api"}},
	// 291：数据库表尺寸统计接口，用于未授权数据库结构枚举。白侧 0，黑侧 13。
	{id: "owasp:endpoint:291", category: CatPathTrav, score: 5, desc: "数据库表尺寸枚举接口", method: "GET", segs: []string{"api", "dbstat", "gettablessize"}},
	// 292：HashiCorp Nomad/Vault 系 Agent 自省接口。白侧 0，黑侧 14。
	{id: "owasp:endpoint:292", category: CatPathTrav, score: 5, desc: "Agent 自省接口未授权探测", method: "GET", segs: []string{"v1", "agent", "self"}},
	// 293：网络摄像机 JPEG 抓图接口的未授权调用。白侧 0，黑侧 13。
	{id: "owasp:endpoint:293", category: CatCmdInject, score: 5, desc: "网络摄像机 JPEG 抓图接口探测", method: "GET", segs: []string{"cgi-bin", "net_jpeg.cgi"}},
	// 294：网络摄像机快照接口的凭据参数形态。白侧 33 条同路径请求 query
	// 恒为 `1`（正常抓图），黑侧 12 条全部带 loginpas=。
	{id: "owasp:endpoint:294", category: CatCmdInject, score: 6, desc: "网络摄像机快照凭据探测", method: "GET", segs: []string{"cgi-bin", "snapshot.cgi"}},
	// 295：设备配置导出 CGI。白侧 0，黑侧 8。
	{id: "owasp:endpoint:295", category: CatPathTrav, score: 6, desc: "设备配置导出接口探测", method: "GET", segs: []string{"cgi-bin", "export-cgi"}},
	// 296：设备设置导出脚本。白侧 0，黑侧 8。
	{id: "owasp:endpoint:296", category: CatPathTrav, score: 6, desc: "设备设置导出脚本探测", method: "GET", segs: []string{"cgi-bin", "exportsettings.sh"}},
	// 297：设备日志导出脚本。白侧 0，黑侧 7。
	{id: "owasp:endpoint:297", category: CatPathTrav, score: 6, desc: "设备日志导出脚本探测", method: "GET", segs: []string{"cgi-bin", "exportlogs.sh"}},
	// 298：NAS 共享目录管理接口。白侧 0，黑侧 13（其中 6 条为 iter17 漏报）。
	{id: "owasp:endpoint:298", category: CatCmdInject, score: 5, desc: "NAS 共享目录管理接口探测", method: "GET", segs: []string{"cgi-bin", "nas_sharing.cgi"}},
	// 299：设备文件传输接口。白侧 0，黑侧 6。
	{id: "owasp:endpoint:299", category: CatCmdInject, score: 5, desc: "设备文件传输接口探测", method: "POST", segs: []string{"cgi-bin", "file_transfer.cgi"}},
	// 300：设备用户配置读取接口。白侧 0，黑侧 6。
	{id: "owasp:endpoint:300", category: CatPathTrav, score: 5, desc: "设备用户配置读取接口探测", method: "GET", segs: []string{"cgi-bin", "user", "config.cgi"}},
	// 301：设备认证登录 CGI。白侧 0，黑侧 13（其中 5 条为 iter17 漏报）。
	{id: "owasp:endpoint:301", category: CatCmdInject, score: 5, desc: "设备认证登录 CGI 探测", method: "POST", segs: []string{"cgi-bin", "authlogin.cgi"}},
	// 302：设备用户登录 CGI。白侧 0，黑侧 3。
	{id: "owasp:endpoint:302", category: CatCmdInject, score: 5, desc: "设备用户登录 CGI 探测", method: "POST", segs: []string{"cgi-bin", "userlogin.cgi"}},
	// 303：设备 Web 控制 CGI。白侧 0，黑侧 12（其中 3 条为 iter17 漏报）。
	{id: "owasp:endpoint:303", category: CatCmdInject, score: 5, desc: "设备 Web 控制 CGI 探测", method: "POST", segs: []string{"cgi-bin", "webctrl.cgi"}},
	// 304：热点门户登录 CGI。白侧 0，黑侧 20（其中 3 条为 iter17 漏报）。
	{id: "owasp:endpoint:304", category: CatCmdInject, score: 5, desc: "热点门户登录 CGI 探测", method: "POST", segs: []string{"cgi-bin", "hotspotlogin.cgi"}},
	// 305~309：设备管理 CGI 的单条探测形态。白侧均为 0，黑侧 15 条以内。
	{id: "owasp:endpoint:305", category: CatCmdInject, score: 5, desc: "设备自动登录 CGI 探测", method: "POST", segs: []string{"cgi-bin", "autologin.cgi"}},
	{id: "owasp:endpoint:306", category: CatCmdInject, score: 5, desc: "设备实时传输 CGI 探测", method: "GET", segs: []string{"cgi-bin", "rtpd.cgi"}},
	{id: "owasp:endpoint:307", category: CatCmdInject, score: 5, desc: "设备视频快照 CGI 探测", method: "GET", segs: []string{"cgi-bin", "video_snapshot.cgi"}},
	{id: "owasp:endpoint:308", category: CatCmdInject, score: 5, desc: "设备工厂重置 CGI 探测", method: "POST", segs: []string{"cgi-bin", "supervisor", "factory.cgi"}},
	{id: "owasp:endpoint:309", category: CatCmdInject, score: 5, desc: "设备 Telnet 快捷入口 CGI 探测", method: "GET", segs: []string{"cgi-bin", "shortcut_telnet.cgi"}},
	// 310：OpenWrt LuCI 国家码写入接口的命令注入。路径里的 `;stok=` 是空
	// 会话令牌，段匹配会吞掉分号参数，因此该规则在 matchResidualEndpointProbe
	// 内单独判定（见该函数注释）。
	// 311：Oracle WebCenter Sites 管理后台端点。判据是 GET + 精确两段路径 +
	// pagename 的两种管理端点值；白侧唯一同路径样本指向 UIFramework/LoginError
	// 登录错误页，不在这两个值内。
	{id: "owasp:endpoint:311", category: CatCmdInject, score: 5, desc: "Oracle WebCenter Sites 管理端点探测", method: "GET", segs: []string{"cs", "satellite"}},
	// 312：AJAX 登录接口的凭据提交。黑侧 105 条请求体恒以 ajax=1&realm=
	// 开头；白侧同端点 152 条请求体为普通表单，不含这两个标记。
	{id: "owasp:endpoint:312", category: CatCmdInject, score: 6, desc: "AJAX 登录接口凭据提交", method: "POST", segs: []string{"login"}},
	// 313：SSL VPN 门户的分组登录提交。黑侧 37 条请求体恒带 group_id=；
	// 白侧 151 条同端点 POST 为 user=admin&password=admin 等普通表单，不含该字段。
	{id: "owasp:endpoint:313", category: CatCmdInject, score: 6, desc: "SSL VPN 分组登录提交", method: "POST", segs: []string{"login.cgi"}},
	// 314~317：Web 应用插件目录下的已知漏洞文件直链。白侧全部 0。
	{id: "owasp:endpoint:314", category: CatCmdInject, score: 5, desc: "第三方服务器插件类文件直链探测", method: "GET", segs: []string{"plugins", "3rdpartyservers", "ox3rdpartyservers", "max.class.php"}},
	{id: "owasp:endpoint:315", category: CatCmdInject, score: 5, desc: "验证码插件脚本直链探测", method: "GET", segs: []string{"plugins", "captcha", "crypt", "cryptographp.php"}},
	{id: "owasp:endpoint:316", category: CatPathTrav, score: 5, desc: "搜索引擎自动完成域配置泄露", method: "GET", segs: []string{"plugins", "web", "service", "search", "auto-completion", "domain", "en.xml"}},
	{id: "owasp:endpoint:317", category: CatCmdInject, score: 5, desc: "SVN Web 客户端资源读取端点", method: "GET", segs: []string{"plugins", "servlet", "svnwebclient", "changedresource.jsp"}},
	// 318：WordPress 插件上传动作。白侧 0，黑侧 3；同上路径的其它 action
	// 是插件正常管理操作，闸门限定为 upload-plugin。
	{id: "owasp:endpoint:318", category: CatCmdInject, score: 5, desc: "WordPress 插件上传动作探测", method: "POST", segs: []string{"wp-admin", "update.php"}},
	// ---- 322~358、360：iter19 漏报簇复核补充的敏感端点规则 ----
	//
	// 记录口径与 275~318 一致：全量语料逐条请求按 endpoints.go 的真实段匹配
	// 语义重算，白/黑数字为实测请求数。除 349 使用前缀语义外，全部要求精确
	// 段数（见 endpointExactPathRules），避免把子路径或正常业务操作并入。
	//
	// 322 是 matchResidualAdminProbe 的零件判据（POST / + anyconnect XML 初始化），
	// 无法用段序列表 + 正向闸门表达，不在此登记。
	// 359 预留给 .env 族探测：该族已由归一化修复后的 owasp:path_traversal:031
	// 覆盖（/Config/.env 的大小写绕过），不再重复新增端点规则。
	//
	// 323/324：WordPress 插件后台调试端点。白侧 0，黑侧 19/17。
	{id: "owasp:endpoint:323", category: CatPathTrav, score: 5, desc: "WordPress 插件调试信息端点探测", method: "GET", segs: []string{"wp-admin", "admin-ajax.php"}},
	{id: "owasp:endpoint:324", category: CatPathTrav, score: 5, desc: "WordPress 插件异步保存端点探测", method: "GET", segs: []string{"wp-admin", "admin-ajax.php"}},
	// 325~328：WordPress 管理页面的数据导出动作。白侧 0（325 的同形白侧
	// 请求是 HEAD，被 GET 闸门排除），黑侧 7/5/4/16。
	{id: "owasp:endpoint:325", category: CatPathTrav, score: 5, desc: "WordPress 用户报表导出端点探测", method: "GET", segs: []string{"wp-admin", "admin.php"}},
	{id: "owasp:endpoint:326", category: CatPathTrav, score: 5, desc: "WordPress 报名数据导出端点探测", method: "GET", segs: []string{"wp-admin", "admin.php"}},
	{id: "owasp:endpoint:327", category: CatPathTrav, score: 5, desc: "WordPress 活动数据导出端点探测", method: "GET", segs: []string{"wp-admin", "admin.php"}},
	{id: "owasp:endpoint:328", category: CatPathTrav, score: 5, desc: "WordPress 插件配置导出端点探测", method: "POST", segs: []string{"wp-admin", "admin.php"}},
	// 329 不新增：admin-ajax 的 wpcf7r_get_nonce 是插件正常 nonce 获取动作
	// （既有白侧用例 action=wpcf7r_get_nonce&callback=handle 必须放行），
	// 黑侧 15 条同形请求只是扫描器探测插件存在，不构成命令执行或文件写入。
	// 真正的利用载荷 callback=phpinfo 已由 231 覆盖。
	// 330~332：admin-ajax POST 的插件专属动作标记。白侧 0，黑侧 2/1/2。
	// 231 已覆盖同路径的 callback=phpinfo 形态，本组只补插件动作字面量。
	{id: "owasp:endpoint:330", category: CatCmdInject, score: 6, desc: "revslider 插件后台动作探测", method: "POST", segs: []string{"wp-admin", "admin-ajax.php"}},
	{id: "owasp:endpoint:331", category: CatCmdInject, score: 6, desc: "showbiz 插件后台动作探测", method: "POST", segs: []string{"wp-admin", "admin-ajax.php"}},
	{id: "owasp:endpoint:332", category: CatCmdInject, score: 6, desc: "插件上传文件类型探测", method: "POST", segs: []string{"wp-admin", "admin-ajax.php"}},
	// 333~347：产品 API 的未授权枚举/写入端点。白侧全部 0；335 与 340 的
	// 白侧同路径样本分别是正常注册表单与 GraphiQL 欢迎页，由请求体闸门排除。
	{id: "owasp:endpoint:333", category: CatCmdInject, score: 6, desc: "文章导入接口未授权调用", method: "POST", segs: []string{"api", "add-article-by-text"}},
	{id: "owasp:endpoint:334", category: CatPathTrav, score: 6, desc: "系统配置读取接口未授权调用", method: "GET", segs: []string{"api", "settings", "values"}},
	{id: "owasp:endpoint:335", category: CatCmdInject, score: 6, desc: "用户管理接口管理员角色写入", method: "POST", segs: []string{"api", "users"}},
	{id: "owasp:endpoint:336", category: CatPathTrav, score: 5, desc: "报表服务同步点枚举", method: "GET", segs: []string{"api", "dp", "rptsvcsyncpoint"}},
	{id: "owasp:endpoint:337", category: CatPathTrav, score: 6, desc: "K8s 系统命名空间抓取探测", method: "GET", segs: []string{"api", "scrape", "kube-system"}},
	{id: "owasp:endpoint:338", category: CatPathTrav, score: 6, desc: "Fortinet 管理员配置未授权读取", method: "GET", segs: []string{"api", "v2", "cmdb", "system", "admin", "admin"}},
	{id: "owasp:endpoint:339", category: CatCmdInject, score: 6, desc: "系统信息展示接口未授权调用", method: "POST", segs: []string{"api", "show"}},
	{id: "owasp:endpoint:340", category: CatPathTrav, score: 6, desc: "GraphQL 用户列表枚举", method: "POST", segs: []string{"api", "graphql"}},
	{id: "owasp:endpoint:341", category: CatPathTrav, score: 5, desc: "源码读取接口未授权调用", method: "GET", segs: []string{"api", "v1", "getsrc"}},
	{id: "owasp:endpoint:342", category: CatPathTrav, score: 5, desc: "API 文档泄露探测", method: "GET", segs: []string{"api", "swagger.yml"}},
	{id: "owasp:endpoint:343", category: CatPathTrav, score: 5, desc: "作者列表枚举接口探测", method: "GET", segs: []string{"api", "users", "search_authors"}},
	{id: "owasp:endpoint:344", category: CatCmdInject, score: 6, desc: "自定义节点安装接口命令执行", method: "POST", segs: []string{"api", "customnode", "install", "git_url"}},
	{id: "owasp:endpoint:345", category: CatCmdInject, score: 6, desc: "CI lint 合并配置注入", method: "POST", segs: []string{"api", "v4", "ci", "lint"}},
	{id: "owasp:endpoint:346", category: CatPathTrav, score: 5, desc: "配置目录 YAML 文件泄露", method: "GET", segs: []string{"api", "config", "config.yml"}},
	{id: "owasp:endpoint:347", category: CatPathTrav, score: 5, desc: "LDAP 配置未授权读取", method: "GET", segs: []string{"api", "v2", "cmdb", "user", "ldap"}},
	// 349~354：/index.php 的模板注入与路径穿越入口。白侧全部 0。
	// 349 是唯一使用前缀语义的规则：黑侧 8 条全部带 /advanced/result/ 子路径。
	{id: "owasp:endpoint:349", category: CatCmdInject, score: 6, desc: "Magento 搜索路径遍历探测", method: "GET", segs: []string{"index.php", "catalogsearch"}},
	// 350 的 value[_filename]= 在 GET 与 POST 下都出现（黑侧 8 条），不限方法。
	{id: "owasp:endpoint:350", category: CatCmdInject, score: 6, desc: "ThinkPHP 日志文件读取探测", segs: []string{"index.php"}},
	// 351 的模板注入在 GET 与 HEAD 下都出现（黑侧 6 条），不限方法。
	{id: "owasp:endpoint:351", category: CatCmdInject, score: 6, desc: "影视 CMS 模板注入探测", segs: []string{"index.php"}},
	{id: "owasp:endpoint:352", category: CatCmdInject, score: 6, desc: "影视 CMS 维护接口命令探测", method: "POST", segs: []string{"index.php"}},
	{id: "owasp:endpoint:353", category: CatCmdInject, score: 6, desc: "Joomla 组件文件读取探测", method: "POST", segs: []string{"index.php"}},
	{id: "owasp:endpoint:354", category: CatPathTrav, score: 6, desc: "phpMyAdmin 路径穿越探测", method: "GET", segs: []string{"index.php"}},
	// 355~357：Cacti Weathermap 配置泄露与插件目录命令执行。白侧 0，
	// 黑侧 9/2/4；357 的白侧 3 条同路径请求都不带 go= 参数。
	{id: "owasp:endpoint:355", category: CatPathTrav, score: 6, desc: "Cacti Weathermap 配置泄露", method: "GET", segs: []string{"plugins", "weathermap", "configs", "poc.conf"}},
	{id: "owasp:endpoint:356", category: CatPathTrav, score: 6, desc: "Cacti Weathermap 测试脚本访问", method: "GET", segs: []string{"plugins", "weathermap", "configs", "test.php"}},
	{id: "owasp:endpoint:357", category: CatCmdInject, score: 8, desc: "插件目录命令执行脚本下载", method: "GET", segs: []string{"plugins", "plugin", "cmd.jsp"}},
	// 358：ASST 设备的抓包命令执行端点。白侧 0，黑侧 3。
	{id: "owasp:endpoint:358", category: CatCmdInject, score: 8, desc: "ASST 设备抓包命令执行探测", method: "GET", segs: []string{"config", "asst", "system_setpasswordvalidate.action", "capture_handle.action"}},
	// 360：搜索引擎 dork 探测。白侧 0，黑侧 16；三个标记同时出现才命中。
	{id: "owasp:endpoint:360", category: CatCmdInject, score: 6, desc: "搜索引擎 dork 注入探测", method: "GET", segs: []string{"search"}},
	// 361：Exchange Autodiscover 越权主机探测。白侧 11 条同路径请求的 query
	// 是 ActiveSync 客户端探测（Protocol=ActiveSync&Email=<rand>@oast.pro），
	// 不含 autodiscover.json? 字面量；黑侧 34 条全部把 @ 放在 query 首位构造
	// 越权主机。UA 无区分度（黑侧混有 Baiduspider/Firefox/Safari），不加 UA 闸门。
	{id: "owasp:endpoint:361", category: CatPathTrav, score: 6, desc: "Exchange Autodiscover 越权主机探测", method: "GET", segs: []string{"autodiscover", "autodiscover.json"}},
	// 362：IIS/.NET 本地化 handler 探测。全量白侧 0、黑侧 15。既有 226 的
	// web.config 判据刻意排除带点号后缀的形态，本条定向补回并限定精确一段，
	// 避免 web.config.i18n.ashx/xxx 被子路径泛化命中。
	{id: "owasp:endpoint:362", category: CatPathTrav, score: 5, desc: "IIS 本地化 handler 探测", method: "GET", segs: []string{"web.config.i18n.ashx"}},
	// 363：ClickHouse /about/../tree 目录树遍历。数据面传入的是 Hertz 的
	// PathOriginal（原始未归一化路径），因此段序列必须保留 `..`：13 条黑侧
	// 原始路径全部是 `/about/../tree`。全量白侧同形态 0 条。
	{id: "owasp:endpoint:363", category: CatPathTrav, score: 6, desc: "ClickHouse 目录树遍历探测", method: "GET", segs: []string{"about", "..", "tree"}},
	// 364：Jolokia MBean 堆转储。黑侧 13 条 POST /jolokia/ 的 body 全部同时
	// 含 "type":"EXEC" 与 dumpHeap；白侧 `GET /jolokia/read<svg…>` 是 XSS
	// 试探，方法不符。要求 dumpHeap 是叠加的强证据：Jolokia 正常运维的
	// EXEC 也可能执行 gc 等低危操作，不做无条件拦截。
	{id: "owasp:endpoint:364", category: CatCmdInject, score: 7, desc: "Jolokia MBean 堆转储探测", method: "POST", segs: []string{"jolokia"}},
	// 365：IPP 根端点的目标枚举/命令注入入口。白侧 2 条 POST /ipp 的 body
	// 只有 attributes-charset 等版本头；黑侧 14 条全部带 printer-uri。
	{id: "owasp:endpoint:365", category: CatCmdInject, score: 6, desc: "IPP 打印服务目标探测", method: "POST", segs: []string{"ipp"}},
	// 366：D-Link 设备状态页信息泄露。白侧全量 0，黑侧 13。设备巡检站点
	// 可在规则目录把 action 覆盖为 observe。
	{id: "owasp:endpoint:366", category: CatPathTrav, score: 5, desc: "D-Link 设备状态页探测", method: "GET", segs: []string{"status.htm"}},
	// 367：SOAP downLoadFile 任意文件读取。白侧 0，黑侧 13 条 body 为
	// <tem:path>c:/Windows/system.ini</tem:path>。
	{id: "owasp:endpoint:367", category: CatPathTrav, score: 6, desc: "SOAP 文件下载接口任意文件读取", method: "POST", segs: []string{"searchsvc", "cvsearchservice.svc"}},
	// 368：设备命令 CGI。白侧 0，黑侧 13 条全部携带弱口令 Basic 凭据。
	{id: "owasp:endpoint:368", category: CatCmdInject, score: 6, desc: "Prima 设备命令 CGI 探测", method: "GET", segs: []string{"command", "prima-factory.cgi"}},
	// 369：设备配置备份下载。白侧 0，黑侧 13 条带 Basic 弱口令。
	{id: "owasp:endpoint:369", category: CatPathTrav, score: 6, desc: "设备配置备份下载探测", method: "GET", segs: []string{"backup2.cgi"}},
	// 370：Hadoop JMX 信息枚举。白侧唯一同路径请求的 query 是
	// `Hadoop:service=NameNode`（属性值，不是 qry 参数）；黑侧 13 条恒为
	// qry=Hadoop:service=…。
	{id: "owasp:endpoint:370", category: CatPathTrav, score: 6, desc: "Hadoop JMX 信息枚举探测", method: "GET", segs: []string{"jmx"}},
	// 371：手机通讯录接口 LIKE 通配符 SQL 注入。白侧 0，黑侧 17 条 query
	// 恒含 kword=% 与 isuser_info=3。
	{id: "owasp:endpoint:371", category: CatCmdInject, score: 6, desc: "通讯录接口通配符注入探测", method: "GET", segs: []string{"mobile", "inc", "get_contactlist.php"}},
	// 372：XML-RPC 内容发布注入。169 只认 system. 前缀，wp.newPost 不含该
	// 串；白侧唯一 POST /xmlrpc.php 的 body 是 wp.newTerm 表单。
	{id: "owasp:endpoint:372", category: CatCmdInject, score: 6, desc: "XML-RPC 内容发布注入探测", method: "POST", segs: []string{"xmlrpc.php"}},
	// 373：XML-RPC pingback SSRF/端口扫描。白侧 0。
	{id: "owasp:endpoint:373", category: CatSSRF, score: 6, desc: "XML-RPC pingback SSRF 探测", method: "POST", segs: []string{"xmlrpc.php"}},
	// 374：海康威视 CVE-2021-36260 命令注入。203 要求 POST + SOAP 信封，
	// 无法覆盖 PUT + 非 SOAP body；白侧仅 GET/HEAD，被 PUT 闸门排除。
	{id: "owasp:endpoint:374", category: CatCmdInject, score: 8, desc: "海康威视 WebLanguage 命令注入", method: "PUT", segs: []string{"sdk", "weblanguage"}},
	// 375：F5 BIG-IP tmshCmd.jsp 命令执行（本体四段）。七段的遍历前缀形态
	// 由 378 单独覆盖。
	{id: "owasp:endpoint:375", category: CatCmdInject, score: 8, desc: "F5 BIG-IP tmsh 命令执行探测", method: "POST", segs: []string{"tmui", "locallb", "workspace", "tmshcmd.jsp"}},
	// 377：F5 TMUI 路径穿越任意文件读取（`login.jsp/../` 前缀形态）。白侧 0，
	// 黑侧 22 条全部是 400/absent，不影响 FN 计数，但当前完全无规则命中。
	{id: "owasp:endpoint:377", category: CatPathTrav, score: 8, desc: "F5 TMUI 路径穿越文件读取", method: "GET", segs: []string{"tmui", "login.jsp", "..", "tmui", "locallb", "workspace", "fileread.jsp"}},
	// 378：同上遍历前缀的命令执行形态。
	{id: "owasp:endpoint:378", category: CatCmdInject, score: 8, desc: "F5 TMUI 路径穿越命令执行", method: "POST", segs: []string{"tmui", "login.jsp", "..", "tmui", "locallb", "workspace", "tmshcmd.jsp"}},
	// 379：F5 TMUI 任意文件写入（本体四段）。白侧 0，黑侧 5。
	{id: "owasp:endpoint:379", category: CatCmdInject, score: 8, desc: "F5 TMUI 任意文件写入", method: "POST", segs: []string{"tmui", "locallb", "workspace", "filesave.jsp"}},
	// 380：同上遍历前缀的写入形态。白侧 0，黑侧 2。
	{id: "owasp:endpoint:380", category: CatCmdInject, score: 8, desc: "F5 TMUI 路径穿越文件写入", method: "POST", segs: []string{"tmui", "login.jsp", "..", "tmui", "locallb", "workspace", "filesave.jsp"}},
	// 381：TR-064 SOAP SetNTPServers 命令注入。白侧 0，黑侧 9 条带 SOAP body
	// （另 9 条 fn400 的 body 为空，body 闸门无法命中）。
	{id: "owasp:endpoint:381", category: CatCmdInject, score: 6, desc: "TR-064 NTP 服务器命令注入", method: "POST", segs: []string{"ud", "act"}},

	// ========== analysis5 落地：382-414 中间件/设备控制台/服务组件族（拦截） ==========
	{id: "owasp:endpoint:382", category: CatPathTrav, score: 5, desc: "设备 GoForms 管理信息端点探测", method: "GET", segs: []string{"goforms", "rlminfo"}},
	{id: "owasp:endpoint:383", category: CatPathTrav, score: 5, desc: "设备状态接口探测", method: "GET", segs: []string{"about_state"}},
	{id: "owasp:endpoint:384", category: CatCmdInject, score: 6, desc: "Struts WebConsole 暴露面探测", method: "GET", segs: []string{"struts", "webconsole.html"}},
	{id: "owasp:endpoint:385", category: CatPathTrav, score: 5, desc: "系统控制台入口探测", method: "GET", segs: []string{"system", "console"}},
	{id: "owasp:endpoint:386", category: CatCmdInject, score: 6, desc: "CMS 安装向导初始化入口探测", method: "GET", segs: []string{"cmsinstall", "install.aspx"}},
	{id: "owasp:endpoint:387", category: CatPathTrav, score: 4, desc: "设备 eureka 信息端点探测", method: "GET", segs: []string{"setup", "eureka_info"}},
	{id: "owasp:endpoint:388", category: CatPathTrav, score: 5, desc: "Pentaho 用户角色枚举接口探测", method: "GET", segs: []string{"pentaho", "api", "userrolelist", "systemroles"}},
	{id: "owasp:endpoint:389", category: CatCmdInject, score: 8, desc: "WordPress 子目录安装配置脚本探测", method: "GET", segs: []string{"wordpress", "wp-admin", "setup-config.php"}},
	{id: "owasp:endpoint:390", category: CatPathTrav, score: 4, desc: "论坛弹窗功能接口探测", method: "GET", segs: []string{"misc.php"}},
	{id: "owasp:endpoint:391", category: CatPathTrav, score: 5, desc: "站点包含文件直读探测", method: "GET", segs: []string{"include", "downmix.inc.php"}},
	{id: "owasp:endpoint:392", category: CatCmdInject, score: 8, desc: "ping.php 命令注入探测", method: "POST", segs: []string{"php", "ping.php"}},
	{id: "owasp:endpoint:393", category: CatPathTrav, score: 8, desc: "设备配置文件下载端点探测", method: "GET", segs: []string{"services", "getfile.cmd"}},
	{id: "owasp:endpoint:394", category: CatPathTrav, score: 8, desc: "任意文件下载接口探测", method: "GET", segs: []string{"downloadfile.php"}},
	{id: "owasp:endpoint:395", category: CatPathTrav, score: 5, desc: "设备节点指纹管理接口探测", method: "POST", segs: []string{"casa", "nodes", "thumbprints"}},
	{id: "owasp:endpoint:396", category: CatCmdInject, score: 8, desc: "Hadoop YARN 新建应用接口探测", method: "", segs: []string{"ws", "v1", "cluster", "apps", "new-application"}},
	{id: "owasp:endpoint:397", category: CatCmdInject, score: 6, desc: "BI 平台 Axis 服务探测", method: "GET", segs: []string{"microstrategyws", "happyaxis.jsp"}},
	{id: "owasp:endpoint:398", category: CatCmdInject, score: 4, desc: "D-Link 设备存活检测探测", method: "GET", segs: []string{"live_check.shtml"}},
	{id: "owasp:endpoint:399", category: CatCmdInject, score: 8, desc: "设备命令执行接口探测", method: "GET", segs: []string{"adm", "system_command.asp"}},
	{id: "owasp:endpoint:400", category: CatCmdInject, score: 8, desc: "管理后台命令执行端点探测", method: "GET", segs: []string{"adminpage", "conf", "runcmd"}},
	{id: "owasp:endpoint:401", category: CatPathTrav, score: 6, desc: "WebMail 日志文件直读探测", method: "GET", segs: []string{"webmail", "logs", "sendmail.log"}},
	{id: "owasp:endpoint:402", category: CatPathTrav, score: 8, desc: "设备口令脚本直读探测", method: "POST", segs: []string{"utility", "get_password_cookie.sh"}},
	{id: "owasp:endpoint:403", category: CatPathTrav, score: 5, desc: "SharePoint 站点用户枚举接口探测", method: "GET", segs: []string{"_api", "web", "siteusers"}},
	{id: "owasp:endpoint:404", category: CatPathTrav, score: 4, desc: "MikroTik 设备指纹图标探测", method: "", segs: []string{"mikrotik_logo.png"}},
	{id: "owasp:endpoint:405", category: CatPathTrav, score: 4, desc: "设备控制台指纹图标探测", method: "", segs: []string{"console.png"}},
	// 406 单段 41 字节超过段表 32 字节上限，判据在 matchResidualAdminProbe。
	{id: "owasp:endpoint:407", category: CatCmdInject, score: 6, desc: "企业管理服务接口探测", method: "POST", segs: []string{"eemadminservice", "eemadmin"}},
	{id: "owasp:endpoint:408", category: CatPathTrav, score: 5, desc: "Jira 查询组件接口探测", method: "GET", segs: []string{"secure", "querycomponent!default.jspa"}},
	{id: "owasp:endpoint:409", category: CatPathTrav, score: 5, desc: "Confluence 装饰器接口探测", method: "GET", segs: []string{"spaces", "viewdefaultdecorator.action"}},
	{id: "owasp:endpoint:410", category: CatCmdInject, score: 6, desc: "JBoss JSP 辅助脚本探测", method: "GET", segs: []string{"jbossass", "jbossass.jsp"}},
	{id: "owasp:endpoint:411", category: CatPathTrav, score: 5, desc: "服务详情接口探测", method: "GET", segs: []string{"service", "v1", "service-details"}},
	{id: "owasp:endpoint:412", category: CatCmdInject, score: 6, desc: "设备参数读取接口探测", method: "GET", segs: []string{"cgi", "get_param.cgi"}},
	{id: "owasp:endpoint:413", category: CatCmdInject, score: 4, desc: "站点首页动作接口探测", method: "POST", segs: []string{"homeaction.php"}},
	{id: "owasp:endpoint:414", category: CatCmdInject, score: 8, desc: "Boa 路由器管理登录弱口令探测", method: "GET", segs: []string{"boaform", "admin", "formlogin"}},

	// ========== analysis5 落地：415-422 登录/令牌/业务 API 语义 ==========
	// iter26a：415-421 经全量白侧复核（76680 样本 0 命中）解除观察登记，
	// 默认动作回到 intercept；422 保留 observe（Nacos 状态查询是 SDK 正常
	// 运维调用，白侧存在同形请求）。
	{id: "owasp:endpoint:415", category: CatCmdInject, score: 1, desc: "Java EE 表单登录提交端点", method: "POST", segs: []string{"console", "j_security_check"}},
	{id: "owasp:endpoint:416", category: CatCmdInject, score: 1, desc: "OAuth 令牌端点提交", method: "POST", segs: []string{"oauth", "token"}},
	{id: "owasp:endpoint:417", category: CatCmdInject, score: 1, desc: "设备客户端登录令牌接口提交", method: "POST", segs: []string{"webclient", "api", "login", "getaccesstoken"}},
	{id: "owasp:endpoint:418", category: CatCmdInject, score: 1, desc: "设备数据登录接口提交", method: "POST", segs: []string{"data", "login"}},
	{id: "owasp:endpoint:419", category: CatCmdInject, score: 1, desc: "系统登录接口提交", method: "POST", segs: []string{"api", "sys", "login"}},
	{id: "owasp:endpoint:420", category: CatCmdInject, score: 1, desc: "LLM 推理 API 调用探测", method: "POST", segs: []string{"v1", "chat", "completions"}},
	{id: "owasp:endpoint:421", category: CatPathTrav, score: 1, desc: "通用消息接口探测", method: "GET", segs: []string{"messages"}},
	{id: "owasp:endpoint:422", category: CatPathTrav, score: 1, desc: "Nacos 服务端状态查询探测", method: "GET", segs: []string{"nacos", "v1", "console", "server", "state"}},

	// ========== analysis5 落地：423-433 Web 应用/CMS 后台族（拦截） ==========
	{id: "owasp:endpoint:423", category: CatDeserial, score: 8, desc: "密码重置端点反序列化函数探测", method: "POST", segs: []string{"auth", "newpassword"}},
	{id: "owasp:endpoint:424", category: CatDeserial, score: 8, desc: "会话端点 Fastjson 反序列化探测", method: "POST", segs: []string{"center", "api", "session"}},
	{id: "owasp:endpoint:425", category: CatCmdInject, score: 8, desc: "SeaCMS 搜索模板注入探测", method: "POST", segs: []string{"search.php"}},
	{id: "owasp:endpoint:426", category: CatCmdInject, score: 8, desc: "登录端点设备命令注入探测", method: "POST", segs: []string{"login.php"}},
	{id: "owasp:endpoint:427", category: CatCmdInject, score: 8, desc: "网管设备命令执行探测", method: "POST", segs: []string{"web_vms", "level15"}},
	{id: "owasp:endpoint:428", category: CatCmdInject, score: 8, desc: "DVR 设备配置写入命令注入", method: "POST", segs: []string{"dvr", "cmd"}},
	{id: "owasp:endpoint:429", category: CatCmdInject, score: 8, desc: "DVR 设备配置写入命令注入变体", method: "POST", segs: []string{"cn", "cmd"}},
	{id: "owasp:endpoint:430", category: CatPathTrav, score: 5, desc: "设备用户列表弱凭据枚举", method: "GET", segs: []string{"security", "users"}},
	{id: "owasp:endpoint:431", category: CatPathTrav, score: 5, desc: "设备口令失败计数信息读取", method: "GET", segs: []string{"goform", "goform_get_cmd_process"}},
	{id: "owasp:endpoint:432", category: CatPathTrav, score: 6, desc: "审计日志失败登录目录直读", method: "GET", segs: []string{"wp-content", "uploads", "wp-security-audit-log", "failed-logins"}},
	{id: "owasp:endpoint:433", category: CatCmdInject, score: 8, desc: "vBulletin widget 模板代码执行", method: "POST", segs: []string{"index.php"}},

	// ========== analysis5 落地：434-448 登录/注册/公开 REST 语义 ==========
	// iter26a：434、438-441、444-446、448 白侧全量 0 命中，解除观察登记，
	// 默认动作回到 intercept；435/436/437/442/443/447 保留 observe（白侧
	// 存在同形正常请求）。
	{id: "owasp:endpoint:434", category: CatCmdInject, score: 1, desc: "API 登录端点提交", method: "POST", segs: []string{"api", "login"}},
	{id: "owasp:endpoint:435", category: CatCmdInject, score: 1, desc: "WordPress 登录页访问与提交", method: "", segs: []string{"wp-login.php"}},
	{id: "owasp:endpoint:436", category: CatCmdInject, score: 1, desc: "OAuth 令牌端点密码模式提交", method: "POST", segs: []string{"token"}},
	{id: "owasp:endpoint:437", category: CatCmdInject, score: 1, desc: "RDWeb 远程桌面门户登录族", method: "", segs: []string{"rdweb", "pages"}},
	{id: "owasp:endpoint:438", category: CatCmdInject, score: 1, desc: "设备 CGI 登录提交", method: "POST", segs: []string{"cgi-bin", "login.cgi"}},
	{id: "owasp:endpoint:439", category: CatCmdInject, score: 1, desc: "VPN 门户登录提交", method: "POST", segs: []string{"api", "v1", "vpnportal", "login"}},
	{id: "owasp:endpoint:440", category: CatCmdInject, score: 1, desc: "DDI 服务器登录提交", method: "POST", segs: []string{"ddi", "server", "login.php"}},
	{id: "owasp:endpoint:441", category: CatCmdInject, score: 1, desc: "NAS WebAPI 认证提交", method: "POST", segs: []string{"webapi", "auth"}},
	{id: "owasp:endpoint:442", category: CatCmdInject, score: 1, desc: "用户注册步骤接口提交", method: "POST", segs: []string{"api", "user", "signup", "step2"}},
	{id: "owasp:endpoint:443", category: CatCmdInject, score: 1, desc: "XML-RPC 认证枚举提交", method: "POST", segs: []string{"xmlrpc.php"}},
	{id: "owasp:endpoint:444", category: CatCmdInject, score: 1, desc: "OpenAM 密码重置用户校验页探测", method: "GET", segs: []string{"openam-11.0.0", "ui", "pwresetuservalidation"}},
	{id: "owasp:endpoint:445", category: CatPathTrav, score: 1, desc: "WordPress REST 用户列表子目录变体探测", method: "GET", segs: []string{"blog", "wp-json", "wp", "v2", "users"}},
	{id: "owasp:endpoint:446", category: CatPathTrav, score: 1, desc: "WordPress REST 文章列表访问", method: "GET", segs: []string{"wp-json", "wp", "v2", "posts"}},
	{id: "owasp:endpoint:447", category: CatPathTrav, score: 1, desc: "WordPress REST 课程内容访问", method: "GET", segs: []string{"wp-json", "wp", "v2", "lesson"}},
	{id: "owasp:endpoint:448", category: CatCmdInject, score: 1, desc: "XML-RPC 方法名探测提交", method: "POST", segs: []string{"xmlrpc"}},

	// ========== analysis5 落地：449-499 公开文件/扫描长尾族（拦截，跳过 487/494） ==========
	{id: "owasp:endpoint:449", category: CatCmdInject, score: 8, desc: "PHPUnit eval-stdin 远程代码执行探测", method: "", segs: []string{"vendor", "phpunit", "phpunit", "src", "util", "php", "eval-stdin.php"}},
	{id: "owasp:endpoint:450", category: CatCmdInject, score: 8, desc: "Struts2 devMode OGNL 命令执行探测", method: "GET", segs: []string{"portal", "displayapsform.action"}},
	// 451 第三段是逗号连接的类名+handler 逾 64 字节，判据在 matchResidualAdminProbe。
	{id: "owasp:endpoint:452", category: CatPathTrav, score: 8, desc: "Lucee 图片处理接口任意文件读取", method: "POST", segs: []string{"lucee", "admin", "imgprocess.cfm"}},
	{id: "owasp:endpoint:453", category: CatCmdInject, score: 8, desc: "路由器编码命令注入探测", method: "", segs: []string{"admin.html"}},
	{id: "owasp:endpoint:454", category: CatCmdInject, score: 8, desc: "安装向导 PDF2SWF 路径命令注入", method: "", segs: []string{"php", "setup.php"}},
	{id: "owasp:endpoint:455", category: CatCmdInject, score: 8, desc: "用户导出接口命令执行探测", method: "", segs: []string{"include", "exportuser.php"}},
	{id: "owasp:endpoint:456", category: CatCmdInject, score: 8, desc: "主机延迟接口 nodeid 命令注入", method: "", segs: []string{"data", "hostdelay", "hostdelay.php"}},
	{id: "owasp:endpoint:457", category: CatPathTrav, score: 8, desc: "ImageMagick base64 委托任意文件读取", method: "", segs: []string{"system", "images", "w1sizyisicjjb252zxj0iiwgii1zaxpl"}},
	{id: "owasp:endpoint:458", category: CatPathTrav, score: 8, desc: "vCenter EAM 任意文件读取探测", method: "GET", segs: []string{"eam", "vib"}},
	{id: "owasp:endpoint:459", category: CatCmdInject, score: 8, desc: "数据库升级状态接口命令注入", method: "PUT", segs: []string{"databases", "upgrademysqlstatus"}},
	{id: "owasp:endpoint:460", category: CatCmdInject, score: 8, desc: "JSP 十六进制载荷投递探测", method: "", segs: []string{"jass", "jass.jsp"}},
	{id: "owasp:endpoint:461", category: CatCmdInject, score: 8, desc: "JSP webshell 脚本投递探测", method: "", segs: []string{"fuckkorean", "smd.jsp"}},
	{id: "owasp:endpoint:462", category: CatDeserial, score: 8, desc: "WebService 接口反序列化探测", method: "", segs: []string{"cwbase", "gsp", "webservice", "bizintegrationwebservice", "bizintegrationwebservice.asmx"}},
	{id: "owasp:endpoint:463", category: CatCmdInject, score: 6, desc: "扩展服务卸载接口探测", method: "", segs: []string{"services", "extensionservice.ashx", "uninstallextension"}},
	{id: "owasp:endpoint:464", category: CatPathTrav, score: 6, desc: "调度器静态资源目录穿越探测", method: "", segs: []string{"scheduler", "ui", "js", "ffffffffbca41eb4", "uiutiljavascriptjs"}},
	{id: "owasp:endpoint:465", category: CatPathTrav, score: 6, desc: "SolarWinds 本地化 handler 探测", method: "", segs: []string{"swnetperfmon.db.i18n.ashx"}},
	{id: "owasp:endpoint:466", category: CatCmdInject, score: 8, desc: "设备 cstecgi 命令注入探测", method: "", segs: []string{"cgi-bin", "cstecgi.cgi"}},
	{id: "owasp:endpoint:467", category: CatPathTrav, score: 5, desc: "设备 MDM 配置导出端点探测", method: "", segs: []string{"dumpmdm.cmd"}},
	{id: "owasp:endpoint:468", category: CatCmdInject, score: 8, desc: "攻击者改写目录配置导出脚本探测", method: "", segs: []string{"cgi-bin-hax", "exportsettings.sh"}},
	{id: "owasp:endpoint:469", category: CatPathTrav, score: 5, desc: "产品版本信息泄露 servlet 探测", method: "", segs: []string{"servlet", "getproductversion"}},
	{id: "owasp:endpoint:470", category: CatPathTrav, score: 5, desc: "SecurityGateway 登录入口探测", method: "", segs: []string{"securitygateway.dll"}},
	{id: "owasp:endpoint:471", category: CatPathTrav, score: 5, desc: "插件自定义方法调用端点探测", method: "", segs: []string{"plugin", "custommethod"}},
	{id: "owasp:endpoint:472", category: CatPathTrav, score: 5, desc: "设备用户管理页面探测", method: "", segs: []string{"action", "usermanager.htm"}},
	{id: "owasp:endpoint:473", category: CatPathTrav, score: 5, desc: "Redfish 账户枚举接口探测", method: "", segs: []string{"rest", "v1", "accountservice", "accounts"}},
	{id: "owasp:endpoint:474", category: CatPathTrav, score: 6, desc: "Go pprof 协程栈信息泄露探测", method: "", segs: []string{"debug", "pprof", "goroutine"}},
	{id: "owasp:endpoint:475", category: CatPathTrav, score: 5, desc: "ISAPI 会话登录能力探测", method: "", segs: []string{"isapi", "security", "sessionlogin", "capabilities"}},
	{id: "owasp:endpoint:476", category: CatPathTrav, score: 5, desc: "应用模块类文件直读探测", method: "", segs: []string{"assets", "app", "something", "services", "appmodule.class"}},
	{id: "owasp:endpoint:477", category: CatCmdInject, score: 8, desc: "Duplicator 安装器遗留脚本探测", method: "", segs: []string{"wp-content", "dup-installer", "main.installer.php"}},
	{id: "owasp:endpoint:478", category: CatPathTrav, score: 5, desc: "WordPress 插件未授权选项写入探测", method: "", segs: []string{"wp-json", "click5_sitemap", "api", "update_html_option_ajax"}},
	{id: "owasp:endpoint:479", category: CatPathTrav, score: 8, desc: "文件下载器任意文件下载探测", method: "", segs: []string{"manage", "filedownloader"}},
	{id: "owasp:endpoint:480", category: CatPathTrav, score: 5, desc: "ColdFusion CFIDE 目录暴露探测", method: "", segs: []string{"cfide", "scripts", "ajax", "package", "cfajax.js"}},
	{id: "owasp:endpoint:481", category: CatPathTrav, score: 6, desc: "CMS 数据库封装文件直读探测", method: "", segs: []string{"includes", "mysql2i", "mysql2i.func.php"}},
	{id: "owasp:endpoint:482", category: CatPathTrav, score: 5, desc: "WordPress 学生信息字段枚举", method: "", segs: []string{"wp-json", "rps_result", "v1", "route", "student_fields"}},
	{id: "owasp:endpoint:483", category: CatPathTrav, score: 5, desc: "找回密码模块头文件探测", method: "", segs: []string{"module", "retrieve_pwd", "header.inc.php"}},
	{id: "owasp:endpoint:484", category: CatPathTrav, score: 5, desc: "Jira issueNav 未授权查询探测", method: "", segs: []string{"rest", "issuenav", "1", "issuetable"}},
	{id: "owasp:endpoint:485", category: CatPathTrav, score: 8, desc: "文件管理器备份目录直读探测", method: "", segs: []string{"wp-content", "uploads", "wp-file-manager-pro", "fm_backup"}},
	{id: "owasp:endpoint:486", category: CatPathTrav, score: 5, desc: "Portal 版本信息泄露探测", method: "", segs: []string{"stalker_portal", "c", "version.js"}},
	{id: "owasp:endpoint:488", category: CatCmdInject, score: 8, desc: "AntSword 代理脚本探测", method: "", segs: []string{".antproxy.php"}},
	{id: "owasp:endpoint:489", category: CatCmdInject, score: 8, desc: "设备技术诊断导出端点探测", method: "", segs: []string{"exec", "show", "tech-support", "cr"}},
	{id: "owasp:endpoint:490", category: CatPathTrav, score: 8, desc: "设备系统配置文件读取端点探测", method: "", segs: []string{"system", "configurationfile"}},
	{id: "owasp:endpoint:491", category: CatPathTrav, score: 5, desc: "设备 LAN DHCP 配置页探测", method: "", segs: []string{"userrpm", "landhcpserverrpm.htm"}},
	{id: "owasp:endpoint:492", category: CatCmdInject, score: 8, desc: "设备 web_shell_cmd 命令执行端点探测", method: "", segs: []string{"web_shell_cmd.gch"}},
	{id: "owasp:endpoint:493", category: CatCmdInject, score: 8, desc: "F5 TMUI 解封接口命令执行探测", method: "", segs: []string{"tmunblock.cgi"}},
	{id: "owasp:endpoint:495", category: CatPathTrav, score: 5, desc: "Analytics 遥测接口探测", method: "", segs: []string{"analytics", "telemetry", "ph", "api", "level"}},
	{id: "owasp:endpoint:496", category: CatPathTrav, score: 5, desc: "会员系统 AppId 泄露接口探测", method: "", segs: []string{"qs", "member", "dervice", "getqqappid"}},
	{id: "owasp:endpoint:497", category: CatCmdInject, score: 8, desc: "致远 OA 未授权接口探测", method: "", segs: []string{"seeyon", "services", "authorityservice"}},
	{id: "owasp:endpoint:498", category: CatPathTrav, score: 5, desc: "设备登录校验脚本探测", method: "", segs: []string{"en", "php", "login_check.php"}},
	{id: "owasp:endpoint:499", category: CatPathTrav, score: 5, desc: "压测遗留包含文件探测", method: "", segs: []string{"call_me_gatling.inc"}},

	// ========== analysis7 落地：500-588 漏报候选（拦截组 + 观察组） ==========
	// 判据一律取自 /tmp/opencode/analysis7/candidates_def.json：方法字段用 '|'
	// 分隔多方法（GET|HEAD 等），exact=true 的规则在 endpointExactPathRules
	// 登记为精确段数（500/512/568/579/581 含通配段，由
	// matchEndpointSegmentsExact 的通配支持处理）。观察组（517/521/523/530/
	// 531/536/551/552/568/575/582/583/584/585/586）默认动作 observe，登记在
	// owasp_registry.go 的 builtinDefaultObserveRules；505/510/581 经 iter26a
	// 全量复核解除登记，默认动作回到 intercept（581 叠加通配段业务白名单，
	// 见 endpointSegmentDenylistGates）。拦截组分数：高 8 / 中 6 / 低 5；
	// 观察组统一 1。
	//
	// 500-509：WordPress 与设备枚举族
	{id: "owasp:endpoint:500", category: CatPathTrav, score: 6, desc: "WordPress 主题 readme 枚举", method: "GET", segs: []string{"wp-content", "themes", endpointWildcardSegment, "readme.txt"}},
	{id: "owasp:endpoint:501", category: CatCmdInject, score: 8, desc: "Spring Boot Actuator 健康端点探测", method: "GET", segs: []string{"actuator", "health"}},
	{id: "owasp:endpoint:502", category: CatPathTrav, score: 6, desc: "Easy WP SMTP 插件目录探测", method: "GET", segs: []string{"wp-content", "plugins", "easy-wp-smtp"}},
	{id: "owasp:endpoint:503", category: CatPathTrav, score: 6, desc: "WP Mail SMTP Pro 插件目录探测", method: "GET", segs: []string{"wp-content", "plugins", "wp-mail-smtp-pro"}},
	{id: "owasp:endpoint:504", category: CatCmdInject, score: 6, desc: "JeecgBoot actuator httptrace 暴露面", method: "GET", segs: []string{"jeecg-boot", "actuator", "httptrace"}},
	// 624：CVE-2022-22947 的 RCE 触发端点。白侧同前缀只有
	// /actuator/gateway/routes/<随机串>（2149 条），不含 refresh。
	{id: "owasp:endpoint:624", category: CatCmdInject, score: 8, desc: actuatorGatewayRefreshDesc, method: "POST", segs: []string{"actuator", "gateway", "refresh"}},
	{id: "owasp:endpoint:505", category: CatCmdInject, score: 1, desc: "GitLab 项目浏览 HEAD 探测", method: "HEAD", segs: []string{"explore", "projects"}},
	{id: "owasp:endpoint:506", category: CatCmdInject, score: 8, desc: "摄像头视频流 asf 端点探测", method: "GET", segs: []string{"videostream.asf"}},
	{id: "owasp:endpoint:507", category: CatCmdInject, score: 6, desc: "设备安装向导页面探测", method: "GET", segs: []string{"setup", "index.jsp"}},
	{id: "owasp:endpoint:508", category: CatWebshell, score: 8, desc: "AspCms OEM 后门文件", method: "GET", segs: []string{"plug", "oem", "aspcms_oemfun.asp"}},
	{id: "owasp:endpoint:509", category: CatPathTrav, score: 8, desc: "MySQL 配置文件直读", method: "GET", segs: []string{"mysql_config.ini"}},
	// 510-529：登录/动作接口与配置文件族
	{id: "owasp:endpoint:510", category: CatCmdInject, score: 1, desc: "XXL-JOB 管理台登录提交", method: "POST", segs: []string{"xxl-job-admin", "login"}},
	{id: "owasp:endpoint:511", category: CatPathTrav, score: 6, desc: "Metform 插件模板接口探测", method: "GET", segs: []string{"wp-json", "metform", "v1", "forms", "templates", "0"}},
	{id: "owasp:endpoint:512", category: CatCmdInject, score: 8, desc: "Fancy Product Designer 图片处理接口", method: "GET", segs: []string{"wp-content", "plugins", endpointWildcardSegment, "inc", "custom-image-handler.php"}},
	{id: "owasp:endpoint:513", category: CatPathTrav, score: 5, desc: "MikroTik Winbox 指纹图标", method: "GET|HEAD", segs: []string{"winbox.png"}},
	{id: "owasp:endpoint:514", category: CatPathTrav, score: 8, desc: "PHP 配置文件直读", method: "GET", segs: []string{"php.ini"}},
	{id: "owasp:endpoint:515", category: CatCmdInject, score: 6, desc: "验证码页面探测", method: "GET", segs: []string{"misc-captcha-user.html"}},
	{id: "owasp:endpoint:516", category: CatPathTrav, score: 6, desc: "Jira 查询组件渲染信息泄露", method: "GET", segs: []string{"jira", "secure", "querycomponentrenderervalue!default.jspa"}},
	{id: "owasp:endpoint:517", category: CatCmdInject, score: 1, desc: "密码重置请求提交", method: "POST", segs: []string{"auth", "requestreset"}},
	{id: "owasp:endpoint:518", category: CatCmdInject, score: 8, desc: "通用动作接口提交", method: "POST", segs: []string{"action.php"}},
	{id: "owasp:endpoint:519", category: CatPathTrav, score: 6, desc: "FrontPage 扩展信息文件", method: "GET", segs: []string{"_vti_inf.html"}},
	{id: "owasp:endpoint:520", category: CatPathTrav, score: 6, desc: "WordPress tinymce 压缩脚本版本枚举", method: "GET", segs: []string{"wp-includes", "js", "tinymce", "wp-tinymce.js.gz"}},
	{id: "owasp:endpoint:521", category: CatCmdInject, score: 1, desc: "WordPress admin-post 提交入口", method: "POST", segs: []string{"wp-admin", "admin-post.php"}},
	{id: "owasp:endpoint:522", category: CatPathTrav, score: 6, desc: "WebMail 发信日志直读", method: "GET", segs: []string{"webmail", "logs", "sendmail"}},
	{id: "owasp:endpoint:523", category: CatCmdInject, score: 1, desc: "密码重置用户校验页", method: "GET", segs: []string{"ui", "pwresetuservalidation"}},
	{id: "owasp:endpoint:524", category: CatPathTrav, score: 8, desc: "ImageMagick 委托读 /etc/passwd", method: "GET", segs: []string{"system", "images", "w1sizyisicjjb252zxj0iiwgii1zaxplidf4msatzgvwdgggocbncmf5oi9ldgmvcgfzc3dkiiwgim91dcjdxq=="}},
	{id: "owasp:endpoint:525", category: CatCmdInject, score: 6, desc: "通用安装向导页面", method: "GET", segs: []string{"setup.php"}},
	{id: "owasp:endpoint:526", category: CatCmdInject, score: 6, desc: "打印机客户端访问统计接口探测", method: "POST", segs: []string{"printers", "api", "v1", "cav", "client", "visits"}},
	{id: "owasp:endpoint:527", category: CatCmdInject, score: 6, desc: "作业列表接口探测", method: "POST", segs: []string{"job", "list"}},
	{id: "owasp:endpoint:528", category: CatPathTrav, score: 8, desc: "hosts 主机文件直读", method: "GET", segs: []string{"hosts"}},
	{id: "owasp:endpoint:529", category: CatCmdInject, score: 6, desc: "设备配置页提交", method: "POST", segs: []string{"cu.html"}},
	// 530-549：登录处理与配置直读族
	{id: "owasp:endpoint:530", category: CatCmdInject, score: 1, desc: "控制器登录提交", method: "POST", segs: []string{"controller", "login.php"}},
	{id: "owasp:endpoint:531", category: CatCmdInject, score: 1, desc: "改密页面探测", method: "GET", segs: []string{"changepassword"}},
	{id: "owasp:endpoint:532", category: CatCmdInject, score: 8, desc: "PHPUnit eval-stdin 远程代码执行探测（LICENSE 变体）", method: "GET", segs: []string{"vendor", "phpunit", "phpunit", "license", "eval-stdin.php"}},
	{id: "owasp:endpoint:533", category: CatPathTrav, score: 8, desc: "Sublime SFTP 配置直读", method: "GET|HEAD", segs: []string{"sftp-config.json"}},
	{id: "owasp:endpoint:534", category: CatCmdInject, score: 6, desc: "设备安全设置页探测", method: "GET", segs: []string{"set_safety.shtml"}},
	{id: "owasp:endpoint:535", category: CatPathTrav, score: 6, desc: "设备语言资源探测", method: "GET", segs: []string{"language", "swedish", "string.js"}},
	{id: "owasp:endpoint:536", category: CatCmdInject, score: 1, desc: "登录处理脚本提交", method: "POST", segs: []string{"process", "login.php"}},
	{id: "owasp:endpoint:537", category: CatCmdInject, score: 6, desc: "设备配置保存 CGI", method: "GET", segs: []string{"form2saveconf.cgi"}},
	{id: "owasp:endpoint:538", category: CatPathTrav, score: 8, desc: "Docker Compose 配置直读", method: "GET", segs: []string{"docker-compose.yml"}},
	{id: "owasp:endpoint:539", category: CatPathTrav, score: 6, desc: "Sphinx 文档配置直读", method: "GET", segs: []string{"doc", "conf.py"}},
	{id: "owasp:endpoint:540", category: CatPathTrav, score: 8, desc: "Nginx 配置文件直读", method: "GET", segs: []string{"conf", "nginx.conf"}},
	{id: "owasp:endpoint:541", category: CatCmdInject, score: 8, desc: "OFBiz ProgramExport 路径穿越 RCE", method: "POST", segs: []string{"webtools", "control", "forgotpassword", "%2e", "%2e", "programexport"}},
	{id: "owasp:endpoint:542", category: CatPathTrav, score: 8, desc: "设备 Web 用户凭据 XML 直读", method: "GET", segs: []string{"web", "xml", "webuser-auth.xml"}},
	{id: "owasp:endpoint:543", category: CatDeserial, score: 8, desc: "RMI Servlet 反序列化端点", method: "POST", segs: []string{"vision", "rmiservlet"}},
	{id: "owasp:endpoint:544", category: CatCmdInject, score: 6, desc: "设备 CGI 命令端点", method: "POST", segs: []string{"spcgi.cgi"}},
	{id: "owasp:endpoint:545", category: CatDeserial, score: 8, desc: "Sitecore XAML 反序列化", method: "POST", segs: []string{"sitecore_xaml.ashx", "-", "xaml", "sitecore.xaml.tutorials.styles.index"}},
	{id: "owasp:endpoint:546", category: CatCmdInject, score: 8, desc: "致远 OA 管理入口探测", method: "POST", segs: []string{"seeyon", "management", "index.jsp"}},
	{id: "owasp:endpoint:547", category: CatCmdInject, score: 6, desc: "PRWeb 认证入口探测", method: "GET", segs: []string{"prweb", "prauth", "app", "default"}},
	{id: "owasp:endpoint:548", category: CatPathTrav, score: 6, desc: "PME 数据库迁移配置直读", method: "GET", segs: []string{"pme", "database", "pme", "phinx.yml"}},
	{id: "owasp:endpoint:549", category: CatPathTrav, score: 8, desc: "密码配置文件直读", method: "GET", segs: []string{"password.jsn"}},
	// 550-573：设备脚本、反序列化与配置接口族
	{id: "owasp:endpoint:550", category: CatPathTrav, score: 6, desc: "设备注册命令脚本直读", method: "GET", segs: []string{"osm_tiles", "register.cmd"}},
	{id: "owasp:endpoint:551", category: CatCmdInject, score: 1, desc: "OpenAM 密码重置页小写变体", method: "GET", segs: []string{"openam", "ui", "pwresetuservalidation"}},
	{id: "owasp:endpoint:552", category: CatCmdInject, score: 1, desc: "OAS 认证接口提交", method: "POST", segs: []string{"oasrest", "v2", "authenticate"}},
	{id: "owasp:endpoint:553", category: CatCmdInject, score: 8, desc: "MSMQ 事件数据注入端点", method: "POST", segs: []string{"msmq", "private$", "citrixsmaudeventdata"}},
	{id: "owasp:endpoint:554", category: CatCmdInject, score: 6, desc: "通用 AJAX 接口探测", method: "POST", segs: []string{"inter", "ajax.php"}},
	{id: "owasp:endpoint:555", category: CatCmdInject, score: 6, desc: "过期包含文件探测", method: "GET", segs: []string{"inc", "expired.php"}},
	{id: "owasp:endpoint:556", category: CatPathTrav, score: 5, desc: "设备默认图片指纹", method: "GET|HEAD", segs: []string{"green.png"}},
	{id: "owasp:endpoint:557", category: CatPathTrav, score: 8, desc: "演示目录 PHP 配置直读", method: "GET", segs: []string{"demo", "php.ini"}},
	{id: "owasp:endpoint:558", category: CatDeserial, score: 8, desc: "泛微 NC 反序列化变体", method: "POST", segs: []string{"cwbase", "gsp", "webservice", "bizintegrationwebservice", "bizintegrationwebservice.asmx"}},
	{id: "owasp:endpoint:559", category: CatCmdInject, score: 8, desc: "APISIX Admin API 登录", method: "POST", segs: []string{"apisix", "admin", "user", "login"}},
	{id: "owasp:endpoint:560", category: CatCmdInject, score: 6, desc: "管理页面探测", method: "POST|GET", segs: []string{"admin", "admin.html"}},
	{id: "owasp:endpoint:561", category: CatPathTrav, score: 6, desc: "PHPMailer 附加组件直读", method: "GET", segs: []string{"addons", "phpmailer", "phpmailer.php"}},
	{id: "owasp:endpoint:562", category: CatPathTrav, score: 6, desc: "WP Job Board 上传目录探测", method: "GET", segs: []string{"wp", "wp-content", "uploads", "wpjobboard"}},
	{id: "owasp:endpoint:563", category: CatPathTrav, score: 6, desc: "WP Job Board 上传目录探测", method: "GET", segs: []string{"wp-content", "uploads", "wpjobboard"}},
	{id: "owasp:endpoint:564", category: CatPathTrav, score: 6, desc: "学生信息搜索结果枚举", method: "GET", segs: []string{"wp-json", "rps_result", "v1", "route", "search_student"}},
	{id: "owasp:endpoint:565", category: CatPathTrav, score: 6, desc: "主题目录探测", method: "GET", segs: []string{"themes"}},
	{id: "owasp:endpoint:566", category: CatPathTrav, score: 6, desc: "插件目录探测", method: "GET", segs: []string{"plugin"}},
	{id: "owasp:endpoint:567", category: CatCmdInject, score: 6, desc: "SSE 端点探测", method: "GET", segs: []string{"sse"}},
	{id: "owasp:endpoint:568", category: CatCmdInject, score: 1, desc: "密码重置令牌探测", method: "GET", segs: []string{"reset", endpointWildcardSegment}},
	{id: "owasp:endpoint:569", category: CatPathTrav, score: 8, desc: ".NET 连接串配置直读", method: "GET", segs: []string{"services", "app_config", "connectionstrings.config"}},
	{id: "owasp:endpoint:570", category: CatPathTrav, score: 6, desc: "服务清单配置直读", method: "GET", segs: []string{"services.yml"}},
	{id: "owasp:endpoint:571", category: CatPathTrav, score: 8, desc: "服务目录 PHP 配置直读", method: "GET", segs: []string{"service", "php.ini"}},
	{id: "owasp:endpoint:572", category: CatCmdInject, score: 6, desc: "ESN 服务端点探测", method: "POST", segs: []string{"service", "esnserver"}},
	{id: "owasp:endpoint:573", category: CatPathTrav, score: 6, desc: "服务用户值查询接口", method: "GET", segs: []string{"services", "user", "values.xml"}},
	// 579/581-585/588：分析 7 头部与观察尾部。
	// 579 与既有 268 判据重合（579 精确 5 段 ⊂ 268 前缀语义），运行时由
	// 表序在前的 268 先命中；268 已升级为拦截（解除默认观察），579 的归因
	// 请求因此同样拦截生效，本条保留以锁定候选判据本身。
	{id: "owasp:endpoint:579", category: CatCmdInject, score: 8, desc: "WordPress.com 风格登录认证接口扫描（弱口令）", method: "POST", segs: []string{"__api__", "v1", "logon", endpointWildcardSegment, "authenticate"}},
	// 581：WordPress 插件 readme 枚举。iter26a 升级：白侧 6 个插件的正常
	// readme 访问不命中（通配段业务白名单 endpointSegmentDenylistGates），
	// 其余插件枚举白侧全量 0 命中，默认动作回到 intercept。
	{id: "owasp:endpoint:581", category: CatPathTrav, score: 6, desc: "WordPress 插件 readme 枚举（白名单插件除外）", method: "GET", segs: []string{"wp-content", "plugins", endpointWildcardSegment, "readme.txt"}},
	{id: "owasp:endpoint:582", category: CatCmdInject, score: 1, desc: "Pulse Secure 登录表单提交", method: "POST", segs: []string{"dana-na"}},
	{id: "owasp:endpoint:583", category: CatCmdInject, score: 1, desc: "Pulse Secure 登录 CGI 提交", method: "POST", segs: []string{"dana-na", "auth", "url_default", "login.cgi"}},
	{id: "owasp:endpoint:584", category: CatCmdInject, score: 1, desc: "Pulse Secure 欢迎页探测", method: "GET", segs: []string{"dana-na", "auth", "url_default", "welcome.cgi"}},
	{id: "owasp:endpoint:585", category: CatPathTrav, score: 1, desc: "根 favicon 探测", method: "GET", segs: []string{"favicon.ico"}},
	{id: "owasp:endpoint:588", category: CatCmdInject, score: 8, desc: "PHPUnit eval-stdin 远程代码执行探测（无 body GET 变体）", method: "GET", segs: []string{"vendor", "phpunit", "phpunit", "src", "util", "php", "eval-stdin.php"}},
	// 589：通用用户保存接口提交探测（iter26a 新增）。白侧全量 0 条、黑侧
	// 11 条（POST /user/save 本体），精确两段；/user/save/xxx 子路径不并入。
	{id: "owasp:endpoint:589", category: CatCmdInject, score: 3, desc: "用户保存接口提交探测", method: "POST", segs: []string{"user", "save"}},
	// 590-608：第 27 轮 E 方向漏报聚类收敛（iter27）。候选口径：iter30
	// 真实基线中 status=200 的 fn 样本，请求行在现有规则上零命中
	// （endpoint 与主扫描均不命中），且白侧 76680 个 .white.gz 全请求行
	// 复核 0 命中。每条规则都只依赖路径段序列（591/594 另加查询串或
	// 请求体闸门），不扩展 DSL。样本数 ≥5 的形态全部落地；样本数 <5 的
	// 只收产品专属、载荷明确的 CVE 端点（Webmin/HG532/TOTOLINK/致远/
	// Smartbi/泛微/Duplicator/文件管理器/JBoss），不为单样本造规则。
	//
	// 590：Tomcat Manager 文本部署列表。黑侧 5 条 GET /manager/text/list，
	// 白侧同路径 0 条（正常运维走 /manager/html 的 173）。173 只收
	// /manager/html，文本 API 是另一条部署管理通道。
	{id: "owasp:endpoint:590", category: CatCmdInject, score: 5, desc: "Tomcat Manager 文本部署列表探测", method: "GET", segs: []string{"manager", "text", "list"}},
	// 591：ONVIF 快照 HEAD 弱凭据探测。172 只收 GET；黑侧 7 条 HEAD
	// /onvif-http/snapshot?auth=YWRtaW46MTEK（base64 admin: 前缀），白侧
	// 路径级 0 条，闸门与 172 同语义（auth 解码后 admin: 起始）。
	{id: "owasp:endpoint:591", category: CatCmdInject, score: 6, desc: "ONVIF 摄像头快照 HEAD 弱凭据探测", method: "HEAD", segs: []string{"onvif-http", "snapshot"}},
	// 592：设备安装向导表单提交。黑侧 7 条 POST /SetupWizard.aspx/ 带
	// __VIEWSTATE 表单（安装向导未授权重置/RCE 一族），白侧 0 条。
	{id: "owasp:endpoint:592", category: CatCmdInject, score: 6, desc: "设备安装向导表单提交探测", method: "POST", segs: []string{"setupwizard.aspx"}},
	// 593：Jira 查询组件渲染器用户枚举（CVE-2019-8449 一族）。黑侧 6 条
	// GET /secure/QueryComponentRendererValue!Default.jspa?assignee=user:admin，
	// 白侧 0 条；408/516 分别收 querycomponent 与带 jira 前缀的形态，均不含
	// 该裸路径。
	{id: "owasp:endpoint:593", category: CatPathTrav, score: 5, desc: "Jira 查询组件渲染器用户枚举探测", method: "GET", segs: []string{"secure", "querycomponentrenderervalue!default.jspa"}},
	// 594：Stalker Portal 握手提交。167 的 type=stb 闸门只查 query，黑侧 5 条
	// 把 type=stb 放在 POST 请求体，故 167 不命中；白侧路径级 0 条。
	// 请求体闸门沿用 endpointBodyContainsGates（字面量 type=stb）。
	{id: "owasp:endpoint:594", category: CatCmdInject, score: 6, desc: "Stalker Portal 握手表单提交探测", method: "POST", segs: []string{"portal.php"}},
	// 595：GitHub Actions 工作流文件探测。黑侧 7 个样本 8 条 GET
	// /.github/workflows/<name>.yml（仓库配置泄露/凭据枚举），白侧 0 条。
	// 与 061（.vscode/sftp.json）同族，末段通配。
	{id: "owasp:endpoint:595", category: CatPathTrav, score: 5, desc: "GitHub Actions 工作流文件探测", method: "GET", segs: []string{".github", "workflows", endpointWildcardSegment}},
	// 596-599 曾作为本轮候选，按判据放弃，ID 不复用：
	//   596 /config/error_log（fn200 仅 1 个样本）
	//   597 portable-phpmyadmin 入口（fn200 仅 1 个样本）
	//   598 webuploader preview.php（fn200 仅 2 个样本，0.1.5 变体不命中）
	//   599 ISAPI System/Video/outputs/channels（fn200 仅 1 个样本）
	// 四者白侧均 0 命中，但样本数 <5 且不属于明确 CVE 端点，按「不为
	// 单样本造规则」的口径不落地；待后续轮次出现稳定簇后再收。
	// 600：Webmin password_change.cgi 命令注入（CVE-2019-15107）。黑侧 3 条
	// POST 带 user=root&expired=2&old=<命令>，白侧 0 条。
	{id: "owasp:endpoint:600", category: CatCmdInject, score: 8, desc: "Webmin password_change.cgi 命令注入探测", method: "POST", segs: []string{"password_change.cgi"}},
	// 601：华为 HG532 login.gch 命令注入（CVE-2017-17215）。黑侧 3 条
	// POST 带 Username=root&Password=，白侧 0 条。
	{id: "owasp:endpoint:601", category: CatCmdInject, score: 8, desc: "华为 HG532 login.gch 命令注入探测", method: "POST", segs: []string{"login.gch"}},
	// 602：TOTOLINK weblogin.cgi 命令注入。黑侧 3 条 GET
	// /adv,/cgi-bin/weblogin.cgi?username=admin';reboot...，白侧 0 条。
	{id: "owasp:endpoint:602", category: CatCmdInject, score: 8, desc: "TOTOLINK weblogin.cgi 命令注入探测", method: "GET", segs: []string{"adv,", "cgi-bin", "weblogin.cgi"}},
	// 603：致远 OA BeanShell Servlet 远程代码执行。黑侧 3 条 POST
	// /servlet/~ic/bsh.servlet.BshServlet 带 bsh.script 载荷，白侧 0 条。
	{id: "owasp:endpoint:603", category: CatCmdInject, score: 8, desc: "致远 OA BeanShell Servlet 远程代码执行探测", method: "POST", segs: []string{"servlet", "~ic", "bsh.servlet.bshservlet"}},
	// 604：Smartbi RMI Servlet 远程代码执行。黑侧 3 条 POST
	// /smartbi/vision/RMIServlet 带 className/methodName 调用，白侧 0 条。
	{id: "owasp:endpoint:604", category: CatCmdInject, score: 8, desc: "Smartbi RMI Servlet 远程代码执行探测", method: "POST", segs: []string{"smartbi", "vision", "rmiservlet"}},
	// 605：泛微 e-office 日志报表文件写入/SQL 注入。黑侧 3 条 GET
	// /interface/logreport/logreport.php?action=execUpdate&fileString=...，
	// 白侧 0 条。
	{id: "owasp:endpoint:605", category: CatSQLi, score: 8, desc: "泛微 e-office logreport 文件写入探测", method: "GET", segs: []string{"interface", "logreport", "logreport.php"}},
	// 606：WordPress Duplicator 备份安装器入口。黑侧 3 条 GET
	// /wp-content/backups-dup-lite/dup-installer/main.installer.php（备份
	// 还原流程可重置管理员），白侧 0 条；477 只收 /wp-content/dup-installer
	// 前缀，不含 backups-dup-lite 目录。
	{id: "owasp:endpoint:606", category: CatCmdInject, score: 8, desc: "WordPress Duplicator 备份安装器探测", method: "GET", segs: []string{"wp-content", "backups-dup-lite", "dup-installer", "main.installer.php"}},
	// 607：文件管理器后端权限接口。黑侧 3 条 POST
	// /file-manager/backend/permissions 带 path/permission 参数（任意文件
	// 权限改写），白侧 0 条；033 只收同后端 makefile 端点。
	{id: "owasp:endpoint:607", category: CatWebshell, score: 8, desc: "文件管理器后端权限改写端点探测", method: "POST", segs: []string{"file-manager", "backend", "permissions"}},
	// 608：JBoss invoker 只读端点 GET 变体。082 只收 POST；黑侧 4 条
	// GET /invoker/readonly（CVE-2017-12149 反序列化探测），白侧 0 条。
	{id: "owasp:endpoint:608", category: CatDeserial, score: 8, desc: "JBoss invoker 只读端点 GET 变体探测", method: "GET", segs: []string{"invoker", "readonly"}},
	// 609：F5 tmui 登录接口的 Java 序列化探针。黑侧 9 条 POST
	// /tmui/login.jsp 的请求体是 Tmui-Dubbuf 序列化串（含 /tmui/Control/form
	// 与 handler=），用于 tmui 用户创建接口的未授权调用；白侧全量语料
	// 该端点 POST 0 条（24 条白侧访问全部是 GET 登录页）。
	{id: "owasp:endpoint:609", category: CatDeserial, score: 8, desc: "F5 tmui 登录接口序列化载荷探测", method: "POST", segs: []string{"tmui", "login.jsp"}},
	// 610：大华 emap SOAP 任意文件写入。黑侧 1 条 POST
	// /emap/webservice/gis/soap/poi，SOAP body 的 uploadPicFile 参数携带
	// ../../xxx.jsp（写入 Web 目录）；白侧该前缀请求 0 条。
	{id: "owasp:endpoint:610", category: CatPathTrav, score: 8, desc: "大华 emap SOAP 任意文件写入探测", method: "POST", segs: []string{"emap", "webservice", "gis", "soap", endpointWildcardSegment}},
	// 611 由 matchResidualEndpointProbe 发射：Qlik Sense 路径穿越 PoC 的
	// 文件名指纹（GET /resources/qmc/fonts/CVE-2023-41265.ttf），白侧 0 条。
	// 612：wollarob 后门家族路径。黑侧 2 条 POST /wollarob_ 与
	// /wollarob_/log_154.txt（随机参数名的回连脚本），白侧 0 条；首段是
	// 后门固定前缀，按其子路径全部拦截。
	{id: "owasp:endpoint:612", category: CatWebshell, score: 7, desc: "wollarob 后门路径探测", method: "POST", segs: []string{"wollarob_"}},
}

// endpointExactPathRules 记录要求「段序列完全一致」的规则。缺省的段匹配是
// 前缀语义（matchEndpointSegmentsFold），规则 segs 是路径段序列的前缀即可
// 命中。endpointExactPathRules 中的规则改用 matchEndpointSegmentsExact，
// 要求路径段数恰好等于 segs（剩余部分为空或仅 '/'）。
//
// 仅用于本体路径可能被其「子路径」误伤的场景：/nacos/v1/auth/users
// （用户列表枚举）不应匹配到 /nacos/v1/auth/users/login（登录页，白侧正常
// 访问）。子路径命中是把「管理模式探针」泛化到了「认证入口」。
var endpointExactPathRules = map[string]bool{
	"owasp:endpoint:211": true,
	"owasp:endpoint:212": true,
	// 237 只收控制台根路径本体：/nacos/v1/auth/users 等子路径是正常 API
	// 或由 211/212 的专项判据处理，不能被根路径规则泛化命中。
	"owasp:endpoint:237": true,
	// 266 是公开的 RFC 9116 安全联系文件：只收精确本体，子路径
	// （/.well-known/security.txt/xxx）不属于规范位置。
	"owasp:endpoint:266": true,
	// 267 只收 /app/kibana 本体：/app/kibana/ 是正常控制台入口，仍会命中，
	// 但已登记的默认动作是 observe；更深的 /app/kibana/xxx 不并入。
	"owasp:endpoint:267": true,
	// 271 只收站点地图压缩包本体，/sitemap.xml.gz/xxx 不是合法资源。
	"owasp:endpoint:271": true,
	// 624 只收 /actuator/gateway/refresh 本体：refresh 之后没有合法子路径，
	// 精确段数可避免把规则泛化到同前缀的其它网关子资源。
	"owasp:endpoint:624": true,
	// 240 只收 _cat/indices 本体：/_cat/indices/<index> 是正常索引详情 API。
	"owasp:endpoint:240": true,
	// 275-287 是精确路径规则：本体路径可能被同名子路径或同前缀文件误伤
	// （/config/php.ini.bak、/config.yml/x、/crowd/admin/uploadplugin.action/x），
	// 因此全部要求段序列完全一致。
	"owasp:endpoint:275": true,
	"owasp:endpoint:276": true,
	"owasp:endpoint:277": true,
	"owasp:endpoint:278": true,
	"owasp:endpoint:279": true,
	"owasp:endpoint:280": true,
	"owasp:endpoint:281": true,
	"owasp:endpoint:282": true,
	"owasp:endpoint:283": true,
	"owasp:endpoint:284": true,
	"owasp:endpoint:285": true,
	"owasp:endpoint:286": true,
	"owasp:endpoint:287": true,
	// 289~318 同样是精确路径规则：本体路径可能被同名子路径误伤
	// （/client/api/xxx、/cgi-bin/snapshot.cgi/x、/plugins/.../max.class.php/x），
	// 因此全部要求段序列完全一致。
	"owasp:endpoint:289": true,
	"owasp:endpoint:290": true,
	"owasp:endpoint:291": true,
	"owasp:endpoint:292": true,
	"owasp:endpoint:293": true,
	"owasp:endpoint:294": true,
	"owasp:endpoint:295": true,
	"owasp:endpoint:296": true,
	"owasp:endpoint:297": true,
	"owasp:endpoint:298": true,
	"owasp:endpoint:299": true,
	"owasp:endpoint:300": true,
	"owasp:endpoint:301": true,
	"owasp:endpoint:302": true,
	"owasp:endpoint:303": true,
	"owasp:endpoint:304": true,
	"owasp:endpoint:305": true,
	"owasp:endpoint:306": true,
	"owasp:endpoint:307": true,
	"owasp:endpoint:308": true,
	"owasp:endpoint:309": true,
	"owasp:endpoint:311": true,
	"owasp:endpoint:312": true,
	"owasp:endpoint:313": true,
	"owasp:endpoint:314": true,
	"owasp:endpoint:315": true,
	"owasp:endpoint:316": true,
	"owasp:endpoint:317": true,
	"owasp:endpoint:318": true,
	// 322~358、360 同样是精确路径规则：本体路径可能被同名子路径误伤
	// （/api/show/xxx、/index.php/admin、/search/xxx、/plugins/plugin/cmd.jsp/x），
	// 因此全部要求段序列完全一致。349 是例外：黑侧 8 条全部带
	// /advanced/result/ 子路径，必须保留前缀语义。
	"owasp:endpoint:323": true,
	"owasp:endpoint:324": true,
	"owasp:endpoint:325": true,
	"owasp:endpoint:326": true,
	"owasp:endpoint:327": true,
	"owasp:endpoint:328": true,
	"owasp:endpoint:330": true,
	"owasp:endpoint:331": true,
	"owasp:endpoint:332": true,
	"owasp:endpoint:333": true,
	"owasp:endpoint:334": true,
	"owasp:endpoint:335": true,
	"owasp:endpoint:336": true,
	"owasp:endpoint:337": true,
	"owasp:endpoint:338": true,
	"owasp:endpoint:339": true,
	"owasp:endpoint:340": true,
	"owasp:endpoint:341": true,
	"owasp:endpoint:342": true,
	"owasp:endpoint:343": true,
	"owasp:endpoint:344": true,
	"owasp:endpoint:345": true,
	"owasp:endpoint:346": true,
	"owasp:endpoint:347": true,
	"owasp:endpoint:350": true,
	"owasp:endpoint:351": true,
	"owasp:endpoint:352": true,
	"owasp:endpoint:353": true,
	"owasp:endpoint:354": true,
	"owasp:endpoint:355": true,
	"owasp:endpoint:356": true,
	"owasp:endpoint:357": true,
	"owasp:endpoint:358": true,
	"owasp:endpoint:360": true,
	// 361 只收「autodiscover/autodiscover.json」本体：更深的子路径不属于
	// Exchange 规范端点，query 闸门只对本体有意义。
	"owasp:endpoint:361": true,
	// 362 只收 handler 本体，子路径不是 IIS 注册的 handler 名。
	"owasp:endpoint:362": true,
	// 363 只收原始路径的 `about/../tree` 本体：数据面传 PathOriginal，
	// 归一化后的 `/tree` 不在此列（正常业务可能使用同名端点）。
	"owasp:endpoint:363": true,
	// 364 只收 Jolokia 根端点；`/jolokia/read/...`、`/jolokia/write/...`
	// 的读写动作不经过根端点，天然被排除。
	"owasp:endpoint:364": true,
	// 365-375 与 377-381 全部按精确段数登记：这些路径的本体就是漏洞入口，
	// 子路径不属于同一处理程序（例如 /ipp/print 已有 055、/jolokia/read
	// 是只读 API），前缀语义会把无关子路径一并命中。
	"owasp:endpoint:365": true,
	"owasp:endpoint:366": true,
	"owasp:endpoint:367": true,
	"owasp:endpoint:368": true,
	"owasp:endpoint:369": true,
	"owasp:endpoint:370": true,
	"owasp:endpoint:371": true,
	"owasp:endpoint:372": true,
	"owasp:endpoint:373": true,
	"owasp:endpoint:374": true,
	"owasp:endpoint:375": true,
	"owasp:endpoint:377": true,
	"owasp:endpoint:378": true,
	"owasp:endpoint:379": true,
	"owasp:endpoint:380": true,
	"owasp:endpoint:381": true,
	// 382-414：分组 A 拦截候选全部按精确段数登记，防止子路径误伤
	//（如 /workflow/console.png 不受 405 的 console.png 单段规则影响）。
	"owasp:endpoint:382": true,
	"owasp:endpoint:383": true,
	"owasp:endpoint:384": true,
	"owasp:endpoint:385": true,
	"owasp:endpoint:386": true,
	"owasp:endpoint:387": true,
	"owasp:endpoint:388": true,
	"owasp:endpoint:389": true,
	"owasp:endpoint:390": true,
	"owasp:endpoint:391": true,
	"owasp:endpoint:392": true,
	"owasp:endpoint:393": true,
	"owasp:endpoint:394": true,
	"owasp:endpoint:395": true,
	"owasp:endpoint:396": true,
	"owasp:endpoint:397": true,
	"owasp:endpoint:398": true,
	"owasp:endpoint:399": true,
	"owasp:endpoint:400": true,
	"owasp:endpoint:401": true,
	"owasp:endpoint:402": true,
	"owasp:endpoint:403": true,
	"owasp:endpoint:404": true,
	"owasp:endpoint:405": true,
	// 406 的判据在 matchResidualAdminProbe，不在段表也不在此登记。
	"owasp:endpoint:407": true,
	"owasp:endpoint:408": true,
	"owasp:endpoint:409": true,
	"owasp:endpoint:410": true,
	"owasp:endpoint:411": true,
	"owasp:endpoint:412": true,
	"owasp:endpoint:413": true,
	"owasp:endpoint:414": true,
	// 415-422：登录/令牌/业务 API 语义观察候选，全按精确段数登记。
	"owasp:endpoint:415": true,
	"owasp:endpoint:416": true,
	"owasp:endpoint:417": true,
	"owasp:endpoint:418": true,
	"owasp:endpoint:419": true,
	"owasp:endpoint:420": true,
	"owasp:endpoint:421": true,
	"owasp:endpoint:422": true,
	// 423-433：分组 B 拦截候选，exact 防止单段登录/执行页误伤子路径
	//（如 /ddi/server/login.php 不命中 426 的单段 login.php）。
	"owasp:endpoint:423": true,
	"owasp:endpoint:424": true,
	"owasp:endpoint:425": true,
	"owasp:endpoint:426": true,
	"owasp:endpoint:427": true,
	"owasp:endpoint:428": true,
	"owasp:endpoint:429": true,
	"owasp:endpoint:430": true,
	"owasp:endpoint:431": true,
	"owasp:endpoint:432": true,
	"owasp:endpoint:433": true,
	// 434-448：除 437（RDWeb 前缀收全族）与 447（lesson/<任意 ID>）外均
	// 精确段数登记；iter26a 后 434/438-441/444-446/448 为拦截，435/436/
	// 442/443 保留观察。
	"owasp:endpoint:434": true,
	"owasp:endpoint:435": true,
	"owasp:endpoint:436": true,
	"owasp:endpoint:438": true,
	"owasp:endpoint:439": true,
	"owasp:endpoint:440": true,
	"owasp:endpoint:441": true,
	"owasp:endpoint:442": true,
	"owasp:endpoint:443": true,
	"owasp:endpoint:444": true,
	"owasp:endpoint:445": true,
	"owasp:endpoint:446": true,
	"owasp:endpoint:448": true,
	// 449-499：分组 C 拦截候选全部精确段数登记（451 的判据在
	// matchResidualAdminProbe，不在段表）。本体即漏洞入口，子路径不共享
	// 同一处理程序。
	"owasp:endpoint:449": true,
	"owasp:endpoint:450": true,
	"owasp:endpoint:452": true,
	"owasp:endpoint:453": true,
	"owasp:endpoint:454": true,
	"owasp:endpoint:455": true,
	"owasp:endpoint:456": true,
	"owasp:endpoint:457": true,
	"owasp:endpoint:458": true,
	"owasp:endpoint:459": true,
	"owasp:endpoint:460": true,
	"owasp:endpoint:461": true,
	"owasp:endpoint:462": true,
	"owasp:endpoint:463": true,
	"owasp:endpoint:464": true,
	"owasp:endpoint:465": true,
	"owasp:endpoint:466": true,
	"owasp:endpoint:467": true,
	"owasp:endpoint:468": true,
	"owasp:endpoint:469": true,
	"owasp:endpoint:470": true,
	"owasp:endpoint:471": true,
	"owasp:endpoint:472": true,
	"owasp:endpoint:473": true,
	"owasp:endpoint:474": true,
	"owasp:endpoint:475": true,
	"owasp:endpoint:476": true,
	"owasp:endpoint:477": true,
	"owasp:endpoint:478": true,
	"owasp:endpoint:479": true,
	"owasp:endpoint:480": true,
	"owasp:endpoint:481": true,
	"owasp:endpoint:482": true,
	"owasp:endpoint:483": true,
	"owasp:endpoint:484": true,
	"owasp:endpoint:485": true,
	"owasp:endpoint:486": true,
	"owasp:endpoint:488": true,
	"owasp:endpoint:489": true,
	"owasp:endpoint:490": true,
	"owasp:endpoint:491": true,
	"owasp:endpoint:492": true,
	"owasp:endpoint:493": true,
	"owasp:endpoint:495": true,
	"owasp:endpoint:496": true,
	"owasp:endpoint:497": true,
	"owasp:endpoint:498": true,
	"owasp:endpoint:499": true,
	// 500-588：analysis7 落地候选的精确段数登记。504 是前缀语义（jeecg-boot
	// 部署形态带更长子路径），不登记；579/581/568 等含通配段的规则由
	// matchEndpointSegmentsExact 的通配哨兵支持。500/512/581 的通配只匹配
	// 单个非空段，防止 /wp-content/themes/a/b/readme.txt 一类更深路径误命中。
	"owasp:endpoint:500": true,
	"owasp:endpoint:501": true,
	"owasp:endpoint:502": true,
	"owasp:endpoint:503": true,
	"owasp:endpoint:505": true,
	"owasp:endpoint:506": true,
	"owasp:endpoint:507": true,
	"owasp:endpoint:508": true,
	"owasp:endpoint:509": true,
	"owasp:endpoint:510": true,
	"owasp:endpoint:511": true,
	"owasp:endpoint:512": true,
	"owasp:endpoint:513": true,
	"owasp:endpoint:514": true,
	"owasp:endpoint:515": true,
	"owasp:endpoint:516": true,
	"owasp:endpoint:517": true,
	"owasp:endpoint:518": true,
	"owasp:endpoint:519": true,
	"owasp:endpoint:520": true,
	"owasp:endpoint:521": true,
	"owasp:endpoint:522": true,
	"owasp:endpoint:523": true,
	"owasp:endpoint:524": true,
	"owasp:endpoint:525": true,
	"owasp:endpoint:526": true,
	"owasp:endpoint:527": true,
	"owasp:endpoint:528": true,
	"owasp:endpoint:529": true,
	"owasp:endpoint:530": true,
	"owasp:endpoint:531": true,
	"owasp:endpoint:532": true,
	"owasp:endpoint:533": true,
	"owasp:endpoint:534": true,
	"owasp:endpoint:535": true,
	"owasp:endpoint:536": true,
	"owasp:endpoint:537": true,
	"owasp:endpoint:538": true,
	"owasp:endpoint:539": true,
	"owasp:endpoint:540": true,
	"owasp:endpoint:541": true,
	"owasp:endpoint:542": true,
	"owasp:endpoint:543": true,
	"owasp:endpoint:544": true,
	"owasp:endpoint:545": true,
	"owasp:endpoint:546": true,
	"owasp:endpoint:547": true,
	"owasp:endpoint:548": true,
	"owasp:endpoint:549": true,
	"owasp:endpoint:550": true,
	"owasp:endpoint:551": true,
	"owasp:endpoint:552": true,
	"owasp:endpoint:553": true,
	"owasp:endpoint:554": true,
	"owasp:endpoint:555": true,
	"owasp:endpoint:556": true,
	"owasp:endpoint:557": true,
	"owasp:endpoint:558": true,
	"owasp:endpoint:559": true,
	"owasp:endpoint:560": true,
	"owasp:endpoint:561": true,
	"owasp:endpoint:562": true,
	"owasp:endpoint:563": true,
	"owasp:endpoint:564": true,
	"owasp:endpoint:565": true,
	"owasp:endpoint:566": true,
	"owasp:endpoint:567": true,
	"owasp:endpoint:568": true,
	"owasp:endpoint:569": true,
	"owasp:endpoint:570": true,
	"owasp:endpoint:571": true,
	"owasp:endpoint:572": true,
	"owasp:endpoint:573": true,
	"owasp:endpoint:579": true,
	"owasp:endpoint:581": true,
	"owasp:endpoint:582": true,
	"owasp:endpoint:583": true,
	"owasp:endpoint:584": true,
	"owasp:endpoint:585": true,
	"owasp:endpoint:588": true,
	// 589 只收 /user/save 本体：/user/save/xxx 更深的子路径不并入。
	"owasp:endpoint:589": true,
	// 590/592/593/595-607/609/610 是 iter27 新增端点，全部只收端点本体
	// （或其单层固定目录），子路径不并入：这些路径在白侧全量复核中命中数
	// 为 0，精确段数把「端点探测」与「同名目录下的正常资源」分开。
	"owasp:endpoint:590": true,
	"owasp:endpoint:592": true,
	"owasp:endpoint:593": true,
	"owasp:endpoint:595": true,
	"owasp:endpoint:600": true,
	"owasp:endpoint:601": true,
	"owasp:endpoint:602": true,
	"owasp:endpoint:603": true,
	"owasp:endpoint:604": true,
	"owasp:endpoint:605": true,
	"owasp:endpoint:606": true,
	"owasp:endpoint:607": true,
	"owasp:endpoint:609": true,
	"owasp:endpoint:610": true,
}

// endpointSegmentDenylistGates 记录「通配段取值命中业务白名单时整条规则
// 不命中」的排除表，用于把「漏洞面枚举探测」与「正常业务枚举」分开。
// 581 的第三段是插件名通配：全量白侧语料里仅 6 个插件的 readme.txt 存在
// 真实正常访问（6 条样本，含双斜杠与大小写变体），其余 226 个插件的
// readme 枚举全部来自黑侧扫描器（457 条）。排除表按小写插件名精确比较，
// 段定位语义与段序列匹配一致（跳过空段、';' 截断、ASCII 折叠）。
var endpointSegmentDenylistGates = map[string]map[string]bool{
	"owasp:endpoint:581": {
		"under-construction-maintenance-mode":         true,
		"wp-planet":                                   true,
		"woocommerce-gateway-paypal-express-checkout": true,
		"google-seo-rank":                             true,
		"woocommerce-pdf-invoices-packing-slips":      true,
		"all-in-one-wp-security-and-firewall":         true,
	},
}

// endpointWildcardSegment 是段序列里的通配哨兵：该段匹配任意单个非空路径段。
// 只有 202（Docker Engine exec）使用——API 版本号与容器 ID 都无法枚举，而表里
// 没有别的通配需求，因此不引入更复杂的模式语法。
const endpointWildcardSegment = "*"

var endpointBodyGates = map[string][]string{
	// SonicWall SSL-VPN 登录表单的证书校验开关与门户名：黑侧 1308/1308
	// 全含（值恒为 verifyCert=0、portalname=VirtualOffice），白侧 291 条
	// 命中 0。
	"owasp:endpoint:087": {"verifyCert", "portalname"},
	// Cisco ASA WebVPN 门户登录表单的 tg-cookie 复选位与语言选择器：
	// 黑侧 1567/2480 命中（是子集，其余 913 条为其他形态），白侧 12 条
	// 命中 0。后 9 个字段是黑侧 CSRF 混淆表单族的字段名并集：该族在
	// absform 基线上另漏报 913 条，字段并集覆盖其中 898 条，白侧 12 条
	// 全部只有 username/password/csrf_token/group_list，仍为 0。
	"owasp:endpoint:088": {
		"tgcookieset", "language-selector",
		"csrfmiddlewaretoken", "__csrf_magic", "formulaire_action_args",
		"javax.faces.ViewState", "csrfKey", "formid", "password_fieldname",
		"login_authorization", "action_mode",
	},
	// Fortinet SSL-VPN 校验接口的 XHR 标记（值恒为 ajax=1）：黑侧
	// 1942/1942 全含，白侧 5 条命中 0（白侧是同端点的登录后回跳表单，
	// 用 just_logged_in/redir 而非 ajax）。
	"owasp:endpoint:089": {"ajax"},
	// Citrix NetScaler 登录表单的诱饵字段（恒为空值，用于干扰浏览器
	// 自动填充）：黑侧 95/108 命中（其余 13 条无请求体），白侧 5 条命中 0
	// ——白侧唯一携带该字段的样本方法是 GOST，已被表内的方法约束排除。
	"owasp:endpoint:090": {"dummy_username"},
	// F5 TMUI 的 tmshCmd.jsp 与 filesave.jsp 都是表单提交：黑侧 body 为
	// `command=create%20cli%20alias…` 与 `fileName=…&content=…`，字段名即
	// 动作标识，白侧 0。
	"owasp:endpoint:375": {"command"},
	"owasp:endpoint:378": {"command"},
	"owasp:endpoint:379": {"content"},
	"owasp:endpoint:380": {"content"},
}

type endpointHeaderGate struct {
	name     string
	contains string
}

// endpointQueryGate 记录查询串闸门。b64Prefix 非 0 时按「参数值 base64 解码
// 后以该前缀（ASCII 折叠）起始」判定（ONVIF 的 auth=admin:… 形态）；否则按
// 「参数名折叠匹配且值精确等于 eqValue」判定（Ministra 的 type=stb 形态）。
type endpointQueryGate struct {
	param     string
	eqValue   string
	b64Prefix string
}

// endpointQueryGates 记录查询串闸门。每条规则只有一个闸门；多条规则不得共用，
// 语义分歧时拆成独立字段而不是往结构体里塞方向位。
var endpointQueryGates = map[string]endpointQueryGate{
	// Ministra 系端点只收 stb 客户端：白侧同端点的 type=account_info 与
	// type=itv 是机顶盒门户的正常接口查询，闸门排除。
	"owasp:endpoint:166": {param: "type", eqValue: "stb"},
	"owasp:endpoint:167": {param: "type", eqValue: "stb"},
	// ONVIF 快照弱凭据：auth 参数值是 base64(user:pass)，黑侧解码恒为
	// admin: 开头；白侧唯一携带 auth 的样本解码不出该前缀。
	"owasp:endpoint:172": {param: "auth", b64Prefix: "admin:"},
	// DotNetNuke 安装向导：黑侧 44 条 query 的首个参数恒为
	// Action=createadministrator（后接 adminusername/adminpassword/adminemail）；
	// 白侧同端点 0 条。安装向导的正常访问不带该动作参数。
	"owasp:endpoint:179": {param: "action", eqValue: "createadministrator"},
	// Jira 用户组选择器的用户枚举（CVE-2019-8449）：黑侧 19/19 条 query 带
	// maxResults=50000（Jira 组选择器默认分页 20），全语料白侧该取值 0 条。
	// param 必须是小写字面量（体检用例要求），匹配时按 ASCII 折叠，故这里
	// 写 maxresults 仍能命中实际的 maxResults。
	"owasp:endpoint:205": {param: "maxresults", eqValue: "50000"},
	// WordPress 插件调试/异步保存动作：黑侧 19/17 条 query 的 action 值
	// 恒为这两个插件专属动作，白侧同端点 0 条。
	"owasp:endpoint:323": {param: "action", eqValue: "shareaholic_debug_info"},
	"owasp:endpoint:324": {param: "action", eqValue: "easync_success_and_save"},
	// WordPress 管理页面的数据导出动作：白侧 0（325 的同形白侧请求是
	// HEAD，被方法闸门排除），黑侧 7/5/4/16。
	"owasp:endpoint:325": {param: "page", eqValue: "download_report"},
	"owasp:endpoint:326": {param: "page", eqValue: "rsvp-admin-export"},
	"owasp:endpoint:327": {param: "page", eqValue: "MEC-ix"},
	"owasp:endpoint:328": {param: "page", eqValue: "vfb-export"},
	// 430：黑侧 auth 值恒为大写 base64 YWRtaW46MTEK（解码 admin:11 换行）；
	// 白侧同参数为小写无效编码 ywrtaw46mtek，eqValue 大小写敏感天然排除。
	"owasp:endpoint:430": {param: "auth", eqValue: "YWRtaW46MTEK"},
	// 431：固定读取口令失败计数；黑侧另一 cmd 取值（msisdn,imei,loginfo）
	// 白侧存在同形正常查询，用精确值闸门排除。
	"owasp:endpoint:431": {param: "cmd", eqValue: "psw_fail_num_str"},
	// 591：ONVIF HEAD 快照与 172 同一弱凭据判据。黑侧 7 条 auth 值恒为
	// 大写 base64 YWRtaW46MTEK（解码 admin:11），白侧路径级 0 条。
	"owasp:endpoint:591": {param: "auth", b64Prefix: "admin:"},
}

// endpointQueryParamPresentGates 记录「查询串出现任一参数名即命中」的闸门。
// 与 endpointQueryGates 分开是语义需要：ThinkPHP 的 s 路由参数值形态由路由
// 决定（qrcode/download/url 与 invokefunction 两种都不共享字面量），判别力
// 全部来自「参数本身是否出现」——黑侧 80 条都带 s=，白侧同端点的正常图片
// 下载一条都没有。
//
// 设备摄像头接口的凭据参数名不统一（user/username/usr/pwd/pass/...），
// 因此每个规则登记一组候选名，命中任意一个即通过闸门。
var endpointQueryParamPresentGates = map[string][]string{
	"owasp:endpoint:191": {"s"},
	"owasp:endpoint:206": {"user", "username", "usr", "pwd", "pass", "password", "passwd"},
	"owasp:endpoint:207": {"user", "username", "usr", "pwd", "pass", "password", "passwd"},
	// F5 TMUI 路径穿越文件读取：fileName 参数恒出现在黑侧 22 条 query。
	"owasp:endpoint:377": {"filename"},
}

// endpointUserAgentGates 记录「请求头 User-Agent 出现该标记才命中」的专用
// 闸门。与 endpointHeaderGates 分开是设计需要：后者被测试约束为不得使用
// 通用身份头（Accept/User-Agent/Cookie 等），而本条判据恰恰是「伪造服务端
// 内部调用方 UA」这一特定攻击面，属于产品协议字段级别的识别而非通用身份。
//
// Nacos 1.x 鉴权过滤器通过 User-Agent: Nacos-Server 识别内部服务调用并跳过
// 鉴权（CVE-2021-29441 一族），攻击者伪造该 UA 即可匿名访问用户管理 API。
// 黑侧 18 条（9 GET + 9 POST）全部带该指纹，白侧同端点 0 条。
var endpointUserAgentGates = map[string]string{
	"owasp:endpoint:211": "nacos-server",
}

// endpointHeaderPresentGates 记录「请求头名出现即命中」的专用闸门。
// 与 endpointHeaderGates 不同：后者要求特定头 + 值标记，而本表只要求某个
// 非通用产品协议头存在（如 EXCU_SHELL 端点的 `Cmdnum`——此头本身即命令
// 执行外壳的指令通道，黑侧 23 条全部携带，白侧同路径的普通浏览器请求不带）。
var endpointHeaderPresentGates = map[string]string{
	"owasp:endpoint:220": "cmdnum",
	// Citrix 会话管理器入口：黑侧 27 条全部携带已登录会话 Cookie，白侧
	// 唯一同路径请求是无 Cookie 的登录入口访问。这里只要求 Cookie 头存在，
	// 不校验其值——会话 ID 本身不可枚举。
	"owasp:endpoint:289": "cookie",
}

// endpointQueryDecodedAttrGates 记录「查询串 URL 解码后含 name="非空值" 属性」的
// 闸门。部分设备把整段 XML 作为顶层 query 参数（`xml=%3C...pwd%3D%22x%22...`），
// 属性名藏在解码后的 XML 里，endpointQueryGates / endpointQueryParamPresentGates
// 都无法表达「同名属性且值非空」。值为空串（`pwd=""`）是正常的状态读取，不命中。
var endpointQueryDecodedAttrGates = map[string]string{
	"owasp:endpoint:210": "pwd",
}

// endpointAuthBasicGate 记录「Authorization: Basic 凭据解码后包含标记」的
// 闸门。标记为小写字面量，按 ASCII 折叠比较。
type endpointAuthBasicGate struct {
	marker    string
	exactSegs bool
}

var endpointAuthBasicGates = map[string]endpointAuthBasicGate{
	// Tomcat Manager 爆破：黑侧精确路径全部带 Basic 头（凭据本身不重要，
	// 白侧同路径不带认证头）。配合段数约束：黑侧 90 条全为恰两段
	// /manager/html，白侧带 Basic 的 3 条是 /manager/html/manager 的
	// Python-urllib 深度探测。
	"owasp:endpoint:173": {marker: "", exactSegs: true},
	// VERM 控制器 SQL 注入：Basic 凭据解码后为 goolicker', '', (SELECT …));#
	// 注入载荷；白侧同端点请求无 Authorization 头。
	"owasp:endpoint:174": {marker: "select"},
}

// endpointHeaderGates 记录请求头闸门。每条规则的多个闸门项为「任一满足」；
// 同一规则只登记产品协议字段，不使用通用身份字段，避免把普通业务请求泛化为端点命中。
var endpointHeaderGates = map[string][]endpointHeaderGate{
	"owasp:endpoint:159": {
		{name: "content-type", contains: "application/soap+xml"},
		{name: "content-type", contains: "text/xml"},
	},
	"owasp:endpoint:165": {
		{name: "side", contains: "upload"},
		{name: "side", contains: "download"},
	},
}

// endpointBodyContainsGates 记录 XML/SOAP 等非表单协议的请求体标记。
// 标记一律为小写字面量：containsASCIIFold 的第二个参数假定已小写，
// 传入大写会静默失配。
var endpointBodyContainsGates = map[string][]string{
	"owasp:endpoint:160": {"purenetworks.com/hnap1/"},
	// 开放注册接口的 JSON 注册字段：黑侧 272/272 含带引号的 email 键，
	// 白侧该端点 0 条。标记取带引号的键名，避免与普通表单的 email=
	// 字段混淆。
	"owasp:endpoint:168": {`"email"`},
	// XML-RPC 方法枚举载荷：黑侧 109/139 条 POST 含 system. 前缀方法名，
	// 白侧唯一一条 POST 是 wp.newTerm 表单，不含该标记。
	"owasp:endpoint:169": {"system."},
	// Docker Engine exec 的启动命令数组：黑侧 824/824 条 POST 含 "Cmd" 键
	// （JSON 里恒为 `"Cmd":["sh","-c",…]`），白侧同端点形态 0 条。标记取带
	// 引号的键名，避免与路径里出现的 cmd 字样混淆。
	"owasp:endpoint:202": {`"cmd"`},
	// VMware vCenter SDK 的 SOAP 信封：黑侧 80/80 条以 <soap:Envelope> 起始，
	// 白侧唯一一条 POST /sdk/vimService 用 SOAP-ENV: 前缀（gSOAP 客户端），
	// 不被该标记匹配。
	"owasp:endpoint:203": {"<soap:envelope"},
	// Supervisord XML-RPC 的对象遍历 gadget chain：合法客户端按名字调
	// supervisor.getState 一类方法，只有利用载荷才会把 os.system 当成可调用
	// 对象取出来。黑侧 22/22 含该串，白侧全语料 0 条。
	"owasp:endpoint:204": {"supervisor.supervisord.options.warnings.linecache.os.system"},
	// WordPress admin-ajax 回调函数注入：参数值直接是可执行函数名。
	// 正常 AJAX 动作不会把 phpinfo/system/exec 当作 callback 值。
	// 黑侧 18 条，白侧 0 条。
	"owasp:endpoint:231": {
		"callback=phpinfo", "callback=system", "callback=exec",
		"callback=shell_exec", "callback=passthru", "callback=assert",
	},
	// SSL VPN 分组登录提交：黑侧 37 条请求体恒带 group_id=，白侧 151 条
	// 同端点 POST 为 user=admin&password=admin 等普通表单，不含该字段。
	"owasp:endpoint:313": {"group_id="},
	// WordPress 插件后台动作的请求体标记。白侧 5 条 admin-ajax POST 分别
	// 是 actionbar_stats、表格分页、query 动作与两个注入样本，均不含这些
	// 插件专属字面量；黑侧 2/1/2。
	"owasp:endpoint:330": {"revslider"},
	"owasp:endpoint:331": {"showbiz"},
	"owasp:endpoint:332": {"supported_type"},
	// 用户管理接口的管理员角色写入：白侧 89 条同端点请求是正常注册表单
	// （name/email/password/totpKey），黑侧 9 条全部含该 JSON 键。
	"owasp:endpoint:335": {`"has_admin_role"`},
	// IPP 根端点探测：printer-uri 是目标属性提交，白侧 2 条 POST /ipp
	// 只有 attributes-charset 等版本字段。
	"owasp:endpoint:365": {"printer-uri"},
	// XML-RPC 内容发布：wp.newPost 方法名在 body 内，白侧唯一 POST body
	// 是 wp.newTerm，不含该串。
	"owasp:endpoint:372": {"wp.newpost"},
	// XML-RPC pingback：pingback.ping 是 SSRF 方法名，白侧 0。
	"owasp:endpoint:373": {"pingback.ping"},
	// 海康威视 CVE-2021-36260：language 标签内嵌命令替换，白侧 0。
	// 203 要求 POST + SOAP 信封，覆盖不到 PUT + 非信封 body。
	"owasp:endpoint:374": {"<language>$("},
	// TR-064 SOAP SetNTPServers 命令注入：黑侧 9 条带 SOAP body，
	// 白侧 0。9 条 fn400 空 body 无法命中，属协议层不分析。
	"owasp:endpoint:381": {"setntpservers"},
	// ping.php 命令注入：黑侧 body 用百分号编码 %5B 或裸 [ 两态。
	"owasp:endpoint:392": {"jsondata%5b", "jsondata["},
	// 设备节点指纹管理：body 恒为 ["127.0.0.1:443/ui/"]。
	"owasp:endpoint:395": {"127.0.0.1"},
	// SeaCMS 模板注入起始标记（{if: 与 {if{ 变体）。
	"owasp:endpoint:425": {"{if:", "{if{"},
	// Red-Giant 设备命令注入：命令串拼在 password 字段后。
	"owasp:endpoint:426": {"show+webmaster+user"},
	// 同族设备命令接口明文形式。
	"owasp:endpoint:427": {"show webmaster user"},
	// DVR Hi3520 NTP 配置写入；hi3520 兜底覆盖截断样本。
	"owasp:endpoint:428": {"setconfiguration", "hi3520"},
	"owasp:endpoint:429": {"setconfiguration", "hi3520"},
	// vBulletin widget 模板代码执行路由标记。
	"owasp:endpoint:433": {"ajax/render/widget_php"},
	// PHPUnit eval-stdin 远程代码执行：body 直传 PHP 代码。
	"owasp:endpoint:449": {"<?php", "<?="},
	// Lucee imgProcess 图片源参数标记。
	"owasp:endpoint:452": {"imgsrc="},
	// JBoss/JSP webshell 十六进制载荷投递字段。
	"owasp:endpoint:460": {"hexmf="},
	// JSP webshell 挖矿脚本投递字段。
	"owasp:endpoint:461": {"linurl="},
	// 畅捷通/用友 GSP .NET BinaryFormatter 反序列化载荷头。
	"owasp:endpoint:462": {"aaeaad"},
	// C-Data/TOTOLINK cstecgi.cgi 命令注入字段。
	"owasp:endpoint:466": {"topicurl"},
	// Stalker Portal 握手：167 的 type=stb 闸门只查 query，黑侧 5 条把
	// type=stb 放在 POST 请求体，白侧路径级 0 条。只收该字面量，
	// 不带 type=stb 的普通表单提交仍由 167 的 query 闸门决定。
	"owasp:endpoint:594": {"type=stb"},
	// F5 tmui 登录接口的序列化载荷：Tmui-Dubbuf 是 tmui 内部序列化协议头，
	// /tmui/Control/form 是目标控制端点。白侧该端点只有 GET 登录页。
	"owasp:endpoint:609": {"tmui-dubbuf", "tmui/control/form"},
	// 大华 emap SOAP 文件写入：uploadPicFile 动作名或上级目录序列。
	"owasp:endpoint:610": {"uploadpicfile", "../../"},
}

// endpointQueryContainsGates 记录「查询串含任一字面量即通过」的闸门。
//
// 与 endpointQueryGates 的区别：后者要求参数名与值精确匹配，本表只做
// 子串判定，用于参数值形态不可枚举的利用链（如 Jenkins 的 XPath 表达式）。
// 字面量一律小写，按 ASCII 折叠比较。
var endpointQueryContainsGates = map[string][]string{
	// Jenkins XPath：xpath=concat( 是 CVE-2018-1000861 利用链的固定起点。
	"owasp:endpoint:227": {"xpath=concat("},
	// Synology DSM 登录接口的 API 标识。
	"owasp:endpoint:228": {"syno.api.auth"},
	// SPIP 密码重置的页面参数（pag%65=spip_pass 解码前含 spip_pass）。
	"owasp:endpoint:229": {"spip_pass"},
	// Elasticsearch 索引枚举：黑侧 32 条全部带 format=json，白侧 3 条
	// 同路径请求都不带（无 query 或 v=true）。
	"owasp:endpoint:240": {"format=json"},
	// 设备调试接口 aj.html：黑侧 21 条 query 恒为 a=devi。
	"owasp:endpoint:246": {"a=devi"},
	// SharePoint BlobHandler 代理：黑侧 16 条 query 恒带 Url=。
	"owasp:endpoint:251": {"url="},
	// controlcenter.php 任意文件读取：黑侧 14 条 query 恒为
	// opt=contents/Files&dir=%2Fetc&ffile=passwd&opmod=open。
	"owasp:endpoint:254": {"opt=contents/files"},
	// NetScaler pcidss 报告接口：黑侧 19 条 query 恒带 type=allprofiles。
	"owasp:endpoint:256": {"type=allprofiles"},
	// TeamCity 调试进程执行：只有携带 exePath= 的调用才会拉起源码外进程，
	// 与日志抓取等正常调试查询区分；白侧 0，黑侧 57。
	"owasp:endpoint:277": {"exepath="},
	// 设备配置读取端点：黑侧 5 条 query 均带 index=，白侧 0。
	"owasp:endpoint:286": {"index="},
	// Citrix 会话管理器的 SAML 回调：黑侧 3 条 query 恒为 command=samlSso，
	// 白侧全语料 0 条同路径请求。
	"owasp:endpoint:290": {"command=samlsso"},
	// 网络摄像机快照接口：白侧 33 条同路径请求 query 恒为 `1`，黑侧 12 条
	// 全部携带凭据参数 loginpas=。
	"owasp:endpoint:294": {"loginpas="},
	// Oracle WebCenter Sites 管理端点：白侧唯一同路径样本指向
	// UIFramework/LoginError 登录错误页，黑侧 35 条只落在两个管理端点上。
	// 斜杠的百分号编码是同一参数的等价写法，两种形态都收，避免编码绕过。
	"owasp:endpoint:311": {
		"pagename=openmarket/xcelerate/admin/webreferences",
		"pagename=openmarket/xcelerate/admin/slots",
		"pagename=openmarket%2fxcelerate%2fadmin%2fwebreferences",
		"pagename=openmarket%2fxcelerate%2fadmin%2fslots",
	},
	// WordPress 插件上传动作：同路径的其它 action 是插件正常管理操作。
	"owasp:endpoint:318": {"action=upload-plugin"},
	// GitLab CI lint 的合并配置读取：正常 lint 调用不带该参数，黑侧用它
	// 触发远端 include 解析（SSRF/任意文件读取）。白侧 0，黑侧 10。
	"owasp:endpoint:345": {"include_merged_yaml=true"},
	// ThinkPHP 日志读取：value[_filename] 是日志文件路径注入点，白侧 0。
	"owasp:endpoint:350": {"value[_filename]="},
	// Joomla com_vreview 组件的文件读取动作，白侧 0。
	"owasp:endpoint:353": {"option=com_vreview"},
	// phpMyAdmin 的 db_sql.php 路径穿越起点，白侧 0。
	"owasp:endpoint:354": {"target=db_sql.php"},
	// 插件目录命令脚本的远端载荷地址参数，白侧 3 条同路径请求均不带。
	"owasp:endpoint:357": {"go="},
	// Exchange Autodiscover 越权探测：黑侧 query 恒含 autodiscover.json%3F，
	// 白侧 11 条同路径请求不含。containsASCIIFold 折叠比较，%3F/%3f 同一标记。
	"owasp:endpoint:361": {"autodiscover.json%3f"},
	// ClickHouse 目录树读取动作。黑侧 13 条 query 恒为 action=get，白侧
	// 原始路径 `/about/../tree` 0 条。
	"owasp:endpoint:363": {"action=get"},
	// 设备配置文件下载：query 恒 userfile=config.xml。
	"owasp:endpoint:393": {"userfile="},
	// 任意文件下载接口：query 恒 file=config。
	"owasp:endpoint:394": {"file=config"},
	// Boa 管理登录 GET 形态：query 恒 username=...&psd=...。
	"owasp:endpoint:414": {"psd="},
	// Lucee imgProcess 任意文件读取的 file 参数。
	"owasp:endpoint:452": {"file="},
	// TOTOLINK/Wavlink 系 api.Update 编码命令注入动作串。
	"owasp:endpoint:453": {"admin/api.update/get/encode/"},
	// 安装向导 PDF2SWF_PATH 命令注入参数。
	"owasp:endpoint:454": {"pdf2swf_path="},
	// hostdelay.php nodeid 命令注入参数。
	"owasp:endpoint:456": {"nodeid="},
	// vCenter EAM 任意文件读取目标文件字面量。
	"owasp:endpoint:458": {"vcdb.properties"},
	// Jira 调度器静态资源的目录穿越探针标记。
	"owasp:endpoint:464": {"/.."},
	// SecurityGateway 登录入口探测的视图参数。
	"owasp:endpoint:470": {"view=login"},
	// 海康 ISAPI 会话登录能力探测的用户名字段。
	"owasp:endpoint:475": {"username="},
	// Duplicator 安装器任意文件读取开关。
	"owasp:endpoint:477": {"is_daws=1"},
	// fileDownloader 任意文件下载的文件参数。
	"owasp:endpoint:479": {"sec="},
	// GoAhead /shell 的 query 形态已由 endpoint:155 覆盖，不在此登记。
}

// endpointQueryContainsAllGates 记录「查询串必须同时含全部字面量」的闸门。
//
// 组内为 AND 语义：每个字面量都是判据的必要条件，缺一不可。
var endpointQueryContainsAllGates = map[string][]string{
	// kc_get_thumbn 动作 + 外部 URL 参数 = 缩略图 SSRF。
	"owasp:endpoint:233": {"kc_get_thumbn", "http"},
	// duplicator_download 动作 + file 参数 + 上级目录 = 任意文件下载。
	"owasp:endpoint:234": {"duplicator_download", "file=", ".."},
	// 影视 CMS 模板注入：m=vod-search 是注入点，if-a: 同时覆盖明文
	// `{if-A:` 与百分号编码 `%7Bif-A:`（折叠后都含 if-a:）。
	"owasp:endpoint:351": {"m=vod-search", "if-a:"},
	// 影视 CMS 维护接口：c=maintain 下的 a=ping 是命令执行探测。
	"owasp:endpoint:352": {"c=maintain", "a=ping"},
	// 搜索引擎 dork：三个标记必须同时出现，白侧 0，黑侧 16。
	"owasp:endpoint:360": {"ext%3aphp", "intitle", "inurl"},
	// Hadoop JMX 信息枚举用 qry= 参数接收 MBean 点路径；白侧唯一同路径
	// 请求的 query 是属性值 `Hadoop:service=NameNode`，不含 qry=。
	"owasp:endpoint:370": {"qry="},
	// 通讯录接口 LIKE 通配符注入：kword=% 同时覆盖 %25 编码与裸 %；
	// isuser_info=3 是注入分支的必要参数。白侧 0，黑侧 17。
	"owasp:endpoint:371": {"kword=%", "isuser_info=3"},
	// 论坛弹窗功能接口：action 与 type 两个参数恒同时出现。
	"owasp:endpoint:390": {"action=showpopups", "type=friend"},
	// Struts2 devMode OGNL：调试参数与表达式参数缺一不可。
	"owasp:endpoint:450": {"debug=command", "expression="},
	// exportUser 命令执行：动作与注入目标参数缺一不可。
	"owasp:endpoint:455": {"func=_exec", "opt="},
}

// endpointBodyContainsAllGates 记录「请求体必须同时含全部字面量」的闸门。
// 组内为 AND 语义，与 endpointBodyContainsGates 的 OR 语义互补。
var endpointBodyContainsAllGates = map[string][]string{
	// SPIP 密码重置的 body 形式：隐藏域 page 的值为 spip_pass。
	"owasp:endpoint:230": {"spip_pass"},
	// ARM 改密：动作标识与改密操作必须同时出现。
	"owasp:endpoint:232": {"arm_shortcode_form_ajax_action", "arm_action=change-password"},
	// Payeezy donate.php 任意文件读取：x_login 参数携带上级目录。
	"owasp:endpoint:235": {"x_login=", "../"},
	// AJAX 登录接口的凭据提交：黑侧 105 条请求体恒同时含 ajax=1 与 realm=，
	// 白侧同端点 152 条普通登录表单两者都不含。两个标记缺一不可，单独
	// 出现 ajax=1 的普通异步表单不应命中。
	"owasp:endpoint:312": {"ajax=1", "realm="},
	// GraphQL 用户列表枚举：黑侧 4 条查询同时引用 users 与 edges，白侧
	// 唯一 POST 是空 body 的 GraphiQL 欢迎页。
	"owasp:endpoint:340": {"users", "edges"},
	// Jolokia MBean 写操作：只收 EXEC 不足以区分正常运维（gc、reset 等
	// 低危操作同样走 EXEC），因此同时要求 dumpHeap 堆转储操作名。黑侧
	// 13 条 body 两者齐备，白侧 /jolokia 仅 1 条 GET 的 XSS 试探、无 body。
	"owasp:endpoint:364": {`"type":"exec"`, "dumpheap"},
	// SOAP downLoadFile 任意文件读取：动作名与路径参数缺一不可。
	// 白侧 0，黑侧 13 条 body 恒为 <tem:path>c:/Windows/system.ini</tem:path>。
	"owasp:endpoint:367": {"downloadfile", "<tem:path>"},
	// 密码重置端点反序列化探针：$func 与 var_dump 缺一不可。
	"owasp:endpoint:423": {"$func", "var_dump"},
	// Fastjson @type BasicDataSource + BCEL 利用链双标记。
	"owasp:endpoint:424": {"@type", "basicdatasource"},
	// 升级状态接口命令注入：状态文件字段与命令分隔符缺一不可。
	"owasp:endpoint:459": {"statusfile", ";"},
}

// endpointRulesByFirstTwoSegments 按「首段 -> 次段 -> 规则下标」两级索引规则，
// 单段规则（segs 长度 1）挂在空次段键下。在包初始化时一次性构建：
// 每次调用重建会破坏热路径的零分配目标。
//
// 首段为 endpointWildcardSegment 的规则不进本索引：它们的首段不参与比较，
// 由 endpointWildcardRules 单独索引。
var endpointRulesByFirstTwoSegments = func() map[string]map[string][]int16 {
	m := make(map[string]map[string][]int16, len(sensitiveEndpointRules))
	for i := range sensitiveEndpointRules {
		rule := &sensitiveEndpointRules[i]
		first := rule.segs[0]
		if first == endpointWildcardSegment {
			continue
		}
		second := ""
		if len(rule.segs) > 1 {
			second = rule.segs[1]
		}
		inner, ok := m[first]
		if !ok {
			inner = make(map[string][]int16, 2)
			m[first] = inner
		}
		inner[second] = append(inner[second], int16(i))
	}
	return m
}()

// endpointWildcardRuleEntry 是一条首段通配规则的预计算索引项：次段字面量
// （小写，空串表示该规则只有一段）+ 规则下标。
type endpointWildcardRuleEntry struct {
	second string
	index  int16
}

// endpointWildcardRules 列出首段为 endpointWildcardSegment 的规则，带上次段
// 字面量供热路径先做一次廉价短路。
//
// 不建成 map：条目只有个位数，map 探测要先哈希一次次段字符串；逐条按长度
// 短路再逐字节比较更便宜，且同样零分配。条目增长到十几条以上时应改回索引。
var endpointWildcardRules = func() []endpointWildcardRuleEntry {
	var out []endpointWildcardRuleEntry
	for i := range sensitiveEndpointRules {
		rule := &sensitiveEndpointRules[i]
		if rule.segs[0] != endpointWildcardSegment {
			continue
		}
		second := ""
		if len(rule.segs) > 1 {
			second = rule.segs[1]
		}
		out = append(out, endpointWildcardRuleEntry{second: second, index: int16(i)})
	}
	return out
}()

// maxEndpointSegmentBytes 是首段/次段折叠缓冲区的容量。
// 表中首段最长 21 字节（"passwordrecovered.cgi"、".env.production.local"），
// 次段最长 27 字节（"saveuploadedhotspotlogofile"、"cms_changedevicecontext.esp"），
// 取 32 字节留足余量；超长段不可能是表中端点，直接判不命中。
const maxEndpointSegmentBytes = 32

func CheckSensitiveEndpointPath(path, method string) (OWASPHit, bool) {
	return CheckSensitiveEndpointPathWithHeaders(path, method, nil, nil)
}

/**
 * CheckSensitiveEndpointPathWithBody 是带请求体闸门的端点检查。
 *
 * body 传 WAF 已采样的请求体（数据面为 RequestCtx.Body，最多 48 KiB）。
 * 读 body 的闸门有两张表：endpointBodyGates 按 form 语义（字段名以 '&' 或
 * 请求体首字节起、后跟 '='）扫描，endpointBodyContainsGates 按小写字面量
 * 折叠子串匹配。其余规则的判定路径与 CheckSensitiveEndpointPath 逐字节一致。
 *
 * body 的切片口径由调用方决定，本函数不做任何解析。
 */
func CheckSensitiveEndpointPathWithBody(path, method string, body []byte) (OWASPHit, bool) {
	return CheckSensitiveEndpointPathWithHeaders(path, method, nil, body)
}

/**
 * CheckSensitiveEndpointPathWithHeaders 检查路径、方法以及可选的请求头/请求体
 * 闸门。旧入口保留给只需要路径判定的调用方与兼容测试：它不携带查询串，
 * 因此登记了查询串闸门的规则（166/167/172）在该入口下恒不命中。
 */
func CheckSensitiveEndpointPathWithHeaders(path, method string, headers map[string]string, body []byte) (OWASPHit, bool) {
	return CheckSensitiveEndpointPathWithRequest(path, method, "", headers, body)
}

/**
 * CheckSensitiveEndpointPathWithRequest 是数据面使用的完整入口：路径、方法、
 * 查询串、请求头与请求体全部参与判定。
 *
 * query 必须是不含 '?' 的裸查询串（数据面为 ctx.RawQuery）。只有登记在
 * endpointQueryGates 的规则会读它，其余规则的判定路径与
 * CheckSensitiveEndpointPathWithHeaders 完全一致。
 */
// endpointRulesByFirstSegment 按首段索引全部非通配首段规则，保持规则表
// 顺序（归因稳定）。只用于 firstTwoPathSegments 失败（次段超过 32 字节）
// 的兜底：两级索引不可用时，「首段固定 + 次段通配/超长」的规则仍需判定，
// 例如 568 的 /reset/<44 字节重置令牌> 形态。
var endpointRulesByFirstSegment = func() map[string][]int16 {
	m := make(map[string][]int16, len(sensitiveEndpointRules))
	for i := range sensitiveEndpointRules {
		first := sensitiveEndpointRules[i].segs[0]
		if first == endpointWildcardSegment {
			continue
		}
		m[first] = append(m[first], int16(i))
	}
	return m
}()

func CheckSensitiveEndpointPathWithRequest(path, method, query string, headers map[string]string, body []byte) (OWASPHit, bool) {
	if path == "" {
		return OWASPHit{}, false
	}
	var firstBuf, secondBuf [maxEndpointSegmentBytes]byte
	firstLen, secondLen, ok := firstTwoPathSegments(path, &firstBuf, &secondBuf)
	if ok {
		if inner, found := endpointRulesByFirstTwoSegments[string(firstBuf[:firstLen])]; found {
			// keyLen 为次段长度；keyLen<0 表示查单段规则（挂在空串键下）。
			for _, keyLen := range [2]int{secondLen, -1} {
				var candidates []int16
				if keyLen < 0 {
					candidates = inner[""]
				} else {
					candidates = inner[string(secondBuf[:keyLen])]
				}
				for _, idx := range candidates {
					rule := &sensitiveEndpointRules[idx]
					if !endpointRuleMatches(rule, path, method, query, headers, body) {
						continue
					}
					return OWASPHit{Category: rule.category, RuleID: rule.id, Score: rule.score, Desc: rule.desc}, true
				}
			}
		}
		// 首段通配的规则不在两级索引里（首段不参与比较），逐个比较段序列。
		// 先用次段做一次廉价短路：首段通配下绝大多数请求会在这一步被排除，
		// 不会进到 matchEndpointSegmentsFold 的完整遍历。
		for _, entry := range endpointWildcardRules {
			if entry.second != "" && !equalASCIIFold(string(secondBuf[:secondLen]), entry.second) {
				continue
			}
			rule := &sensitiveEndpointRules[entry.index]
			if !endpointRuleMatches(rule, path, method, query, headers, body) {
				continue
			}
			return OWASPHit{Category: rule.category, RuleID: rule.id, Score: rule.score, Desc: rule.desc}, true
		}
	} else if seg, _, found := firstPathSegmentFold(path, &firstBuf); found {
		// firstTwoPathSegments 只在前两段超过 32 字节或为空段名时失败。次段
		// 超长（例如 /reset/<44 字节重置令牌>）仍可能命中「首段固定、次段
		// 通配」的规则（568），因此按首段索引再遍历一次。首段超长或为空
		// 时规则首段（表内最长 21 字节）不可能匹配，firstPathSegmentFold
		// 直接返回 found=false，不做无谓遍历。
		for _, idx := range endpointRulesByFirstSegment[seg] {
			rule := &sensitiveEndpointRules[idx]
			if !endpointRuleMatches(rule, path, method, query, headers, body) {
				continue
			}
			return OWASPHit{Category: rule.category, RuleID: rule.id, Score: rule.score, Desc: rule.desc}, true
		}
	}
	// 服务器备份/数据库文件直链下载兜底。判据是末段后缀而不是段序列，因此
	// 放在索引查找之后：既有端点命中保持原归因，本规则只填补原本放行的请求。
	// 同时它必须在 firstTwoPathSegments 失败（首段超过 32 字节）时仍然生效，
	// 故不能放在入口最前由 !ok 提前返回。
	if matchBackupSensitiveFile(path, method) {
		return OWASPHit{Category: CatPathTrav, RuleID: "owasp:endpoint:209", Score: 6, Desc: sensitiveBackupFileDesc}, true
	}
	// 数据库导出备份的复合后缀直读（analysis7 候选 574）与 tar 备份包直读
	// （观察候选 586）。均按末段后缀判定，放在 209 之后：`.sql` 单后缀
	// 仍保持原归因，复合后缀形态只填补原本放行的请求。
	if hit, ok := matchCompositeBackupArchive(path, method); ok {
		return hit, true
	}
	// 部署期机密文件直链下载兜底。与 209 同一位置、同一原因：这些路径
	// 全部由 [a-z0-9-_.~] 构成，会被 isCleanPathTarget 判为干净路径而在
	// 主扫描入口直接放行，只能靠端点兜底判定。
	if hit, ok := matchSensitiveDeploymentFile(path); ok {
		return hit, true
	}
	// phpinfo 备份变体直读（618）。裸 phpinfo 端点白侧 148 条真实站点文件，
	// 只有备份后缀形态是扫描器遗留物线索。
	if seg, _, ok := pathLastSegment(path); ok && matchPHPInfoBackupFile(seg) {
		return OWASPHit{Category: CatPathTrav, RuleID: "owasp:endpoint:618", Score: 6, Desc: sensitivePHPInfoBackupDesc}, true
	}
	// IP 反查域名爆破探测兜底（613）。判据是末段内的横线点分 IP 或云厂商
	// PTR 域名片段，与段序列表格无关；同样只能放在索引查找之后，避免抢走
	// 既有端点规则的归因。
	if hit, ok := matchIPLookupBackupProbe(path, method); ok {
		return hit, true
	}
	// 配置/CI 文件直链下载（619）与扫描器未替换占位符（620）。两者判据都是
	// 路径末段/子串，同样无法用段序列表表达。
	if hit, ok := matchCIAndAppConfigFile(path); ok {
		return hit, true
	}
	if hit, ok := matchUnresolvedScannerPlaceholder(path); ok {
		return hit, true
	}
	// 已知 Webshell 工具固定文件名（621）。与 619/620 同一位置：判据是末段
	// 精确集合，段序列表无法表达（同一文件名可挂在任意父目录下）。
	if hit, ok := matchKnownWebshellToolFile(path); ok {
		return hit, true
	}
	// CircleCI 配置/密钥目录直读（622）与 WordPress tinymce 脚本任意前缀
	// 枚举（623）。两者都依赖「首段是固定目录」或「路径以固定多段后缀结尾」，
	// 段序列表无法表达：622 的段数不固定（config.yml 两段、
	// configs/production.yml 三段），623 的前缀段数随扫描器拼接而变化。
	if hit, ok := matchCircleCIConfigDirProbe(path, method); ok {
		return hit, true
	}
	if hit, ok := matchWPTinyMCEAssetPrefix(path, method); ok {
		return hit, true
	}
	// 四个「端点 + 参数/方法」可精确描述的已知 CVE 利用探测（614/615/616/617）。
	// 与上面两条同属端点兜底：判据依赖 query 参数组合与方法，段序列表无法表达。
	if hit, ok := matchKnownCVEExploitProbe(path, method, query); ok {
		return hit, true
	}
	// 组播中转、站点爬虫入口与根路径命令探测的零件判据。它们分别依赖
	// 「无追踪头」「IP 段前缀」「无 cookie/referer」「query 参数边界」，
	// 现有闸门表只能用「头存在」表达，因此放在兜底位置单独判定。
	if hit, ok := matchResidualEndpointProbe(path, method, query, headers); ok {
		return hit, true
	}
	// analysis7 路径形态兜底：错误日志末段（575/587）、service/#/* OAST
	// （577）、CDN 图片代理外部 URL（576）、UI 资源穿越（578）与 /udp/
	// HEAD 探测（580）依赖路径子串/首段形态/方法+query 组合，放在
	// matchResidualEndpointProbe 之后保持既有的命中归因顺序。
	if hit, ok := matchResidualPathShapeProbe(path, method, query); ok {
		return hit, true
	}
	// 设备命令注入、应用信息泄露与管理接口的第二组零件判据。同样依赖
	// 路径子串、query 字面量与头缺失，无法用段序列表加正向闸门表达。
	if hit, ok := matchResidualAdminProbe(path, method, query, headers, body); ok {
		return hit, true
	}
	return OWASPHit{}, false
}

// sensitiveBackupFileDesc 是 209 规则的说明，入口发射与规则目录登记共用，
// 避免两处文字漂移。
const sensitiveBackupFileDesc = "服务器备份或数据库文件直接下载"

// 224/225/226 的说明同样由入口发射与规则目录登记共用。
const (
	sensitiveHtpasswdFileDesc  = "Apache 密码文件直接下载"
	sensitiveWPConfigFileDesc  = "WordPress 配置文件或其备份直接下载"
	sensitiveWebConfigFileDesc = "ASP.NET 配置文件直接下载"
)

// sensitiveWPConfigNames 是「WordPress 配置文件」的末段形态表，全部为小写
// 字面量，按 ASCII 折叠比较。
//
// 语料口径（全量 140572 条）：以下形态黑 29 / 白 0。点号分隔的备份后缀
// （.old/.bak/.backup）黑 30 / 白 28，白侧为 wp-config.php.html、.txt、
// .OLD 等真实站点文件，故不收；`_orig`、`-` 与 `_old2017` 等白侧形态同样
// 排除（白 4）。
var sensitiveWPConfigNames = [...]string{
	"wp-config.php",
	"wp-config.inc",
	"wp-config.php-backup",
	"wp-config.php-bak",
	"wp-config.php-old",
	"wp-config.php_backup",
	"wp-config.php_bak",
	"wp-config.php_old",
	"wp-config.php~",
	"backup.wp-config.php",
	"wp-config-backup",
}

// sensitiveBackupFileSuffixes 是「服务器备份包/数据库导出文件」的高危后缀表，
// 全部为小写字面量，按 ASCII 折叠做末段后缀比较。
//
// 语料口径（全量 140572 条）：末段命中这些后缀且方法为 GET/HEAD 的样本，
// 黑侧仍漏报 1127 条、白侧漏报 0 条；POST 黑侧仅 1 条，不属于下载语义，不收。
// `.gz` 刻意不收录：黑侧 201 条中混有 sitemap.xml.gz 这类正常压缩资源，
// 收录会对真实业务造成误伤。
var sensitiveBackupFileSuffixes = []string{
	".sql", ".sqlite", ".db", ".bak", ".tar", ".tgz", ".7z", ".rar", ".zip",
}

/**
 * matchBackupSensitiveFile 判断请求是否为「直接下载服务器备份/数据库文件」。
 *
 * 只接受 GET/HEAD（文件下载语义）。取路径末段并去掉尾随斜杠，在首个 ';' 处
 * 截断（与段匹配器对矩阵参数的处理一致），再做 ASCII 折叠后缀比较。
 *
 * @param path   请求路径（数据面为原始未解码路径）。
 * @param method 请求方法。
 * @return 命中任一高危后缀返回 true。
 */
func matchBackupSensitiveFile(path, method string) bool {
	if !strings.EqualFold(method, "GET") && !strings.EqualFold(method, "HEAD") {
		return false
	}
	seg, _, ok := pathLastSegment(path)
	if !ok {
		return false
	}
	for _, suffix := range sensitiveBackupFileSuffixes {
		if len(seg) >= len(suffix) && equalASCIIFold(seg[len(seg)-len(suffix):], suffix) {
			return true
		}
	}
	return false
}

/**
 * pathLastSegment 提取请求路径末段与末段之前的父路径。
 *
 * 去掉尾随斜杠，并在首个 ';' 处截断矩阵参数（与段匹配器对矩阵参数的处理
 * 一致）。末段为空时返回 ok=false，调用方无需再判空。
 *
 * @param path 请求路径（数据面为原始未解码路径）。
 * @return 末段、父路径前缀、是否存在非空末段
 */
func pathLastSegment(path string) (seg, parent string, ok bool) {
	end := len(path)
	for end > 0 && path[end-1] == '/' {
		end--
	}
	start := end
	for start > 0 && path[start-1] != '/' {
		start--
	}
	if start >= end {
		return "", "", false
	}
	seg = path[start:end]
	if i := strings.IndexByte(seg, ';'); i >= 0 {
		seg = seg[:i]
	}
	if seg == "" {
		return "", "", false
	}
	return seg, path[:start], true
}

// hasASCIIFoldPrefix 判断 s 是否以 lower（必须是小写字面量）开头，
// 大小写不敏感。与 equalASCIIFold 同族的零分配实现。
func hasASCIIFoldPrefix(s, lower string) bool {
	if len(s) < len(lower) {
		return false
	}
	return equalASCIIFold(s[:len(lower)], lower)
}

/**
 * hasASCIIFoldSuffix 判断 s 是否以 lower（必须是小写字面量）结尾，
 * 大小写不敏感。与 hasASCIIFoldPrefix 对称的零分配实现。
 *
 * @param s     待判断字符串。
 * @param lower 小写字面量后缀。
 * @return s 以 lower 结尾返回 true。
 */
func hasASCIIFoldSuffix(s, lower string) bool {
	if len(s) < len(lower) {
		return false
	}
	return equalASCIIFold(s[len(s)-len(lower):], lower)
}

/**
 * matchSensitiveDeploymentFile 判断请求是否直接下载部署期机密文件。
 *
 * 覆盖三类末段（大小写不敏感）：
 *   - .htpasswd：仅根目录与一级目录。更深的同名文件未在语料中出现，且
 *     文档/教程里的 /etc/nginx/.htpasswd 前缀不应误伤；
 *   - wp-config.php 及其备份/样例形态（见 sensitiveWPConfigNames）；
 *   - web.config：精确末段。刻意不覆盖 .i18n.ashx 等带点号后缀形态，
 *     该形态在语料中为 SharePoint 前端真实请求。
 *
 * 与 209 不同，这里不限制请求方法：敏感配置文件的探测同样会以 POST
 * 发起（语料含 1 条 POST），且白侧无任何样本。
 *
 * @param path 请求路径（数据面为原始未解码路径）。
 * @return 命中则返回对应 endpoint 规则
 */
func matchSensitiveDeploymentFile(path string) (OWASPHit, bool) {
	seg, parent, ok := pathLastSegment(path)
	if !ok {
		return OWASPHit{}, false
	}
	if equalASCIIFold(seg, ".htpasswd") {
		// 父路径 "/" 或 "/x/" 的斜杠数不超过 2，即根目录或一级目录。
		if strings.Count(parent, "/") <= 2 {
			return OWASPHit{Category: CatPathTrav, RuleID: "owasp:endpoint:224", Score: 6, Desc: sensitiveHtpasswdFileDesc}, true
		}
		return OWASPHit{}, false
	}
	if equalASCIIFold(seg, "web.config") {
		return OWASPHit{Category: CatPathTrav, RuleID: "owasp:endpoint:226", Score: 6, Desc: sensitiveWebConfigFileDesc}, true
	}
	for _, name := range sensitiveWPConfigNames {
		if equalASCIIFold(seg, name) {
			return OWASPHit{Category: CatPathTrav, RuleID: "owasp:endpoint:225", Score: 6, Desc: sensitiveWPConfigFileDesc}, true
		}
	}
	return OWASPHit{}, false
}

// compositeSQLBackupSuffixes 是「数据库导出备份复合后缀」表（analysis7 候选
// 574 的判据），全部为小写字面量，按 ASCII 折叠做末段后缀比较。
//
// 语料口径（iter27 全量）：末段命中这些后缀且方法为 GET/HEAD 的样本黑侧
// 144 条（fn 去重 74 条）、白侧 0 条。`.sql` 单后缀已由 209 覆盖，这里的
// 复合后缀（.sql.gz/.sql.bz2/.sql.tar.gz/.sql.tar.bz2/.sql.7z/.sql.rar/
// .sql.zip）与 209 互斥：`xx.sql.gz` 不以 `.sql` 结尾。
var compositeSQLBackupSuffixes = []string{
	".sql.gz", ".sql.bz2", ".sql.tar.gz", ".sql.tar.bz2", ".sql.7z", ".sql.rar", ".sql.zip",
}

// tarArchiveBackupSuffixes 是 tar 归档备份复合后缀表（观察候选 586 的判据）。
// 白侧存在固件下载反例（/iWatchDVR.tar.gz 等 2 条），因此归观察组而非拦截。
var tarArchiveBackupSuffixes = []string{".tar.gz", ".tar.bz2"}

/**
 * matchCompositeBackupArchive 判定「数据库导出备份复合后缀」与「tar 归档
 * 备份包」的直读探测（analysis7 候选 574 拦截、586 观察）。
 *
 * 与 matchBackupSensitiveFile 相同的口径：只接受 GET/HEAD（文件下载语义），
 * 取路径末段并去掉尾随斜杠、在首个 ';' 处截断，再做 ASCII 折叠后缀比较。
 *
 * 判定顺序：574 在 586 之前——`.sql.tar.gz` 同时命中两个后缀集合（.sql.tar.gz
 * 与 .tar.gz），复合 SQL 备份的拦截语义优先。
 *
 * @param path   请求路径（数据面为原始未解码路径）。
 * @param method 请求方法。
 * @return 命中则返回对应 endpoint 规则
 */
func matchCompositeBackupArchive(path, method string) (OWASPHit, bool) {
	if !strings.EqualFold(method, "GET") && !strings.EqualFold(method, "HEAD") {
		return OWASPHit{}, false
	}
	seg, _, ok := pathLastSegment(path)
	if !ok {
		return OWASPHit{}, false
	}
	for _, suffix := range compositeSQLBackupSuffixes {
		if len(seg) >= len(suffix) && equalASCIIFold(seg[len(seg)-len(suffix):], suffix) {
			return OWASPHit{Category: CatPathTrav, RuleID: "owasp:endpoint:574", Score: 8, Desc: compositeSQLBackupDesc}, true
		}
	}
	for _, suffix := range tarArchiveBackupSuffixes {
		if len(seg) >= len(suffix) && equalASCIIFold(seg[len(seg)-len(suffix):], suffix) {
			return OWASPHit{Category: CatPathTrav, RuleID: "owasp:endpoint:586", Score: 1, Desc: tarArchiveBackupDesc}, true
		}
	}
	return OWASPHit{}, false
}

// sensitiveDeploymentFileDesc 等常量供入口发射与规则目录登记共用。
const (
	residualRTPProbeDesc       = "RTP 组播中转路径探测"
	residualUDPProbeDesc       = "UDP 组播中转路径探测"
	residualSitemapProbeDesc   = "压缩站点地图探测"
	residualRobotsProbeDesc    = "robots.txt 扫描探测"
	residualEchoProbeDesc      = "GoAhead echo 参数命令注入探测"
	residualXiaotianProbeDesc  = "xiaotian 请求头命令执行探测"
	residualWPUsersProbeDesc   = "WordPress REST 用户列表枚举"
	residualLuciCmdDesc        = "OpenWrt LuCI 国家码参数命令注入"
	residualTemplateInjectDesc = "根路径 null 字节模板注入探测"
	residualGraphAPIDesc       = "ownCloud graphapi 环境变量泄露端点"
	residualEvoxSummaryDesc    = "Evox 设备信息汇总接口未授权访问"
	residualAnyConnectDesc     = "Cisco AnyConnect 初始化登录提交"
	residualISAPIPictureDesc   = "海康 ISAPI 通道抓图探测"
	residualJiraInsightDesc    = "Jira Insight 插件配置信息泄露端点"
	residualTplusAjaxProDesc   = "用友 T+ AjaxPro 接口注入探测"
	residualQlikPoCDesc        = "Qlik Sense 路径穿越 PoC 文件探测"
	rootXMLRPCMethodDesc       = "根路径 XML-RPC system 方法枚举探测"
	// analysis7 兜底判据的说明常量（与上述同模式：入口发射与目录登记共用）。
	compositeSQLBackupDesc       = "数据库导出备份复合后缀文件直接下载"
	tarArchiveBackupDesc         = "tar 备份包直接下载"
	ipLookupBackupDesc           = "IP 反查域名后的备份文件爆破探测"
	ciAndAppConfigFileDesc       = "配置/持续集成文件直链下载探测"
	unresolvedPlaceholderDesc    = "扫描器未替换占位符探测"
	webshellToolFileDesc         = "已知 Webshell 工具固定文件名访问"
	circleCIConfigDirDesc        = "CircleCI 配置/密钥文件直读探测"
	wpTinyMCEAssetPrefixDesc     = "WordPress tinymce 脚本任意前缀枚举"
	actuatorGatewayRefreshDesc   = "Spring Boot Actuator 网关路由刷新（CVE-2022-22947 利用链）"
	sensitivePHPInfoBackupDesc   = "phpinfo 环境信息文件备份变体直读"
	residualErrorLogProbeDesc    = "错误日志文件直接下载"
	residualErrorLogHostPortDesc = "host:port 前缀错误日志文件直接读取"
	residualCDNImageProxyDesc    = "Cloudflare 图片代理外部 URL 探测"
	residualOASTDomainDesc       = "OAST 外带域名服务探测"
	residualUIBaseTraversalDesc  = "设备 UI 资源路径穿越探测"
	residualUDPHeadProbeDesc     = "UDP 组播地址 HEAD 探测"
)

// residualWPUsersPath 是 WordPress REST 用户列表的本体路径，必须带唯一尾斜杠：
// /wp-json/wp/v2/users 与 /wp-json/wp/v2/users/1 都不命中，无尾斜杠的白侧
// 2 条请求也因此被排除。
const residualWPUsersPath = "/wp-json/wp/v2/users/"

// residualWPUsersSegs 是同一路径的段序列，用于排除带前置目录的同后缀路径
// （/blog/wp-json/wp/v2/users/ 是 5 段，不属于本体端点）。
var residualWPUsersSegs = []string{"wp-json", "wp", "v2", "users"}

// residualJiraInsightSeg 是 Jira Insight 插件配置页的单段字面量：41 字节
// 超过段表 32 字节上限，无法经两级索引匹配，只能末段字面量判定。
const residualJiraInsightSeg = "insightpluginshowgeneralconfiguration.jspa"

// residualTplusAjaxProPath 是用友 T+ AjaxPro 注入的完整三段路径子串：
// 第三段是逗号连接的类名+handler（61 字节），任何段序列表都无法表达。
const residualTplusAjaxProPath = "/tplus/ajaxpro/ufida.t.sm.uip.multicompanycontroller,ufida.t.sm.uip.ashx"

/**
 * decodeRTPDelimiterEscapes 只解码 RTP 探测形态的三个分隔符转义。
 *
 * 与 decodePathPercentOnce 不同，这里刻意不解码 %32%33%39 一类数字转义：
 * 那些形态会显著扩大不可解释的命中面，而 %2f/%2e/%3a 只是裸形态的等价
 * 书写。结果只用于 269 的局部判据，不写回 ctx.Path，不影响转发路径。
 * 只解一轮：%252f 之类二次转义不放行，避免形成可无限嵌套的命中面。
 *
 * @param path 原始请求路径。
 * @return 仅替换三种分隔符转义后的副本；无 % 时原样返回。
 */
func decodeRTPDelimiterEscapes(path string) string {
	if !strings.Contains(path, "%") {
		return path
	}
	var b strings.Builder
	b.Grow(len(path))
	for i := 0; i < len(path); i++ {
		if path[i] == '%' && i+2 < len(path) {
			var decoded byte
			switch {
			case path[i+1] == '2' && (path[i+2] == 'F' || path[i+2] == 'f'):
				decoded = '/'
			case path[i+1] == '2' && (path[i+2] == 'E' || path[i+2] == 'e'):
				decoded = '.'
			case path[i+1] == '3' && (path[i+2] == 'A' || path[i+2] == 'a'):
				decoded = ':'
			}
			if decoded != 0 {
				b.WriteByte(decoded)
				i += 2
				continue
			}
		}
		b.WriteByte(path[i])
	}
	return b.String()
}

/**
 * matchResidualEndpointProbe 判定无法用段序列表表达的端点探测形态。
 *
 * 现有 sensitiveEndpointRules 只能表达「整段字面量/单段通配」，闸门表只能
 * 表达「头存在」「query 含字面量」等正向条件。下列判据依赖段内 IP 形态、
 * 头缺失与 query 参数边界，因此在索引查找之后单独判定：
 *
 *   - 269：/rtp 组播中转探测，收两类形态，白侧命中均为 0：
 *     ① 无 query + 纯 `/rtp/<ipv4>[:port]`，GET 与 HEAD 都收；
 *     ② 有 query + `/rtp/<ipv4>:<port><非空后缀>`，只收 GET。
 *     白侧 2166 条正常播放是「有 query + 无后缀」（参数 td/ws/zzz/pop/hz），
 *     3 条带后缀样本是「无 query」，两类扩展都不命中。黑侧对应 1460+130
 *     与 55 条。默认拦截，运维可在规则目录把 action 覆盖为 observe。
 *   - 270：GET /udp/<ipv4>[:port]，无 query，IP 以 239. 或 225.1.8. 开头。
 *     白侧 35 条严格 IP 形态全部是 233.50./238.255. 组播源，前缀排除后
 *     白侧 0；黑侧 257 条全部落在两个受控前缀内。默认拦截，可覆盖为 observe。
 *   - 272：GET /robots.txt，无 query，且无 cookie/referer。白侧 3 条无
 *     这两个头的请求仍会命中（真实爬虫形态），故规则恒降级为 observe。
 *   - 273：GET / 且 query 的某个参数以 echo+ 起始（GoAhead 命令回显）。
 *     白侧 0，黑侧 509 条。
 *   - 274：GET / 且携带 xiaotian 请求头。白侧 0，黑侧 14 条。
 *   - 288：GET 且路径以 /wp-json/wp/v2/users/ 结尾、段序列恰为本体四段。
 *     黑侧 61 条全部带尾斜杠，白侧带尾斜杠 0 条（无尾斜杠的白侧 2 条
 *     被尾斜杠条件排除）。iter26a 解除观察登记，默认动作 intercept。
 *
 * HEAD 只在 269 的「无 query 纯 ip:port」分支生效（白侧 HEAD 该形态 0 条）；
 * 270/272/273/274/288 仍只接受 GET——HEAD 在 udp/mock/sitemap 等族是正常
 * 客户端探测，收进来只会扩大误伤面。
 *
 * @param path    请求路径（数据面为原始未解码路径）。
 * @param method  请求方法。
 * @param query   裸查询串（不含 '?'）。
 * @param headers 请求头表（键为小写）。
 * @return 命中则返回对应 endpoint 规则
 */
func matchResidualEndpointProbe(path, method, query string, headers map[string]string) (OWASPHit, bool) {
	isGet := strings.EqualFold(method, "GET")
	isHead := strings.EqualFold(method, "HEAD")
	if !isGet && !isHead {
		return OWASPHit{}, false
	}
	noTraceparent := !endpointHeaderPresent(headers, "traceparent") &&
		!endpointHeaderPresent(headers, "baggage")
	// traceparent 与 baggage 都存在时，下面四条 IPv4/端口判据全部不可能命中。
	// 把「头是否存在」与「路径前缀」两个廉价闸门前置到方法判定之后，普通业务
	// 路径（不以 /rtp/ 开头）在两次前缀比较内就跳过整段，而不是逐条调用段解析
	// 与点分十进制校验。头值与路径都没有被修改，命中结果与归因顺序逐字节不变：
	// matchEndpointIPv4PortPath 与 matchEndpointIPv4PortSuffix 都要求 /rtp/ 前缀，
	// 且端口是可选的（`/rtp/<ipv4>` 与 `/rtp/<ipv4>:<port>` 都算命中形态），
	// 因此闸门只能按前缀判断，不能按「路径含 ':'」判断——后者会把无端口的
	// `/rtp/<ipv4>` 形态整体短路掉。
	// 269 的 %2f/%2e/%3a 是裸形态的等价书写：只在局部副本上解码这三种
	// 分隔符，原 path、query 与其它规则（含 270 的 udp 判据）完全不动。
	// traceparent/baggage 闸门仍在最外层，白侧同形态正常请求照常放行。
	rtpPath := path
	if noTraceparent && strings.Contains(path, "%") {
		rtpPath = decodeRTPDelimiterEscapes(path)
	}
	if noTraceparent && (hasASCIIFoldAt(path, 0, "/rtp/") || hasASCIIFoldAt(rtpPath, 0, "/rtp/")) {
		// 269 收两类形态，白侧命中均为 0：
		//   - 无 query + 纯 `/rtp/<ipv4>[:port]`，GET 与 HEAD 都收（黑侧 1460+130）；
		//   - 有 query + `/rtp/<ipv4>:<port><非空后缀>`，只收 GET（黑侧 55）。
		// 白侧 2166 条正常播放是「有 query + 无后缀」，3 条带后缀样本是「无 query」，
		// 两类扩展都不会命中它们。
		if query == "" && matchEndpointIPv4PortPath(rtpPath, "rtp", nil) {
			return OWASPHit{Category: CatCmdInject, RuleID: "owasp:endpoint:269", Score: 6, Desc: residualRTPProbeDesc}, true
		}
		if isGet && query != "" && matchEndpointIPv4PortSuffix(rtpPath, "rtp") {
			return OWASPHit{Category: CatCmdInject, RuleID: "owasp:endpoint:269", Score: 6, Desc: residualRTPProbeDesc}, true
		}
	}
	if isGet && query == "" && strings.IndexByte(path, ':') >= 0 &&
		matchEndpointIPv4PortPath(path, "udp", []string{"239.", "225.1.8."}) {
		return OWASPHit{Category: CatCmdInject, RuleID: "owasp:endpoint:270", Score: 6, Desc: residualUDPProbeDesc}, true
	}
	// 以下四条判据只对 GET 生效：HEAD 在 mock/sitemap 等族是正常客户端探测。
	if !isGet {
		return OWASPHit{}, false
	}
	if query == "" &&
		matchEndpointSegmentsExact(path, []string{"robots.txt"}) &&
		!endpointHeaderPresent(headers, "cookie") &&
		!endpointHeaderPresent(headers, "referer") {
		return OWASPHit{Category: CatPathTrav, RuleID: "owasp:endpoint:272", Score: 4, Desc: residualRobotsProbeDesc}, true
	}
	if path == "/" && queryHasEchoParam(query) {
		return OWASPHit{Category: CatCmdInject, RuleID: "owasp:endpoint:273", Score: 6, Desc: residualEchoProbeDesc}, true
	}
	if path == "/" && endpointHeaderPresent(headers, "xiaotian") {
		return OWASPHit{Category: CatCmdInject, RuleID: "owasp:endpoint:274", Score: 6, Desc: residualXiaotianProbeDesc}, true
	}
	// 288：WordPress 公开 REST 用户列表端点。iter26a 升级：白侧全量复核
	// 带尾斜杠形态 0 命中，解除 observe 登记，默认动作回到 intercept；
	// 无尾斜杠形态（白侧 2 条正常调用）不命中，不受影响。判据是 GET、
	// 路径折叠后严格以 /wp-json/wp/v2/users/ 结尾，且段序列恰好是本体的
	// 四段：/users/1 与带前置目录的形态都不命中。黑侧 61 条全部带尾斜杠。
	if len(path) >= len(residualWPUsersPath) &&
		hasASCIIFoldAt(path, len(path)-len(residualWPUsersPath), residualWPUsersPath) &&
		matchEndpointSegmentsExact(path, residualWPUsersSegs) {
		return OWASPHit{Category: CatPathTrav, RuleID: "owasp:endpoint:288", Score: 5, Desc: residualWPUsersProbeDesc}, true
	}
	// 611：Qlik Sense 路径穿越 PoC（CVE-2023-41265）的文件名指纹。
	// 攻击者把 PoC 的 .ttf 字体文件放到 /resources/qmc/fonts/ 下再请求，
	// 文件名固定含 CVE 编号，任何站点都不会有同名正常资源。判据是 GET 且
	// 路径折叠后含 cve-2023-41265；白侧全量 0 条，黑侧 1 条。
	if containsASCIIFold(path, "cve-2023-41265") {
		return OWASPHit{Category: CatPathTrav, RuleID: "owasp:endpoint:611", Score: 8, Desc: residualQlikPoCDesc}, true
	}
	return OWASPHit{}, false
}

/**
 * matchResidualPathShapeProbe 判定第三组无法用段序列 + 正向闸门表达的
 * 端点探测形态（analysis7 落地：575/576/577/578/580/587）。
 *
 *   - 587：GET 且首段含 ':'（host:port 畸形前缀）且末段为 error.log/
 *     errors.log。全量白侧 0 条，黑侧 26 条（fn 去重 26），默认拦截。
 *     必须在 575 之前判定：host:port 形态同时满足 575 的末段条件，
 *     拦截语义优先。
 *   - 575：GET 且末段为 error.log/errors.log。白侧存在 1 条反例
 *     （/anchor/errors.log），归观察组（586 同族语义），默认动作 observe。
 *   - 577：GET 且路径恰为三段 service/<纯数字>/<任意非空段>。OAST 外带
 *     域名探测（service/0/test.oast.me），白侧 0，黑侧 7。
 *   - 576：GET 且路径以 /cdn-cgi/image/ 起始并含 ://。Cloudflare 图片
 *     代理端点被用于外部 URL 抓取（SSRF 探测），白侧 0，黑侧 9。
 *   - 578：GET 且路径以 /ui_base/js/ 起始并含穿越标记（..%2f / %2e%2e）。
 *     设备 UI 资源目录穿越探测，白侧 0，黑侧 10（fn 去重 4）。
 *   - 580：HEAD 且路径以 /udp/ 起始且无 query。270 只收 GET 的 /udp/
 *     ip:port 形态；HEAD 变体白侧 0（HEAD 在 rtp/sitemap 等族是正常客户端
 *     探测，只在 /udp/ 前缀内才收），黑侧 7，低危 5 分仍默认拦截。
 *
 * @param path   请求路径（数据面为原始未解码路径）。
 * @param method 请求方法。
 * @param query  裸查询串（不含 '?'）。
 * @return 命中则返回对应 endpoint 规则
 */
func matchResidualPathShapeProbe(path, method, query string) (OWASPHit, bool) {
	isGet := strings.EqualFold(method, "GET")
	if isGet {
		if seg, _, ok := pathLastSegment(path); ok &&
			(equalASCIIFold(seg, "error.log") || equalASCIIFold(seg, "errors.log")) {
			if first := pathFirstSegment(path); strings.IndexByte(first, ':') >= 0 {
				return OWASPHit{Category: CatPathTrav, RuleID: "owasp:endpoint:587", Score: 6, Desc: residualErrorLogHostPortDesc}, true
			}
			return OWASPHit{Category: CatPathTrav, RuleID: "owasp:endpoint:575", Score: 1, Desc: residualErrorLogProbeDesc}, true
		}
		if matchServiceOASTPath(path) {
			return OWASPHit{Category: CatSSRF, RuleID: "owasp:endpoint:577", Score: 8, Desc: residualOASTDomainDesc}, true
		}
		if hasASCIIFoldAt(path, 0, "/cdn-cgi/image/") && containsASCIIFold(path, "://") {
			return OWASPHit{Category: CatSSRF, RuleID: "owasp:endpoint:576", Score: 8, Desc: residualCDNImageProxyDesc}, true
		}
		if hasASCIIFoldAt(path, 0, "/ui_base/js/") &&
			(containsASCIIFold(path, "..%2f") || containsASCIIFold(path, "%2e%2e")) {
			return OWASPHit{Category: CatPathTrav, RuleID: "owasp:endpoint:578", Score: 8, Desc: residualUIBaseTraversalDesc}, true
		}
	}
	if strings.EqualFold(method, "HEAD") && query == "" && hasASCIIFoldAt(path, 0, "/udp/") {
		return OWASPHit{Category: CatCmdInject, RuleID: "owasp:endpoint:580", Score: 5, Desc: residualUDPHeadProbeDesc}, true
	}
	return OWASPHit{}, false
}

/**
 * pathFirstSegment 返回路径的首个非空段（跳过前导斜杠，去掉矩阵参数）。
 *
 * 与 pathLastSegment 对称，供 587 判定「首段含 ':'」使用；路径无段时返回空串。
 *
 * @param path 请求路径（数据面为原始未解码路径）。
 * @return 首段字符串（可为空串）
 */
func pathFirstSegment(path string) string {
	i := 0
	for i < len(path) && path[i] == '/' {
		i++
	}
	start := i
	for i < len(path) && path[i] != '/' {
		i++
	}
	seg := path[start:i]
	if j := strings.IndexByte(seg, ';'); j >= 0 {
		seg = seg[:j]
	}
	return seg
}

/**
 * matchServiceOASTPath 判断 path 是否为「service/<纯数字>/<任意非空段>」形态
 * （analysis7 候选 577：OAST 外带域名探测，黑侧样本为 service/0/test.oast.me）。
 *
 * 段表只支持整段字面量与单段通配，该判据还要求第 2 段为纯数字、总段数恰为
 * 三，因此单独实现。全程无分配：只保留长度为 3 的段头切片。
 *
 * @param path 请求路径（数据面为原始未解码路径）。
 * @return 形态匹配时为 true
 */
func matchServiceOASTPath(path string) bool {
	var segs [3]string
	n := 0
	i := 0
	for {
		for i < len(path) && path[i] == '/' {
			i++
		}
		if i >= len(path) {
			break
		}
		start := i
		for i < len(path) && path[i] != '/' {
			i++
		}
		if n >= 3 {
			return false
		}
		seg := path[start:i]
		if j := strings.IndexByte(seg, ';'); j >= 0 {
			seg = seg[:j]
		}
		segs[n] = seg
		n++
	}
	if n != 3 || !equalASCIIFold(segs[0], "service") {
		return false
	}
	// 数字段不做长度上限：判据来自 Python 验证脚本的 isdigit()，数字段
	// 可为任意长度（时间戳、序号等），收紧会漏掉变体。
	digits := segs[1]
	if len(digits) == 0 {
		return false
	}
	for k := 0; k < len(digits); k++ {
		if digits[k] < '0' || digits[k] > '9' {
			return false
		}
	}
	return true
}

// residualGraphAPIPath 是 ownCloud graphapi 的 GetPhpInfo.php 本体路径
// （CVE-2023-49103）。语料中的前缀有 /apps 与 /owncloud/apps 两种部署形态，
// 因此按「路径含该子串」判定而不是从首段开始匹配。
var residualGraphAPIPath = "/apps/graphapi/vendor/microsoft/microsoft-graph/tests/getphpinfo.php"

// residualEvoxSummarySegs 是 Evox 设备信息汇总接口的段序列。
var residualEvoxSummarySegs = []string{"evox", "equipment", "installedsummary"}

/**
 * matchResidualAdminProbe 判定第二组无法用段序列 + 正向闸门表达的端点探测。
 *
 * 这些判据依赖路径子串、query 字面量、请求体标记与「请求头缺失」，现有闸门
 * 表只能表达「某个头存在」或单个标记的 OR 组，因此与
 * matchResidualEndpointProbe 分开、在后者的判据之后依次判定：
 *
 *   - 322：POST / 且请求体同时含 config-auth 与 type="init"。Cisco
 *     AnyConnect 初始化登录提交（白侧 0，黑侧 275）。判据要求两个标记
 *     同时出现：白侧 47 条同路径 POST 的请求体也含 config-auth，但
 *     type 是 auth-reply 等后续阶段，单独用 config-auth 会误伤。
 *     注意：真实 AnyConnect 客户端新建连接同样是 type="init"，把本规则
 *     部署在 ASA VPN 网关前时应按站点 override 为 observe。
 *   - 310：GET /cgi-bin/luci/;stok=/locale 且 query 含 form=country。
 *     路径中的 `;stok=` 是空会话令牌，段匹配器会把它当矩阵参数吞掉，无法
 *     用段序列表达。白侧同端点正常请求为 form=lang 与 form=get_firmware_info
 *     （共 3 条），不含 form=country；黑侧 56 条中 10 条为该形态。
 *   - 319：GET / 且 query 含 `%00{.`。HFS 2.3 模板注入（CVE-2014-6287）
 *     的固定探测起点；白侧 0，黑侧 13。
 *   - 320：路径含 ownCloud graphapi 的 GetPhpInfo.php（CVE-2023-49103），
 *     泄露环境变量中的管理员口令与云存储密钥。黑侧 74 条（/apps 29 +
 *     /owncloud/apps 45），白侧 0。
 *   - 321：GET /evox/equipment/installedSummary 且无 Referer。白侧 3 条
 *     全部带 Referer（搜索引擎与设备内部跳转），黑侧 28 条全部无 Referer；
 *     该接口是 JSON 数据端点，正常用户不会直接访问。
 *   - 376：GET /isapi/streaming/channels/<数字>/picture 且无 Referer/Range/
 *     Icy-Metadata。白侧 2 条五段抓图请求分别带 Referer 或 Range+Icy-Metadata，
 *     黑侧 62 条三个头全缺失。
 *   - 406：GET /insightpluginshowgeneralconfiguration.jspa。单段 41 字节
 *     超过段表 32 字节上限，用末段字面量判定（Jira Insight 插件配置泄露）。
 *   - 451：路径含 tplus/ajaxpro 逗号类名字面量，不限方法。第三段逾 64 字节
 *     且带逗号连接，段序列表无法表达；query 必带 method=CheckMutex、
 *     body 必带 functionTag（用友 T+ AjaxPro 注入）。
 *
 * 322 之外的判据只接受 GET：HEAD 形态在设备族属于正常探测或白侧量产流量。
 *（451 不受此限制：判据本身已含 query/body 双高特异闸门，白侧 0。）
 *
 * @param path    请求路径（数据面为原始未解码路径）。
 * @param method  请求方法。
 * @param query   裸查询串（不含 '?'）。
 * @param headers 请求头表（键为小写）。
 * @param body    请求体；322 用它做 anyconnect 双标记判定。
 * @return 命中则返回对应 endpoint 规则
 */
func matchResidualAdminProbe(path, method, query string, headers map[string]string, body []byte) (OWASPHit, bool) {
	// 451：用友 T+ AjaxPro 注入（不限方法，黑侧样本全为 POST）。第三段是
	// 逗号连接的类名+handler 逾 64 字节，段序列表无法表达；query 必带
	// method=CheckMutex、body 必带 functionTag，双闸门与黑侧 8 条全一致。
	if containsASCIIFold(path, residualTplusAjaxProPath) &&
		containsASCIIFold(query, "method=checkmutex") &&
		len(body) > 0 && containsASCIIFold(string(body), "functiontag") {
		return OWASPHit{Category: CatCmdInject, RuleID: "owasp:endpoint:451", Score: 8, Desc: residualTplusAjaxProDesc}, true
	}
	if strings.EqualFold(method, "POST") && path == "/" && len(body) > 0 {
		text := string(body)
		if containsASCIIFold(text, "config-auth") && containsASCIIFold(text, `type="init"`) {
			return OWASPHit{Category: CatCmdInject, RuleID: "owasp:endpoint:322", Score: 6, Desc: residualAnyConnectDesc}, true
		}
		// 625：XML-RPC 方法枚举打到根路径。169 已覆盖 /xmlrpc.php 端点上的
		// system.* 枚举，但 Nmap 的 http-xmlrpc 脚本把同一信封盲打 /，因此
		// 端点规则无法归因。判据取 XML-RPC 方法名元素 + system 前缀：这是
		// 枚举载荷的固定形态，正常业务不会把方法名元素发到根路径。全量语料
		// 黑 45 条、白侧根路径 0 条；白侧同信封仅出现在真实的 /xmlrpc.php
		// 与 /wp//xmlrpc.php 端点，路径不等于 / 故不受影响。
		if containsASCIIFold(text, "<methodname>system.") {
			return OWASPHit{Category: CatCmdInject, RuleID: "owasp:endpoint:625", Score: 6, Desc: rootXMLRPCMethodDesc}, true
		}
	}
	if !strings.EqualFold(method, "GET") {
		return OWASPHit{}, false
	}
	// 406：Jira Insight 插件配置页。单段 41 字节超过段表 32 字节上限，
	// 用末段字面量 + 根下恰一段（parent 仅含一个 '/'）判定。
	if seg, parent, ok := pathLastSegment(path); ok &&
		strings.Count(parent, "/") == 1 && equalASCIIFold(seg, residualJiraInsightSeg) {
		return OWASPHit{Category: CatPathTrav, RuleID: "owasp:endpoint:406", Score: 5, Desc: residualJiraInsightDesc}, true
	}
	if query != "" &&
		hasASCIIFoldAt(path, 0, "/cgi-bin/luci/;stok=/locale") &&
		containsASCIIFold(query, "form=country") {
		return OWASPHit{Category: CatCmdInject, RuleID: "owasp:endpoint:310", Score: 6, Desc: residualLuciCmdDesc}, true
	}
	if path == "/" && containsASCIIFold(query, "%00{.") {
		return OWASPHit{Category: CatCmdInject, RuleID: "owasp:endpoint:319", Score: 6, Desc: residualTemplateInjectDesc}, true
	}
	if containsASCIIFold(path, residualGraphAPIPath) {
		return OWASPHit{Category: CatPathTrav, RuleID: "owasp:endpoint:320", Score: 6, Desc: residualGraphAPIDesc}, true
	}
	if matchEndpointSegmentsExact(path, residualEvoxSummarySegs) &&
		!endpointHeaderPresent(headers, "referer") {
		return OWASPHit{Category: CatPathTrav, RuleID: "owasp:endpoint:321", Score: 5, Desc: residualEvoxSummaryDesc}, true
	}
	// 376：海康 ISAPI 通道抓图（未授权/凭据枚举）。白侧 2 条五段抓图请求
	// 分别带 Referer 或 Range+Icy-Metadata，黑侧 62 条三个头全缺失。
	// /ISAPI/ContentMgmt/StreamingProxy/... 七段因第二段不是 streaming 排除。
	if matchISAPIPicturePath(path) &&
		!endpointHeaderPresent(headers, "referer") &&
		!endpointHeaderPresent(headers, "range") &&
		!endpointHeaderPresent(headers, "icy-metadata") {
		return OWASPHit{Category: CatCmdInject, RuleID: "owasp:endpoint:376", Score: 5, Desc: residualISAPIPictureDesc}, true
	}
	return OWASPHit{}, false
}

/**
 * matchISAPIPicturePath 判断 path 是否为海康 ISAPI 通道抓图本体：
 * /isapi/streaming/channels/<纯数字>/picture 且恰好五段。
 *
 * 段匹配表只支持整段字面量与单段通配，该判据还要求第 4 段为纯数字、
 * 总段数恰为五，因此单独实现。全程无分配：只保留长度为 5 的段头切片。
 *
 * @param path 请求路径（数据面为原始未解码路径）。
 * @return 形态匹配时为 true
 */
func matchISAPIPicturePath(path string) bool {
	var segs [5]string
	n := 0
	i := 0
	for {
		for i < len(path) && path[i] == '/' {
			i++
		}
		if i >= len(path) {
			break
		}
		start := i
		for i < len(path) && path[i] != '/' {
			i++
		}
		if n >= 5 {
			return false
		}
		seg := path[start:i]
		if j := strings.IndexByte(seg, ';'); j >= 0 {
			seg = seg[:j]
		}
		segs[n] = seg
		n++
	}
	if n != 5 {
		return false
	}
	if !equalASCIIFold(segs[0], "isapi") || !equalASCIIFold(segs[1], "streaming") ||
		!equalASCIIFold(segs[2], "channels") || !equalASCIIFold(segs[4], "picture") {
		return false
	}
	channel := segs[3]
	if len(channel) == 0 || len(channel) > 8 {
		return false
	}
	for k := 0; k < len(channel); k++ {
		if channel[k] < '0' || channel[k] > '9' {
			return false
		}
	}
	return true
}

/**
 * matchEndpointIPv4PortPath 判断路径是否为 /<family>/<ipv4>[:port] 形态。
 *
 * 只做单段字符校验，不做 URL 解码：语料里的攻击形态是裸点分十进制，
 * 解码只会把 %32%33%39 一类变形放进来，扩大不可解释的命中面。端口最多
 * 5 位十进制；IP 每段 1~3 位且不大于 255。
 *
 * prefixes 非空时还要求 host 以其中一个前缀起始（例如 239. / 225.1.8.）。
 * 前缀按 ASCII 折叠比较，调用方只传小写字面量。
 *
 * @param path     请求路径。
 * @param family   路径首段（rtp/udp）。
 * @param prefixes 可选的 host 前缀白名单；空表示不限制。
 * @return 形态匹配且落在前缀约束内时为 true
 */
func matchEndpointIPv4PortPath(path, family string, prefixes []string) bool {
	prefix := "/" + family + "/"
	if len(path) <= len(prefix) || !hasASCIIFoldAt(path, 0, prefix) {
		return false
	}
	host := path[len(prefix):]
	if i := strings.IndexByte(host, ':'); i >= 0 {
		port := host[i+1:]
		if len(port) == 0 || len(port) > 5 {
			return false
		}
		for j := 0; j < len(port); j++ {
			if port[j] < '0' || port[j] > '9' {
				return false
			}
		}
		host = host[:i]
	}
	if !validIPv4DottedQuad(host) {
		return false
	}
	if len(prefixes) == 0 {
		return true
	}
	for _, p := range prefixes {
		if hasASCIIFoldAt(host, 0, p) {
			return true
		}
	}
	return false
}

/**
 * validIPv4DottedQuad 判断 host 是否为严格的点分十进制 IPv4 字面量。
 *
 * 只接受「四段、每段 1-3 位、每段 ≤255」：`225.1.8.`、`225.1.8`、`256.1.1.1`
 * 都不算。段长上限在扫描时即短路，不做整数溢出累积。
 *
 * @param host 待校验的字符串（不含端口与后缀）。
 * @return 合法时返回 true。
 */
func validIPv4DottedQuad(host string) bool {
	octets, value, digits := 0, 0, 0
	for i := 0; i < len(host); i++ {
		c := host[i]
		if c == '.' {
			if digits == 0 || value > 255 {
				return false
			}
			octets++
			value, digits = 0, 0
			continue
		}
		if c < '0' || c > '9' {
			return false
		}
		value = value*10 + int(c-'0')
		digits++
		if digits > 3 {
			return false
		}
	}
	return digits != 0 && value <= 255 && octets == 3
}

/**
 * matchEndpointIPv4PortSuffix 判断 path 是否为「/family/<ipv4>:<port><后缀>」。
 *
 * 端口必须是 1-5 位数字，且端口之后必须还有非空后缀。这是 269 扩展的
 * 第二类判据：语料里白侧 2166 条正常播放请求是 `/rtp/<ip>:<port>?ws=…`
 * （端口后无后缀），3 条带后缀的样本不带 query，因此「带端口 + 非空后缀
 * + 有 query」在全量白侧命中 0。
 *
 * 与 matchEndpointIPv4PortPath 的差异：该函数要求端口后直接结束（纯
 * `ip:port`），本函数要求端口后必须还有内容。
 *
 * @param path   请求路径（数据面为原始未解码路径）。
 * @param family 路径族名（rtp/udp）。
 * @return 形态匹配返回 true。
 */
func matchEndpointIPv4PortSuffix(path, family string) bool {
	prefix := "/" + family + "/"
	if len(path) <= len(prefix) || !hasASCIIFoldAt(path, 0, prefix) {
		return false
	}
	rest := path[len(prefix):]
	colon := strings.IndexByte(rest, ':')
	if colon <= 0 {
		return false
	}
	tail := rest[colon+1:]
	digits := 0
	for digits < len(tail) && tail[digits] >= '0' && tail[digits] <= '9' {
		digits++
	}
	// 端口缺失、超长或已到末尾（纯 ip:port）都不属于本判据。
	if digits == 0 || digits > 5 || digits == len(tail) {
		return false
	}
	return validIPv4DottedQuad(rest[:colon])
}

/**
 * queryHasEchoParam 判断查询串是否存在以 echo+ 起始的参数。
 *
 * amp 边界与 endpointQueryGateMatch 一致：参数名之前必须是查询串首字节或
 * '&'，因此 `xecho+...`、`echoes+...` 都不算。参数值不参与判定——GoAhead
 * 的注入载荷直接拼在参数名之后（`?&echo+<payload>`），值本身不可枚举。
 *
 * @param query 裸查询串（不含 '?'）。
 * @return 存在 echo+ 参数时为 true
 */
func queryHasEchoParam(query string) bool {
	for query != "" {
		pair := query
		if i := strings.IndexByte(pair, '&'); i >= 0 {
			pair, query = pair[:i], query[i+1:]
		} else {
			query = ""
		}
		if hasASCIIFoldAt(pair, 0, "echo+") {
			return true
		}
	}
	return false
}

/**
 * endpointMethodMatches 判断请求方法是否满足规则的方法约束。
 *
 * want 为空表示不限方法（调用方已排除）；want 用 '|' 分隔多方法
 * （511/533/556/560 等分析 7 候选要求 GET/HEAD 或 POST/GET 双收），
 * 任一段相等即通过。逐段手写扫描避免 strings.Split 的分配。
 *
 * @param want 规则方法约束（空、单方法或 '|' 分隔的多方法）。
 * @param got  实际请求方法。
 * @return 满足约束时为 true。
 */
func endpointMethodMatches(want, got string) bool {
	for want != "" {
		part := want
		if i := strings.IndexByte(want, '|'); i >= 0 {
			part, want = want[:i], want[i+1:]
		} else {
			want = ""
		}
		if strings.EqualFold(got, part) {
			return true
		}
	}
	return false
}

/**
 * endpointPathSegmentAt 返回路径中从 0 开始的第 index 个非空段（原始大小写，
 * ';' 截断段参数）。
 *
 * 切段语义与 matchEndpointSegmentsFold/Exact 完全一致：跳过全部空段——这让
 * /wp-content/plugins//wp-planet/readme.txt 与单斜杠形态落到同一段序，
 * 判定通配段豁免表（endpointSegmentDenylistGates）时不会因空段断位偏移。
 *
 * @param path  请求路径。
 * @param index 目标段的 0-based 序号。
 * @return 段切片与存在标记；段不存在时为 ("", false)。
 */
func endpointPathSegmentAt(path string, index int) (string, bool) {
	i := 0
	for idx := 0; ; idx++ {
		for i < len(path) && path[i] == '/' {
			i++
		}
		if i >= len(path) {
			return "", false
		}
		start := i
		for i < len(path) && path[i] != '/' {
			i++
		}
		if idx != index {
			continue
		}
		seg := path[start:i]
		if j := strings.IndexByte(seg, ';'); j >= 0 {
			seg = seg[:j]
		}
		return seg, true
	}
}

/**
 * endpointRuleMatches 判断单条规则是否命中：方法、段序列、通配段豁免表
 * 以及全部闸门。
 *
 * 拆成独立函数是为了让索引命中后的候选遍历只写一遍——规则既可能来自
 * 「首段+次段」两级索引，也可能来自「首段通配」索引，两条路径的闸门语义
 * 必须逐字节一致。
 */
func endpointRuleMatches(rule *sensitiveEndpointRule, path, method, query string, headers map[string]string, body []byte) bool {
	if rule.method != "" && !endpointMethodMatches(rule.method, method) {
		return false
	}
	if endpointExactPathRules[rule.id] {
		if !matchEndpointSegmentsExact(path, rule.segs) {
			return false
		}
	} else if !matchEndpointSegmentsFold(path, rule.segs) {
		return false
	}
	// 通配段业务白名单（581 插件 readme）：命中白名单段的请求是正常业务
	// 枚举，整条规则不命中。段索引取规则段序列中第一个通配段的位置，与
	// 段匹配共用同一份规则定义，避免第二处索引漂移。
	if denylist, has := endpointSegmentDenylistGates[rule.id]; has {
		for w := range rule.segs {
			if rule.segs[w] != endpointWildcardSegment {
				continue
			}
			if seg, ok := endpointPathSegmentAt(path, w); ok {
				for name := range denylist {
					if equalASCIIFold(seg, name) {
						return false
					}
				}
			}
			break
		}
	}
	// 同一路径可能同时挂着无闸门规则与带闸门规则，因此闸门不满足时
	// 由调用方继续看后续候选，不能直接判不命中。
	if fields := endpointBodyGates[rule.id]; len(fields) > 0 {
		if !endpointBodyHasAnyField(body, fields) {
			return false
		}
	}
	if markers := endpointBodyContainsGates[rule.id]; len(markers) > 0 && !endpointBodyContainsAny(body, markers) {
		return false
	}
	if markers, has := endpointBodyContainsAllGates[rule.id]; has && !endpointBodyContainsAll(body, markers) {
		return false
	}
	if markers, has := endpointQueryContainsGates[rule.id]; has && !endpointQueryContainsAny(query, markers) {
		return false
	}
	if markers, has := endpointQueryContainsAllGates[rule.id]; has && !endpointQueryContainsAll(query, markers) {
		return false
	}
	if gates := endpointHeaderGates[rule.id]; len(gates) > 0 && !endpointHeaderHasAny(headers, gates) {
		return false
	}
	if gate, has := endpointQueryGates[rule.id]; has && !endpointQueryGateMatch(query, gate) {
		return false
	}
	if params, has := endpointQueryParamPresentGates[rule.id]; has && !endpointQueryHasParam(query, params) {
		return false
	}
	if name, has := endpointQueryDecodedAttrGates[rule.id]; has && !endpointDecodedQueryHasNonEmptyAttr(query, name) {
		return false
	}
	if marker, has := endpointUserAgentGates[rule.id]; has && !endpointHeaderHasAny(headers, []endpointHeaderGate{{name: "user-agent", contains: marker}}) {
		return false
	}
	if name, has := endpointHeaderPresentGates[rule.id]; has && !endpointHeaderPresent(headers, name) {
		return false
	}
	if gate, has := endpointAuthBasicGates[rule.id]; has && !endpointAuthBasicGateMatch(path, rule.segs, headers, gate) {
		return false
	}
	return true
}

/**
 * endpointQueryGateMatch 判断查询串是否满足闸门。
 *
 * 参数名按 ASCII 折叠精确匹配（`xtype=stb`、`typex=stb` 都不算），值按
 * 原始大小写比较——Ministra 的客户端类型字面量与 ONVIF 的 base64 值都是
 * 大小写敏感的，折叠会改变语义。
 *
 * b64Prefix 非空时按标准 base64 解码参数值（自动补 '='），解码结果以
 * 前缀 ASCII 折叠比较；解码失败即不命中，不做容错猜测。
 */
func endpointQueryGateMatch(query string, gate endpointQueryGate) bool {
	if query == "" || gate.param == "" {
		return false
	}
	for query != "" {
		pair := query
		if i := strings.IndexByte(pair, '&'); i >= 0 {
			pair, query = pair[:i], query[i+1:]
		} else {
			query = ""
		}
		name, value, hasEq := strings.Cut(pair, "=")
		if !hasEq || !equalASCIIFold(name, gate.param) {
			continue
		}
		if gate.b64Prefix != "" {
			if endpointBase64HasPrefix(value, gate.b64Prefix) {
				return true
			}
			continue
		}
		if value == gate.eqValue {
			return true
		}
	}
	return false
}

/**
 * endpointQueryHasParam 判断查询串里是否出现 params 中任一参数名（不看其值）。
 *
 * 参数名按 ASCII 折叠精确匹配，边界与 endpointQueryGateMatch 一致：`xs=1`、
 * `sx=1` 都不算。裸键（`s` 无 '='）不算——语料里的黑样本全部是 `s=<路由>`。
 */
func endpointQueryHasParam(query string, params []string) bool {
	if query == "" || len(params) == 0 {
		return false
	}
	for query != "" {
		pair := query
		if i := strings.IndexByte(pair, '&'); i >= 0 {
			pair, query = pair[:i], query[i+1:]
		} else {
			query = ""
		}
		name, _, hasEq := strings.Cut(pair, "=")
		if !hasEq {
			continue
		}
		for _, param := range params {
			if equalASCIIFold(name, param) {
				return true
			}
		}
	}
	return false
}

/**
 * endpointDecodedQueryHasNonEmptyAttr 判断查询串（先做一轮 URL 解码）中是否
 * 存在 name="非空值" 形式的属性。
 *
 * 仅用于把 XML 整体塞进 query 的设备接口：属性名要求左边界不是字母数字，
 * 避免把 `pppoepwd="x"` 里的 pwd 当成同名属性；值必须在引号内非空，空串
 * （`pwd=""`）是正常的状态读取，不命中。解码失败时按原串判定，不做猜测。
 */
func endpointDecodedQueryHasNonEmptyAttr(query, name string) bool {
	if query == "" || name == "" {
		return false
	}
	if decoded, err := url.QueryUnescape(query); err == nil {
		query = decoded
	}
	// toLowerASCII 保持字节长度不变，非 ASCII 字节原样保留；name 是小写
	// 字面量，因此这里的偏移可直接用于原始 query。
	lower := toLowerASCII(query)
	off := 0
	for off < len(lower) {
		i := strings.Index(lower[off:], name)
		if i < 0 {
			return false
		}
		i += off
		off = i + len(name)
		if i > 0 {
			if c := lower[i-1]; (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') {
				continue
			}
		}
		j := off
		for j < len(lower) && (lower[j] == ' ' || lower[j] == '\t') {
			j++
		}
		if j >= len(lower) || lower[j] != '=' {
			continue
		}
		j++
		for j < len(lower) && (lower[j] == ' ' || lower[j] == '\t') {
			j++
		}
		if j >= len(lower) || lower[j] != '"' {
			continue
		}
		j++
		if j < len(lower) && lower[j] != '"' {
			return true
		}
	}
	return false
}

/**
 * endpointBase64HasPrefix 判断 value 以标准 base64 解码后是否以前缀
 * （ASCII 折叠）起始。
 *
 * 只接受标准字母表（含 '+'、'/'、'='），不做 URL-safe 变体转换：ONVIF
 * 客户端用的就是标准字母表，多接受一种编码只会多一条不可解释的命中面。
 */
func endpointBase64HasPrefix(value, prefix string) bool {
	if value == "" {
		return false
	}
	decoded := make([]byte, base64.StdEncoding.DecodedLen(len(value)))
	n, err := base64.StdEncoding.Decode(decoded, []byte(value))
	if err != nil {
		// 缺少尾部填充是扫描器常见形态（`admin:11\n` 编码后不带 '='），
		// 补足到 4 的倍数后重试一次。
		padded := value + strings.Repeat("=", (4-len(value)%4)%4)
		if padded == value {
			return false
		}
		decoded = make([]byte, base64.StdEncoding.DecodedLen(len(padded)))
		n, err = base64.StdEncoding.Decode(decoded, []byte(padded))
		if err != nil {
			return false
		}
	}
	return hasASCIIFoldAt(string(decoded[:n]), 0, prefix)
}

/**
 * endpointAuthBasicGateMatch 判断 Authorization: Basic 凭据是否满足闸门。
 *
 * marker 为空表示「只要求存在可解码的 Basic 凭据」（Tomcat Manager 爆破
 * 的形态：认证头本身即探测信号）。marker 非空时比较解码后的凭据内容，
 * 按 ASCII 折叠。
 */
func endpointAuthBasicGateMatch(path string, want []string, headers map[string]string, gate endpointAuthBasicGate) bool {
	if gate.exactSegs && !matchEndpointSegmentsExact(path, want) {
		return false
	}
	if len(headers) == 0 {
		return false
	}
	value, ok := headers["authorization"]
	if !ok {
		return false
	}
	const scheme = "basic "
	if len(value) < len(scheme) || !equalASCIIFold(value[:len(scheme)], scheme) {
		return false
	}
	cred := strings.TrimSpace(value[len(scheme):])
	if cred == "" {
		return false
	}
	padded := cred + strings.Repeat("=", (4-len(cred)%4)%4)
	decoded := make([]byte, base64.StdEncoding.DecodedLen(len(padded)))
	n, err := base64.StdEncoding.Decode(decoded, []byte(padded))
	if err != nil {
		return false
	}
	if gate.marker == "" {
		return n > 0
	}
	return containsASCIIFold(string(decoded[:n]), gate.marker)
}

// endpointBodyHasAnyField 判断请求体里是否存在 fields 中的任一字段名。
func endpointBodyHasAnyField(body []byte, fields []string) bool {
	for _, name := range fields {
		if endpointBodyHasField(body, name) {
			return true
		}
	}
	return false
}

func endpointBodyContainsAny(body []byte, markers []string) bool {
	if len(body) == 0 {
		return false
	}
	text := string(body)
	for _, marker := range markers {
		if containsASCIIFold(text, marker) {
			return true
		}
	}
	return false
}

/**
 * endpointBodyContainsAll 判断请求体是否同时命中全部标记（AND 语义）。
 *
 * 标记一律为小写字面量，按 ASCII 折叠比较。空标记表视为不命中：调用方
 * 只在表项存在时才走到这里，空表说明登记有误，按不命中处理更安全。
 *
 * @param body    请求体。
 * @param markers 必须全部出现的标记表。
 * @return 全部标记都出现时为 true。
 */
func endpointBodyContainsAll(body []byte, markers []string) bool {
	if len(body) == 0 || len(markers) == 0 {
		return false
	}
	text := string(body)
	for _, marker := range markers {
		if !containsASCIIFold(text, marker) {
			return false
		}
	}
	return true
}

/**
 * endpointQueryContainsAny 判断查询串是否含任一标记（OR 语义）。
 *
 * 标记一律为小写字面量，按 ASCII 折叠比较。
 *
 * @param query   裸查询串（不含 '?'）。
 * @param markers 候选标记表。
 * @return 命中任一时为 true。
 */
func endpointQueryContainsAny(query string, markers []string) bool {
	if query == "" || len(markers) == 0 {
		return false
	}
	for _, marker := range markers {
		if containsASCIIFold(query, marker) {
			return true
		}
	}
	return false
}

/**
 * endpointQueryContainsAll 判断查询串是否同时含全部标记（AND 语义）。
 *
 * @param query   裸查询串（不含 '?'）。
 * @param markers 必须全部出现的标记表。
 * @return 全部标记都出现时为 true。
 */
func endpointQueryContainsAll(query string, markers []string) bool {
	if query == "" || len(markers) == 0 {
		return false
	}
	for _, marker := range markers {
		if !containsASCIIFold(query, marker) {
			return false
		}
	}
	return true
}

func endpointHeaderHasAny(headers map[string]string, gates []endpointHeaderGate) bool {
	if len(headers) == 0 {
		return false
	}
	for _, gate := range gates {
		value, ok := headers[gate.name]
		if ok && containsASCIIFold(value, gate.contains) {
			return true
		}
	}
	return false
}

// endpointHeaderPresent 判断请求头里是否存在给定的头名（大小写不敏感）。
//
// 用于「某个产品协议头出现即命中」的闸门（endpointHeaderPresentGates）：
// 这类头部只由攻击工具或目标部署生成，正常浏览器请求不会携带。相比
// endpointHeaderHasAny 的「值含标记」语义，这里只需头名存在、不看值。
func endpointHeaderPresent(headers map[string]string, name string) bool {
	if _, ok := headers[name]; ok {
		return true
	}
	for k := range headers {
		if strings.EqualFold(k, name) {
			return true
		}
	}
	return false
}

/**
 * endpointBodyHasField 判断 form-urlencoded 请求体里是否存在名为 name 的字段。
 *
 * 只比较字段名，不看待其值：这些字段的值在黑侧随样本恒定、在白侧根本不出
 * 现，判别力全部来自字段名本身。
 *
 * 边界口径与 hasCiscoTunnelGroupQuery 一致：name 之前必须是请求体首字节或
 * '&'，之后必须紧跟 '='。因此 `xverifyCert=1`、`verifyCertx=1` 与裸键
 * `verifyCert` 都不算命中——少认一种形态只少一条命中面，不会引入误报。
 *
 * 只扫描传入的字节，不做 URL 解码：字段名在这四个产品的表单里都是裸 ASCII，
 * 解码只会把 `%76erifyCert` 一类绕过放进来，而攻击者要绕过的是端点探测本身，
 * 用编码字段名反而暴露更强的攻击意图（属于主扫描的覆盖范围）。
 */
func endpointBodyHasField(body []byte, name string) bool {
	n := len(name)
	if n == 0 || len(body) == 0 {
		return false
	}
	for start := 0; start < len(body); {
		// start 处是一对的起点：请求体首字节，或上一个 '&' 之后。
		if start+n < len(body) && body[start+n] == '=' && string(body[start:start+n]) == name {
			return true
		}
		i := start
		for i < len(body) && body[i] != '&' {
			i++
		}
		if i >= len(body) {
			return false
		}
		start = i + 1
	}
	return false
}

// foldPathSegment 把 path[start:i] 折叠为小写写入 dst，并返回写入长度。
//
// 折叠时截断到段内第一个 ';'：Tomcat、Spring 等容器把 ';' 之后当作路径参数
// （matrix parameter），端点名在 ';' 之前，因此 `/dana-na;a=b` 与 `/dana-na`
// 在端点语义上等价。语料实测 9453 条含分号样本中，仅因该归一化新增的命中为
// 0（黑 0 / 白 0），即它不引入新误报，只补齐 `;jsessionid=` 一类变形。
//
// dst 容量由调用方保证不小于 i-start；返回 0 表示段名为空（如 `/;a=b`）。
func foldPathSegment(seg string, dst []byte) int {
	if j := strings.IndexByte(seg, ';'); j >= 0 {
		seg = seg[:j]
	}
	for j := 0; j < len(seg); j++ {
		c := seg[j]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		dst[j] = c
	}
	return len(seg)
}

/**
 * firstTwoPathSegments 取出路径的前两段，各折叠为小写后写入调用方提供的
 * 栈上缓冲区，并返回两段长度（第二段不存在时 nextLen 为 0）。
 *
 * 缓冲区由调用方持有，避免返回值逃逸到堆。任一段超过 maxEndpointSegmentBytes
 * 时返回 ok=false：超长段不可能是表中的端点。
 */
func firstTwoPathSegments(path string, firstBuf, secondBuf *[maxEndpointSegmentBytes]byte) (firstLen, secondLen int, ok bool) {
	i, n := 0, 0
	for n < 2 {
		for i < len(path) && path[i] == '/' {
			i++
		}
		if i >= len(path) {
			break
		}
		start := i
		for i < len(path) && path[i] != '/' {
			i++
		}
		if i-start > maxEndpointSegmentBytes {
			return 0, 0, false
		}
		dst := firstBuf[:]
		if n == 1 {
			dst = secondBuf[:]
		}
		l := foldPathSegment(path[start:i], dst)
		if l == 0 {
			// 空段名（`/;a=b`）不可能是表中端点。
			return 0, 0, false
		}
		if n == 0 {
			firstLen = l
		} else {
			secondLen = l
		}
		n++
	}
	if n == 0 {
		return 0, 0, false
	}
	return firstLen, secondLen, true
}

/**
 * firstPathSegmentFold 取出路径首段并折叠为小写，供两级索引不可用时的
 * 首段兜底查找使用。
 *
 * 首段超过 maxEndpointSegmentBytes 或为空时返回 found=false：规则表首段
 * 最长 21 字节，超长或空首段不可能命中任何规则。返回的 string 只在这条
 * 罕见兜底路径上使用，一次分配可接受。
 *
 * @param path 请求路径（数据面为原始未解码路径）。
 * @param buf  调用方提供的栈上缓冲区。
 * @return 折叠后的首段、字节长度与是否有效
 */
func firstPathSegmentFold(path string, buf *[maxEndpointSegmentBytes]byte) (string, int, bool) {
	i := 0
	for i < len(path) && path[i] == '/' {
		i++
	}
	if i >= len(path) {
		return "", 0, false
	}
	start := i
	for i < len(path) && path[i] != '/' {
		i++
	}
	if i-start > maxEndpointSegmentBytes {
		return "", 0, false
	}
	l := foldPathSegment(path[start:i], buf[:])
	if l == 0 {
		return "", 0, false
	}
	return string(buf[:l]), l, true
}

/**
 * matchEndpointSegmentsFold 判断 want 是否为 path 的段序列前缀。
 *
 * 按 '/' 切段并跳过空段，使 `/a//b`、`//a/b` 与 `/a/b` 等价：语料中大量探测
 * 样本使用双斜杠前缀（例如 `//crumbIssuer/api/xml`），而 Tomcat、Spring 等
 * 容器同样把重复斜杠归一为单斜杠，因此这是端点语义上的等价形式，不是绕过面。
 *
 * want 全部为小写字面量，逐段做 ASCII 折叠比较，不分配。
 */
/**
 * matchEndpointSegmentsExact 判断 path 的段序列与 want 完全相等（不像
 * matchEndpointSegmentsFold 那样只做前缀匹配）：/manager/html/manager
 * 不算命中 /manager/html。按 '/' 切段并跳过空段，逐段 ASCII 折叠比较。
 *
 * want 中等于 endpointWildcardSegment 的段匹配任意单个非空段（与
 * matchEndpointSegmentsFold 语义一致）：579/568/581/500/512 这些分析 7
 * 候选同时要求「段数精确」与「某段任意」，例如
 * /__api__/v1/logon/<HEX32>/authenticate 必须是恰好五段。
 * 空段已被跳过，因此通配段只表示「该位置存在一段」。其余段为小写字面量。
 */
func matchEndpointSegmentsExact(path string, want []string) bool {
	i := 0
	for w := range want {
		for i < len(path) && path[i] == '/' {
			i++
		}
		if i >= len(path) {
			return false
		}
		start := i
		for i < len(path) && path[i] != '/' {
			i++
		}
		seg := path[start:i]
		if j := strings.IndexByte(seg, ';'); j >= 0 {
			seg = seg[:j]
		}
		if want[w] == endpointWildcardSegment {
			continue
		}
		if !equalASCIIFold(seg, want[w]) {
			return false
		}
	}
	// 剩余部分必须为空或全为 '/'
	for i < len(path) && path[i] == '/' {
		i++
	}
	return i == len(path)
}

/**
 * matchEndpointSegmentsFold 判断 want 是否为 path 的段序列前缀。
 *
 * 按 '/' 切段并跳过空段，使 `/a//b`、`//a/b` 与 `/a/b` 等价：语料中大量探测
 * 样本使用双斜杠前缀（例如 `//crumbIssuer/api/xml`），而 Tomcat、Spring 等
 * 容器同样把重复斜杠归一为单斜杠，因此这是端点语义上的等价形式，不是绕过面。
 *
 * want 中等于 endpointWildcardSegment 的段匹配任意非空段（空段已被跳过，
 * 因此只表示「该位置存在一段」）。其余段全部为小写字面量，逐段做 ASCII
 * 折叠比较，不分配。
 */
func matchEndpointSegmentsFold(path string, want []string) bool {
	i := 0
	for w := range want {
		for i < len(path) && path[i] == '/' {
			i++
		}
		if i >= len(path) {
			return false
		}
		start := i
		for i < len(path) && path[i] != '/' {
			i++
		}
		if want[w] == endpointWildcardSegment {
			continue
		}
		seg := path[start:i]
		if j := strings.IndexByte(seg, ';'); j >= 0 {
			seg = seg[:j]
		}
		if !equalASCIIFold(seg, want[w]) {
			return false
		}
	}
	return true
}

// dashedIPv4Pattern 匹配「点分 IP 的四段被横线连接」的文件名片段，
// 例如 172-104-41-106。
//
// 真实业务的静态资源与下载文件名不会出现四段纯数字用横线连接，这是扫描器
// 把 IP 的 `.` 换成 `-` 以便拼进主机名/文件名时的独有形态。
var dashedIPv4Pattern = regexp.MustCompile(`[0-9]{1,3}-[0-9]{1,3}-[0-9]{1,3}-[0-9]{1,3}`)

/**
 * matchIPLookupBackupProbe 判定「IP 反查域名后的备份文件爆破探测」。
 *
 * 攻击链是先对目标 IP 做 PTR 反查拿到主机名，再把「点分 IP 转横线」与
 * `com`/`ip`/云厂商 PTR 片段随机拼接，挂上备份后缀（.old/.bak/.sql/.rar/
 * .zip/.Nz）逐个试探。这类请求全部由 [a-z0-9-_.~] 构成，会被
 * isCleanPathTarget 判为干净路径而在主扫描入口放行。
 *
 * 判据（GET/HEAD，末段，大小写不敏感）：
 *   - 末段含云厂商 PTR 片段 `linodeusercontent`；
 *   - 或末段含四段横线点分 IP。
 *
 * 语料口径（全量 141077 条）：两条判据并集命中黑侧 470 条、白侧 0 条，
 * 且 470 条全部是 GET。点分 IP（用 `.` 连接）刻意不收：黑 2581 / 白 2255，
 * 真实业务大量以 IP 直连访问。`.old` 后缀本身也不收：白侧 2 条
 * `/wp-config.php.OLD` 是真实站点文件。
 *
 * 与 209 同一位置、同一原因：判据是末段片段而不是段序列，只能放在索引
 * 查找之后做兜底，既有端点命中保持原归因。先做零分配的廉价短路，只有末段
 * 含 `-` 时才走正则——静态资源请求占端点兜底的绝大多数，不应为此付正则开销。
 *
 * @param path   请求路径（数据面为原始未解码路径）。
 * @param method 请求方法。
 * @return 命中则返回对应 endpoint 规则
 */
func matchIPLookupBackupProbe(path, method string) (OWASPHit, bool) {
	if !strings.EqualFold(method, "GET") && !strings.EqualFold(method, "HEAD") {
		return OWASPHit{}, false
	}
	seg, _, ok := pathLastSegment(path)
	if !ok {
		return OWASPHit{}, false
	}
	hit := containsASCIIFold(seg, "linodeusercontent")
	if !hit && strings.IndexByte(seg, '-') >= 0 {
		hit = dashedIPv4Pattern.MatchString(seg)
	}
	if !hit {
		return OWASPHit{}, false
	}
	return OWASPHit{Category: CatPathTrav, RuleID: "owasp:endpoint:613", Score: 6, Desc: ipLookupBackupDesc}, true
}

// 已知 CVE 利用端点探测的说明常量（入口发射与规则目录登记共用）。
const (
	cveCactiPolldataDesc   = "Cacti remote_agent 未授权命令执行探测（CVE-2022-46169）"
	cveZTEExportLogDesc    = "中兴设备 Export_Log 接口路径注入探测"
	cveXXLJobRunDesc       = "XXL-Job 执行器未授权任务提交"
	cveEOfficeAuthMobiDesc = "泛微 e-office 未授权会话获取探测"
)

// sensitiveCIAndAppConfigNames 是「配置/持续集成文件直链下载」的精确末段集合。
//
// 全量子请求回放口径（268507 条子请求）：下列每个末段在**白侧总条数均为 0**，
// 黑侧合计 291 条当前未被任何规则终止。
//
// 第二批（`_temp_view`、`development.yml`、`settings.yml`、`local.yml`、
// `serverless.yml`、`docker-compose.dev.yml`、`docker-compose.override.yml`、
// `env.backup`、`wp-config`）同样是正常请求行、白侧 0：`_temp_view` 是
// ThinkCMF 模板包含漏洞的固定落点（`/<随机目录>/_temp_view?limit=20`），
// `wp-config` 是 wp-config.php 被截断后的裸名探测，其余是 CI/编排配置文件。
//
// 刻意不收的同名/近名形态（均有白侧未终止样本）：
//   - `swagger.yaml`（白 1）、`credentials` 裸名（白 59）；
//   - `docker-compose.yml`、`application.yml`（黑侧已被既有规则全部拦下，
//     新增只会造成重复归因）；
//   - `config.yml`（白 35）、`settings.ini`（白 18）、`api-config.ini`（白 54）、
//     `.gitlab-ci.yml`（白 58）、`laravel.log`（白 65）、
//     `connectionstrings.config`（白 50）、`php.ini`（白 316）、
//     `sitemap.xml`（白 21）、`robots.txt`（白 13）、`license.txt`（白 4）、
//     `wlwmanifest.xml`（白 53）。
//
// iter28 扩展的第二批末段同样白侧总条数 0、黑侧未拦截合计 64 条，按同一
// 精确末段口径收录；`application.conf` 因白侧存在 8 条含该子请求的探测流而
// 排除，`wp-config-backup` 因更早的 225 已覆盖而排除（避免重复归因）。
var sensitiveCIAndAppConfigNames = [...]string{
	"swagger.yml", "keys.yml", "appsettings.yml",
	"application-dev.yml", "application-prod.yml", "application-test.yml",
	"stages.yml", "application.ini", "conf.py", "credentials.yml",
	"_temp_view", "development.yml", "settings.yml", "local.yml",
	"serverless.yml", "docker-compose.dev.yml", "docker-compose.override.yml",
	"env.backup", "wp-config",
	// 数据库/Web 服务器/日志/路由配置与 CI 编排文件（iter28 扩展）。
	// 全量子请求回放口径（268507 条子请求）：下列末段白侧总条数均为 0，
	// 黑侧未拦截合计 64 条（括号内为「黑总数/未拦截数」）：
	// db.yml（10/10）、db.config（10/10）、access.log（10/10，末段精确匹配，
	// false_positive_access.log 等变体不在表内）、nginx.conf（12/7，其余 5 条
	// 已由更早的 endpoint:540 命中）、httpd.conf（7/7）、bitbucket-pipelines.yml
	// （5/5）、env.test.ini（5/5）、env.config（5/5）、routes.ini（5/5）。
	// 这些都是可通过直链下载的部署期配置、日志文件，正常业务不会把该末段作为
	// 静态资源暴露。
	//
	// 刻意不收的两种形态：
	//   - `application.conf`：黑侧 7 条（未拦截 7），但白侧另有 8 条 256 子请求
	//     的配置探测流含 `GET /application.conf` 子请求（回放器按 256 上限截断
	//     未进入诊断输出），收录会造成白侧误报；
	//   - `wp-config-backup`：黑侧 10 条未拦截，但更早的 endpoint:225
	//     （sensitiveWPConfigNames）已覆盖该末段，收录只会造成重复归因。
	"db.yml", "db.config",
	"access.log", "nginx.conf", "httpd.conf",
	"bitbucket-pipelines.yml", "env.test.ini", "env.config", "routes.ini",
}

/**
 * matchCIAndAppConfigFile 判定「配置/持续集成文件直链下载探测」。
 *
 * 这些文件名全部由 [a-z0-9-_.] 构成，会被 isCleanPathTarget 判为干净路径而在
 * 主扫描入口放行；同时它们不出现在 209/225 的后缀表里，属于规则库空白。
 *
 * 用精确末段而不是后缀匹配：`conf.py`、`stages.yml` 这类名字单独作为后缀
 * 会命中大量业务文件，而精确匹配的误报面在语料上为 0。
 *
 * @param path 请求路径（数据面为原始未解码路径）。
 * @return 命中则返回 619。
 */
func matchCIAndAppConfigFile(path string) (OWASPHit, bool) {
	seg, _, ok := pathLastSegment(path)
	if !ok {
		return OWASPHit{}, false
	}
	for _, name := range sensitiveCIAndAppConfigNames {
		if equalASCIIFold(seg, name) {
			return OWASPHit{Category: CatPathTrav, RuleID: "owasp:endpoint:619", Score: 6, Desc: ciAndAppConfigFileDesc}, true
		}
	}
	return OWASPHit{}, false
}

/**
 * matchUnresolvedScannerPlaceholder 判定「扫描器未替换占位符探测」。
 *
 * 批量扫描工具在把目标列表灌进请求模板时，会把 `%RAND%` 这类占位符替换成
 * 随机串；一旦替换环节失败，请求里就会原样出现 `%RAND%`（`/play/%RAND%-1-1.html`、
 * `http://host/%RAND%/` 等）。真实业务流量不会包含这个字面量。
 *
 * 全量子请求回放口径：黑侧 39 条、白侧 0 条。
 *
 * @param path 请求路径（数据面为原始未解码路径，绝对 URI 形式的 path 段也在内）。
 * @return 命中则返回 620。
 */
func matchUnresolvedScannerPlaceholder(path string) (OWASPHit, bool) {
	if !containsASCIIFold(path, "%rand%") {
		return OWASPHit{}, false
	}
	return OWASPHit{Category: CatPathTrav, RuleID: "owasp:endpoint:620", Score: 6, Desc: unresolvedPlaceholderDesc}, true
}

// knownWebshellToolFiles 是 JexBoss 与常见 JSP Webshell 工具写出的固定文件名
// 集合，按路径末段精确匹配（大小写不敏感）。
//
// 这些文件名由工具自动生成、不是站点业务资源：JexBoss 的 jexws*/jexinv* 是
// JBoss 反序列化利用后的命令执行 Webshell，fxcodeshell.jsp 是同类管理面板。
// 全量子请求回放口径：jexws3.jsp 黑 15（其中未拦截 7）、jexinv3.jsp 黑 12（6）、
// jexws4.jsp 黑 9（1）、fxcodeshell.jsp 黑 4（2），白侧总条数均为 0；
// jexws.jsp 黑 5、jexinv4.jsp 黑 5 均已被既有规则拦下，这里一并收敛归因。
var knownWebshellToolFiles = [...]string{
	"jexws.jsp", "jexws3.jsp", "jexws4.jsp",
	"jexinv.jsp", "jexinv3.jsp", "jexinv4.jsp",
	"fxcodeshell.jsp",
}

/**
 * matchKnownWebshellToolFile 判定「访问已知 Webshell 工具固定文件名」。
 *
 * 判据是末段精确匹配工具生成的文件名，不是后缀或关键字：正常业务不会把
 * 文件命名为 jexws3.jsp/fxcodeshell.jsp。放在端点兜底的末尾，既有规则命中
 * 保持原归因。
 *
 * @param path 请求路径（数据面为原始未解码路径）。
 * @return 命中则返回 621。
 */
func matchKnownWebshellToolFile(path string) (OWASPHit, bool) {
	seg, _, ok := pathLastSegment(path)
	if !ok {
		return OWASPHit{}, false
	}
	for _, name := range knownWebshellToolFiles {
		if equalASCIIFold(seg, name) {
			return OWASPHit{Category: CatWebshell, RuleID: "owasp:endpoint:621", Score: 8, Desc: webshellToolFileDesc}, true
		}
	}
	return OWASPHit{}, false
}

/**
 * matchCircleCIConfigDirProbe 判定 CircleCI 配置/密钥目录下的 YAML 文件直读。
 *
 * CircleCI 把流水线配置与上下文密钥放在仓库根目录的 `.circleci/` 下
 * （`config.yml`、`configs/<env>.yml`、`context/secrets.yml`）。该目录不是
 * 任何站点的静态资源目录，正常业务不会通过 HTTP 直链下载；命中即信息泄露。
 *
 * 判据（GET/HEAD，首段等于 `.circleci`，末段以 .yml/.yaml 结尾）：
 * 首段用段序列前缀判定，因此 `//.circleci/...` 等重复斜杠形态同样命中；
 * 末段扩展名限制避免把 `.circleci/` 下其它被误放的资源一并拦截。
 *
 * 全量子请求回放口径：黑侧 20 条（`config.yml` 18、`configs/production.yml` 1、
 * `context/secrets.yml` 1），白侧总条数 0。
 *
 * @param path   请求路径（数据面为原始未解码路径）。
 * @param method 请求方法。
 * @return 命中则返回 622。
 */
func matchCircleCIConfigDirProbe(path, method string) (OWASPHit, bool) {
	if !strings.EqualFold(method, "GET") && !strings.EqualFold(method, "HEAD") {
		return OWASPHit{}, false
	}
	if !matchEndpointSegmentsFold(path, []string{".circleci"}) {
		return OWASPHit{}, false
	}
	seg, _, ok := pathLastSegment(path)
	if !ok {
		return OWASPHit{}, false
	}
	if !hasASCIIFoldSuffix(seg, ".yml") && !hasASCIIFoldSuffix(seg, ".yaml") {
		return OWASPHit{}, false
	}
	return OWASPHit{Category: CatPathTrav, RuleID: "owasp:endpoint:622", Score: 6, Desc: circleCIConfigDirDesc}, true
}

// wpTinyMCEAssetSuffix 是 WordPress tinymce 压缩脚本的固定多段后缀。520 用
// 四段序列只收本体；扫描器把 WordPress 装在子目录时会在前面拼上探测到的
// 目录（/phpMyAdmin/、/wp/、/wcm/ 等），段数随目标变化，只能用后缀判定。
const wpTinyMCEAssetSuffix = "/wp-includes/js/tinymce/wp-tinymce.js.gz"

/**
 * matchWPTinyMCEAssetPrefix 判定带任意目录前缀的 WordPress tinymce 脚本枚举。
 *
 * 本体 `/wp-includes/js/tinymce/wp-tinymce.js.gz` 已由 520 命中，这里只处理
 * 前面多出若干段的形态：路径长度必须大于后缀长度，且以该后缀结尾。
 * 大小写不敏感，与 520 的段折叠口径一致。
 *
 * 全量子请求回放口径：黑侧 37 条（/phpMyAdmin 14、/phpmyadmin 12、/wcm 11），
 * 白侧总条数 0；本体 22 条已由 520 拦截，不与本规则重复归因。
 *
 * @param path   请求路径（数据面为原始未解码路径）。
 * @param method 请求方法。
 * @return 命中则返回 623。
 */
func matchWPTinyMCEAssetPrefix(path, method string) (OWASPHit, bool) {
	if !strings.EqualFold(method, "GET") {
		return OWASPHit{}, false
	}
	if len(path) <= len(wpTinyMCEAssetSuffix) {
		return OWASPHit{}, false
	}
	if !equalASCIIFold(path[len(path)-len(wpTinyMCEAssetSuffix):], wpTinyMCEAssetSuffix) {
		return OWASPHit{}, false
	}
	return OWASPHit{Category: CatPathTrav, RuleID: "owasp:endpoint:623", Score: 6, Desc: wpTinyMCEAssetPrefixDesc}, true
}

/**
 * matchKnownCVEExploitProbe 判定四个「端点 + 参数/方法」可精确描述的已知
 * CVE 利用探测。四条判据在全量语料上均为白侧 0 命中，且都与同端点的良性
 * 请求可分——因此不需要走观察登记表。
 *
 * 逐条判据与语料口径（全量 141077 条）：
 *   - Cacti remote_agent（614）：GET/HEAD + 末段 remote_agent.php + query 同时
 *     含 action=polldata、poller_id、host_id。黑 6 / 白 0。白侧 2 条分别是
 *     双斜杠形式的裸端点和只有 action=polldata 的版本，都不满足三元组。
 *   - 中兴 Export_Log（615）：GET/HEAD + 首段 export_log + query 含
 *     /etc/passwd。黑 8 / 白 0。裸 /Export_Log 的其余黑样本探的是
 *     zcfg_config.json，与白侧同名白样本无法区分，故不收。
 *   - 泛微 e-office auth_mobi（616）：GET/HEAD + 末段 auth_mobi.php + query
 *     含 isavatar=1 与 uid=。黑 2 / 白 0。
 *   - XXL-Job 执行器（617）：POST + 末段 run。黑 25 / 白 0。语料中没有
 *     任何 POST /run 的良性请求；该端点是 XXL-Job 的固定提交入口，
 *     默认拦截、可覆盖为观察。
 *
 * 反向代理可能把 //remote_agent.php 归一化后再转发，因此用末段而不是首段
 * 判定 614；615 必须用首段，因为 /Export_Log?<绝对路径> 的 query 本身就是
 * 被注入的路径，末段不可靠。
 *
 * @param path   请求路径（数据面为原始未解码路径）。
 * @param method 请求方法。
 * @param query  裸查询串（不含 '?'）。
 * @return 命中则返回对应 endpoint 规则
 */
func matchKnownCVEExploitProbe(path, method, query string) (OWASPHit, bool) {
	isGet := strings.EqualFold(method, "GET") || strings.EqualFold(method, "HEAD")
	if isGet {
		if seg, _, ok := pathLastSegment(path); ok {
			switch {
			case equalASCIIFold(seg, "remote_agent.php"):
				if containsASCIIFold(query, "action=polldata") &&
					containsASCIIFold(query, "poller_id") &&
					containsASCIIFold(query, "host_id") {
					return OWASPHit{Category: CatCmdInject, RuleID: "owasp:endpoint:614", Score: 8, Desc: cveCactiPolldataDesc}, true
				}
			case equalASCIIFold(seg, "auth_mobi.php"):
				if containsASCIIFold(query, "isavatar=1") && containsASCIIFold(query, "uid=") {
					return OWASPHit{Category: CatPathTrav, RuleID: "owasp:endpoint:616", Score: 6, Desc: cveEOfficeAuthMobiDesc}, true
				}
			}
		}
		if equalASCIIFold(pathFirstSegment(path), "export_log") && containsASCIIFold(query, "/etc/passwd") {
			return OWASPHit{Category: CatCmdInject, RuleID: "owasp:endpoint:615", Score: 8, Desc: cveZTEExportLogDesc}, true
		}
	}
	if strings.EqualFold(method, "POST") {
		if seg, _, ok := pathLastSegment(path); ok && equalASCIIFold(seg, "run") {
			return OWASPHit{Category: CatCmdInject, RuleID: "owasp:endpoint:617", Score: 8, Desc: cveXXLJobRunDesc}, true
		}
	}
	return OWASPHit{}, false
}

// sensitivePHPInfoBackupSuffixes 是 phpinfo 页面「点号分隔」备份后缀表。
//
// 语料口径（全量 141077 条）：末段以 phpinfo 开头且以本表后缀结尾的样本
// 黑 13 / 白 0。裸 `phpinfo.php`（黑 4 / 白 148）与 `phpinfo`（白 44）刻意
// 不收——真实站点会暴露 phpinfo 页面，裸端点没有可利用性的区分度；只有
// 备份变体才是扫描器在找「被遗留的旧版本」。
// `.dist`（白 1）/`.html`（白 1）/`.txt`（白 1）/`.orig`（白 1）同为白侧
// 真实文件，全部排除。
var sensitivePHPInfoBackupSuffixes = []string{".save", ".inc", ".backup", ".temp", ".bak", ".old"}

/**
 * matchPHPInfoBackupFile 判断末段是否是 phpinfo 页面的备份变体。
 *
 * @param seg 路径末段（大小写不敏感）。
 * @return 命中返回 true。
 */
func matchPHPInfoBackupFile(seg string) bool {
	if !hasASCIIFoldPrefix(seg, "phpinfo") {
		return false
	}
	for _, suffix := range sensitivePHPInfoBackupSuffixes {
		if len(seg) > len(suffix) && equalASCIIFold(seg[len(seg)-len(suffix):], suffix) {
			return true
		}
	}
	return false
}
