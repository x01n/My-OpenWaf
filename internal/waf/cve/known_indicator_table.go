package cve

// cveKnownIndicatorPrefixes 是 hasCVEKnownIndicator 的全部判定前缀，
// 按 (首字节, 次字节) 排序后连续存放，供两级闸门定位候选区间。
// 由 detector.go 原 switch 分支机械提取，语义与原逐条 hasPrefixAt 等价。
var cveKnownIndicatorPrefixes = [...]string{
	"\"alg\":\"none",
	"#_member",
	"$1$2",
	"$and",
	"$gt",
	"$ne",
	"$or",
	"$regex",
	"$where",
	"%0d%0a",
	"%2e%2e",
	"%252e",
	"%ad",
	"%c0%af",
	"%ef%bc%8f",
	")(|",
	")(uid=",
	"+adw-",
	"../",
	"..\\",
	"....//",
	"/.env",
	"/.git/config",
	"/.htaccess",
	"/.htpasswd",
	"/.ds_store",
	"/.svn/entries",
	"/application.properties",
	"/app/rest/users;.jsp",
	"/cgi-bin/",
	"/database.yml",
	"/etc/passwd",
	"/etc/shadow",
	"/hax?",
	"/jnlpjars/",
	"/sys/dict/loadtreedata",
	"/sys/duplicate/check",
	"/sys/user/querysysuser",
	"/settings.py",
	"/wp-config.php",
	"/web.config",
	"0x",
	"169.254.169.254",
	"<!doctype",
	"<!entity",
	"<dynamic-proxy>",
	"<sorted-set>",
	"@fs/",
	"@type",
	"__proto__",
	"actuator/gateway",
	"actioncontext",
	"addresponseheader",
	"authhash",
	"aws4-hmac-sha256",
	"cgi-bin/fwbcgi",
	"cgiinfo",
	"charset=utf-7",
	"charset=utf-16",
	"charset=utf-32",
	"child_process",
	"class.forname",
	"classloader",
	"constructor",
	"content-length",
	"customcss",
	"deploywebpackage.do",
	"developmentserver",
	"diagnostic.cgi",
	"eval-stdin",
	"expression=",
	"file://",
	"garequestaction=activate",
	"getruntime",
	"globalprotect",
	"graphql",
	"hostcheck_validate",
	"hostname",
	"http://",
	"https://",
	"ifconfig",
	"introspection",
	"invokefunction",
	"ipconfig",
	"iso-2022-jp",
	"java.lang.runtime",
	"javax.faces.viewstate",
	"javax.naming",
	"jdbc:",
	"jndi:",
	"json-patch+json",
	"ldap://",
	"ldaps://",
	"loginok.html",
	"metadata.google",
	"metadatauploader",
	"multipart/form-data",
	"net user",
	"objectclass=",
	"ognl",
	"php://",
	"ping.cgi",
	"priorityqueue",
	"processbuilder",
	"psemhub",
	"raw??",
	"react-server-dom-webpack",
	"reflect.method",
	"rememberme=",
	"rmi://",
	"scriptengine",
	"serializ",
	"server actions",
	"shift-jis",
	"signout.aspx",
	"solrsearch",
	"spinstall0.aspx",
	"swupdatefileuploader",
	"syscmd.cgi",
	"systeminfo",
	"themeeditor",
	"toolshell",
	"toolpane.aspx",
	"transfer-encoding",
	"uname",
	"unlicensed.xhtml",
	"validate/code",
	"valuestack",
	"webinterface/function",
	"whoami",
	"x-middleware",
}

// cveKnownIndicatorGroup 描述某一首字节对应的候选前缀区间与次字节位图。
type cveKnownIndicatorGroup struct {
	lo, hi int16
	second [4]uint64
}

// cveKnownIndicatorStarts 标记「可能作为任一前缀首字节」的字节。
var cveKnownIndicatorStarts = [4]uint64{
	0x1003ca3c00000000,
	0x01fdf7fa80000001,
	0x0000000000000000,
	0x0000000000000000,
}

// cveKnownIndicatorGroups 以首字节为下标的候选区间表；
// 未登记首字节的槽位为空区间，调用方先由 cveKnownIndicatorStarts 过滤。
var cveKnownIndicatorGroups [256]cveKnownIndicatorGroup

func init() {
	cveKnownIndicatorGroups[34] = cveKnownIndicatorGroup{lo: 0, hi: 1, second: [4]uint64{0x0000000000000000, 0x0000000200000000, 0x0000000000000000, 0x0000000000000000}}
	cveKnownIndicatorGroups[35] = cveKnownIndicatorGroup{lo: 1, hi: 2, second: [4]uint64{0x0000000000000000, 0x0000000080000000, 0x0000000000000000, 0x0000000000000000}}
	cveKnownIndicatorGroups[36] = cveKnownIndicatorGroup{lo: 2, hi: 9, second: [4]uint64{0x0002000000000000, 0x0084c08200000000, 0x0000000000000000, 0x0000000000000000}}
	cveKnownIndicatorGroups[37] = cveKnownIndicatorGroup{lo: 9, hi: 15, second: [4]uint64{0x0005000000000000, 0x0000002a00000000, 0x0000000000000000, 0x0000000000000000}}
	cveKnownIndicatorGroups[41] = cveKnownIndicatorGroup{lo: 15, hi: 17, second: [4]uint64{0x0000010000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000}}
	cveKnownIndicatorGroups[43] = cveKnownIndicatorGroup{lo: 17, hi: 18, second: [4]uint64{0x0000000000000000, 0x0000000200000000, 0x0000000000000000, 0x0000000000000000}}
	cveKnownIndicatorGroups[46] = cveKnownIndicatorGroup{lo: 18, hi: 21, second: [4]uint64{0x0000400000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000}}
	cveKnownIndicatorGroups[47] = cveKnownIndicatorGroup{lo: 21, hi: 41, second: [4]uint64{0x0000400000000000, 0x0088053a00000000, 0x0000000000000000, 0x0000000000000000}}
	cveKnownIndicatorGroups[48] = cveKnownIndicatorGroup{lo: 41, hi: 42, second: [4]uint64{0x0000000000000000, 0x0100000000000000, 0x0000000000000000, 0x0000000000000000}}
	cveKnownIndicatorGroups[49] = cveKnownIndicatorGroup{lo: 42, hi: 43, second: [4]uint64{0x0040000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000}}
	cveKnownIndicatorGroups[60] = cveKnownIndicatorGroup{lo: 43, hi: 47, second: [4]uint64{0x0000000200000000, 0x0008001000000000, 0x0000000000000000, 0x0000000000000000}}
	cveKnownIndicatorGroups[64] = cveKnownIndicatorGroup{lo: 47, hi: 49, second: [4]uint64{0x0000000000000000, 0x0010004000000000, 0x0000000000000000, 0x0000000000000000}}
	cveKnownIndicatorGroups[95] = cveKnownIndicatorGroup{lo: 49, hi: 50, second: [4]uint64{0x0000000000000000, 0x0000000080000000, 0x0000000000000000, 0x0000000000000000}}
	cveKnownIndicatorGroups[97] = cveKnownIndicatorGroup{lo: 50, hi: 55, second: [4]uint64{0x0000000000000000, 0x00a0001800000000, 0x0000000000000000, 0x0000000000000000}}
	cveKnownIndicatorGroups[99] = cveKnownIndicatorGroup{lo: 55, hi: 66, second: [4]uint64{0x0000000000000000, 0x0020918000000000, 0x0000000000000000, 0x0000000000000000}}
	cveKnownIndicatorGroups[100] = cveKnownIndicatorGroup{lo: 66, hi: 69, second: [4]uint64{0x0000000000000000, 0x0000022000000000, 0x0000000000000000, 0x0000000000000000}}
	cveKnownIndicatorGroups[101] = cveKnownIndicatorGroup{lo: 69, hi: 71, second: [4]uint64{0x0000000000000000, 0x0140000000000000, 0x0000000000000000, 0x0000000000000000}}
	cveKnownIndicatorGroups[102] = cveKnownIndicatorGroup{lo: 71, hi: 72, second: [4]uint64{0x0000000000000000, 0x0000020000000000, 0x0000000000000000, 0x0000000000000000}}
	cveKnownIndicatorGroups[103] = cveKnownIndicatorGroup{lo: 72, hi: 76, second: [4]uint64{0x0000000000000000, 0x0004102200000000, 0x0000000000000000, 0x0000000000000000}}
	cveKnownIndicatorGroups[104] = cveKnownIndicatorGroup{lo: 76, hi: 80, second: [4]uint64{0x0000000000000000, 0x0010800000000000, 0x0000000000000000, 0x0000000000000000}}
	cveKnownIndicatorGroups[105] = cveKnownIndicatorGroup{lo: 80, hi: 85, second: [4]uint64{0x0000000000000000, 0x0009404000000000, 0x0000000000000000, 0x0000000000000000}}
	cveKnownIndicatorGroups[106] = cveKnownIndicatorGroup{lo: 85, hi: 91, second: [4]uint64{0x0000000000000000, 0x0008401200000000, 0x0000000000000000, 0x0000000000000000}}
	cveKnownIndicatorGroups[108] = cveKnownIndicatorGroup{lo: 91, hi: 94, second: [4]uint64{0x0000000000000000, 0x0000801000000000, 0x0000000000000000, 0x0000000000000000}}
	cveKnownIndicatorGroups[109] = cveKnownIndicatorGroup{lo: 94, hi: 97, second: [4]uint64{0x0000000000000000, 0x0020002000000000, 0x0000000000000000, 0x0000000000000000}}
	cveKnownIndicatorGroups[110] = cveKnownIndicatorGroup{lo: 97, hi: 98, second: [4]uint64{0x0000000000000000, 0x0000002000000000, 0x0000000000000000, 0x0000000000000000}}
	cveKnownIndicatorGroups[111] = cveKnownIndicatorGroup{lo: 98, hi: 100, second: [4]uint64{0x0000000000000000, 0x0000008400000000, 0x0000000000000000, 0x0000000000000000}}
	cveKnownIndicatorGroups[112] = cveKnownIndicatorGroup{lo: 100, hi: 105, second: [4]uint64{0x0000000000000000, 0x000c030000000000, 0x0000000000000000, 0x0000000000000000}}
	cveKnownIndicatorGroups[114] = cveKnownIndicatorGroup{lo: 105, hi: 110, second: [4]uint64{0x0000000000000000, 0x0000202200000000, 0x0000000000000000, 0x0000000000000000}}
	cveKnownIndicatorGroups[115] = cveKnownIndicatorGroup{lo: 110, hi: 120, second: [4]uint64{0x0000000000000000, 0x0281832800000000, 0x0000000000000000, 0x0000000000000000}}
	cveKnownIndicatorGroups[116] = cveKnownIndicatorGroup{lo: 120, hi: 124, second: [4]uint64{0x0000000000000000, 0x0004810000000000, 0x0000000000000000, 0x0000000000000000}}
	cveKnownIndicatorGroups[117] = cveKnownIndicatorGroup{lo: 124, hi: 126, second: [4]uint64{0x0000000000000000, 0x0000400000000000, 0x0000000000000000, 0x0000000000000000}}
	cveKnownIndicatorGroups[118] = cveKnownIndicatorGroup{lo: 126, hi: 128, second: [4]uint64{0x0000000000000000, 0x0000000200000000, 0x0000000000000000, 0x0000000000000000}}
	cveKnownIndicatorGroups[119] = cveKnownIndicatorGroup{lo: 128, hi: 130, second: [4]uint64{0x0000000000000000, 0x0000012000000000, 0x0000000000000000, 0x0000000000000000}}
	cveKnownIndicatorGroups[120] = cveKnownIndicatorGroup{lo: 130, hi: 131, second: [4]uint64{0x0000200000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000}}
}
