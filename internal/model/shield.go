package model

import "time"

type Preset struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	Description   string   `json:"description"`
	Enabled       bool     `json:"enabled"`
	SiteID        string   `json:"site_id"`
	ExcludedRules []string `json:"excluded_rules"`
	Paths         []string `json:"paths"`
}

const DiscoursePreset = "discourse"

func DefaultPresets() []Preset {
	rich := []string{"941100", "941110", "941160", "941320"}
	return []Preset{
		{"wordpress", "WordPress 站点", "后台与 REST 文章编辑", false, "", append(rich, "942100"), []string{"/wp-admin/", "/wp-json/"}},
		{"halo_blog", "Halo / Typecho 博客", "后台与文章编辑", false, "", rich, []string{"/console/", "/apis/api.console.halo.run/", "/admin/write-post.php", "/action/contents-post-edit"}},
		{"nextcloud", "Nextcloud", "WebDAV 文件操作", false, "", []string{"911100", "920420", "920440"}, []string{"/remote.php/dav/", "/remote.php/webdav/", "/ocs/v2.php/apps/files/"}},
		{"grafana", "Grafana", "看板数据源查询", false, "", []string{"942100", "942190", "942360"}, []string{"/api/ds/query", "/api/tsdb/query"}},
		{"rich_text_editor", "富文本与 Markdown", "编辑、文章与预览接口", false, "", rich, []string{"/api/editor/", "/api/posts/", "/api/articles/", "/api/markdown/"}},
		{"graphql_api", "GraphQL", "GraphQL 查询语法", false, "", []string{"942100", "942190", "942360"}, []string{"/graphql", "/api/graphql"}},
		{DiscoursePreset, "Discourse 论坛", "复核帖子和草稿中闭合的 Markdown 代码块。开启双引擎误报复核后，也会复核消息轮询的会话 Cookie 和 Google 登录回调的授权范围。", false, "", []string{}, []string{"POST /posts", "PUT /posts/:id", "POST /drafts", "含 .json 后缀", "POST /message-bus/:id/poll", "GET /auth/google_oauth2/callback"}},
	}
}

type VirtualPatch struct {
	ID        string    `json:"id"`
	CVE       string    `json:"cve"`
	Name      string    `json:"name"`
	Severity  string    `json:"severity"`
	Enabled   bool      `json:"enabled"`
	Builtin   bool      `json:"builtin"`
	SourceURL string    `json:"source_url"`
	SecLang   string    `json:"seclang"`
	Hits24h   int64     `json:"hits_24h"`
	UpdatedAt time.Time `json:"updated_at"`
}

// SensitiveFilePatchRule is the rule ID of the built-in sensitive file patch below.
const SensitiveFilePatchRule = "710004"

func DefaultPatches() []VirtualPatch {
	now := time.Now().UTC()
	return []VirtualPatch{
		{"cve-2021-44228", "CVE-2021-44228", "Log4Shell JNDI 注入", "critical", true, true, "",
			`SecRule REQUEST_HEADERS|REQUEST_URI|ARGS|ARGS_NAMES|REQUEST_BODY "@rx [$][{](?:(?:[$][{](?:(?:lower|upper):|[^}]{0,24}:-))?j[}]?(?:[$][{](?:(?:lower|upper):|[^}]{0,24}:-))?n[}]?(?:[$][{](?:(?:lower|upper):|[^}]{0,24}:-))?d[}]?(?:[$][{](?:(?:lower|upper):|[^}]{0,24}:-))?i[}]?:)" "id:710001,phase:2,t:none,t:urlDecodeUni,t:lowercase,deny,status:403,log,msg:'Log4Shell JNDI'"`, 0, now},
		{"cve-2022-22965", "CVE-2022-22965", "Spring4Shell", "critical", true, true, "",
			`SecRule ARGS_NAMES|ARGS|REQUEST_URI|REQUEST_BODY "@contains class.module.classloader" "id:710002,phase:2,t:none,t:urlDecodeUni,t:lowercase,deny,status:403,log,msg:'Spring4Shell'"`, 0, now},
		{"cve-2025-29927", "CVE-2025-29927", "Next.js Middleware 绕过", "critical", true, true, "",
			`SecRule &REQUEST_HEADERS:x-middleware-subrequest "@gt 0" "id:710003,phase:1,deny,status:403,log,msg:'Next.js middleware bypass'"`, 0, now},
		{"cve-2024-3094-probe", "CVE-2024-3094-probe", "敏感文件泄露探测", "high", true, true, "",
			`SecRule REQUEST_FILENAME "@rx (?:^|/)(?:[.]env|[.]git/config|actuator/env|phpinfo[.]php)(?:$|/)" "id:710004,phase:1,t:none,t:urlDecodeUni,t:lowercase,deny,status:403,log,msg:'Sensitive file probe'"`, 0, now},
		{"cve-2023-22515", "CVE-2023-22515", "Confluence 未授权管理路径探测", "critical", true, true, "",
			`SecRule REQUEST_FILENAME "@rx /(?:setup/(?:setupadministrator|finishsetup)[.]action|server-info[.]action|admin/console/login[.]action)(?:$|/)" "id:710005,phase:1,t:none,t:urlDecodeUni,t:lowercase,deny,status:403,log,msg:'Confluence setup probe'"`, 0, now},
	}
}

type APIRoute struct {
	Method string `json:"method"`
	Path   string `json:"path"`
}

type APISchema struct {
	SiteID     string     `json:"site_id"`
	Enabled    bool       `json:"enabled"`
	StrictMode bool       `json:"strict_mode"`
	Action     string     `json:"action"`
	RawSpec    string     `json:"raw_spec"`
	Routes     []APIRoute `json:"routes"`
}
