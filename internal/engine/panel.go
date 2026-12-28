package engine

import (
	"mogate/internal/model"
	"regexp"
)

// Keep the three panel expressions in one versioned preset. The importer
// compares complete rules (including action and case flags) before removal.
const (
	panelVerification = `^/\.well-known/.*\.(php|jsp|py|js|css|lua|ts|go|zip|tar\.gz|rar|7z|sql|bak)$`
	panelFiles        = `(\.user.ini|\.htaccess|\.htpasswd|\.env.*|\.project|\.bashrc|\.bash_profile|\.bash_logout|\.DS_Store|\.gitignore|\.gitattributes|LICENSE|README\.md|CLAUDE\.md|CHANGELOG\.md|CHANGELOG|CONTRIBUTING\.md|TODO\.md|FAQ\.md|composer\.json|composer\.lock|package(-lock)?\.json|yarn\.lock|pnpm-lock\.yaml|\.\w+~|\.swp|\.swo|\.bak(up)?|\.old|\.tmp|\.temp|\.log|\.sql(\.gz)?|docker-compose\.yml|docker\.env|Dockerfile|\.csproj|\.sln|Cargo\.toml|Cargo\.lock|go\.mod|go\.sum|phpunit\.xml|phpunit\.xml|pom\.xml|build\.gradl|pyproject\.toml|requirements\.txt|application(-\w+)?\.(ya?ml|properties))$`
	panelDirs         = `/(\.git|\.svn|\.bzr|\.vscode|\.claude|\.idea|\.ssh|\.github|\.npm|\.yarn|\.pnpm|\.cache|\.husky|\.turbo|\.next|\.nuxt|node_modules|runtime)/`
)

func PanelRules() []model.PathRoute {
	return []model.PathRoute{
		{Status: 403, Regex: true, Path: panelVerification},
		{Status: 404, Regex: true, IgnoreCase: true, Path: panelFiles},
		{Status: 404, Regex: true, IgnoreCase: true, Path: panelDirs},
	}
}

var panelPatterns = []*regexp.Regexp{regexp.MustCompile(panelVerification), regexp.MustCompile("(?i)" + panelFiles), regexp.MustCompile("(?i)" + panelDirs)}

func PanelPath(path string) model.Verdict {
	for i, expr := range panelPatterns {
		if expr.MatchString(path) {
			return model.Verdict{Engine: "panel", AttackType: "Exposure", Action: "block", RuleID: []string{"panel-verification", "panel-file", "panel-directory"}[i], RuleMsg: "宝塔敏感文件与目录保护", StatusCode: PanelRules()[i].Status}
		}
	}
	return model.Verdict{}
}
