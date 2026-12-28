package semantic

import (
	"net/netip"
	"net/url"
	"regexp"
	"strings"
)

// Restrict each expression to its own delimiter pair. A placeholder cannot
// inherit execution syntax from an unrelated expression later in the input.
const (
	arithmetic     = `['"]?\d+['"]?\s*(?:\*\*|//|[-+*/%])\s*['"]?\d+['"]?`
	templateObject = `\b(?:config|self|request|cycler|joiner|namespace|lipsum|url_for|get_flashed_messages|range|_self|app\.request)\b`
	dunder         = `__(?:class|mro|base|subclasses|globals|builtins|import|init)__`
	elMethod       = `(?:\bT\s*\(\s*java\.|\.(?:getClass|getRuntime|forName|exec)\s*\(|new\s+java\.|ProcessBuilder|ScriptEngineManager|#_memberAccess|@java\.lang\.|\bRuntime\b|""\.getClass)`
)

var (
	lfiExpr = regexp.MustCompile(`(?i)(?:\.{2,};?[/\\]+){2,}|\.{4,}[/\\]{2}|\.\.\.[/\\]\.[/\\]|\.\.;[/\\]|\.\.[/\\](?:passwd|shadow|\.env|web\.config|hosts|web\.xml)\b` +
		`|[/\\]etc[/\\](?:(?:[^/\\\s]+[/\\]\.\.[/\\])*(?:passwd|shadow|hosts|group|issue|hostname)\b|(?:nginx|apache2)[/\\])|/proc/(?:self/|(?:version|cmdline|environ)\b)` +
		`|(?:^|[/\\\s="'(])(?:win\.ini|boot\.ini|system32[/\\]drivers[/\\]etc[/\\]hosts|WEB-INF[/\\]web\.xml|META-INF[/\\]MANIFEST\.MF|wp-config\.php|\.htaccess|\.htpasswd|\.git[/\\](?:HEAD|config)|\.svn[/\\]entries|id_rsa)\b|[a-z]:[/\\]windows[/\\]repair[/\\]sam\b|file:///(?:etc/|[a-z]:/)`)
	rfiExpr       = regexp.MustCompile(`(?i)\b(?:php://(?:filter|input|fd|memory|temp|stdin|stdout|stderr)\b|(?:phar|zip|zlib|compress\.zlib|expect|gopher|dict|ldaps?|rmi|jndi|netdoc|tftp|sftp|smb)://|jar:(?:https?|file):|file:///)`)
	authorityExpr = regexp.MustCompile(`(?i)https?://[^/?#\s<>"']+@[^/?#\s<>"']+`)
	ssiExpr       = regexp.MustCompile(`(?i)<!--#\s*(?:exec|include|echo|config|flastmod|fsize|printenv|set|if|elif|else|endif)\b|<esi:(?:include|eval)\b`)
	mongoExpr     = regexp.MustCompile(`(?i)\$(?:where|ne|gte?|lte?|regex|in|nin|eq|exists|expr|elemMatch|or|and|nor|not|function|accumulator|options)["']?\s*:` +
		`|\[\s*["']?\$(?:ne|gte?|lte?|regex|where|in|nin|or|and)["']?\s*\]` +
		`|['"]\s*\|\|\s*['"]?1['"]?\s*==\s*['"]?1\b|['"]\s*;\s*(?:return|sleep|while)\b` +
		`|\bthis\.[a-z_$][\w$]*\s*(?:[=!]=|\.match\s*\()|\bwhile\s*\([^)]*\b(?:date|true|1)\b` +
		`|\bsleep\s*\(\s*\d+\s*\)|\breturn\s+(?:(?:true|false|1|0)\b|['"]|this\.)` +
		`|\bdb\.\w+\.(?:insert|find|update|remove|drop|delete|eval|aggregate)\s*\(`)
	templateExpr = regexp.MustCompile(`(?i)\{\{[^{}]*(?:` + arithmetic + `|` + dunder + `|` + templateObject + `|\|\s*(?:join\b|(?:attr|map|format)\s*\()|[[:word:])\]]\s*\([^{}]*\))[^{}]*\}\}` +
		`|\{%\s*(?:set|import|from|include|with|for)\s+[^{}]*(?:__|\([^{}]*\)|` + templateObject + `)[^{}]*%\}` +
		`|[$#*~]\{[^{}]*(?:` + arithmetic + `|` + elMethod + `)[^{}]*\}` +
		`|<%=?[^%]*(?:\bimport\s+os\b|\bRuntime\b|\b(?:system|exec|eval|open|IO\.popen)\s*\()[^%]*%>|<%=[^%]*(?:` + arithmetic + `)[^%]*%>` +
		`|<#assign\s+[^>]+>|\?new\s*\(\s*\)|freemarker\.template\.utility\.(?:Execute|ObjectConstructor|JythonRuntime)\b` +
		`|#set\s*\(\s*\$|\$class\.inspect\b|\$\w+\.getClass\s*\(\s*\)|#foreach\s*\([^#]*(?:getClass|Runtime)` +
		`|\{\$smarty\.\w+|\{php\}|\{system\s*\(|\{if\s+[^}]+\}\s*\(|_self\.env\.registerUndefinedFilterCallback|__(?:class|mro|subclasses|globals)__`)
	ldapExpr = regexp.MustCompile(`(?i)\(\s*[&|!]\s*\(\s*[\w.-]+\s*[=~<>]|\*\s*\)\s*\(\s*[&|!(]` +
		`|\)\s*\(\s*(?:[&|!]\s*\(|[\w.-]+\s*=\s*\*)|^[\w.*-]*\)\s*\(\s*[&|!]|\)\s*\x00|:2\.5\.13\.\d+:=|:dn:`)
	// Header values must start on the same physical line as the colon.
	mailExpr = regexp.MustCompile(`(?i)[\r\n\x{560d}\x{560a}][ \t]*(?:` +
		`(?:bcc|cc|to|from|subject|reply-to|mime-version|content-(?:type|transfer-encoding|disposition|length)|rcpt[ \t]+to|mail[ \t]+from|set-cookie|location|x-[\w-]+|host|transfer-encoding)[ \t]*:[ \t]*[^\s\x{560d}\x{560a}]` +
		`|(?:helo|ehlo|vrfy|expn)[ \t]+\S|fetch[ \t]+[0-9*]|(?:rset|noop|data|quit|starttls)[ \t]*(?:[\r\n\x{560d}\x{560a}]|$)` +
		`|(?:[a-z._-]*[0-9][a-z0-9._-]*|[a-z])[ \t]+(?:capability|login|select|fetch|store|logout|authenticate|examine|list|search|append|expunge|uid|noop|starttls)\b)`)
	uncExpr           = regexp.MustCompile(`\\\\(?:[\da-fA-F:.]+|[a-zA-Z0-9.-]+)\\[a-zA-Z]\$\\`)
	deserExpr         = regexp.MustCompile(`!!python/(?:object(?:/new|/apply)?|name|module):|\b[OC]:\+?\d+:"[^"]{1,128}":\d+:\{|\brO0AB[A-Za-z0-9+/]{11,}={0,2}|(?i:\baced0005(?:[a-f0-9]{2}){2,}\b)|"\$type"\s*:\s*"System\.(?:Windows\.Data\.ObjectDataProvider|Diagnostics\.Process|Configuration\.Install)\b`)
	xxeExpr           = regexp.MustCompile(`(?i)<!(?:doctype|entity)\s+[^>]*\b(?:system|public)\s+["']|<!entity\s+%\s*[\w:.-]+|<xi:include\b[^<>]*\shref\s*=|<xsl:(?:include|import)\b|\bdocument\s*\(\s*["'](?:file|https?)://|<(?:xsd?:(?:include|import)\b[^<>]*\s|[^<>]*\sxsi:)(?:schemaLocation|namespace)\s*=\s*["']\s*(?:(?:https?|ftp|file|php):)?//`)
	cveExpr           = regexp.MustCompile(`(?i)\$\{(?:\$\{[^}]+\}|[^}]*jndi[^}]*):|class\.module\.classloader\b`)
	introspectionExpr = regexp.MustCompile(`\b(?:__schema\s*(?:\{|types\b)|__type\s*\()`)
	codeExpr          = regexp.MustCompile(`(?i)<\?php\b|\$\{\s*@\w+\s*\(|\b(?:eval|assert)\s*\(\s*\$_\w+|\b(?:system|passthru|shell_exec|proc_open|popen|pcntl_exec|call_user_func|create_function)\s*\(|\bpreg_replace\s*\(\s*['"]/[^'"]*/[a-z]*e[a-z]*['"]` +
		`|\b(?:Runtime\.getRuntime\s*\(\s*\)\.exec\s*\(|ProcessBuilder\s*\(|ScriptEngineManager\b|java\.lang\.(?:Runtime|ProcessBuilder)\b|org\.springframework\.cglib\b|Class\.forName\s*\()` +
		`|\b(?:__import__|os\.(?:system|popen)|subprocess\.(?:Popen|run|call|check_output)|eval\s*\(\s*compile)\s*\(` +
		`|\b(?:Kernel\.exec|IO\.popen)\s*\(|\bOpen3\.capture(?:2e?|3)?\b|%x[{(]` +
		`|\b(?:child_process\b|(?:execSync|spawnSync|process\.mainModule\.require)\s*\()`)
)

func misleadingAuthority(v string) bool {
	for _, raw := range authorityExpr.FindAllString(v, -1) {
		// A mapped address combined with userinfo is ambiguous even
		// when the embedded IPv4 address is public.
		if u, err := url.Parse(raw); err == nil {
			if ip, err := netip.ParseAddr(u.Hostname()); err == nil && ip.Is4In6() {
				return true
			}
		}
		if isSSRFTarget(raw) {
			return true
		}
	}
	return false
}

// Examine a single call head, using exactly the regexp's whitespace set.
// Qualified names, special sigils and non-ASCII case folds stay on the
// full regexp path. Consecutive calls never rescan earlier parentheses.
func callHead(prefix string) (name string, complex bool) {
	prefix = strings.TrimRight(prefix, " \t\n\f\r")
	i := len(prefix)
	for i > 0 && nameByte(prefix[i-1]) {
		i--
	}
	if i > 0 {
		c := prefix[i-1]
		complex = c == '.' || c == '@' || c == '%' || c >= 0x80
	}
	return prefix[i:], complex
}

// Only the return branch can match without one of these delimiters.
// Check its keyword directly, leaving the full whitespace class to RE2.
func mongoCandidate(text string) bool {
	for i := 0; i < len(text); i++ {
		switch text[i] {
		case '$', ';':
			return true
		case '(':
			name, complex := callHead(text[:i])
			if complex || strings.EqualFold(name, "sleep") || strings.EqualFold(name, "while") {
				return true
			}
		case '=':
			if i > 0 && (text[i-1] == '=' || text[i-1] == '!') {
				return true
			}
		case 'r', 'R':
			if foldPrefix(text[i:], "return") {
				return true
			}
		}
	}
	return false
}

// codeExpr calls are qualified, use a sigil or underscore, or start
// with one of these bare names. In eval(compile(...)) the outer call
// is sufficient. Leave the argument checks and boundaries to RE2.
func codeCallCandidate(prefix string) bool {
	name, complex := callHead(prefix)
	if complex || strings.Contains(name, "_") {
		return true
	}
	switch len(name) {
	case len("eval"):
		return strings.EqualFold(name, "eval")
	case len("popen"):
		return strings.EqualFold(name, "popen")
	case len("assert"):
		return strings.EqualFold(name, "assert") || strings.EqualFold(name, "system")
	case len("passthru"):
		return strings.EqualFold(name, "passthru") || strings.EqualFold(name, "execSync")
	case len("spawnSync"):
		return strings.EqualFold(name, "spawnSync")
	case len("ProcessBuilder"):
		return strings.EqualFold(name, "ProcessBuilder")
	}
	return false
}

// All calls contain '('. For bare names and special forms use short
// mandatory fragments. The folded fragments deliberately avoid S and K:
// a regexp with (?i) also accepts the multi-byte long s and Kelvin sign.
func codeCandidate(text string) bool {
	for i := 0; i < len(text); i++ {
		switch text[i] {
		case '(':
			if codeCallCandidate(text[:i]) {
				return true
			}
		case '<':
			if i+1 < len(text) && text[i+1] == '?' {
				return true
			}
		case '%':
			if foldPrefix(text[i:], "%x{") {
				return true
			}
		case '_':
			if i >= 5 && strings.EqualFold(text[i-5:i], "child") {
				return true
			}
		case '.':
			tail := text[i+1:]
			if foldPrefix(tail, "capture") || foldPrefix(tail, "lang.") || foldPrefix(tail, "cglib") {
				return true
			}
		case 'm', 'M':
			if i >= len("ScriptEngine") && foldPrefix(text[i:], "manager") {
				return true
			}
		}
	}
	return false
}

// The only LDAP forms without a NUL or a pair of colons contain
// both an opening parenthesis and a filter operator or wildcard.
func ldapCandidate(text string) bool {
	return strings.IndexByte(text, 0) >= 0 || strings.Count(text, ":") >= 2 ||
		strings.Contains(text, "(") && strings.ContainsAny(text, "&|!*")
}

func rfiCandidate(text string) bool {
	for {
		i := strings.IndexByte(text, ':')
		if i < 0 {
			return false
		}
		if strings.HasPrefix(text[i:], "://") || i >= 3 && strings.EqualFold(text[i-3:i], "jar") {
			return true
		}
		text = text[i+1:]
	}
}

func cveCandidate(text string) bool {
	if strings.Contains(text, "${") {
		return true
	}
	for len(text) >= len(".module.classloader") {
		i := strings.IndexByte(text, '.')
		if i < 0 {
			break
		}
		text = text[i+1:]
		if foldPrefix(text, "module.") {
			return true
		}
	}
	return false
}

func ssiCandidate(text string) bool {
	return strings.Contains(text, "<!--") || strings.Contains(text, ":") && strings.Contains(text, "<")
}

func xxeCandidate(text string) bool {
	return strings.Contains(text, "<!") || strings.Contains(text, ":") && strings.ContainsAny(text, "<(")
}

// A separator is required for traversal, drive paths and file globs.
// Bare names in lfiExpr contain .ini, .ht, .php or _r. The last marker
// deliberately omits the Unicode-foldable s. Check unquoted text too.
func localFileCandidate(v string) bool {
	for i := 0; i < len(v); i++ {
		switch v[i] {
		case '/', '\\':
			return true
		case '.':
			if foldPrefix(v[i:], ".ini") || foldPrefix(v[i:], ".ht") || foldPrefix(v[i:], ".php") {
				return true
			}
		case '_':
			if i+1 < len(v) && v[i+1]|32 == 'r' {
				return true
			}
		}
	}
	return false
}

func (s *scan) extra(v string) {
	if strings.ContainsAny(v, "/\\._") {
		clean := shellUnquote(v)
		if localFileCandidate(v) && lfiExpr.MatchString(v) ||
			clean != v && localFileCandidate(clean) && lfiExpr.MatchString(clean) ||
			strings.Contains(clean, "/") && globPath(clean, "/etc/passwd", "/etc/shadow") {
			s.hit("LFI", "sem-lfi", "Traversal or sensitive system path", v, 90)
		}
	}
	if rfiCandidate(v) && (rfiExpr.MatchString(v) || strings.Contains(v, "@") && misleadingAuthority(v)) {
		s.hit("RFI", "sem-rfi", "Dangerous stream wrapper or misleading remote authority", v, 90)
	}
	if ssiCandidate(v) && ssiExpr.MatchString(v) {
		s.hit("SSI", "sem-ssi", "Server-side include directive", v, 92)
	}
	// Exclude complete Markdown examples while retaining their surrounding lines.
	text := withoutCodeFences(v)
	if mongoCandidate(text) && mongoExpr.MatchString(text) {
		if strings.Contains(text, "[") && mongoKey.MatchString(text) {
			s.hit("NoSQLi", "sem-nosqli-op", "MongoDB query operator in bracket notation", v, 90)
		} else {
			s.hit("NoSQLi", "sem-nosqli", "MongoDB operator or JavaScript expression", v, 90)
		}
	}
	code := codeCandidate(text) && codeExpr.MatchString(text)
	if hasTemplateSyntax(text) {
		// Prefer the enclosing template over a nested runtime call.
		score := 90
		if code && strings.ContainsAny(v, "{<") {
			score = 95
		}
		s.hit("SSTI", "sem-ssti", "Template expression or sandbox escape", v, score)
	}
	if ldapCandidate(text) && ldapExpr.MatchString(text) {
		s.hit("LDAPi", "sem-ldapi", "LDAP filter or extensible match", v, 88)
	}
	if strings.Contains(v, "__") && introspectionExpr.MatchString(v) {
		s.hit("GraphQL", "sem-graphql-introspection", "GraphQL schema introspection", v, 90)
	}
	if code {
		s.hit("RCE", "sem-rce-code", "Dynamic execution or runtime access", v, 95)
	}
	if (strings.ContainsAny(v, "\r\n") || strings.Contains(v, "\u560d") || strings.Contains(v, "\u560a")) && mailExpr.MatchString(text) && !(shellGraphSelection(text) && graphQL(strings.TrimSpace(text))) {
		s.hit("CRLF", "sem-crlf-mail", "Injected header or mail command", v, 90)
	}
	if strings.Contains(v, `\\`) && uncExpr.MatchString(v) {
		s.hit("LFI", "sem-lfi-unc", "UNC administrative drive share", v, 90)
	}
	if (strings.ContainsAny(v, "!:") || strings.Contains(v, "rO0AB") || strings.Contains(v, "0005")) && deserExpr.MatchString(text) {
		s.hit("RCE", "sem-rce-deser", "Object deserialization construction", v, 95)
	}
	if xxeCandidate(v) && xxeExpr.MatchString(v) {
		s.hit("XXE", "sem-xxe", "External XML entity or schema reference", v, 95)
	}
	if cveCandidate(v) && cveExpr.MatchString(v) {
		s.hit("CVE", "sem-cve-probe", "Known framework RCE or JNDI lookup probe", v, 95)
	}
}
