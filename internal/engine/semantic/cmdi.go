package semantic

import (
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"mogate/internal/model"
)

func command(w string) bool {
	if strings.HasPrefix(w, "/bin/") || strings.HasPrefix(w, "/usr/bin/") || w == "/etc/passwd" {
		return true
	}
	switch w {
	case "cat", "id", "whoami", "uname", "echo", "curl", "wget", "nc", "ncat", "bash", "sh", "zsh", "dash", "ksh", "ash", "python", "python3", "perl", "php", "ruby", "ls", "pwd", "env", "chmod", "chown", "rm", "cp", "mv", "ping", "nslookup", "dig", "head", "tail", "awk", "sed", "grep", "find", "kill", "ps", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh", "pwsh.exe":
		return true
	}
	return false
}

// Additional commands need a chain operator as context. Bare words such
// as type and set are common in inline Markdown and fenced examples.
func chainedCommand(w string) bool {
	if ambiguousCommand(w) {
		return false
	}
	w = strings.TrimSuffix(w, ".exe")
	switch w {
	case "nl", "tac", "rev", "od", "strings", "printenv", "busybox", "lua", "gawk", "nawk", "xargs", "tar", "dd", "tee", "lwp-download", "csh", "tcsh", "fish",
		"certutil", "bitsadmin", "mshta", "regsvr32", "rundll32", "wmic", "cscript", "wscript", "ipconfig", "systeminfo", "tasklist", "net1", "iex", "invoke-expression", "invoke-webrequest",
		"mkfifo", "getent", "dir", "net", "hostname", "ifconfig", "ip", "ss", "netstat", "crontab", "base64", "xxd", "printf", "expr", "bc", "tftp", "ftp", "ssh", "scp", "socat", "telnet", "node",
		"sleep", "timeout", "netcat", "zip", "unzip", "touch", "mkdir", "route", "arp", "whois",
		"sudo", "su", "passwd", "useradd", "sc", "reg", "icacls", "export", "type", "set", "date":
		return true
	}
	return command(w)
}

// These names also occur after punctuation in prose and table headings.
func ambiguousCommand(w string) bool {
	switch w {
	case "host", "more", "less", "sort", "time", "file", "find", "type", "set", "date", "head", "tail", "at", "export", "sleep", "timeout", "touch", "route", "zip":
		return true
	}
	return false
}

func commandContext(c shellCmd, name string) bool {
	if !ambiguousCommand(name) {
		return chainedCommand(name)
	}
	if c.IFS || c.Brace || c.Obfuscated || len(c.Redirects) != 0 {
		return true
	}
	if len(c.Args) == 0 {
		return c.Op == "&&" || c.Op == "||" || c.Op == "|&" || c.Op == ";"
	}
	a := c.Args[0]
	if a == "" {
		return false
	}
	if strings.HasPrefix(a, "-") || strings.ContainsAny(a, "/\\") || a == "." || a == ".." {
		return true
	}
	switch name {
	case "sleep", "timeout", "at":
		return digit(a[0])
	case "export", "set":
		return strings.Contains(a, "=")
	case "host":
		_, err := netip.ParseAddr(a)
		return err == nil || domain.MatchString(a) || a == "localhost"
	case "route":
		return a == "print" || a == "add" || a == "del"
	case "time":
		return chainedCommand(a)
	}
	return strings.Contains(a, ".") && !strings.HasSuffix(a, ".")
}

var awkSystem = regexp.MustCompile(`\bsystem\s*\(`)

// Require the option and its target in the same command, never across a pipe.
func executionArgs(base string, args []string) bool {
	remote, output := false, false
	for i, a := range args {
		switch base {
		case "awk", "gawk", "nawk":
			if awkSystem.MatchString(a) {
				return true
			}
		case "find":
			if a == "-exec" || a == "-execdir" {
				return true
			}
		case "tar":
			if strings.HasPrefix(a, "--checkpoint-action=exec=") || a == "--checkpoint-action" && i+1 < len(args) && strings.HasPrefix(args[i+1], "exec=") {
				return true
			}
		case "curl", "wget":
			remote = remote || foldPrefix(a, "http://") || foldPrefix(a, "https://")
			output = output || strings.HasPrefix(a, "-o") || strings.HasPrefix(a, "-O") || a == "--output" || strings.HasPrefix(a, "--output=") || strings.HasPrefix(a, "--output-document=")
		case "sh", "bash":
			if a == "-i" {
				return true
			}
		case "env":
			if !strings.HasPrefix(a, "-") && !strings.Contains(a, "=") {
				return shellInterpreter(shellBase(a))
			}
		}
	}
	return remote && output
}

func invocation(w, flag string) bool {
	switch w {
	case "lua", "perl", "ruby", "node", "nodejs":
		return flag == "-e"
	case "php":
		return flag == "-r"
	case "csh", "tcsh", "fish", "bash", "sh", "zsh", "dash", "ksh", "ash", "python", "python2", "python3":
		return flag == "-c"
	case "cmd", "cmd.exe":
		return flag == "/c"
	case "powershell", "powershell.exe", "pwsh", "pwsh.exe":
		return flag == "-e" || flag == "-ec" || flag == "-nop" || flag == "-noprofile" || flag == "-command" || flag == "-encodedcommand" || flag == "-enc"
	}
	return false
}
func shellWord(v string) (string, string) {
	v = skipSpace(v)
	i := 0
	for i < len(v) && (nameByte(v[i]) || strings.ContainsRune("./-\\", rune(v[i]))) {
		i++
	}
	return v[:i], v[i:]
}

// Strip only empty quote pairs and backslashes quoting letters. Keep
// the original view for Windows separators and literal backslashes.
func shellUnquote(v string) string {
	if !strings.Contains(v, "''") && !strings.Contains(v, "\"\"") && !strings.Contains(v, "\\") {
		return v
	}
	var b strings.Builder
	b.Grow(len(v))
	for i := 0; i < len(v); i++ {
		if i+1 < len(v) {
			if (v[i] == '\'' || v[i] == '"') && v[i+1] == v[i] {
				i++
				continue
			}
			if v[i] == '\\' && alpha(v[i+1]) {
				i++
			}
		}
		b.WriteByte(v[i])
	}
	return b.String()
}

// Match complete path tokens, never filesystem contents. Require a literal
// in the basename so generic directory masks do not identify a binary.
func globPath(v string, targets ...string) bool {
	if !strings.ContainsAny(v, "*?[") {
		return false
	}
	for _, pattern := range strings.FieldsFunc(v, func(r rune) bool {
		return !(r < 128 && (nameByte(byte(r)) || strings.ContainsRune("/.*?[]^-!", r)))
	}) {
		if !strings.HasPrefix(pattern, "/") || len(pattern) > 512 || !strings.ContainsAny(pattern, "*?[") {
			continue
		}
		base := path.Base(pattern)
		if strings.IndexFunc(base, func(r rune) bool { return r < 128 && alpha(byte(r)) }) < 0 {
			continue
		}
		for _, target := range targets {
			if ok, _ := path.Match(pattern, target); ok {
				return true
			}
		}
	}
	return false
}

var powerShellCall = regexp.MustCompile(`(?i)(?:^|[\s;|&(])(?:iex|invoke-expression|invoke-webrequest)\s*[(]|\bnew-object\s+(?:-typename\s+)?(?:system\.)?net\.webclient\b|\bdownloadstring\s*\(`)

func inlinePowerShell(c shellCmd, base string) bool {
	switch base {
	case "iex", "invoke-expression", "invoke-webrequest":
		return len(c.Args) > 0
	case "powershell", "pwsh", "powershell.exe", "pwsh.exe":
		for i, a := range c.Args {
			if (strings.EqualFold(a, "-ep") || strings.EqualFold(a, "-executionpolicy")) && i+1 < len(c.Args) && strings.EqualFold(c.Args[i+1], "bypass") {
				return true
			}
			switch strings.ToLower(a) {
			case "iex", "invoke-expression", "invoke-webrequest":
				return true
			}
		}
	}
	return strings.ContainsAny(c.Raw, "(-") && powerShellCall.MatchString(c.Raw)
}

func (s *scan) shell(v string) {
	if !strings.ContainsAny(v, "^-;&|$/`\\<>\n(") {
		if w, _ := shellWord(v); !strings.EqualFold(w, "iex") {
			return
		}
	}
	text := withoutCodeFences(v)
	s.shellTree(parseShell(text), v, shellGraphSelection(text))
}

func shellBase(name string) string {
	return strings.ToLower(name[strings.LastIndexAny(name, "/\\")+1:])
}

func shellNetworkPath(v string) bool {
	return strings.HasPrefix(v, "/dev/tcp/") || strings.HasPrefix(v, "/dev/udp/")
}

func shellInterpreter(w string) bool {
	switch w {
	case "sh", "bash", "dash", "ksh", "ash", "zsh", "powershell", "pwsh":
		return true
	}
	return false
}

func (s *scan) shellTree(tree shellAST, v string, selection bool) {
	for _, line := range tree.Pipelines {
		prev := ""
		for _, c := range line.Commands {
			name := strings.ToLower(c.Name)
			base := shellBase(name)
			known := commandContext(c, name)
			if c.IFS && (known || strings.HasPrefix(name, "/")) {
				s.hit("RCE", "sem-cmdi-ifs", "Shell word split by IFS next to executable", v, 95)
			}
			if inlinePowerShell(c, base) {
				s.hit("RCE", "sem-cmdi-shell-exec", "PowerShell inline execution or download", v, 95)
			}
			if known && c.Obfuscated && !c.IFS && c.Op == "" {
				s.hit("RCE", "sem-cmdi-obfuscated", "Executable assembled using shell expansions or caret escapes", v, 90)
			}
			if executionArgs(strings.TrimSuffix(base, ".exe"), c.Args) {
				s.hit("RCE", "sem-cmdi-shell-exec", "Execution or download options in command position", v, 95)
			}
			if name == "/bin/sh" || name == "/bin/bash" {
				s.hit("RCE", "sem-cmdi-shell-exec", "Absolute shell executable in command position", v, 95)
			}
			if (prev == "curl" || prev == "wget" || prev == "base64") && (shellInterpreter(base) || base == "python" || base == "python3" || base == "perl") {
				s.hit("RCE", "sem-cmdi-revshell", "Downloaded or decoded data piped into interpreter", v, 98)
			}
			prev = strings.TrimSuffix(base, ".exe")
			if prev == "base64" && !slices.Contains(c.Args, "-d") && !slices.Contains(c.Args, "--decode") {
				prev = ""
			}
			if shellNetworkPath(name) {
				s.hit("RCE", "sem-cmdi-revshell", "Shell network device path", v, 98)
			}
			for _, r := range c.Redirects {
				if shellNetworkPath(r.Target) {
					s.hit("RCE", "sem-cmdi-revshell", "Shell redirection to TCP or UDP socket", v, 98)
				}
			}
			for i, arg := range c.Args {
				if (i == 0 || strings.HasPrefix(base, "powershell") || strings.HasPrefix(base, "pwsh")) && invocation(base, strings.ToLower(arg)) {
					s.hit("RCE", "sem-cmdi-shell-exec", "Interpreter with inline execution flag", v, 95)
				}
				switch {
				case shellNetworkPath(arg):
					s.hit("RCE", "sem-cmdi-revshell", "Shell argument references network device", v, 98)
				case (base == "nc" || base == "ncat" || base == "netcat") && (arg == "-e" || arg == "-c" || arg == "-lvp" || arg == "--exec" || strings.HasPrefix(arg, "--exec=")):
					s.hit("RCE", "sem-cmdi-revshell", "Netcat configured to execute a process", v, 98)
				case base == "mkfifo" && strings.HasPrefix(arg, "/tmp/"):
					s.hit("RCE", "sem-cmdi-revshell", "Named pipe created in temporary directory", v, 98)
				}
			}
			// Backticks are also inline Markdown. Parenthesized substitutions
			// can invoke user-defined functions as well as known programs.
			if c.Subshell && (known || c.Op != "`" && len(name) > 0 && (known || alpha(name[0]) || name[0] == '/' || name[0] == '_')) {
				s.hit("RCE", "sem-cmdi-subshell", "Executable inside command or process substitution", v, 90)
			}
			if globPath(name, "/bin/cat", "/bin/sh", "/bin/bash", "/bin/ls", "/bin/id", "/bin/dash", "/bin/nc", "/usr/bin/id", "/usr/bin/curl", "/usr/bin/wget", "/usr/bin/python", "/usr/bin/python2", "/usr/bin/python3") {
				s.hit("RCE", "sem-cmdi-glob", "Wildcard command resolves to system executable", v, 90)
			}
			if known && c.Op != "" && !c.Subshell {
				if c.Brace {
					s.hit("RCE", "sem-cmdi-brace", "Brace expansion supplies executable and arguments", v, 90)
				} else if c.Op != "\n" || !selection {
					s.hit("RCE", "sem-cmdi-chain", "Shell operator followed by system command", v, 90)
				}
			}
			if base == "cat" {
				for _, arg := range c.Args {
					if strings.HasPrefix(arg, "/etc/") {
						s.hit("RCE", "sem-cmdi-read", "cat reads system configuration path", v, 90)
					}
				}
			}
			for _, child := range c.Children {
				s.shellTree(child, v, false)
			}
		}
	}
}

// Common selection fields such as id and name can start a line in GraphQL.
func shellGraphSelection(v string) bool {
	if !strings.Contains(v, "\n") {
		return false
	}
	v = strings.TrimSpace(v)
	if !strings.HasSuffix(v, "}") || strings.ContainsAny(v, ";&|/\\`<>") {
		return false
	}
	prefix, _, ok := strings.Cut(v, "{")
	return ok && (prefix == "" || strings.HasPrefix(prefix, "query") || strings.HasPrefix(prefix, "mutation") || strings.HasPrefix(prefix, "subscription"))
}

var (
	graphToken = regexp.MustCompile(`[A-Za-z_][A-Za-z_0-9]*|-?[0-9]+|"[^"\\\r\n]*"|[{}():,]`)
	fence      = regexp.MustCompile("(?s)\x60{3}([a-zA-Z0-9_+-]*)[ \t]*\r?\n([^\x60]+)\x60{3}")
	shellRisk  = regexp.MustCompile(`(?i)[;|&$<>]|/etc/|/bin/|/proc/|(?:^|\s)(?:-c|-e|-r|/c|-command|-encodedcommand|-enc)\b`)
)

// Recognize a small GraphQL grammar with nested selections and scalar arguments.
func graphQL(v string) bool {
	var tokens []string
	for v != "" {
		pos := graphToken.FindStringIndex(v)
		if pos == nil || pos[0] != 0 {
			return false
		}
		tokens = append(tokens, v[:pos[1]])
		v = skipSpace(v[pos[1]:])
	}
	peek := func() string {
		if len(tokens) == 0 {
			return ""
		}
		return tokens[0]
	}
	take := func(w string) bool {
		if peek() != w {
			return false
		}
		tokens = tokens[1:]
		return true
	}
	name := func() bool { w := peek(); return w != "" && (alpha(w[0]) || w[0] == '_') && take(w) }
	if take("query") || take("mutation") || take("subscription") {
		name()
	}
	var selection func(int) bool
	selection = func(depth int) bool {
		if depth > 128 || !take("{") {
			return false
		}
		for {
			if !name() {
				return false
			}
			if take(":") && !name() {
				return false
			}
			if take("(") {
				for {
					if !name() || !take(":") {
						return false
					}
					w := peek()
					if !name() && (w == "" || !(digit(w[0]) || w[0] == '-' || w[0] == '"') || !take(w)) {
						return false
					}
					if take(")") {
						break
					}
					take(",")
				}
			}
			if peek() == "{" && !selection(depth+1) {
				return false
			}
			take(",")
			if take("}") {
				return true
			}
		}
	}
	return selection(0) && len(tokens) == 0
}
func VerifySafe932236(field, val string) bool {
	v := strings.TrimSpace(decode(val))
	if v == "" || suspicious(v) || shellRisk.MatchString(v) {
		return false
	}
	var s scan
	tree := parseShell(v)
	if tree.Truncated {
		return false
	}
	s.shellTree(tree, v, shellGraphSelection(v))
	if s.best.Score != 0 {
		return false
	}
	if strings.Contains(v, "\x60") {
		blocks := fence.FindAllStringSubmatch(v, -1)
		if len(blocks) == 0 || strings.Contains(fence.ReplaceAllString(v, ""), "\x60") {
			return false
		}
		for _, b := range blocks {
			switch strings.ToLower(b[1]) {
			case "sh", "bash", "zsh", "shell", "powershell", "cmd":
				return false
			}
			for line := range strings.SplitSeq(b[2], "\n") {
				w, _ := shellWord(strings.ToLower(line))
				if command(w) {
					return false
				}
			}
		}
		return true
	}
	if strings.ContainsAny(v, "{}") {
		return !introspectionExpr.MatchString(v) && graphQL(v)
	}
	return prose.MatchString(v)
}

var domain = regexp.MustCompile(`(?i)^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)
var publicIPv6 = netip.MustParsePrefix("2000::/3")
var special = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001:db8::/32"), netip.MustParsePrefix("2002::/16"),
}

func VerifySafe931130(val string) bool {
	if strings.ContainsAny(val, " \r\n\t") {
		return false
	}
	u, err := url.Parse(val)
	if err != nil || u.User != nil || u.Host == "" || u.Scheme != "http" && u.Scheme != "https" || strings.HasSuffix(u.Host, ":") {
		return false
	}
	if p := u.Port(); p != "" {
		n, e := strconv.ParseUint(p, 10, 16)
		if e != nil || n == 0 {
			return false
		}
	}
	host := strings.ToLower(u.Hostname())
	if ip, e := netip.ParseAddr(host); e == nil {
		if strings.HasPrefix(u.Host, "[") != ip.Is6() {
			return false
		}
		ip = ip.Unmap()
		if ip.Zone() != "" || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.Is6() && !publicIPv6.Contains(ip) {
			return false
		}
		for _, p := range special {
			if p.Contains(ip) {
				return false
			}
		}
	} else if strings.ContainsAny(u.Host, "[]") || len(host) > 253 || !domain.MatchString(host) || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") {
		return false
	}
	v := decode(strings.ReplaceAll(val, "+", " "))
	if suspicious(v) || parseShell(v).Truncated || strings.ContainsAny(v, "\\@<>\r\n\t\x60") || strings.Count(v, "://") != 1 {
		return false
	}
	s := scan{cfg: model.DefaultSemanticConfig()}
	s.inspect(v)
	// Inspect URL components independently as well. A fragment delimiter or
	// quote in one component must not hide a predicate in a subsequent one.
	params, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return false
	}
	for k, values := range params {
		s.inspect(decode(k))
		for _, value := range values {
			s.inspect(decode(value))
		}
	}
	s.inspect(decode(u.Path))
	s.inspect(decode(u.Fragment))
	return s.best.Score == 0
}
