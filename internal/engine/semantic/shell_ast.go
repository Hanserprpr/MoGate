package semantic

import (
	"regexp"
	"strconv"
	"strings"
)

// Only closed, line-delimited Markdown blocks qualify as examples. Keep
// the newline following a fence so it can still introduce a command/header.
var markdownBlock = regexp.MustCompile("(?ms)(?:^|=)[ \\t]{0,3}\x60{3,}[^\x60\\r\\n]*\\r?\\n.*?^[ \\t]{0,3}\x60{3,}[ \\t]*\\r?$")

func withoutCodeFences(v string) string {
	if !strings.Contains(v, "\x60\x60\x60") {
		return v
	}
	return markdownBlock.ReplaceAllString(v, "")
}

// The parser consumes words and operators directly into pipelines. Nested
// substitutions share the cursor and token budget, never re-lexing a suffix.
const shellTokenLimit = 512
const shellDepthLimit = 32

type shellAST struct {
	Pipelines []shellPipeline
	Truncated bool
}

type shellPipeline struct{ Commands []shellCmd }

type shellCmd struct {
	Name            string
	Args            []string
	Op              string // incoming operator
	Subshell, Brace bool
	Raw             string
	IFS, Obfuscated bool
	Redirects       []shellRedirect
	Children        []shellAST
}

type shellRedirect struct{ Op, Target string }

type shellParser struct {
	src                    string
	pos, tokens            int
	truncated              bool
	lastSingle, lastDouble int
}

func parseShell(v string) shellAST {
	p := shellParser{src: v, lastSingle: strings.LastIndexByte(v, '\''), lastDouble: strings.LastIndexByte(v, '"')}
	tree, _ := p.list("", 0)
	tree.Truncated = p.truncated
	return tree
}

func (p *shellParser) take() bool {
	if p.tokens >= shellTokenLimit {
		p.truncated = true
		return false
	}
	p.tokens++
	return true
}

func shellOperator(s string) string {
	switch s[0] {
	case ';', '\n':
		return s[:1]
	case '|', '&', '>', '<':
		if len(s) > 1 {
			switch s[:2] {
			case "||", "|&", "&&", ">>", "&>", ">&", "<&", "<<":
				return s[:2]
			}
		}
		return s[:1]
	}
	return ""
}

func (p *shellParser) list(open string, depth int) (shellAST, bool) {
	var tree shellAST
	cmd := shellCmd{Op: open, Subshell: depth > 0}
	start := -1
	redirect := false
	var word strings.Builder
	wordStart := -1
	flush := func() {
		if wordStart < 0 {
			return
		}
		w := word.String()
		word.Reset()
		raw := p.src[wordStart:p.pos]
		wordStart = -1
		if !p.take() {
			return
		}
		switch {
		case redirect:
			cmd.Redirects[len(cmd.Redirects)-1].Target = w
			redirect = false
		case cmd.Name != "":
			cmd.Args = append(cmd.Args, w)
		case strings.HasPrefix(raw, "{") && strings.HasSuffix(raw, "}") && len(w) > 2 && w[0] == '{' && w[len(w)-1] == '}' && strings.Contains(w, ",") && !strings.ContainsAny(w[1:len(w)-1], "{}"):
			for part := range strings.SplitSeq(w[1:len(w)-1], ",") {
				if !cmd.Brace {
					cmd.Name, cmd.Brace = part, true
				} else if p.take() {
					cmd.Args = append(cmd.Args, part)
				} else {
					break
				}
			}
		default:
			cmd.Name = w
		}
	}
	finish := func(op string) {
		flush()
		if start >= 0 && (cmd.Name != "" || len(cmd.Children) > 0 || len(cmd.Redirects) > 0) {
			cmd.Raw = strings.TrimSpace(p.src[start:p.pos])
			if len(tree.Pipelines) == 0 || cmd.Op != "|" && cmd.Op != "|&" {
				tree.Pipelines = append(tree.Pipelines, shellPipeline{})
			}
			line := &tree.Pipelines[len(tree.Pipelines)-1]
			line.Commands = append(line.Commands, cmd)
		}
		cmd = shellCmd{Op: op, Subshell: depth > 0}
		start, redirect = -1, false
	}

	var quote byte
	ansi := false
	parens := 0
	for p.pos < len(p.src) && !p.truncated {
		s := p.src[p.pos:]
		c := s[0]
		if quote == 0 {
			if open == "`" && c == '`' || open != "" && open != "`" && c == ')' && parens == 0 {
				finish("")
				p.pos++
				return tree, true
			}
			if c == '(' {
				parens++
			} else if c == ')' && parens > 0 {
				parens--
			}
			if c == ' ' || c == '\t' || c == '\r' || c == '+' {
				flush()
				p.pos++
				continue
			}
			if strings.HasPrefix(s, "```") {
				if end := strings.Index(s[3:], "```"); end >= 0 {
					finish("")
					p.pos += end + 6
					continue
				}
			}
			if op := shellOperator(s); op != "" && !strings.HasPrefix(s, "<(") && !strings.HasPrefix(s, ">(") {
				if !p.take() {
					break
				}
				width := len(op)
				if strings.ContainsAny(op, "<>") {
					if start < 0 {
						start = p.pos
					}
					if wordStart >= 0 && p.pos-wordStart == 1 && digit(p.src[wordStart]) {
						op = p.src[wordStart:p.pos] + op
						word.Reset()
						wordStart = -1
					} else {
						flush()
					}
					cmd.Redirects = append(cmd.Redirects, shellRedirect{Op: op})
					redirect = true
				} else {
					finish(op)
				}
				p.pos += width
				continue
			}
		}
		if quote != '\'' && c == '$' {
			if value, n := shellParameter(s); n != 0 {
				if start < 0 {
					start = p.pos
				}
				if value == " " && quote == 0 {
					flush()
					cmd.IFS = true
				} else if value != " " {
					if cmd.Name == "" && !redirect && (wordStart >= 0 || value != "") {
						cmd.Obfuscated = true
					}
					if value != "" {
						if wordStart < 0 {
							wordStart = p.pos
						}
						word.WriteString(value)
					}
				} else {
					word.WriteString(s[:n])
				}
				p.pos += n
				continue
			}
		}
		if quote == 0 && c == '^' && wordStart >= 0 && len(s) > 1 && alpha(s[1]) && alpha(p.src[p.pos-1]) {
			if cmd.Name == "" && !redirect {
				cmd.Obfuscated = true
			}
			p.pos++
			continue
		}
		if start < 0 {
			start = p.pos
		}
		if wordStart < 0 {
			wordStart = p.pos
		}
		if quote != 0 && c == quote {
			quote, ansi = 0, false
			p.pos++
			continue
		}
		if quote == 0 {
			if strings.HasPrefix(s, "$'") && p.pos+1 < p.lastSingle {
				quote, ansi = '\'', true
				p.pos += 2
				continue
			}
			if c == '\'' && p.pos < p.lastSingle || c == '"' && p.pos < p.lastDouble {
				quote = c
				p.pos++
				continue
			}
		}
		if (quote != '\'' || ansi) && c == '\\' && len(s) > 1 {
			if ansi {
				p.pos += shellEscape(&word, s)
			} else {
				if s[1] != '\n' {
					if quote == '"' && !strings.ContainsAny(s[1:2], "$`\"\\") || wordStart+1 < len(p.src) && p.src[wordStart+1] == ':' {
						word.WriteByte('\\')
					}
					word.WriteByte(s[1])
				}
				p.pos += 2
			}
			continue
		}
		if quote == 0 || quote == '"' {
			sub := ""
			switch {
			case strings.HasPrefix(s, "$("), quote == 0 && (strings.HasPrefix(s, "<(") || strings.HasPrefix(s, ">(")):
				sub = s[:2]
			case c == '`' && strings.HasPrefix(s, "``"):
				p.pos += 2
				continue
			case c == '`':
				if len(s) > 1 && (strings.EqualFold(cmd.Name, "powershell") || strings.EqualFold(cmd.Name, "powershell.exe") || strings.EqualFold(cmd.Name, "pwsh") || strings.EqualFold(cmd.Name, "pwsh.exe")) {
					word.WriteByte(s[1])
					p.pos += 2
					continue
				}
				sub = s[:1]
			}
			if sub != "" {
				if depth >= shellDepthLimit || !p.take() {
					p.truncated = true
					break
				}
				p.pos += len(sub)
				child, closed := p.list(sub, depth+1)
				if closed && len(child.Pipelines) > 0 {
					cmd.Children = append(cmd.Children, child)
				}
				word.WriteByte(0) // expansion result is unknown, never join its neighbors
				continue
			}
		}
		word.WriteByte(c)
		p.pos++
	}
	finish("")
	return tree, open == ""
}

// Decode ANSI-C numeric and control escapes without evaluating shell code.
func shellEscape(b *strings.Builder, s string) int {
	base, start, limit := 8, 1, 3
	switch s[1] {
	case 'x':
		base, start, limit = 16, 2, 2
	case 'u':
		base, start, limit = 16, 2, 4
	case 'U':
		base, start, limit = 16, 2, 8
	case '0', '1', '2', '3', '4', '5', '6', '7':
	default:
		if r, _, _, err := strconv.UnquoteChar(s, '\''); err == nil {
			b.WriteRune(r)
		} else {
			b.WriteByte(s[1])
		}
		return 2
	}
	end := start
	for end < len(s) && end-start < limit && strings.ContainsRune("0123456789abcdefABCDEF", rune(s[end])) && (base != 8 || s[end] <= '7') {
		end++
	}
	n, err := strconv.ParseUint(s[start:end], base, 32)
	if err != nil {
		b.WriteByte(s[1])
		return 2
	}
	if limit <= 3 {
		b.WriteByte(byte(n))
	} else {
		b.WriteRune(rune(n))
	}
	return end
}

// Model a possible empty positional or named parameter without consulting
// the process environment. Bound lookahead even on unterminated expansions.
func shellParameter(s string) (string, int) {
	if len(s) < 2 {
		return "", 0
	}
	if strings.HasPrefix(s, "$IFS") {
		return " ", 4
	}
	if s[1] == '@' || s[1] == '*' || s[1] >= '1' && s[1] <= '9' {
		return "", 2
	}
	if s[1] != '{' {
		return "", 0
	}
	end := strings.IndexByte(s[:min(len(s), 256)], '}')
	if end < 3 {
		return "", 0
	}
	key := s[2:end]
	switch {
	case key == "IFS" || strings.HasPrefix(key, "IFS%%"):
		return " ", end + 1
	case key == "PATH:0:1" || key == "HOME:0:1" || key == "PWD:0:1" || key == "SHELL:0:1":
		return "/", end + 1
	}
	if !alpha(key[0]) && key[0] != '_' {
		return "", 0
	}
	for i := 1; i < len(key); i++ {
		if !nameByte(key[i]) {
			return "", 0
		}
	}
	return "", end + 1
}
