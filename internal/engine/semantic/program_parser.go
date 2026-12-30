package semantic

import (
	"regexp"
	"slices"
	"strings"

	"github.com/corazawaf/libinjection-go"
)

// A small recognizer for a common subset of brace-delimited languages.
// Consume every token, tracking declared names and the original byte offset
// of the comparison. No error recovery, calls, literals containing text,
// macros, general comments, or evaluation of submitted code.
type programParser struct {
	text              string
	tokens            [][]int
	names, types      []string
	capture, operator int
	proved            bool
}

var (
	programToken   = regexp.MustCompile(`[A-Za-z_][A-Za-z_0-9]*|[0-9]+|->|<=|>=|==|!=|\+\+|\+=|-=|[^ \t\r\n]`)
	programInclude = regexp.MustCompile(`^#include[ \t]*<[a-zA-Z0-9_]+(/[a-zA-Z0-9_]+)*(\+\+)?(\.h)?>$`)
	programComment = regexp.MustCompile(`^//[\pL\pN_ .,:，。：、\t]{1,128}$`)
)

func programSource(text, capture string) bool {
	if len(text) > 4096 || len(capture) < 5 || !strings.HasPrefix(capture, "if") || strings.ContainsAny(text, "%\x00\\'\x22") ||
		strings.Contains(text, "--") || strings.Contains(text, "/*") || strings.Contains(text, "*/") ||
		sensitiveText(text) || decode(text) != text || foldWide(text) != text {
		return false
	}
	if hit, _ := libinjection.IsSQLi(text); hit {
		return false
	}
	// Only simple line-oriented preambles can precede the declarations.
	for {
		text = strings.TrimLeft(text, " \t\r\n")
		if !strings.HasPrefix(text, "//") && !strings.HasPrefix(text, "#") {
			break
		}
		line, rest, ok := strings.Cut(text, "\n")
		line = strings.TrimRight(line, " \t\r")
		if !ok || len(line) > 256 || !programInclude.MatchString(line) && !programComment.MatchString(line) {
			return false
		}
		for _, word := range programWord.FindAllString(line, -1) {
			if programSQLWord(word) {
				return false
			}
		}
		text = rest
	}
	p := programParser{text: text, tokens: programToken.FindAllStringIndex(text, 1025), capture: strings.Index(text, capture)}
	p.operator = p.capture + len(capture) - 1
	if p.capture < 0 || len(p.tokens) > 1024 {
		return false
	}
	if p.take("using") && !(p.take("namespace") && p.take("std") && p.take(";")) {
		return false
	}
	for p.take("struct") {
		name := p.peek()
		if !p.identifier() || !p.take("{") {
			return false
		}
		p.types = append(p.types, name)
		for {
			if !p.typed() || !p.identifier() || !p.take(";") {
				return false
			}
			if p.take("}") {
				break
			}
		}
		if !p.take(";") {
			return false
		}
	}
	functions := 0
	for len(p.tokens) > 0 {
		functions++
		if functions > 16 || !p.function() {
			return false
		}
	}
	return p.proved
}

func (p *programParser) peek() string {
	if len(p.tokens) == 0 {
		return ""
	}
	at := p.tokens[0]
	return p.text[at[0]:at[1]]
}

func (p *programParser) take(want ...string) bool {
	if len(p.tokens) == 0 || !slices.Contains(want, p.peek()) {
		return false
	}
	p.tokens = p.tokens[1:]
	return true
}

func (p *programParser) identifier() bool {
	w := p.peek()
	if w == "" || len(w) > 64 || !alpha(w[0]) && w[0] != '_' {
		return false
	}
	switch w {
	case "if", "else", "for", "while", "return", "new", "true", "false", "struct", "function",
		"void", "int", "float", "double", "auto", "let", "var", "const", "long", "short", "char", "boolean", "bool":
		return false
	}
	// Only declaration/member positions can introduce names. Common
	// contextual keywords may be local names, never free expressions.
	upper := strings.ToUpper(w)
	if sqlVerb(upper) || sqlCallCandidate(upper) || sqlMetadata(upper) || databaseName.MatchString(w) ||
		upper == "SELECT" || upper == "UNION" || sqlLogical(upper) {
		return false
	}
	return p.take(w)
}

func (p *programParser) bind() bool {
	name := p.peek()
	if !p.identifier() || slices.Contains(p.names, name) || len(p.names) >= 128 {
		return false
	}
	p.names = append(p.names, name)
	return true
}

func (p *programParser) scalar() bool {
	return p.take("int", "long", "short", "double", "float", "bool", "boolean", "char", "size_t") || p.take(p.types...)
}

func (p *programParser) typed() bool {
	p.take("const")
	if p.take("vector", "List", "ArrayList") {
		if !p.take("<") || !p.scalar() || !p.take(">") {
			return false
		}
	} else if !p.scalar() {
		return false
	}
	p.take("*", "&")
	return !p.take("[") || p.take("]")
}

func (p *programParser) function() bool {
	p.names = p.names[:0]
	p.take("public", "private", "protected")
	p.take("static")
	js := p.take("function")
	if !js && !p.take("void") && !p.typed() || !p.identifier() || !p.take("(") {
		return false
	}
	if !p.take(")") {
		for {
			if !js && !p.typed() || !p.bind() {
				return false
			}
			if p.take(")") {
				break
			}
			if !p.take(",") {
				return false
			}
		}
	}
	return p.block(0)
}

func (p *programParser) block(depth int) bool {
	if depth > 16 || !p.take("{") {
		return false
	}
	mark := len(p.names)
	for {
		if !p.statement(depth + 1) {
			return false
		}
		if p.take("}") {
			p.names = p.names[:mark]
			return true
		}
	}
}

func (p *programParser) statement(depth int) bool {
	if depth > 16 {
		return false
	}
	switch p.peek() {
	case "if", "while":
		at := p.tokens[0][0]
		conditional := p.take("if")
		if !conditional {
			p.take("while")
		}
		if !p.take("(") || !p.condition(at) || !p.take(")") {
			return false
		}
		if conditional && at == p.capture {
			p.proved = true
		}
		if !p.branch(depth) {
			return false
		}
		return !conditional || !p.take("else") || p.branch(depth)
	case "for":
		mark := len(p.names)
		if !p.take("for") || !p.take("(") || !p.declaration() {
			return false
		}
		if p.take(":") {
			if !p.ref() {
				return false
			}
		} else if !p.take("=") || !p.expr() || !p.take(";") || !p.condition(-1) || !p.take(";") || !p.assignment() {
			return false
		}
		if !p.take(")") || !p.block(depth) {
			return false
		}
		p.names = p.names[:mark]
		return true
	case "return":
		p.take("return")
		return p.take(";") || p.expr() && p.take(";")
	}
	if slices.Contains(p.names, p.peek()) {
		return p.assignment() && p.take(";")
	}
	return p.declaration() && (!p.take("=") || p.expr()) && p.take(";")
}

func (p *programParser) declaration() bool {
	return (p.take("auto", "var", "let") || p.typed()) && p.bind()
}

func (p *programParser) branch(depth int) bool {
	if p.peek() == "{" {
		return p.block(depth)
	}
	if p.peek() == "return" || p.peek() == "if" {
		return p.statement(depth + 1)
	}
	return p.assignment() && p.take(";")
}

func (p *programParser) condition(at int) bool {
	if !p.ref() || len(p.tokens) == 0 || at == p.capture && p.tokens[0][0] != p.operator {
		return false
	}
	return p.take("<", ">", "<=", ">=", "==", "!=") && p.expr()
}

func (p *programParser) assignment() bool {
	return p.ref() && (p.take("++") || p.take("=", "+=", "-=") && p.expr())
}

func (p *programParser) ref() bool {
	if !p.take(p.names...) {
		return false
	}
	for {
		if p.take(".", "->") {
			if !p.identifier() {
				return false
			}
		} else if p.take("[") {
			if !p.number() && !p.take(p.names...) || !p.take("]") {
				return false
			}
		} else {
			return true
		}
	}
}

func (p *programParser) number() bool {
	w := p.peek()
	return w != "" && digit(w[0]) && len(w) <= 20 && p.take(w)
}

func (p *programParser) expr() bool {
	if p.take("new") {
		return p.take(p.types...) && p.take("(") && p.take(")")
	}
	for {
		p.take("-")
		if !p.number() && !p.take("true", "false", "nullptr") && !p.ref() {
			return false
		}
		if !p.take("+", "-", "*", "/") {
			return true
		}
	}
}
