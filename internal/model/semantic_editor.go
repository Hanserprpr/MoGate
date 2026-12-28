package model

import (
	"fmt"
	"regexp"
	"strings"
)

// SemanticEditor declares the syntax of one field on an exact site endpoint.
// A client cannot opt in by choosing a media type or a parameter name alone.
type SemanticEditor struct {
	Method   string `json:"method"`
	Path     string `json:"path"`
	Source   string `json:"source"`
	Field    string `json:"field"`
	Language string `json:"language"`
}

const MaxSemanticEditors = 32

var (
	editorPath    = regexp.MustCompile(`^/[A-Za-z0-9._~/-]*$`)
	editorSegment = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)
)

func (e SemanticEditor) Valid() bool {
	if e.Language != "sql" && e.Language != "template" {
		return false
	}
	switch e.Method {
	case "GET":
		if e.Source != "query" {
			return false
		}
	case "POST", "PUT", "PATCH":
	default:
		return false
	}
	if len(e.Path) > 256 || !editorPath.MatchString(e.Path) || strings.Contains(e.Path, "//") {
		return false
	}
	for seg := range strings.SplitSeq(e.Path, "/") {
		if seg == "." || seg == ".." {
			return false
		}
	}
	if len(e.Field) > 128 {
		return false
	}
	key := e.Field
	switch e.Source {
	case "query", "form", "multipart":
		if strings.Contains(key, "/") {
			return false
		}
	case "json", "xml":
		if !strings.HasPrefix(key, "/") || strings.Count(key, "/") > 16 {
			return false
		}
		key = key[1:]
	default:
		return false
	}
	for seg := range strings.SplitSeq(key, "/") {
		if seg == "." || seg == ".." || !editorSegment.MatchString(seg) {
			return false
		}
	}
	return true
}

func ValidateSemanticEditors(editors []SemanticEditor) error {
	if len(editors) > MaxSemanticEditors {
		return fmt.Errorf("semantic_editors 最多允许 %d 条", MaxSemanticEditors)
	}
	for i, e := range editors {
		if !e.Valid() {
			return fmt.Errorf("semantic_editors 第 %d 条的方法、路径、来源、字段或语言无效", i+1)
		}
		for _, other := range editors[:i] {
			if e.Method == other.Method && e.Path == other.Path && e.Source == other.Source && strings.EqualFold(e.Field, other.Field) {
				return fmt.Errorf("semantic_editors 第 %d 条与已有字段重复", i+1)
			}
		}
	}
	return nil
}
