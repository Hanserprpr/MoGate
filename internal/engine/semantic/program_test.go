package semantic

import (
	"strings"
	"testing"
)

func TestProgramGrammar(t *testing.T) {
	const src = "int diff(int a, int b) { if(a>b) {return a-b;} return b-a; }"
	for _, tc := range []struct{ src, hit string }{
		{src, "if(a>"},
		{"struct Item { int size; }; int smaller(Item* obj, int bound){ if (bound < obj->size) {return bound;} return obj->size; }", "if (bound <"},
		{"function advance(step, maxStep) { let n = step; while(n<maxStep) { if(n==step) {n++;} n+=step; } return n; }", "if(n="},
	} {
		if !programSource(tc.src, tc.hit) {
			t.Errorf("unrecognized valid comparison %s", tc.hit)
		}
	}
	for _, invalid := range []string{"if(a", "if(a>b", "if(b>", "if (a>", ""} {
		if programSource(src, invalid) {
			t.Errorf("accepted wrong capture %q", invalid)
		}
	}
	for _, bad := range []string{
		src + " extra", src + " /* tail */", src + src + strings.Repeat(" ", 4096),
		"// if(a>b)\n" + src, "#define X 1\n" + src,
		"int f(int a){ if(a>b) return a; }",
		"int f(int a){ if(a>2,3,4) return a; }",
		"int f(int a){ if(a>2){int b=a;} return b; }",
		"int f(int a){ if(a>2){return eval(a);} }",
		"int f(int a){ if(a>2){return a;} SELECT value FROM items; }",
		"int f(int a){" + strings.Repeat("if(a>2){", 25) + "return a;" + strings.Repeat("}", 26),
		"int f(int a){ if(a>2){return a;}" + strings.Repeat("a++;", 350) + "}",
	} {
		if programSource(bad, "if(a>") {
			t.Error("incomplete or ambiguous program accepted")
		}
	}
}

func TestProgramCompanion(t *testing.T) {
	for _, v := range []string{"Lesson 3", "说明文字", "3.5", "17 19\n23 29", "m[i] = value;", "a -> b -> c", "f(n)"} {
		if !programCompanion(v) {
			t.Errorf("rejected ordinary context %q", v)
		}
	}
	for _, v := range []string{"n=1", "t[i] = other(", "fetch(", "x();", "SELECT title FROM books", "a=b OR b=a", "{{.name}}", "test%20value", "a--b", "/* comment */", "a\u200bb"} {
		if programCompanion(v) {
			t.Errorf("accepted ambiguous context %q", v)
		}
	}
}
