package semantic

import (
	"strings"
	"testing"
	"time"
)

func TestHTMLTokens(t *testing.T) {
	tok := htmlTokenizer{src: "img/src=/path/a.png\talt = 'a > b'\nfoo=`bar`\fdisabled/>"}
	e := tok.tag()
	want := []htmlAttr{{"src", "/path/a.png"}, {"alt", "a > b"}, {"foo", "bar"}, {"disabled", ""}}
	if e.Tag != "img" || !e.SelfClosing || e.Raw || len(e.Attrs) != len(want) || tok.src != "" {
		t.Fatal(e)
	}
	for i, a := range want {
		if e.Attrs[i] != a {
			t.Errorf("attr %d = %+v", i, e.Attrs[i])
		}
	}
}

func TestHTMLSecurity(t *testing.T) {
	for id, cases := range map[string][]string{
		"event-handler": {
			"<svg><animate onbegin=alert(1)>", "<details open ontoggle=alert(1)>", "<img/src=x/onerror=alert(1)>",
			"<svg><set attributeName=onmouseover to=x>", "<template><video\fonplay=x", "<p ONCLICK>", "<body\nonload=`run()`>",
			"o<x>nfocus=alert<x>(1)", `" autofocus onfocus=x`, "//onfocus=x",
		},
		"js-uri": {
			`<a href="java&#x09;script:alert(1)">`, "<math><maction actiontype=statusline xlink:href=javascript:x>",
			"<animate values='blank;vbscript:x'>", "<form action=data:text/html,x>", "<img src=data:image/svg+xml,x>",
		},
		"style":         {`<div style="background:url(javascript:alert(1))">`, "<style>x{width:expression (foo)}</style>", "<style>@import 'x'", "<p style='behavior:url(x)'>"},
		"dangerous-tag": {`<iframe srcdoc="<script>alert(1)</script>">`, "<iframe src=//example.org>", "<iframe src='https://example.org'>", "<base href=x>", "<meta http-equiv=refresh>", "<svg><use href='data:image/svg+xml,x'>", "<noscript><img src=x></noscript>"},
		"script-tag":    {"<!--><script>alert(1)</script>", "<template><script", "<!--ok--!><script>"},
	} {
		for _, v := range cases {
			var s scan
			s.xss(v)
			want := 95
			if id == "style" || id == "dangerous-tag" {
				want = 90
			}
			if s.best.RuleID != "sem-xss-"+id || s.best.Score != want || VerifySafe941320(v) {
				t.Errorf("%q: %+v", v, s.best)
			}
		}
	}
}

func TestXSSLexer(t *testing.T) {
	for _, v := range []string{
		"alert`1`", "confirm`1`", "eval`x`", "alert/**/.call(null,1)", "alert.apply(null,[1])", "(alert)(1)", "alert?.(1)", "eval(x)", "Function('x')", "setTimeout('x',1)",
		"document.write(x)", "document.cookie", "document.domain", "x.innerHTML = y", "location.href = url",
		"window['ev'+'al']('1')", "self[['a'][0]+'lert'](1)", "top['fe'+'tch'](x)", "globalThis['Fun'+'ction'](x)", "frames['prompt'](x)",
	} {
		var s scan
		s.xss(v)
		if s.best.RuleID != "sem-xss-js-call" {
			t.Errorf("%q: %+v", v, s.best)
		}
	}
}

func TestXSSBenign(t *testing.T) {
	for _, v := range []string{"<p>学习 <strong>Go</strong></p>", "<p>Welcome <b>home</b></p>"} {
		if !VerifySafe941320(v) {
			t.Errorf("formatting rejected %q", v)
		}
	}
	for _, v := range []string{
		"JavaScript: Basics of JavaScript Language", "JavaScript:%20Basics%20of%20JavaScript%20Language",
		"use alert notifications", "set your location", "What's new in CSS?", "2 < 3 and 5 > 4", "C++ & Go", "```go\nfmt.Println(42)\n```",
		"query { books { id } }", `{"message":"alert(1)"}`, "<!-- <script>alert(1)</script> -->", "<![CDATA[<script>]]>",
		"<p title='onfocus=alert(1)'>ok</p>", "// alert(1)", "/* eval(x) */", "window['theme']()", "location.href == url", "$where: function(){}", "function example() {}",
	} {
		var s scan
		s.xss(v)
		if s.best.Score != 0 {
			t.Errorf("%q: %+v", v, s.best)
		}
	}
}

func TestHTMLBounds(t *testing.T) {
	v := strings.Repeat("<div ", 10000)
	var s scan
	start := time.Now()
	safe := s.xss(v)
	if d := time.Since(start); safe || d >= 5*time.Millisecond {
		t.Fatalf("safe=%v elapsed=%v", safe, d)
	} else {
		t.Log(d)
	}
	for _, v := range []string{strings.Repeat("<p>", 300), "<p " + strings.Repeat("a ", 1100) + ">"} {
		tok := htmlTokenizer{src: v}
		if tok.walk(func(string, string, int) {}) || tok.elements > maxHTMLElements || tok.attrs > maxHTMLAttrs {
			t.Fatal("token budget exceeded")
		}
	}
}

func BenchmarkHTML(b *testing.B) {
	for name, v := range map[string]string{"Malformed50KB": strings.Repeat("<div ", 10000), "Formatting": "<p>学习 <strong>Go</strong></p>", "Event": "<img/src=x/onerror=alert(1)>", "Computed": "window['ev'+'al']('1')"} {
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				var s scan
				s.xss(v)
			}
		})
	}
}

func TestHTMLNumericReferences(t *testing.T) {
	for input, want := range map[string]string{
		"&#x41&#X41&#97&#0000106&#0000058": "AAaj:",
		"&#9":                              "\t", "&#9x": "\tx", "&#x41f!": "П!", "&#128": "€",
		"&#x10ffff;": "\U0010ffff", "&#0;&#55296;&#1114112;": "���",
		"&#4294967361;": "�", "&#" + strings.Repeat("0", 50000) + "65": "A",
		"&lt;&#65&gt;": "<A>", "&amp;amp;#97": "a", "&amp;amp;amp;#97": "&#97",
		"&#x; &#; & hello": "&#x; &#; & hello",
	} {
		if got := unescapeHTML(input); got != want {
			t.Errorf("%.80q: got %q, want %q", input, got, want)
		}
	}
}

func TestXSSExpressionContexts(t *testing.T) {
	for _, v := range []string{
		"'-alert(1)//", "'+confirm(1)+'", "\"-prompt(1)-\"", "\",alert(1),\"", "  'alert(1)'", "];eval(x)", "}confirm(x)", ")prompt(x)",
		"${alert(1)}", "`${confirm(1)}`", "const s=`hi ${{x:1}.x} ${`nested ${eval(x)}`}`",
		"document[\"cookie\"]", "document['domain']", "document['write'](x)", "document['writeln'](x)", "document['execCommand'](x)",
		"location['href']=x", "location['assign'](x)", "location['replace'](x)", "location.replace(x)", "location.assign(x)",
		"window.alert(x)", "top.eval(x)", "self.confirm(x)", "globalThis.eval(x)", "window.location=x", "top.location=x", "document.location=x",
		"this['alert'](x)", "parent['document']['cookie']", "frames?.['eval'](x)",
		"[].constructor.constructor(x)", "\"\".constructor.constructor(x)", "(0).constructor.constructor(x)", "Object.constructor(x)", "Function(x)()",
		"eval.call(null,x)", "eval?.(x)", "Reflect.apply(fn,x,args)", "setTimeout(run(),1)", "setInterval('go',1)",
		"import('https://example.org/m.js')", "import('data:application/octet-stream,hi')", "eval(atob(x))", "Function(atob(x))", "location=atob(x)",
		"\\u0061lert(1)", "al\\u{65}rt(1)", "\\u{000061}l\\u0065rt(1)", "(0,eval)(x)", "[alert][0](1)", "onerror=alert;throw 1", "onload=handler;throw 1",
		"\"onwheel=foo(1)", "'onfocus=alert(1) autofocus", "\" autofocus onfocus=alert(1)",
	} {
		assertXSSHit(t, v)
	}
	for _, receiver := range []string{"window", "top", "self", "parent", "globalThis", "frames", "this"} {
		assertXSSHit(t, receiver+"['location']")
	}
	for _, op := range ";)}],+-*/!~?:&|^=" {
		assertXSSHit(t, "prefix'"+string(op)+"alert(1)")
	}
}

func assertXSSHit(t *testing.T, v string) {
	t.Helper()
	var s scan
	s.xss(v)
	if s.best.Score == 0 || VerifySafe941320(v) {
		t.Errorf("missed %q: %+v", v, s.best)
	}
}

func TestHTMLActiveContent(t *testing.T) {
	for _, v := range []string{
		"<scr\x00ipt>", "<img on\x00error=x>", "<i on\x01focus=x>", "<a href='&#0000106avascript&#0000058x'>",
		"<meta content='0; URL = javascript:x'>", "<meta content='url=vbscript:x'>", "<meta content='url=data:text/html,x'>",
		"<link rel='import'>", "<link href='javascript:x'>", "<link href=data:text/plain,x>",
		"<svg><animate>", "<svg><set>", "<svg><foreignObject>", "<svg><script>", "<svg><use href='data:text/plain,x'>",
		"<svg><use xlink:href='//example.org/a.svg#x'>", "<svg><use href='https://example.org/a.svg#x'>",
		"<iframe", "<frame", "<embed", "<object", "<applet", "<base href='/'>", "<form action='javascript:x'>",
		"<button formaction='javascript:x'>", "<isindex action='javascript:x'>", "<math xlink:href='javascript:x'>",
		"<style>x{width:\\65 xpression(1)}</style>", "<div style='background:url(\\00006a avascript:x)'>",
		"<style>x{-moz-binding:url(x)}</style>", "<style>@\\69mport 'x'</style>", "<style>x{background:url(data:text/plain,x)}</style>",
		"<a href='data:application/octet-stream,<script>'>",
	} {
		assertXSSHit(t, v)
	}
	for _, mime := range []string{"text/html", "application/xhtml+xml", "image/svg+xml", "text/javascript", "application/javascript"} {
		assertXSSHit(t, "data:"+mime+";charset=utf-8;base64,QQ==")
	}
	tok := htmlTokenizer{src: "p\x00>"}
	if e := tok.tag(); e.Tag != "p" || !tok.incomplete {
		t.Fatal("control byte did not invalidate formatting proof")
	}
}

func TestXSSBenignContexts(t *testing.T) {
	for _, v := range []string{"<p><strong>Go</strong></p>", "<ul><li>item</li></ul>"} {
		if !VerifySafe941320(v) {
			t.Errorf("rejected %q", v)
		}
	}
	for _, v := range []string{
		"JavaScript: The Good Parts", "What's new in CSS?", "2 < 3 and 5 > 4", "on=1", "button=click",
		"{\"bio\": \"hello\"}", "{\"bio\":\"online=true\"}", "fmt.Println(42)", "const x = \"foo\"",
		"const example = `literal alert(1) \\${eval(1)}`", "const s=`${name} alert(1)`",
		"setTimeout(callback, 10)", "import('./local.js')", "location.href === x", "document['title']",
		"https://example.org/search?location=Taipei", "<p>课程录像</p><iframe src=\"/video\"></iframe>",
		"<svg><use href='#local'></use></svg>", "<link rel='stylesheet' href='/style.css'>",
		"<style>x{background:url(/images/a.png)}</style>", "<img src='data:image/png;base64,QQ=='>",
	} {
		var s scan
		s.xss(v)
		if s.best.Score != 0 {
			t.Errorf("false positive %q: %+v", v, s.best)
		}
	}
}

func BenchmarkHTMLDoS50KiB(b *testing.B) {
	for name, unit := range map[string]string{"Numeric": "&#0000000000097", "Quotes": "x'-name()\n", "Templates": "`${x}`", "CSS": "\\000061 ", "Properties": "window['a'+'b'];"} {
		b.Run(name, func(b *testing.B) {
			const size = 50 << 10
			v := strings.Repeat(unit, size/len(unit)+1)[:size]
			if name == "CSS" {
				v = "<style>" + v[7:]
			}
			b.SetBytes(size)
			b.ReportAllocs()
			for b.Loop() {
				var s scan
				s.xss(v)
			}
		})
	}
}

func TestHTMLNameRecovery(t *testing.T) {
	for c := byte(0); c < 32; c++ {
		for _, v := range []string{"scr" + string(c) + "ipt>", "on" + string(c) + "focus=x>"} {
			tok := htmlTokenizer{src: v}
			attr := strings.HasPrefix(v, "on")
			if name := tok.name(attr); !tok.incomplete || (attr && name != "onfocus") || (!attr && name != "script") {
				t.Errorf("%q: %q incomplete=%v", v, name, tok.incomplete)
			}
			if attr {
				v = "img " + v
			}
			assertXSSHit(t, "<"+v)
		}
	}
	for _, v := range []string{
		"<scr\\ipt>",
		"<ob\\ject>",
		"<em\\bed>",
		"<app\\let>",
		"<ifr\\ame src=blob:x>",
		"<s\\vg><set>",
		"<ma\\th xl\\ink:href=data:,x>",
		"<st\\yle>@import \"x\"</style>",
		"<me\\ta http-eq\\uiv=refresh>",
		"<li\\nk rel=import>",
		"<ba\\se href=/>",
		"<img/src=x/on\\error=x>",
		"<scr\tipt\ttype=text/javascript>",
		"<svg/onload=x>",
		"<body/onload=x>",
		"<details/open/ontoggle=x>",
		"<a/href=javascript:x>",
		"<iframe/srcdoc=x>",
		"<img src=\"x\"onerror=x>",
		"<img src='x'onerror=x>",
		"<img src=`x`onerror=x>",
		"<img src=x\tonerror=x>",
		"<img src=x\fonerror=x>",
		"<img src=x\nonerror=x>",
		"<img src=x\ronerror=x>",
	} {
		assertXSSHit(t, v)
	}
}

func TestHTMLResourceContexts(t *testing.T) {
	for _, tag := range []string{"frame", "iframe"} {
		for _, uri := range []string{"javascript:x", "vbscript:x", "data:,x", "blob:x", "//cdn.example", "http:x", "https:x"} {
			assertXSSHit(t, "<"+tag+" src="+uri+">")
		}
	}
	for _, tag := range []string{"bgsound", "xml", "vmlframe", "ilayer", "layer"} {
		assertXSSHit(t, "<"+tag+" src=/media>")
	}
	for _, rel := range []string{"stylesheet", "preload", "import"} {
		for _, uri := range []string{"//cdn.example", "http:x", "https:x", "data:,x", "javascript:x"} {
			assertXSSHit(t, "<link href="+uri+" rel='alternate "+rel+"'>")
			assertXSSHit(t, "<link rel="+rel+" href="+uri+">")
		}
	}
	for _, v := range []string{
		"<svg><desc><img src=x onerror=x></desc></svg>", "<svg><foreignObject><script>", "<math href=data:,x>",
		"<math xlink:href=data:,x>", "<isindex action=/local>", "<isindex formaction=x>", "<isindex onfocus=x>",
		"<keygen autofocus onfocus=x>", "<frameset onload=x>", "<form action=data:,x>", "<button formaction=vbscript:x>",
		"<input formaction=data:,x>", "<div srcdoc=x>", "<meta http-equiv=SET-cookie>", `<meta content="0; URL = '//example.org'">`,
		"<meta content='url=data:,x'>", "<link rel=import href=/local>",
	} {
		assertXSSHit(t, v)
	}
	for _, css := range []string{`@\69 mport "x"`, `width:expre/**/ssion(x)`, `beha\76 ior:url(x)`, `-moz-bindi&#110;g:url(x)`,
		`background:u\72 l(jav&#97;script:x)`, `background:url(\64 ata:,x)`} {
		assertXSSHit(t, "<style>p{"+css+"}</style>")
		assertXSSHit(t, "<p style='"+css+"'>")
	}
	for _, v := range []string{"</script>", `"</ScRiPt >`, "</script>alert(1)//"} {
		var s scan
		s.xss(v)
		if s.best.RuleID != "sem-xss-script-breakout" || s.best.Score != 90 {
			t.Errorf("%q: %+v", v, s.best)
		}
	}
	for _, tag := range []string{"textarea", "title", "style", "noscript", "xmp"} {
		assertXSSHit(t, "</"+tag+"><svg onload=x>")
	}
}

func TestXSSEventBreakouts(t *testing.T) {
	for _, v := range []string{
		"autofocus onfocus=alert(1)", "x onerror=confirm(1)", "1 onmouseover=prompt(1)", `" autofocus/onfocus=run(1)`,
		"' accesskey=x onclick=work(1)", "x onwheel=run\x60ok\x60", "x onfocus=handlers[0]()", "x onfocus=location=x",
		"x oncustom=customAction()", "x onpointerdown=window['fn']()",
	} {
		var s scan
		s.xss(v)
		if s.best.RuleID != "sem-xss-event-handler" {
			t.Errorf("%q: %+v", v, s.best)
		}
	}
	for _, sink := range strings.Fields("alert confirm prompt eval fetch document window location top self parent this throw import Function Reflect setTimeout setInterval atob String open print console") {
		assertXSSHit(t, "autofocus onfocus="+sink)
	}
}

func TestXSSInvocationForms(t *testing.T) {
	for _, v := range []string{
		"el.outerHTML=x", "el.insertAdjacentHTML(pos,x)", "iframe.srcdoc=x", "document.open()", "window.open(x)", "top.open(x)",
		"location.replace(x)", "location.assign(x)", "document.location", "window.location", "top.location", "self.location", "parent.location",
		"document.createElement('script')", "eval(String.fromCharCode(97))", "new Function(String.fromCharCode(65))",
		"Reflect.apply(fn,x,args)", "Reflect.construct(fn,args)", "Function.prototype.constructor(x)", "execScript(x)", "setImmediate(fn)", "msSetImmediate(fn)",
		"(0,eval)(x)", "(1,alert)(1)", "((alert))(1)", "[1].find(alert)", "[1].map(alert)", "alert.bind()(1)", "eval.bind(null)(x)",
		"new Image().src=x", "fetch('//example.org')", "import('data:,x')", "import('//example.org')",
		"onerror=alert;throw 1", `window.onerror=eval;throw'=alert\x281\x29'`, "alert/**/(1)", `\u0061lert(1)`,
		`window["\x61lert"](1)`, `window["\u0061lert"](1)`, `window['al'/**/+'ert'](1)`, `window[String.fromCharCode(97,108,101,114,116)](1)`,
	} {
		if !jsSink(v) {
			t.Errorf("missed sink %q", v)
		}
		assertXSSHit(t, v)
	}
}

func TestHTMLASTBenign(t *testing.T) {
	for _, v := range []string{
		"button=click", "option=1", "on=true", "section=2", "action=save", "session=abc", "version=1", "online=true",
		"al/**/ert(1)", "document.createElement('div')", "fetch('/local')", "el.outerHTML === text", "iframe.srcdoc == page",
		"list.map(render)", "alert.bind(null)", "window['theme']()", "String.fromCharCode(65)", "location=Taipei",
		`{"example":"onfocus=run()" }`, `{"example":"window.open(x)"}`, "## Help\nUse the \x60button=click\x60 option.",
		"</p></div></style></title></textarea></noscript></xmp>", "<!-- </script> -->", "<svg><desc>Diagram</desc></svg>",
		"<svg><use href='#local'></use></svg>", "<math><mi>x</mi></math>", "<iframe src=/video></iframe>", "<iframe src=/video\ttitle=test></iframe>", `<iframe src="/video">`,
		"<link href=/local rel=preload>", "<link rel=stylesheet href=/theme.css>", "<link href=https://example.org rel=canonical>",
		"<meta content='url=/local'>", "<style>p{background:url(/image.png)}</style>", "<img src=data:image/png;base64,QQ==>",
	} {
		var s scan
		s.xss(v)
		if s.best.Score != 0 {
			t.Errorf("%q: %+v", v, s.best)
		}
	}
	if !VerifySafe941210("JavaScript: A Primer") || !VerifySafe941320("<p><b>Text</b></p>") ||
		VerifySafe941210("window.open(x)") || VerifySafe941320("</script>") {
		t.Error("unexpected CRS verification decision")
	}
}

func TestXSSJSONFields(t *testing.T) {
	a := New()
	for _, body := range []string{`{"bio":"autofocus onfocus=run()"}`, `{"bio":"window.open(x)"}`} {
		if got := a.Detect(site, jsonPost("/", body).request(), "", nil); got.Action != "block" {
			t.Errorf("%q: %+v", body, got)
		}
	}
}
