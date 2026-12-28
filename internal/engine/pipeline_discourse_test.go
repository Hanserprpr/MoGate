package engine

import (
	"encoding/json"
	"io"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"mogate/internal/model"
)

func TestDiscourse(t *testing.T) {
	p := New()
	defer p.Close()
	site := model.Site{ID: "forum", Enabled: true, Mode: "protect", Engines: model.Engines{Coraza: true, Semantic: true}}
	policy := model.Policy{Sites: []model.Site{site}, Presets: []model.Preset{{ID: model.DiscoursePreset, Enabled: true, SiteID: site.ID}}, Semantic: model.DefaultSemanticConfig(), Coraza: model.CorazaConfig{Enabled: true, ParanoiaLevel: 1, AnomalyThreshold: 5}, Patches: model.DefaultPatches()}
	if err := p.Reload(policy); err != nil {
		t.Fatal(err)
	}
	const form = "application/x-www-form-urlencoded"
	const js = "application/json"
	inspect := func(id, method, path, ct, body string, block bool) {
		t.Helper()
		s := site
		s.ID = id
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Content-Type", ct+"; charset=UTF-8")
		r.Header.Set("Content-Length", strconv.Itoa(len(body)))
		r.Header.Set("User-Agent", "Mozilla/5.0")
		v := p.Inspect(s, r, "192.0.2.1")
		if (v.Action == "block") != block {
			t.Errorf("%s %s %s %s want block=%v got %s/%s body %.100s", id, method, path, ct, block, v.Engine, v.RuleID, body)
		}
		got, err := io.ReadAll(r.Body)
		r.Body.Close()
		if string(got) != body || err != nil || r.ContentLength != int64(len(body)) || r.Header.Get("Content-Length") != strconv.Itoa(len(body)) {
			t.Fatal("origin request changed")
		}
	}
	encode := func(m map[string]any) string {
		b, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		// Match the browser's JSON.stringify for nested draft strings.
		return strings.NewReplacer(`\u003c`, "<", `\u003e`, ">", `\u0026`, "&").Replace(string(b))
	}
	for _, fence := range []string{"~~~", "```"} {
		for _, sample := range []string{
			"python\nfor item in items:\n    print(item)",
			"sql\nSELECT label FROM subjects WHERE units > 2 ORDER BY label;",
			"html\n<img src=\"library.jpg\" alt=\"图书馆\">",
			"html\n<script>console.log('hello')</script>",
			"bash\ncat notes.txt | wc -l",
			"cpp\n#include <iostream>\nint main() { std::cout << 123; }",
		} {
			raw := "请教一下这段课程示例\n" + fence + sample + "\n" + fence + "\n谢谢"
			draft := encode(map[string]any{"reply": raw, "title": "课程交流"})
			inspect(site.ID, "POST", "/posts.json", form, url.Values{"raw": {raw}, "title": {"课后讨论"}, "tags[]": {"go", "study"}}.Encode(), false)
			inspect(site.ID, "POST", "/posts", js, encode(map[string]any{"raw": raw, "topic_id": 42}), false)
			inspect(site.ID, "PUT", "/posts/42.json", form, url.Values{"post[raw]": {raw}, "post[edit_reason]": {"修改描述"}}.Encode(), false)
			inspect(site.ID, "PUT", "/posts/42", js, encode(map[string]any{"post": map[string]any{"raw": raw}}), false)
			inspect(site.ID, "POST", "/drafts.json", form, url.Values{"data": {draft}, "draft_key": {"new_topic"}}.Encode(), false)
			inspect(site.ID, "POST", "/drafts", js, encode(map[string]any{"data": draft, "sequence": 3}), false)
		}
	}
	code := "~~~python\nfor i in range(5):\n    print(i)\n~~~"
	field := "raw=" + url.QueryEscape(code)
	inspect("another", "POST", "/posts.json", form, field, true)
	site.MergedPlain = true
	inspect(site.ID, "POST", "/posts.json", form, field, true)
	site.MergedPlain = false
	inspect(site.ID, "POST", "/posts.json", form, field+"&_method=PUT", true)
	inspect(site.ID, "POST", "/posts.json", js, encode(map[string]any{"raw": code, "_method": "PUT"}), true)
	inspect(site.ID, "POST", "/posts.json", js, encode(map[string]any{"raw": code, "title": "<script>console.log(1)</script>"}), true)
	inspect(site.ID, "POST", "/posts.json", form, field+"&subject="+url.QueryEscape("普通文本"), false)
	for _, path := range []string{"/posts/like", "/posts.json/", "/posts.json?extra=1", "/%70osts.json", "/uploads.json", "/admin/posts.json"} {
		inspect(site.ID, "POST", path, form, field, true)
	}
	inspect(site.ID, "PUT", "/posts.json", form, field, true)
	inspect(site.ID, "POST", "/posts.json", form, field+"&raw=again", true)
	inspect(site.ID, "POST", "/posts.json", form, field+"&title="+url.QueryEscape(code), true)
	inspect(site.ID, "POST", "/posts.json", form, strings.TrimSuffix(field, "~~~"), true)
	inspect(site.ID, "POST", "/posts.json", form, field+url.QueryEscape("\n<script>console.log(1)</script>"), true)
	inspect(site.ID, "POST", "/posts.json", js, `{"raw":"x","raw":`+strconv.Quote(code)+`}`, true)
	inspect(site.ID, "POST", "/posts.json", js, encode(map[string]any{"title": code, "raw": "正常内容"}), true)
	inspect(site.ID, "POST", "/posts.json", js, encode(map[string]any{"raw": "<script>console.log(1)</script>"}), true)
	inspect(site.ID, "POST", "/drafts.json", js, encode(map[string]any{"data": encode(map[string]any{"reply": "普通草稿", "title": "<script>console.log(1)</script>"})}), true)
	policy.Presets[0].Enabled = false
	if err := p.Reload(policy); err != nil {
		t.Fatal(err)
	}
	inspect(site.ID, "POST", "/posts.json", form, field, true)
}
