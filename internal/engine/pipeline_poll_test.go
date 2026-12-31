package engine

import (
	"encoding/base64"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"mogate/internal/model"
)

func TestDiscoursePollCookie(t *testing.T) {
	p := New()
	defer p.Close()
	site := model.Site{ID: "forum", Enabled: true, Mode: "protect", Engines: model.Engines{Coraza: true, Semantic: true}}
	policy := model.Policy{Sites: []model.Site{site}, Presets: []model.Preset{{ID: model.DiscoursePreset, Enabled: true, SiteID: site.ID}}, Semantic: model.DefaultSemanticConfig(), Coraza: model.CorazaConfig{Enabled: true, ParanoiaLevel: 1, AnomalyThreshold: 5}, Patches: model.DefaultPatches()}
	reload := func() {
		t.Helper()
		if err := p.Reload(policy); err != nil {
			t.Fatal(err)
		}
	}
	reload()
	const path = "/message-bus/a04b9182f8/poll?dlp=t"
	const form = "application/x-www-form-urlencoded; charset=UTF-8"
	fields := url.Values{"__seq": {"1"}}
	for i := 1; i < 94; i++ {
		fields.Set("/topic/"+strconv.Itoa(i), strconv.Itoa(i-2))
	}
	body := fields.Encode()
	// Synthetic binary data, deliberately include an accidental directory
	// substring in the encoded text. No live cookie or client data.
	buf := make([]byte, 240)
	for i := range buf {
		buf[i] = byte(i*79 + 23)
	}
	b64 := base64.StdEncoding.EncodeToString
	payload := b64(buf)
	envelope := func(marker string) string {
		return url.QueryEscape(payload[:60] + marker + payload[60+len(marker):] + "--" + b64(buf[:12]) + "--" + b64(buf[12:28]))
	}
	const key = "_forum_session="
	cookie := key + envelope("/tMp/")
	check := func(name string, target model.Site, path, body, cookie string, modify func(*http.Request), allow bool) {
		t.Helper()
		r := reviewRequest("POST", path, form, body)
		r.Header.Set("Origin", "https://"+r.Host)
		r.Header.Set("Cookie", cookie)
		if modify != nil {
			modify(r)
		}
		header := r.Header.Clone()
		v := p.Inspect(target, r, "192.0.2.44")
		if allow && v.Action != "" || !allow && (v.Action != "block" || v.StatusCode != 403) {
			t.Errorf("%s allow=%v got %q rule=%s", name, allow, v.Action, v.RuleID)
		}
		if !allow && v.RuleID == "930120" && (!strings.Contains(v.RuleMsg, "Cookie 值") || v.MatchedPayload != "[redacted]") {
			t.Errorf("%s missing safe diagnostics", name)
		}
		got, err := io.ReadAll(r.Body)
		r.Body.Close()
		if err != nil || string(got) != body || r.RequestURI != path || r.Header.Get("Cookie") != header.Get("Cookie") {
			t.Errorf("%s changed forwarding request", name)
		}
	}
	check("session", site, path, body, "lang=zh; "+cookie, nil, true)
	check("alternate marker", site, path, body, key+envelope("/sys/"), nil, true)
	other := site
	other.ID = "other"
	check("not preset site", other, path, body, cookie, nil, false)
	other = site
	other.Engines.Semantic = false
	check("coraza only", other, path, body, cookie, nil, false)
	for name, c := range map[string]string{
		"unrelated":              "pref=" + envelope("/tmp/"),
		"plain path":             key + "demo%2Ftmp%2Fexample",
		"bad tag":                cookie + "x",
		"duplicate":              cookie + "; " + key + "other",
		"case collision":         cookie + "; _FORUM_SESSION=other",
		"second cookie":          cookie + "; pref=demo%2Ftmp%2Fexample",
		"second phrase":          key + envelope("/tmp/abc/sys/"),
		"overlapping phrase":     key + envelope("/tmp/tmp/"),
		"non-canonical escaping": strings.Replace(cookie, "%2F", "%2f", 1),
	} {
		check(name, site, path, body, c, nil, false)
	}
	for name, extra := range map[string]string{"duplicate channel": "&%2Ftopic%2F1=3", "text": "&%2Ftopic%2Fx=text", "other": "&flag=1", "method override": "&_method=1", "other rule": "&test=%3Cscript%3Ehello%3C%2Fscript%3E"} {
		check(name, site, path, body+extra, cookie, nil, false)
	}
	check("another path", site, "/posts?dlp=t", body, cookie, nil, false)
	check("another query", site, path+"&x=1", body, cookie, nil, false)
	check("cross origin", site, path, body, cookie, func(r *http.Request) { r.Header.Set("Origin", "https://other.example") }, false)
	check("method override", site, path, body, cookie, func(r *http.Request) { r.Header.Set("X-HTTP-Method-Override", "PUT") }, false)
	check("another header finding", site, path, body, cookie, func(r *http.Request) { r.Header.Set("X-Note", "<script>sample</script>") }, false)
	check("two cookie lines", site, path, body, cookie, func(r *http.Request) { r.Header.Add("Cookie", "lang=en") }, false)
	policy.Presets[0].Enabled = false
	reload()
	check("preset disabled", site, path, body, cookie, nil, false)
	policy.Presets[0].Enabled = true
	policy.Semantic.VerifyCorazaFP = false
	reload()
	check("review disabled", site, path, body, cookie, nil, false)
}
