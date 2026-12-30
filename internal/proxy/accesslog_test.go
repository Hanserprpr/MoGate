package proxy

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"mogate/internal/model"
)

func TestAccessLogRotationResumeAndRetention(t *testing.T) {
	dir := t.TempDir()
	cfg := model.AccessLogConfig{RotateMB: 1, KeepDays: 2, KeepFiles: 2, Format: "$request_method $request_uri $status $http_user_agent"}
	now := time.Date(2026, 1, 20, 11, 42, 0, 0, time.UTC)
	item := logItem{dir: dir, cfg: cfg, entry: AccessEntry{Time: now, URI: "/one", Method: "GET", Status: 200, UserAgent: "test\r\nline"}}
	f := new(logFile)
	t.Cleanup(func() {
		if f.file != nil {
			f.file.Close()
		}
	})
	write := func() {
		t.Helper()
		now = now.Add(time.Second)
		if err := f.append(item, now); err != nil {
			t.Fatal(err)
		}
	}
	files := func(count int) []string {
		t.Helper()
		list, err := segments(dir)
		if err != nil || len(list) != count {
			t.Fatalf("want %d log segments, got %v %v", count, list, err)
		}
		return list
	}
	write()
	first := files(1)[0]
	if err := f.file.Close(); err != nil {
		t.Fatal(err)
	}
	f = new(logFile)
	write()
	data, err := os.ReadFile(first)
	if err != nil || strings.Count(string(data), "\n") != 2 {
		t.Fatalf("didn't reuse complete file: %s %v", data, err)
	}
	var row AccessEntry
	if json.Unmarshal([]byte(strings.Split(string(data), "\n")[0]), &row) != nil || row.Line != "GET /one 200 test\\r\\nline" {
		t.Fatal(row)
	}
	f.file.Close()
	f = new(logFile)
	if err := os.WriteFile(first, []byte("{partial"), 0600); err != nil {
		t.Fatal(err)
	}
	write()
	if files(2)[0] == first {
		t.Fatal("appended to a truncated segment")
	}
	item.entry.UserAgent = strings.Repeat("x", 530<<10)
	write()
	write()
	if _, err := os.Stat(first); !os.IsNotExist(err) {
		t.Fatal("oldest file survived rotation")
	}
	files(2)
	item.entry.UserAgent = "test"
	now = now.Add(48 * time.Hour)
	write()
	files(1)
}

func TestWebAccessLogRestartAndErrorStatus(t *testing.T) {
	m, _ := setup(t)
	dir := t.TempDir()
	site := siteFor(t, localOrigin(t, func(w http.ResponseWriter, r *http.Request) { http.Error(w, "problem", 503) }))
	site.Web = &model.WebConfig{AccessLog: &model.AccessLogConfig{KeepDays: 2}, HTTPPolicy: model.HTTPPolicy{ErrorPages: []model.ErrorPage{{Code: 503, HTML: "custom"}}}}
	root := accessDir(dir, site.ID)
	if err := os.MkdirAll(root, 0700); err != nil {
		t.Fatal(err)
	}
	stale := filepath.Join(root, "2000-01-01-1000000000000000000.jsonl")
	if err := os.WriteFile(stale, []byte("{}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := m.ReloadConfig([]model.Site{site}, *m.settings.Load(), dir, nil); err != nil {
		t.Fatal(err)
	}
	page, err := m.AccessLogs(context.Background(), dir, site.ID, "", 0, 100)
	if err != nil || len(page.Items) != 0 || page.WriteErrors != 0 {
		t.Fatal(page, err)
	}
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Fatal("retention did not run at startup")
	}
	fetchPath(t, site, "GET", "/error?session=hidden&lang=zh", 503)
	page, err = m.AccessLogs(context.Background(), dir, site.ID, "lang=zh", 503, 100)
	if err != nil || len(page.Items) != 1 || page.Items[0].Sent != 6 || page.Items[0].Origin == "" || strings.Contains(page.Items[0].URI, "hidden") {
		t.Fatal(page, err)
	}
}

func TestAccessWindowPagination(t *testing.T) {
	dir := t.TempDir()
	m := new(Manager)
	folder := accessDir(dir, "site")
	if err := os.MkdirAll(folder, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(folder, "2026-01-01-0000000000000000001.jsonl")
	appendRow := func(id string) {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if err := json.NewEncoder(f).Encode(AccessEntry{ID: id, IP: "127.0.0.1", Method: "GET", URI: "/path?sample=1", Status: 200, Time: time.Unix(200, 0), Line: "sample", UserAgent: "sample"}); err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range []string{"a", "b", "c", "d"} {
		appendRow(id)
	}
	w := model.LogWindow{Start: time.Unix(199, 0).UnixNano(), Country: "LOCAL", Method: "GET"}
	first, err := m.RemoteAccessLogs(t.Context(), dir, "site", "", 200, 2, w)
	if err != nil || first.Next == "" || len(first.Items) != 2 || first.Items[0].ID != "d" || first.Items[0].URI != "/path" {
		t.Fatal(first, err)
	}
	appendRow("e")
	for _, e := range first.Items {
		if e.DetailCursor == "" || e.UserAgent != "" || e.Line != "" {
			t.Fatal(e)
		}
		w := model.LogWindow{DetailID: e.ID, Cursor: e.DetailCursor}
		detail, err := m.RemoteAccessLogs(t.Context(), dir, "site", "", 0, 1, w)
		if err != nil || len(detail.Items) != 1 {
			t.Fatal(detail, err)
		}
		row := detail.Items[0]
		if row.ID != e.ID || row.IP != "127.0.0.1" || row.UserAgent != "sample" || row.URI != "/path" || row.Line != "" {
			t.Fatal(row)
		}
		w.DetailID = "other"
		mismatch, err := m.RemoteAccessLogs(t.Context(), dir, "site", "", 0, 1, w)
		if err != nil || len(mismatch.Items) != 0 {
			t.Fatal(mismatch, err)
		}
	}
	for _, w := range []model.LogWindow{{DetailID: "req-1"}, {DetailID: "req-1", Cursor: "../outside:10"}, {DetailID: "req-1", Cursor: first.Items[0].DetailCursor, Method: "GET"}, {DetailID: "bad id", Cursor: first.Items[0].DetailCursor}} {
		if ValidLogWindow(w) {
			t.Fatal("invalid detail accepted", w)
		}
	}
	w.Cursor = first.Next
	second, err := m.AccessLogs(t.Context(), dir, "site", "", 0, 2, w)
	if err != nil || len(second.Items) != 2 || second.Items[0].ID != "b" || second.Items[1].ID != "a" || second.Next != "" {
		t.Fatal(second, err)
	}
	first.Trim(1)
	w.Cursor = first.Next
	next, err := m.RemoteAccessLogs(t.Context(), dir, "site", "", 0, 1, w)
	if err != nil || len(next.Items) != 1 || next.Items[0].ID != "c" {
		t.Fatal(next, err)
	}
	for _, w := range []model.LogWindow{{Country: "CN"}, {Method: "POST"}, {Start: time.Unix(210, 0).UnixNano()}, {End: time.Unix(199, 0).UnixNano()}} {
		page, err := m.AccessLogs(t.Context(), dir, "site", "", 0, 3, w)
		if err != nil || len(page.Items) > 0 {
			t.Fatal(page, err)
		}
	}
	if err := os.WriteFile(path, []byte("{\"id\":\"old\"}\n"+strings.Repeat("{\"id\":\"new\"}\n", 650000)), 0600); err != nil {
		t.Fatal(err)
	}
	page, err := m.AccessLogs(t.Context(), dir, "site", "old", 0, 1)
	if err != nil || len(page.Items) != 0 || page.Next == "" {
		t.Fatal(page, err)
	}
	page, err = m.AccessLogs(t.Context(), dir, "site", "old", 0, 1, model.LogWindow{Cursor: page.Next})
	if err != nil || len(page.Items) != 1 || page.Items[0].ID != "old" {
		t.Fatal(page, err)
	}
}

func TestOriginHeaderMaskedAtCapture(t *testing.T) {
	req, _ := http.NewRequest("GET", "http://sample.test/", nil)
	req.Header.Set("X-Origin-Verify", "sensitive")
	var event model.AttackEvent
	if err := snapshot(req, &event, false); err != nil || strings.Contains(event.RawRequest, "sensitive") || event.Headers["X-Origin-Verify"] != "[redacted]" || req.Header.Get("X-Origin-Verify") != "sensitive" {
		t.Fatal("origin header not isolated")
	}
}
