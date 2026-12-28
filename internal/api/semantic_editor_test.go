package api

import (
	"encoding/json"
	"fmt"
	"slices"
	"testing"

	"mogate/internal/model"
)

func TestSemanticEditorSitePermissions(t *testing.T) {
	f := setup(t)
	const path = "/sites/site-1"
	const query = `{"method":"POST","path":"/workbench","source":"json","field":"/draft/body","language":"sql"}`
	const layout = `{"method":"PUT","path":"/preview","source":"form","field":"body","language":"template"}`
	const changed = `{"method":"POST","path":"/workbench","source":"json","field":"/draft/body","language":"template"}`
	const rules = `"semantic_editors":[` + query + `,` + layout + `]`
	want := []model.SemanticEditor{
		{Method: "POST", Path: "/workbench", Source: "json", Field: "/draft/body", Language: "sql"},
		{Method: "PUT", Path: "/preview", Source: "form", Field: "body", Language: "template"},
	}
	checkSaved := func(name string, editors []model.SemanticEditor) {
		t.Helper()
		site, err := f.s.Store.Site("site-1")
		if err != nil {
			t.Fatal(err)
		}
		if site.Name != name || !slices.Equal(site.SemanticEditors, editors) {
			t.Fatalf("saved name %q, editors %+v, want %q and %+v", site.Name, site.SemanticEditors, name, editors)
		}
	}
	update := func(body, name string, editors []model.SemanticEditor) {
		t.Helper()
		site := f.call("PUT", path, body, 200)
		raw, err := json.Marshal(site["semantic_editors"])
		if err != nil {
			t.Fatal(err)
		}
		var got []model.SemanticEditor
		if err := json.Unmarshal(raw, &got); err != nil || !slices.Equal(got, editors) {
			t.Fatalf("returned semantic_editors %s, want %+v, err %v", raw, editors, err)
		}
		checkSaved(name, editors)
	}

	update(`{"name":"configured",`+rules+`}`, "configured", want)
	update(`{"name":"renamed"}`, "renamed", want)
	for _, body := range []string{
		`{"name":"invalid","semantic_editors":[{"method":"POST","path":"/draft/*","source":"form","field":"body","language":"sql"}]}`,
		`{"name":"duplicate","semantic_editors":[` + query + `,` + query + `]}`,
		`{"name":"conflict","semantic_editors":[` + query + `,` + changed + `]}`,
	} {
		f.call("PUT", path, body, 400)
		checkSaved("renamed", want)
	}

	admin := f.token
	f.call("POST", "/system/users", `{"username":"ops","password":"ops-password","role":"operator"}`, 200)
	f.token = f.call("POST", "/auth/login", `{"username":"ops","password":"ops-password"}`, 200)["token"].(string)
	update(`{"name":"operator"}`, "operator", want)
	update(`{"name":"unchanged",`+rules+`}`, "unchanged", want)
	// A replacement of equal length must not mutate the saved permission baseline.
	for _, body := range []string{
		`{"name":"replaced","semantic_editors":[` + changed + `,` + layout + `]}`,
		`{"name":"removed","semantic_editors":[` + query + `]}`,
		`{"name":"cleared","semantic_editors":[]}`,
		`{"name":"rebound","upstream":"https://other.example.org"}`,
		`{"name":"moved","domains":["new.example.org"]}`,
	} {
		f.call("PUT", path, body, 403)
		checkSaved("unchanged", want)
	}
	// Bulk mode changes must preserve the administrator's editor bindings.
	f.call("POST", "/sites/batch", `{"ids":["site-1"],"enabled":false}`, 403)
	f.call("POST", "/sites/batch", `{"ids":["site-1"],"mode":"observe","semantic_editors":[]}`, 400)
	f.call("POST", "/sites/batch", `{"ids":["site-1"],"mode":"observe"}`, 200)
	if site := batchSite(t, f, "site-1"); !site.Enabled || site.Mode != "observe" {
		t.Fatalf("batch left enabled=%t, mode=%q", site.Enabled, site.Mode)
	}
	checkSaved("unchanged", want)

	f.call("DELETE", path, "", 403)
	f.call("POST", "/sites", fmt.Sprintf(`{"name":"new","listen_port":%d,"domains":["new.example.org"],"upstream":"https://origin.example.org",`+rules+`}`, freePort(t)), 403)

	operator := f.token
	f.token = admin
	update(`{"name":"cleared","semantic_editors":[]}`, "cleared", nil)
	f.token = operator
	f.call("PUT", path, `{"name":"added",`+rules+`}`, 403)
	checkSaved("cleared", nil)
}
