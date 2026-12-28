//go:build cvecheck

package main

import (
	"net/url"
	"testing"
)

func TestDecemberSeventhWeb(t *testing.T) {
	// These are inert editing examples. The labels identify scenarios only.
	query := func(path, key, value string) sample {
		return get(path + "?" + key + "=" + url.QueryEscape(value))
	}
	field := func(path, key, value string) sample {
		return post(path, "application/x-www-form-urlencoded", key+"="+url.QueryEscape(value))
	}
	part := func(path, key, value string) sample {
		const boundary = "PaperPreview7"
		body := "--" + boundary + "\r\nContent-Disposition: form-data; name=\"" + key +
			"\"\r\n\r\n" + value + "\r\n--" + boundary + "--\r\n"
		return post(path, "multipart/form-data; boundary="+boundary, body)
	}
	pairs := []decemberPair{
		{
			label:   "CVE-2026-133329/json/display-isolate",
			signal:  jsonPost("/paper/credits", `{"display":"Sky <bdi></bdi>"}`),
			control: jsonPost("/paper/credits", `{"display":"Sky <3"}`),
		},
		{
			label:   "CVE-2026-133329/query/display-language",
			signal:  query("/paper/byline", "name", `Nova <span lang="en"></span>`),
			control: query("/paper/byline", "name", `Nova [lang="en"]`),
		},
		{
			label:   "CVE-2026-156318/form/link-title",
			signal:  field("/paper/contact", "caption", `Guide" title="Proof`),
			control: field("/paper/contact", "caption", `Guide "Proof" title`),
		},
		{
			label:   "CVE-2026-156318/multipart/link-label",
			signal:  part("/paper/support", "hint", "Desk' aria-label='Review"),
			control: part("/paper/support", "hint", "Desk's aria-label review"),
		},
		{
			label:   "CVE-2026-144751/query/branch-emphasis",
			signal:  query("/paper/sections", "title", "Archive > <em></em>"),
			control: query("/paper/sections", "title", "Archive > A < B"),
		},
		{
			label:   "CVE-2026-144751/header/branch-annotation",
			signal:  get("/paper/outline").with("X-Section-Title", "Arts / <ruby title='index'></ruby>"),
			control: get("/paper/outline").with("X-Section-Title", "Arts / Ruby (title='index')"),
		},
		{
			label:   "CVE-2026-127049/query/viewer-parent",
			signal:  query("/paper/reader", "file", "../drafts/guide.txt"),
			control: query("/paper/reader", "file", "./drafts/guide.txt"),
		},
		{
			label:   "CVE-2026-127049/json/viewer-folder",
			signal:  jsonPost("/paper/leaf", `{"page":"..\\sheets\\index.md"}`),
			control: jsonPost("/paper/leaf", `{"page":".\\sheets\\index.md"}`),
		},
		{
			label:   "CVE-2026-155174/multipart/attachment-levels",
			signal:  part("/paper/team", "attachment", "../../proofs/card.txt"),
			control: part("/paper/team", "attachment", "notes/v1..v2/proofs/card.txt"),
		},
		{
			label:   "CVE-2026-155174/header/attachment-parent",
			signal:  get("/paper/board").with("X-Attachment-Path", `..\drafts\map.txt`),
			control: get("/paper/board").with("X-Attachment-Path", `v2..3\drafts\map.txt`),
		},
		{
			label:   "CVE-2026-160106/json/status-loopback",
			signal:  jsonPost("/paper/status", `{"address":"http://127.0.0.1:8181/state"}`),
			control: jsonPost("/paper/status", `{"address":"http://192.0.2.1:8181/state"}`),
		},
		{
			label:   "CVE-2026-160106/form/status-ipv6",
			signal:  field("/paper/monitor", "address", "http://[::1]/health"),
			control: field("/paper/monitor", "address", "http://[2001:db8::1]/health"),
		},
		{
			label:   "CVE-2026-146441/query/feed-private",
			signal:  query("/paper/feed", "recipient", "https://10.0.0.8/feed"),
			control: query("/paper/feed", "recipient", "https://198.51.100.8/feed"),
		},
		{
			label:   "CVE-2026-146441/multipart/feed-ipv6",
			signal:  part("/paper/bulletin", "recipient", "https://[fd00::2]/bulletin"),
			control: part("/paper/bulletin", "recipient", "https://[2001:db8::2]/bulletin"),
		},
		{
			label:   "CVE-2026-158337/json/merge-key",
			signal:  jsonPost("/paper/palette", `{"view":{"__proto__":{}}}`),
			control: jsonPost("/paper/palette", `{"view":{"__preview__":{}}}`),
		},
		{
			label:   "CVE-2026-158337/json/merge-subtree",
			signal:  jsonPost("/paper/variants", `{"options":{"constructor":{"prototype":{}}}}`),
			control: jsonPost("/paper/variants", `{"options":{"constructor":{"preview":{}}}}`),
		},
		{
			label:   "CVE-2026-131884/xml/report-subset",
			signal:  post("/paper/reports", "application/xml", `<?xml version="1.0"?><!DOCTYPE report []><report/>`),
			control: post("/paper/reports", "application/xml", `<?xml version="1.0"?><!-- report [] --><report/>`),
		},
		{
			label:   "CVE-2026-131884/xml/report-empty-declaration",
			signal:  post("/paper/digest", "application/xml", `<!DOCTYPE digest [<!ENTITY caption "">]><digest><caption/></digest>`),
			control: post("/paper/digest", "application/xml", `<digest><caption>&lt;!ENTITY caption ""&gt;</caption></digest>`),
		},
	}
	runDecemberPairs(t, pairs, false)
}
