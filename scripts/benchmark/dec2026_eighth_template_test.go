//go:build cvecheck

package main

import (
	"net/url"
	"testing"
)

func TestDecemberEighthTemplate(t *testing.T) {
	// All expressions are inert text. Each pair varies only the edited value.
	article := func(s string) sample {
		return form("/paper-garden/response-caption", s)
	}
	issue := func(s string) sample {
		return get("/paper-garden/card?subtitle=" + url.QueryEscape(s))
	}
	rate := func(s string) sample {
		return jsonPost("/loom-board/columns", `{"column":{"caption":"Units per tray","display":"`+s+`"}}`)
	}
	quota := func(s string) sample {
		return post("/loom-board/summary", "application/xml", "<column><legend>"+s+"</legend></column>")
	}
	row := func(s string) sample {
		return get("/quill-log/row").with("X-Row-Format", s)
	}
	group := func(s string) sample {
		return jsonPost("/quill-log/layout", `{"mapping":[{"name":"batch","text":"`+s+`"}]}`)
	}
	badge := func(s string) sample {
		return post("/bell-box/badge", "multipart/form-data; boundary=bellBox421",
			"--bellBox421\r\nContent-Disposition: form-data; name=\"caption\"\r\n\r\n"+s+"\r\n--bellBox421--\r\n")
	}
	digest := func(s string) sample {
		return post("/bell-box/digest", "application/xml", "<digest><subject>"+s+"</subject></digest>")
	}
	tab := func(s string) sample {
		return get("/margin-pad/tab?label=" + url.QueryEscape(s))
	}
	toolbar := func(s string) sample {
		return form("/margin-pad/toolbar-title", s)
	}

	pairs := []decemberPair{
		{
			label:   "CVE-2026-154833/form/article-caption",
			signal:  article("Reading list · {{ (12 + 4) * 2 }}"),
			control: article("Reading list · {{ article_title }}"),
		},
		{
			label:   "CVE-2026-154833/query/issue-number",
			signal:  issue("Spring issue ${42 / 3}"),
			control: issue("Spring issue ${issue_number}"),
		},
		{
			label:   "CVE-2026-155827/json/tray-units",
			signal:  rate("#{(81 - 9) / 8} units"),
			control: rate("9 units (72 / 8 trays)"),
		},
		{
			label:   "CVE-2026-155827/xml/quota-legend",
			signal:  quota("Target {{ 5 * 6 + 2 }} kg"),
			control: quota("Target {{ weight }} kg"),
		},
		{
			label:   "CVE-2026-156488/header/row-format",
			signal:  row("Row ${(3 + 7) * 4} | {level}"),
			control: row("Row {index:04} | {level}"),
		},
		{
			label:   "CVE-2026-156488/json/batch-label",
			signal:  group("Batch {{ 'A' ~ '14' }}"),
			control: group("Batch {{ series }}-{{ number }}"),
		},
		{
			label:   "CVE-2026-156530/multipart/notice-count",
			signal:  badge("New items · #{13 + 2 * 5}"),
			control: badge("New items · #{count}"),
		},
		{
			label:   "CVE-2026-156530/xml/digest-subject",
			signal:  digest("Week [[${(8 * 3) - 1}]] summary"),
			control: digest("Week [[week_number]] summary"),
		},
		{
			label:   "CVE-2026-87002/query/tab-caption",
			signal:  tab("Notebook {{ (20 - 5) / 3 }}"),
			control: tab("Notebook [[Drafts]] (5 / 20)"),
		},
		{
			label:   "CVE-2026-87002/form/toolbar-title",
			signal:  toolbar("Chapter ${'Part ' + 'IV'}"),
			control: toolbar("Chapter ${part_name} · IV"),
		},
	}
	runDecemberPairs(t, pairs, false)
}
