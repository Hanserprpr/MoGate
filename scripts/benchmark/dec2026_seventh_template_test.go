//go:build cvecheck

package main

import (
	"net/url"
	"testing"
)

// The identifiers group fictional editing tasks. The values are inert text,
// with constant arithmetic paired against ordinary template fields.
func TestDecemberSeventhTemplate(t *testing.T) {
	formLabel := func(label string) sample {
		const contentType = "multipart/form-data; boundary=FieldDraft47"
		body := "--FieldDraft47\r\nContent-Disposition: form-data; name=\"caption\"\r\n\r\n" +
			label + "\r\n--FieldDraft47--\r\n"
		return post("/studio/fields/caption", contentType, body)
	}

	pairs := []decemberPair{
		{
			label:   "CVE-2026-125351/json/expiry-reminder",
			signal:  jsonPost("/desk/identity/draft", `{"mail":{"text":"Your invitation expires in {{ 4 * 3 }} hours."}}`),
			control: jsonPost("/desk/identity/draft", `{"mail":{"text":"Your invitation expires in {{ hours_left }} hours."}}`),
		},
		{
			label:   "CVE-2026-125351/form/review-subject",
			signal:  post("/desk/reviews/subject", "application/x-www-form-urlencoded", "subject="+url.QueryEscape("Access review: step ${24 / 6} of 6")),
			control: post("/desk/reviews/subject", "application/x-www-form-urlencoded", "subject="+url.QueryEscape("Access review: step ${step_number} of 6")),
		},
		{
			label:   "CVE-2026-156278/query/daily-badge",
			signal:  get("/inbox/badge?title=" + url.QueryEscape("Day #{(1 + 2) * 2} of 14")),
			control: get("/inbox/badge?title=" + url.QueryEscape("Day #{current_day} of 14")),
		},
		{
			label:   "CVE-2026-156278/header/unread-count",
			signal:  get("/inbox/preview").with("X-Draft-Caption", "<%= 8 - 2 %> unread messages"),
			control: get("/inbox/preview").with("X-Draft-Caption", "<%= unread_count %> unread messages"),
		},
		{
			label:   "CVE-2026-155803/xml/pool-size",
			signal:  post("/planner/pools/draft", "application/xml", `<pool><size>{{ (2 + 2) * 3 }}</size></pool>`),
			control: post("/planner/pools/draft", "application/xml", `<pool><size>{{ worker_count }}</size></pool>`),
		},
		{
			label:   "CVE-2026-155803/json/slot-name",
			signal:  jsonPost("/planner/slots/names", `{"slots":[{"label":"slot-${10 % 3}"}]}`),
			control: jsonPost("/planner/slots/names", `{"slots":[{"label":"slot-${index}"}]}`),
		},
		{
			label:   "CVE-2026-148972/multipart/seat-caption",
			signal:  formLabel("Seat {{ 18 - 5 }} (row B)"),
			control: formLabel("Seat {{ seat_no }} (row B)"),
		},
		{
			label:   "CVE-2026-148972/form/bundle-hint",
			signal:  post("/studio/fields/help", "application/x-www-form-urlencoded", "hint="+url.QueryEscape("Bundle (2 + 1): ${3 * 15} credits")),
			control: post("/studio/fields/help", "application/x-www-form-urlencoded", "hint="+url.QueryEscape("Bundle (2 + 1): ${price} credits")),
		},
		{
			label:   "CVE-2026-149414/json/stage-number",
			signal:  jsonPost("/flow/editor/stage", `{"output":{"value":"${{ (5 + 3) / 2 }}"}}`),
			control: jsonPost("/flow/editor/stage", `{"output":{"value":"${{ stage_number }}"}}`),
		},
		{
			label:   "CVE-2026-149414/query/retry-delay",
			signal:  get("/flow/editor/delay?minutes=" + url.QueryEscape("#{2 * (3 + 4)}")),
			control: get("/flow/editor/delay?minutes=" + url.QueryEscape("#{retry_minutes}")),
		},
	}
	runDecemberPairs(t, pairs, false)
}
