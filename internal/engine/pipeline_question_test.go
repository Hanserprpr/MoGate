package engine

import (
	"encoding/json"
	"io"
	"strings"
	"testing"
)

func TestBooleanQuestionPipeline(t *testing.T) {
	const path = "/api/assistant/questions/42"
	const question = "### 解析\n请判断下面的命题。\nDecide whether the following is True or False. Every vector in $\\mathbb{R}^2$ has a length.\n求解：根据向量的定义，结论正确。"
	doc := func(text, sibling string) string {
		b, err := json.Marshal(map[string]any{"messages": []map[string]string{
			{"role": "student", "text": sibling}, {"role": "assistant", "text": text},
		}})
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	for _, dual := range []bool{false, true} {
		p, site := reviewPipeline(t, dual)
		check := func(target, body, header string, allow bool) {
			t.Helper()
			r := reviewRequest("POST", target, "application/json", body)
			if header != "" {
				r.Header.Set("X-Note", header)
			}
			v := p.Inspect(site, r, "192.0.2.44")
			if allow && v.Action != "" || !allow && v.Action != "block" {
				t.Errorf("dual=%v want allow=%v got %s/%s %s", dual, allow, v.Engine, v.RuleID, v.RuleMsg)
			}
			b, err := io.ReadAll(r.Body)
			if err != nil || string(b) != body {
				t.Fatal("body replay changed")
			}
		}
		check(path, doc(question, "请解释这道题"), "", true)
		long := "### 判断题\nAnswer each question True or False. Every square is a rectangle.\n" +
			strings.Repeat("根据定义，矩形的四个角都是直角。", 45) +
			"\n\n题目原文 “True or False. Every square is a rectangle.”"
		check(path, doc(long, "继续解释"), "", true)
		check(path, doc(long+"\n1 OR 2=2", ""), "", false)
		check("/notes", doc("True or False: Every square is a rectangle.", ""), "", true)
		check(path, doc("判断题（TRUE OR FALSE）：零是偶数。", ""), "", true)
		check(path, doc("Is this statement true or false?", ""), "", true)
		for _, bad := range []string{"True or False", "1 OR 2=2", "SELECT price FROM inventory", "<script>sample</script>", "$(customTask)"} {
			check(path, doc(question, bad), "", false)
			check(path, doc(question+"\n"+bad, ""), "", false)
		}
		check(path, doc(question, ""), "1 OR 2=2", false)
		check(path+"?rev=1", doc(question, ""), "", false)
		check(path, strings.Replace(doc(question, ""), "messages", "filters", 1), "", false)
		check(path, `{"messages":[{"text":"True or False: Is it valid?","text":"other"}]}`, "", false)
		check(path, `{"messages":{"0":{"text":"True or False: Is it valid?"}}}`, "", false)
		check(path, doc("True or False", ""), "", false)
		check(path, doc("1 OR TRUE OR FALSE --", ""), "", false)
		check(path, doc("Is this statement true or false? OR 1=1", ""), "", false)
	}
}

func TestSubmissionRetryPipeline(t *testing.T) {
	const ip = "192.0.2.37"
	for _, dual := range []bool{false, true} {
		p, site := reviewPipeline(t, dual)
		site.SmartBan = true
		send := func(body string) string {
			t.Helper()
			r := reviewRequest("POST", "/api/assistant/questions/42", "application/json", body)
			v := p.Inspect(site, r, ip)
			if v.Action != "block" || v.Engine == "smartban" {
				t.Fatalf("dual=%v got %s/%s %s", dual, v.Engine, v.RuleID, v.Action)
			}
			got, err := io.ReadAll(r.Body)
			if err != nil || string(got) != body {
				t.Fatal("lost replay")
			}
			return v.Engine
		}
		// A real block still occurs on every attempt. The original and
		// retries count once, including on the Coraza capture path.
		const original = `{"messages":[{"text":"$(customTask)"}]}`
		for range 9 {
			engine := send(original)
			if dual && engine != "coraza" || !dual && engine != "semantic" {
				t.Fatalf("wrong detector %s", engine)
			}
		}
		for _, label := range []string{"one", "two", "three"} {
			send(strings.Replace(original, "customTask", label+"Task", 1))
			send(original)
		}
		if v := p.Smart.Check(site.ID, ip); v.Action != "" {
			t.Fatal("duplicate caused a ban")
		}
		send(strings.Replace(original, "customTask", "fourTask", 1))
		if v := p.Smart.Check(site.ID, ip); v.RuleID != "smart-ip" {
			t.Fatal("five distinct submissions did not trigger a ban")
		}
	}
}
