package proxy

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"mogate/internal/engine/waitingroom"
	"mogate/internal/model"
)

var automatedAgent = regexp.MustCompile(`(?i)bot|crawler|spider|slurp|facebookexternalhit|headless|preview|curl/|python-|wget/|httpclient|go-http-client|lighthouse|openai-mcp|claude-agent`)

func refPlatform(host string) string {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if len(host) > 253 || strings.Contains(host, "..") {
		return ""
	}
	for host != "" {
		if p := model.AIReferrers[host]; p != "" {
			return p
		}
		_, host, _ = strings.Cut(host, ".")
	}
	return ""
}

func aiLanding(r *http.Request, response http.Header) model.AISample {
	var none model.AISample
	if !waitingroom.DocumentNavigation(r) || r.Header.Get("Sec-Fetch-Site") == "same-origin" || response.Get("Content-Disposition") != "" {
		return none
	}
	media, _, _ := strings.Cut(response.Get("Content-Type"), ";")
	if !strings.EqualFold(strings.TrimSpace(media), "text/html") && !strings.EqualFold(strings.TrimSpace(media), "application/xhtml+xml") {
		return none
	}
	ua := r.UserAgent()
	if !strings.Contains(ua, "Mozilla/") || automatedAgent.MatchString(ua) {
		return none
	}
	if raw := r.Referer(); raw != "" {
		ref, err := url.Parse(raw)
		if err != nil || ref.User != nil || (ref.Scheme != "http" && ref.Scheme != "https") || ref.Hostname() == "" {
			return none
		}
		if p := refPlatform(ref.Hostname()); p != "" {
			return model.AISample{Channel: "ref:" + p}
		}
		// A same-site hop or an unrelated external referrer must not be
		// re-attributed to an old campaign parameter.
		return none
	}
	if len(r.URL.RawQuery) > 8192 || !strings.Contains(r.URL.RawQuery, "utm_source=") {
		return none
	}
	tags := r.URL.Query()["utm_source"]
	if len(tags) != 1 {
		return none
	}
	source := strings.ToLower(tags[0])
	p := model.AIReferrers[source]
	switch source {
	case "chatgpt", "openai":
		p = "OpenAI"
	case "claude":
		p = "Anthropic"
	case "gemini":
		p = "Google"
	case "perplexity":
		p = "Perplexity"
	case "copilot":
		p = "Microsoft"
	case "deepseek":
		p = "DeepSeek"
	case "doubao":
		p = "ByteDance"
	case "kimi":
		p = "Kimi"
	case "grok":
		p = "xAI"
	case "qwen":
		p = "Qwen"
	}
	if p == "" {
		return none
	}
	return model.AISample{Channel: "ref:" + p, Tagged: true}
}
