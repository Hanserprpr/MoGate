package model

import (
	"regexp"
	"strings"
)

// The same closed catalog drives policy matching, telemetry and fleet validation.
// Raw agents and referrer URLs never become counter keys.
type AIChannel struct {
	Name     string
	Platform string
	Kind     string
}

var AICrawlers = []AIChannel{
	{"OAI-SearchBot", "OpenAI", "search"}, {"Claude-SearchBot", "Anthropic", "search"},
	{"PerplexityBot", "Perplexity", "search"}, {"Meta-WebIndexer", "Meta", "search"},
	{"YouBot", "You.com", "search"}, {"Timpibot", "Timpi", "search"},
	{"Amzn-SearchBot", "Amazon", "search"}, {"MistralAI-Index", "Mistral", "search"}, {"DuckAssistBot", "DuckDuckGo", "search"},
	{"GPTBot", "OpenAI", "training"}, {"ClaudeBot", "Anthropic", "training"}, {"anthropic-ai", "Anthropic", "training"},
	{"Bytespider", "ByteDance", "training"}, {"CCBot", "Common Crawl", "training"},
	{"Google-Extended", "Google", "training"}, {"Applebot-Extended", "Apple", "training"},
	{"Meta-ExternalAgent", "Meta", "training"}, {"cohere-training-data-crawler", "Cohere", "training"}, {"AI2Bot", "AI2", "training"},
	{"MistralAI-Training", "Mistral", "training"},
	{"ChatGPT-User", "OpenAI", "user"}, {"Claude-User", "Anthropic", "user"}, {"Claude-Web", "Anthropic", "user"},
	{"Perplexity-User", "Perplexity", "user"}, {"Meta-ExternalFetcher", "Meta", "user"},
	{"MistralAI-User", "Mistral", "user"}, {"Amzn-User", "Amazon", "user"}, {"Google-Agent", "Google", "user"},
	{"Amazonbot", "Amazon", "other"}, {"Diffbot", "Diffbot", "other"}, {"cohere-ai", "Cohere", "other"},
	{"omgili", "Webz.io", "other"}, {"webz.io", "Webz.io", "other"}, {"FriendlyCrawler", "FriendlyCrawler", "other"}, {"Scrapy", "Scrapy", "other"},
}

// Match full domains and their subdomains, never a substring of a host.
var AIReferrers = map[string]string{
	"chatgpt.com": "OpenAI", "chat.openai.com": "OpenAI", "claude.ai": "Anthropic", "perplexity.ai": "Perplexity",
	"meta.ai": "Meta", "gemini.google.com": "Google", "bard.google.com": "Google", "notebooklm.google.com": "Google",
	"copilot.microsoft.com": "Microsoft", "grok.com": "xAI", "chat.deepseek.com": "DeepSeek", "deepseek.com": "DeepSeek",
	"doubao.com": "ByteDance", "kimi.com": "Kimi", "kimi.moonshot.cn": "Kimi", "kimi.ai": "Kimi",
	"yuanbao.tencent.com": "腾讯元宝", "qwen.ai": "Qwen", "tongyi.aliyun.com": "Qwen", "qianwen.com": "Qwen",
	"metaso.cn": "秘塔", "chatglm.cn": "智谱", "z.ai": "智谱", "chat.mistral.ai": "Mistral",
	"you.com": "You.com", "poe.com": "Poe", "phind.com": "Phind", "manus.im": "Manus", "yiyan.baidu.com": "文心一言",
}
var AIChannels = func() map[string]AIChannel {
	m := map[string]AIChannel{}
	for _, c := range AICrawlers {
		m[c.Name] = c
	}
	for _, p := range AIReferrers {
		m["ref:"+p] = AIChannel{"", p, "referral"}
	}
	return m
}()

func BotPattern(kind string) *regexp.Regexp {
	var parts []string
	for _, c := range AICrawlers {
		if kind == "" || c.Kind == kind {
			parts = append(parts, regexp.QuoteMeta(c.Name))
		}
	}
	return regexp.MustCompile(`(?i)\b(?:` + strings.Join(parts, "|") + `)\b`)
}

var crawlerPattern = BotPattern("")

// Count each request once. A mixed identity is never a verified source.
func MultipleAIBots(ua string) bool {
	// Vendors often repeat a token in the crawler documentation URL.
	first := ""
	for {
		match := crawlerPattern.FindStringIndex(ua)
		if match == nil {
			return false
		}
		token := ua[match[0]:match[1]]
		if first != "" && !strings.EqualFold(token, first) {
			return true
		}
		first = token
		ua = ua[match[1]:]
	}
}

func MatchAIBot(ua string) string {
	token := crawlerPattern.FindString(ua)
	if token != "" {
		for _, c := range AICrawlers {
			if strings.EqualFold(c.Name, token) {
				return c.Name
			}
		}
	}
	return ""
}

type AISample struct {
	Channel          string
	Verified, Tagged bool
}

type AICounts struct {
	Requests int64 `json:"requests"`
	Verified int64 `json:"verified,omitempty"`
	Success  int64 `json:"success,omitempty"`
	Blocked  int64 `json:"blocked,omitempty"`
	Tagged   int64 `json:"tagged,omitempty"`
}

func (n *AICounts) Add(x AICounts) {
	n.Requests += x.Requests
	n.Verified += x.Verified
	n.Success += x.Success
	n.Blocked += x.Blocked
	n.Tagged += x.Tagged
}
