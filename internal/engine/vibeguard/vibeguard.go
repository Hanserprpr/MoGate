// Package vibeguard detects exposed development artifacts and repeated probes.
package vibeguard

import (
	"bytes"
	"container/list"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strings"
	"sync"
	"time"

	"mogate/internal/engine/challenge"
	"mogate/internal/model"
)

const maxEntries = 16384

type key struct{ site, ip string }
type probes struct {
	key
	hits    []time.Time
	expires time.Time
	banned  bool
}

// The list orders entries by last recorded block. Ordinary traffic never
// allocates entries or refreshes a ban. Expire lazily on access or eviction.
type Guard struct {
	sources botSources
	mu      sync.Mutex
	entries map[key]*list.Element
	order   list.List
	bans    list.List
	now     func() time.Time
	onBan   func(model.FleetBan)
}

func New() *Guard { return &Guard{entries: make(map[key]*list.Element), now: time.Now} }

// SetOnBan replaces the callback for new local bans. A nil callback disables it.
func (g *Guard) SetOnBan(fn func(model.FleetBan)) {
	g.mu.Lock()
	g.onBan = fn
	g.mu.Unlock()
}

func (p *probes) fleetBan() model.FleetBan {
	return model.FleetBan{IPCIDR: p.ip, Source: "vibeguard", Reason: "Vibe Guard 自动封禁", ExpiresAt: p.expires.UTC()}
}

// ActiveBans reports the most recently banned IPs in stable list order.
// Older site-specific bans can have longer lifetimes, even beyond the cap.
func (g *Guard) ActiveBans() []model.FleetBan {
	const limit = 4096
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	size := min(limit, g.bans.Len())
	out := make([]model.FleetBan, 0, size)
	index := make(map[string]int, size)
	for e := g.bans.Front(); e != nil; e = e.Next() {
		p := e.Value.(*probes)
		if !p.expires.After(now) {
			continue
		}
		if i, ok := index[p.ip]; ok {
			if p.expires.After(out[i].ExpiresAt) {
				out[i] = p.fleetBan()
			}
		} else if len(out) < limit {
			index[p.ip] = len(out)
			out = append(out, p.fleetBan())
		}
	}
	return out
}

func (g *Guard) remove(e *list.Element) {
	delete(g.entries, e.Value.(*probes).key)
	if e.Value.(*probes).banned {
		g.bans.Remove(e)
	} else {
		g.order.Remove(e)
	}
}

func (g *Guard) banned(k key) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	e := g.entries[k]
	if e == nil {
		return false
	}
	p := e.Value.(*probes)
	if !g.now().Before(p.expires) {
		g.remove(e)
		return false
	}
	return p.banned
}

func (g *Guard) RecordBlock(site model.Site, ip, engineName string) {
	c := site.VibeGuard
	if !c.Enabled || !c.AdaptiveBan {
		return
	}
	switch engineName {
	case "coraza", "semantic", "custom", "apishield", "vibeguard":
	default:
		return
	}
	defaults := model.DefaultVibeGuard()
	if c.AdaptiveThreshold < 2 || c.AdaptiveThreshold > 100 {
		c.AdaptiveThreshold = defaults.AdaptiveThreshold
	}
	if c.AdaptiveWindowSec <= 0 {
		c.AdaptiveWindowSec = defaults.AdaptiveWindowSec
	}
	if c.AdaptiveBanSec <= 0 {
		c.AdaptiveBanSec = defaults.AdaptiveBanSec
	}
	g.mu.Lock()
	now := g.now()
	k := key{site.ID, ip}
	e := g.entries[k]
	if e == nil {
		if len(g.entries) >= maxEntries {
			// Prefer dropping a partial history over lifting an active ban.
			victim := g.bans.Back()
			if victim == nil || (now.Before(victim.Value.(*probes).expires) && g.order.Len() > 0) {
				victim = g.order.Back()
			}
			g.remove(victim)
		}
		// An IP may be a small substring of a much larger forwarded header.
		k.ip = strings.Clone(ip)
		e = g.order.PushFront(&probes{key: k})
		g.entries[k] = e
	}
	p := e.Value.(*probes)
	if p.banned {
		if now.Before(p.expires) {
			g.mu.Unlock()
			return
		}
		g.bans.Remove(e)
		e = g.order.PushFront(p)
		g.entries[k] = e
	}
	g.order.MoveToFront(e)
	window := time.Duration(c.AdaptiveWindowSec) * time.Second
	cutoff := now.Add(-window)
	n := 0
	for n < len(p.hits) && !p.hits[n].After(cutoff) {
		n++
	}
	remaining := copy(p.hits, p.hits[n:])
	p.hits = append(p.hits[:remaining], now)
	p.banned = len(p.hits) >= c.AdaptiveThreshold
	if p.banned {
		g.order.Remove(e)
		g.entries[k] = g.bans.PushFront(p)
		p.hits = nil
		p.expires = now.Add(time.Duration(c.AdaptiveBanSec) * time.Second)
		fn, ban := g.onBan, p.fleetBan()
		g.mu.Unlock()
		if fn != nil {
			fn(ban)
		}
		return
	}
	p.expires = now.Add(window)
	g.mu.Unlock()
}

var debugPaths = []string{
	"/swagger", "/swagger-ui", "/swagger-ui.html", "/swagger.json", "/swagger.yaml", "/api-docs", "/v2/api-docs", "/v3/api-docs",
	"/openapi.json", "/openapi.yaml", "/openapi.yml", "/redoc", "/debug/pprof", "/debug/vars", "/_profiler", "/__debug__",
	"/metrics", "/server-status", "/elmah.axd", "/rails/info", "/actuator", "/graphiql", "/playground",
}

func debug(p string) bool {
	for _, prefix := range debugPaths {
		if rest, ok := strings.CutPrefix(p, prefix); ok && (rest == "" || rest[0] == '/') {
			return true
		}
	}
	return false
}

func artifact(p string) bool {
	for _, suffix := range []string{".js.map", ".css.map", ".mjs.map", ".cjs.map", ".sql", ".bak", ".swp", ".swo", ".orig", ".old", ".save", ".ds_store"} {
		if strings.HasSuffix(p, suffix) {
			return true
		}
	}
	for part := range strings.SplitSeq(p, "/") {
		switch part {
		case ".vscode", ".cursor", ".idea", "docker-compose.yml", "docker-compose.yaml", "dockerfile", "package.json", "package-lock.json", "pnpm-lock.yaml", "yarn.lock", "tsconfig.json", "composer.json", "go.mod", "go.sum", ".env":
			return true
		}
		if strings.HasPrefix(part, ".env.") {
			return true
		}
	}
	return false
}

// A user agent is a classification hint, never an authenticated identity.
// Evaluate every matching category so a second token cannot weaken a policy.
var (
	searchBots   = regexp.MustCompile(`(?i)\b(?:oai-searchbot|claude-searchbot|perplexitybot|youbot|timpibot)\b`)
	trainingBots = regexp.MustCompile(`(?i)\b(?:gptbot|claudebot|anthropic-ai|bytespider|ccbot|google-extended|applebot-extended|meta-externalagent|cohere-training-data-crawler|ai2bot)\b`)
	userBots     = regexp.MustCompile(`(?i)\b(?:chatgpt-user|claude-user|claude-web|perplexity-user|meta-externalfetcher)\b`)
	otherBots    = regexp.MustCompile(`(?i)\b(?:amazonbot|diffbot|cohere-ai|omgili|webz\.io|friendlycrawler|scrapy)\b`)
)

func botAction(ua string, p model.AIBotPolicies) (action, category string) {
	for _, group := range [...]struct {
		agents        *regexp.Regexp
		policy, label string
	}{
		{searchBots, p.Search, "搜索收录"},
		{trainingBots, p.Training, "模型训练"},
		{userBots, p.User, "用户主动访问"},
		{otherBots, p.Other, "其他自动采集"},
	} {
		if group.policy == "allow" || !group.agents.MatchString(ua) {
			continue
		}
		if group.policy == "block" {
			return "block", group.label
		}
		action, category = "challenge", group.label
	}
	return
}

func (g *Guard) Detect(site model.Site, r *http.Request, ip string, except func(string) bool) model.Verdict {
	c := site.VibeGuard
	if !c.Enabled {
		return model.Verdict{}
	}
	enabled := func(id string) bool { return except == nil || !except(id) }
	block := func(kind, id, msg, payload string) model.Verdict {
		return model.Verdict{Engine: "vibeguard", AttackType: kind, RuleID: id, RuleMsg: msg, MatchedPayload: payload, Action: "block", StatusCode: http.StatusForbidden}
	}
	if c.AdaptiveBan && enabled("vibe-adaptive-ban") && g.banned(key{site.ID, ip}) {
		return block("Probe", "vibe-adaptive-ban", "高频试探触发自动熔断封禁", ip)
	}
	p := strings.ToLower(path.Clean(r.URL.Path))
	if c.BlockDebugEndpoints && enabled("vibe-debug-endpoint") && debug(p) {
		return block("Exposure", "vibe-debug-endpoint", "禁止访问调试或接口文档端点", p)
	}
	if c.BlockSourceMaps && enabled("vibe-source-artifact") && artifact(p) {
		return block("Exposure", "vibe-source-artifact", "禁止访问 SourceMap 或开发配置残留文件", p)
	}
	if c.BlockGraphQLIntrospect && enabled("vibe-graphql-introspect") && introspection(r) {
		return block("Exposure", "vibe-graphql-introspect", "禁止生产环境 GraphQL Schema 内省探测", "__schema/__type")
	}
	if enabled("vibe-ai-bot") {
		ua, policies := r.UserAgent(), c.BotPolicies()
		action, category := botAction(ua, policies)
		if c.VerifyBotIP && action == "" && !challenge.RobotsRead(r) &&
			((policies.Search == "allow" && searchBots.MatchString(ua)) || (policies.User == "allow" && userBots.MatchString(ua))) &&
			!g.sources.verified(ua, ip) {
			action, category = "challenge", "来源 IP 未核实"
		}
		if action == "block" {
			return block("AIBot", "vibe-ai-bot", "拦截 AI 爬虫（"+category+"）", r.UserAgent())
		}
		if action == "challenge" && !challenge.Passed(r, site, ip) {
			return model.Verdict{Engine: "vibeguard", AttackType: "AIBot", RuleID: "vibe-ai-bot", RuleMsg: "AI 爬虫人机验证（" + category + "）", MatchedPayload: r.UserAgent(), Action: "challenge", StatusCode: http.StatusTooManyRequests}
		}
	}
	return model.Verdict{}
}

const bodyLimit = 256 << 10

type replay struct {
	io.Reader
	io.Closer
}
type readFailure struct{ err error }

func (e readFailure) Read([]byte) (int, error) { return 0, e.err }

// Skip GraphQL comments, quoted arguments and block strings. Match whole
// names only, since clients routinely request __typename for caching.
var gqlIgnored = regexp.MustCompile(`(?s)#[^\r\n]*|""".*?"""|"(?:\\.|[^"\\])*"`)
var gqlSelection = regexp.MustCompile(`(?:\{[\s,]*__(?:schema|type)\b|\b__(?:schema|type)\b[\s,]*[{@]|\b__type[\s,]*\([\s,]*name\s*:|\bon[\s,]+__Type[\s,]*[{@])`)

func introspects(q string) bool {
	if !strings.Contains(q, "__") || !strings.ContainsAny(q, "{(@") {
		return false
	}
	return gqlSelection.MatchString(gqlIgnored.ReplaceAllString(q, " "))
}

func introspectsValues(values url.Values) bool {
	for _, list := range values {
		for _, q := range list {
			if introspects(q) {
				return true
			}
		}
	}
	return false
}

func introspection(r *http.Request) bool {
	if introspectsValues(r.URL.Query()) {
		return true
	}
	if r.Body == nil || r.Body == http.NoBody {
		return false
	}
	// A bidirectional gRPC client may wait for the response to its first
	// frame before sending another. Leave these streams to the frame inspector.
	media, _, _ := strings.Cut(r.Header.Get("Content-Type"), ";")
	media = strings.ToLower(strings.TrimSpace(media))
	if r.ProtoMajor == 2 && (media == "application/grpc" || strings.HasPrefix(media, "application/grpc+")) {
		return false
	}
	src := r.Body
	data, err := io.ReadAll(io.LimitReader(src, bodyLimit))
	var tail io.Reader = src
	if err != nil {
		tail = readFailure{err}
	}
	r.Body = replay{io.MultiReader(bytes.NewReader(data), tail), src}
	data = bytes.TrimSpace(data)
	if len(data) == 0 {
		return false
	}
	if media == "application/x-www-form-urlencoded" {
		values, _ := url.ParseQuery(string(data))
		if introspectsValues(values) {
			return true
		}
	}
	if !bytes.Contains(data, []byte("__")) && !bytes.Contains(data, []byte(`\u`)) {
		return false
	}
	// Decode strings in batched operations and custom JSON envelopes,
	// including escaped GraphQL names. Raw selection sets also start with '{'.
	if (data[0] == '{' || data[0] == '[' || data[0] == '"') && json.Valid(data) {
		d := json.NewDecoder(bytes.NewReader(data))
		d.UseNumber()
		for {
			tok, err := d.Token()
			if err != nil {
				return false
			}
			if q, ok := tok.(string); ok && introspects(q) {
				return true
			}
		}
	}
	return introspects(string(data))
}
