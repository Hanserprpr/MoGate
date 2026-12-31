package vibeguard

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"mogate/internal/model"
)

// Only these fixed public resources are fetched. No visitor data is sent.
const metaRoutes = "https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS32934"

// One agent may have several lists, as each covers other products. New entries
// go last, since the lists load in order.
var sources = [...]struct {
	ua  *regexp.Regexp
	url string
}{
	{regexp.MustCompile(`(?i)\boai-searchbot\b`), "https://openai.com/searchbot.json"},
	{regexp.MustCompile(`(?i)\bchatgpt-user\b`), "https://openai.com/chatgpt-user.json"},
	{regexp.MustCompile(`(?i)\bclaude(?:-(?:searchbot|user)|bot)\b`), "https://claude.com/crawling/bots.json"},
	{regexp.MustCompile(`(?i)\bperplexitybot\b`), "https://www.perplexity.ai/perplexitybot.json"},
	{regexp.MustCompile(`(?i)\bperplexity-user\b`), "https://www.perplexity.ai/perplexity-user.json"},
	{regexp.MustCompile(`(?i)\bmeta-(?:webindexer|externalfetcher)\b`), metaRoutes},
	{regexp.MustCompile(`(?i)\bgptbot\b`), "https://openai.com/gptbot.json"},
	// GPT Actions call sites as ChatGPT-User, from the connector ranges.
	{regexp.MustCompile(`(?i)\bchatgpt-user\b`), "https://openai.com/chatgpt-connectors.json"},
	{regexp.MustCompile(`(?i)\bmistralai-user\b`), "https://mistral.ai/mistralai-user-ips.json"},
	{regexp.MustCompile(`(?i)\bmistralai-index\b`), "https://mistral.ai/mistralai-index-ips.json"},
	{regexp.MustCompile(`(?i)\bamzn-user\b`), "https://amzndevresources.com/amazonbot/amznuser-ip-addresses.json"},
	{regexp.MustCompile(`(?i)\bamzn-searchbot\b`), "https://amzndevresources.com/amazonbot/searchbot-ip-addresses.json"},
	{regexp.MustCompile(`(?i)\bduckassistbot\b`), "https://duckduckgo.com/duckassistbot.json"},
	{regexp.MustCompile(`(?i)\bgoogle-agent\b`), "https://developers.google.com/static/crawling/ipranges/user-triggered-agents.json"},
}

// Claude's connectors call MCP servers as Claude-User from Anthropic's fixed
// outbound ranges, which the crawler list above leaves out. They are published
// only as text: https://platform.claude.com/docs/en/api/ip-addresses
var (
	claudeUser        = regexp.MustCompile(`(?i)\bclaude-user\b`)
	anthropicOutbound = []netip.Prefix{netip.MustParsePrefix("160.79.104.0/21"), netip.MustParsePrefix("153.61.208.0/20")}
)

type prefixList struct {
	prefixes []netip.Prefix
	expires  time.Time
}

type botSources struct {
	lists  [len(sources)]atomic.Pointer[prefixList]
	mu     sync.Mutex
	cancel context.CancelFunc
	done   chan struct{}
}

// SetSourceVerification starts at most one updater per pipeline. Stop the old
// worker before restarting, so a late response cannot replace a newer list.
func (g *Guard) SetSourceVerification(enabled bool) {
	b := &g.sources
	b.mu.Lock()
	defer b.mu.Unlock()
	if enabled == (b.cancel != nil) {
		return
	}
	if !enabled {
		b.cancel()
		<-b.done
		b.cancel = nil
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	b.cancel = cancel
	b.done = make(chan struct{})
	go func() {
		defer close(b.done)
		ticker := time.NewTicker(6 * time.Hour)
		defer ticker.Stop()
		for {
			for i, source := range sources {
				prefixes, err := fetchPrefixes(ctx, source.url)
				if ctx.Err() != nil {
					return
				}
				if err != nil {
					log.Printf("vibeguard: refresh %s: %v", source.url, err)
					continue
				}
				b.lists[i].Store(&prefixList{prefixes, time.Now().Add(24 * time.Hour)})
			}
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
}

func fetchPrefixes(ctx context.Context, url string) ([]netip.Prefix, error) {
	client := http.Client{Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	res, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", res.StatusCode)
	}
	const limit = 512 << 10
	data, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if url == metaRoutes {
		return parseMetaRoutes(data, time.Now())
	}
	var doc struct {
		Prefixes []struct {
			IPv4 string `json:"ipv4Prefix"`
			IPv6 string `json:"ipv6Prefix"`
		} `json:"prefixes"`
	}
	if len(data) > limit || json.Unmarshal(data, &doc) != nil || len(doc.Prefixes) == 0 || len(doc.Prefixes) > 4096 {
		return nil, errors.New("invalid crawler IP list")
	}
	out := make([]netip.Prefix, 0, len(doc.Prefixes))
	for _, row := range doc.Prefixes {
		text := row.IPv4
		if text == "" {
			text = row.IPv6
		}
		// Amazon lists single addresses without a prefix length.
		p, err := netip.ParsePrefix(text)
		if addr, bare := netip.ParseAddr(text); bare == nil && addr.Zone() == "" {
			p, err = netip.PrefixFrom(addr, addr.BitLen()), nil
		}
		if err != nil || (row.IPv4 != "" && row.IPv6 != "") || p.Addr().Is4() != (row.IPv4 != "") ||
			!p.Addr().IsGlobalUnicast() || p.Addr().IsPrivate() || p.Bits() < 8 || p != p.Masked() {
			return nil, errors.New("invalid crawler IP prefix")
		}
		out = append(out, p)
	}
	return out, nil
}

// The agent has one identity here, so any list published for it is enough.
func (b *botSources) verified(ua, ip string) bool {
	addr, err := netip.ParseAddr(ip)
	if err != nil || addr.Zone() != "" || model.MultipleAIBots(ua) {
		return false
	}
	addr = addr.Unmap()
	within := func(p netip.Prefix) bool { return p.Contains(addr) }
	if claudeUser.MatchString(ua) && slices.ContainsFunc(anthropicOutbound, within) {
		return true
	}
	for i, source := range sources {
		if !source.ua.MatchString(ua) {
			continue
		}
		list := b.lists[i].Load()
		if list != nil && time.Now().Before(list.expires) && slices.ContainsFunc(list.prefixes, within) {
			return true
		}
	}
	return false
}

// Meta publishes no dedicated crawler list. Match only routes still
// advertised by AS32934 at the end of the RIPEstat observation window.
// This is network attribution, not proof of the individual bot's identity.
func parseMetaRoutes(data []byte, now time.Time) ([]netip.Prefix, error) {
	var doc struct {
		Data struct {
			Resource string
			End      string `json:"query_endtime"`
			Prefixes []struct {
				Prefix    string
				Timelines []struct {
					End string `json:"endtime"`
				}
			}
		}
	}
	invalid := errors.New("invalid Meta network report")
	if len(data) > 512<<10 || json.Unmarshal(data, &doc) != nil || doc.Data.Resource != "32934" || len(doc.Data.Prefixes) > 4096 {
		return nil, invalid
	}
	at, err := time.Parse("2006-01-02T15:04:05", doc.Data.End)
	if err != nil || at.After(now.Add(5*time.Minute)) || now.Sub(at) > 24*time.Hour {
		return nil, invalid
	}
	var out []netip.Prefix
	for _, row := range doc.Data.Prefixes {
		for _, span := range row.Timelines {
			if span.End != doc.Data.End {
				continue
			}
			p, err := netip.ParsePrefix(row.Prefix)
			if err != nil || p != p.Masked() || !p.Addr().IsGlobalUnicast() || p.Addr().IsPrivate() || p.Addr().Is4In6() || p.Bits() < 14 || p.Addr().Is6() && p.Bits() < 32 {
				return nil, invalid
			}
			out = append(out, p)
			break
		}
	}
	if len(out) == 0 {
		return nil, invalid
	}
	return out, nil
}

func (g *Guard) VerifiedBot(ua, ip string) bool { return g.sources.verified(ua, ip) }
