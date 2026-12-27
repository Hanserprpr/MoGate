// Package feeds fetches bounded plain-text IP blacklists.
package feeds

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"mogate/internal/engine/ipfilter"
	"mogate/internal/model"
)

const (
	MaxEntries = 100000
	maxBytes   = 5 << 20
)

type Config struct {
	Name          string `json:"name"`
	URL           string `json:"url"`
	Enabled       bool   `json:"enabled"`
	IntervalHours int    `json:"interval_hours"`
}

type Feed struct {
	Config
	ID         string   `json:"id"`
	EntryCount int      `json:"entry_count"`
	LastSync   string   `json:"last_sync"`
	LastError  string   `json:"last_error"`
	Entries    []string `json:"-"`
}

func (v Config) Validate() error {
	u, err := url.Parse(v.URL)
	if err != nil || len(v.URL) > 2048 || u.User != nil || u.Hostname() == "" || u.Fragment != "" || u.Scheme != "https" && u.Scheme != "http" {
		return errors.New("invalid feed URL")
	}
	if strings.TrimSpace(v.Name) == "" || len(v.Name) > 256 || v.IntervalHours < 1 || v.IntervalHours > 87600 {
		return errors.New("invalid feed name or interval_hours")
	}
	return nil
}

func Fetch(ctx context.Context, transport http.RoundTripper, raw string) ([]string, error) {
	client := &http.Client{Transport: transport, Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		return nil, errors.New("invalid feed request")
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, errors.New("feed source unreachable or forbidden")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, errors.New("feed source must return HTTP 200")
	}
	return parse(resp.Body)
}

func parse(src io.Reader) ([]string, error) {
	limited := &io.LimitedReader{R: src, N: maxBytes + 1}
	scan := bufio.NewScanner(limited)
	scan.Buffer(nil, maxBytes+1)
	var entries []string
	for scan.Scan() {
		raw, _, _ := strings.Cut(scan.Text(), "#")
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		if len(line) > 64 || ipfilter.Validate(model.IPRule{ListType: "blacklist", IPCIDR: line}) != nil {
			return nil, errors.New("feed contains an invalid IP or prefix")
		}
		if len(entries) >= MaxEntries {
			return nil, errors.New("feed exceeds 100000 entries")
		}
		entries = append(entries, strings.Clone(line))
	}
	if limited.N == 0 || scan.Err() != nil {
		return nil, errors.New("invalid feed response or larger than 5 MiB")
	}
	return entries, nil
}

// Rules enforces the aggregate limit including disabled cached feeds. A toggle
// therefore never invalidates the memory budget or requires a new download.
func Rules(all []Feed) ([]model.IPRule, error) {
	total, active := 0, 0
	for _, v := range all {
		total += len(v.Entries)
		if total > MaxEntries {
			return nil, errors.New("combined feeds exceed 100000 entries")
		}
		if v.Enabled {
			active += len(v.Entries)
		}
	}
	rules := make([]model.IPRule, 0, active)
	for _, v := range all {
		if !v.Enabled {
			continue
		}
		source := "feed:" + v.Name
		for _, entry := range v.Entries {
			rules = append(rules, model.IPRule{ID: v.ID, IPCIDR: entry, ListType: "blacklist", Source: source, Reason: source})
		}
	}
	return rules, nil
}
