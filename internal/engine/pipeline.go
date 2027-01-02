// Package engine orchestrates the request-time defense pipeline.
package engine

import (
	"context"
	"fmt"
	"math"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"sync/atomic"
	"time"

	"mogate/internal/cluster"
	"mogate/internal/engine/apishield"
	"mogate/internal/engine/challenge"
	"mogate/internal/engine/coraza"
	"mogate/internal/engine/crowdsec"
	"mogate/internal/engine/geoip"
	"mogate/internal/engine/ipfilter"
	"mogate/internal/engine/openappsec"
	"mogate/internal/engine/ratelimit"
	"mogate/internal/engine/semantic"
	"mogate/internal/engine/smartban"
	"mogate/internal/engine/trap"
	"mogate/internal/engine/vibeguard"
	"mogate/internal/model"
)

// Detector returns a zero verdict to continue. Each detector skips only the
// specific rule IDs exempted for this request, then checks its remaining rules.
type Detector interface {
	Detect(site model.Site, r *http.Request, ip string, except func(ruleID string) bool) model.Verdict
}

type stage struct {
	name string
	Detector
}
type ruleRef struct{ engine, id string }

type snapshot struct {
	ccPrompts, customPrompts map[string]bool
	geoPrompt, crowdPrompt   bool
	// Non-nil only when emergency mode needs a globally disabled engine.
	ccOnly, corazaOnly map[string]bool
	shield             apishield.Shield
	stages             []stage
	exceptions         map[route]map[ruleRef]bool
	feedbackPath       string
	coraza             *coraza.Adapter
}
type route struct{ site, path string }

type Pipeline struct {
	cluster   atomic.Pointer[cluster.Adapter]
	feeds     ipfilter.Filter
	fleetBans ipfilter.Filter
	inventory apishield.Registry
	current   atomic.Pointer[snapshot]
	Smart     *smartban.Guard
	vibe      *vibeguard.Guard
	limiter   *ratelimit.Limiter
	bouncer   crowdsec.Bouncer
	managed   atomic.Bool
	ingest    openappsec.Adapter
	feedback  feedbackWriter
}

func New() *Pipeline {
	p := &Pipeline{limiter: ratelimit.New(), vibe: vibeguard.New(), Smart: smartban.New()}
	p.bouncer.Cache = &crowdsec.Cache{}
	p.current.Store(&snapshot{})
	return p
}

// Start is called once after loading the initial policy. Background workers
// belong to the pipeline and survive changes to unrelated policy fields.
func (p *Pipeline) Start(ctx context.Context, publish func(model.AttackEvent)) {
	p.feedback.start(&p.bouncer)
	p.bouncer.Start(ctx)
	p.ingest.Start(ctx, publish)
}

func (p *Pipeline) Close() {
	p.vibe.SetSourceVerification(false)
	p.ingest.Close()
	p.feedback.close()
	p.bouncer.Close()
	p.limiter.Close()
}

func Validate(policy model.Policy) error {
	_, err := compile(policy, nil, nil, nil, nil, nil, nil)
	return err
}

// Prepare performs all fallible work before the caller persists a policy.
// The returned function publishes exactly the snapshot that was validated.
func (p *Pipeline) Prepare(policy model.Policy) (func(), error) {
	if p.managed.Load() {
		// Ignore local credentials on startup, even before the first Hub snapshot.
		policy.CrowdSec = model.CrowdSecConfig{}
	}
	next, err := compile(policy, p.limiter, &p.bouncer, &p.feeds, &p.fleetBans, p.vibe, p.Smart)
	if err != nil {
		return nil, err
	}
	return func() {
		if !p.managed.Load() {
			p.bouncer.Reload(policy.CrowdSec)
		}
		if c := p.cluster.Load(); c != nil {
			next.configureCluster(c)
		}
		p.current.Store(next)
		p.inventory.Retain(policy.Sites)
		p.vibe.SetSourceVerification(slices.ContainsFunc(policy.Sites, func(site model.Site) bool {
			return site.Enabled && site.VibeGuard.Enabled && site.VibeGuard.VerifyBotIP
		}))
		p.ingest.Reload(policy.OpenAppSec)
	}, nil
}

// Feed subscriptions publish independently of ordinary configuration changes.
// Manual allow/deny rules always retain priority over these external lists.
func (p *Pipeline) PrepareFeeds(rules []model.IPRule) (func(), error) {
	return p.feeds.Prepare(rules)
}

// SetFleetBans publishes a complete replacement only after every active rule
// validates. An empty set clears shared bans independently of local policy.
func (p *Pipeline) SetFleetBans(bans []model.FleetBan) error {
	now := time.Now()
	rules := make([]model.IPRule, 0, len(bans))
	for _, b := range bans {
		if b.ExpiresAt.After(now) {
			rules = append(rules, model.IPRule{
				ID: "fleet-" + b.IPCIDR, IPCIDR: b.IPCIDR, ListType: "blacklist",
				Source: "fleet", Reason: b.Reason, ExpiresAt: &b.ExpiresAt,
			})
		}
	}
	publish, err := p.fleetBans.Prepare(rules)
	if err != nil {
		return err
	}
	publish()
	return nil
}

// DynamicBans only exports local decisions to avoid feeding shared bans back.
func (p *Pipeline) VerifiedBot(ua, ip string) bool { return p.vibe.VerifiedBot(ua, ip) }

func (p *Pipeline) DynamicBans() []model.FleetBan { return p.vibe.ActiveBans() }

func (p *Pipeline) SetOnDynamicBan(fn func(model.FleetBan)) { p.vibe.SetOnBan(fn) }

func (p *Pipeline) Reload(policy model.Policy) error {
	commit, err := p.Prepare(policy)
	if err != nil {
		return err
	}
	commit()
	return nil
}

func compile(policy model.Policy, l *ratelimit.Limiter, b *crowdsec.Bouncer, feeds, fleetBans *ipfilter.Filter, v *vibeguard.Guard, smart *smartban.Guard) (*snapshot, error) {
	for _, site := range policy.Sites {
		if err := model.ValidateSemanticEditors(site.SemanticEditors); err != nil {
			return nil, fmt.Errorf("site %s: %w", site.ID, err)
		}
		if site.Mode != "" && !model.ValidSiteMode(site.Mode) {
			return nil, fmt.Errorf("invalid mode for site %s", site.ID)
		}
	}
	if c := policy.OpenAppSec; c != (model.OpenAppSecConfig{}) && ((c.Mode != "detect" && c.Mode != "prevent") || math.IsNaN(c.ConfidenceThreshold) || c.ConfidenceThreshold < 0 || c.ConfidenceThreshold > 1) {
		return nil, fmt.Errorf("invalid open-appsec mode or confidence_threshold")
	}
	if err := crowdsec.Validate(policy.CrowdSec); err != nil {
		return nil, err
	}
	f := &ipfilter.Filter{}
	if err := f.Reload(policy.IPRules); err != nil {
		return nil, err
	}
	cc, err := ratelimit.Compile(l, policy.CCRules)
	if err != nil {
		return nil, err
	}
	if err := geoip.Validate(policy.Geo); err != nil {
		return nil, err
	}
	policy.Geo.Countries = slices.Clone(policy.Geo.Countries)
	s := &snapshot{exceptions: make(map[route]map[ruleRef]bool)}
	s.stages = []stage{
		{"ipfilter", f}, {"ipfilter", feeds}, {"ipfilter", fleetBans},
		{"smartban", smart}, {"geo", geoDetector{policy.Geo}}, {"crowdsec", b},
	}
	if policy.CrowdSec.LogFeedbackEnabled {
		s.feedbackPath = policy.CrowdSec.LogFilePath
		if s.feedbackPath == "" {
			s.feedbackPath = "./data/crowdsec-mogate.jsonl"
		}
	}
	if len(policy.EmergencySites) > 0 && (!policy.CC.Enabled || !policy.Coraza.Enabled) {
		targets := make(map[string]bool, len(policy.EmergencySites))
		for _, id := range policy.EmergencySites {
			targets[id] = true
		}
		if !policy.CC.Enabled {
			s.ccOnly = targets
			policy.CC.Enabled = true
		}
		if !policy.Coraza.Enabled {
			s.corazaOnly = targets
			policy.Coraza.Enabled = true
		}
	}
	s.geoPrompt = policy.Geo.Enabled && policy.Geo.Action == "challenge"
	s.crowdPrompt = policy.CrowdSec.Enabled
	s.customPrompts = make(map[string]bool)
	for _, r := range policy.CustomRules {
		if r.Enabled && r.Action == "challenge" {
			s.customPrompts[r.SiteID] = true
		}
	}
	if policy.CC.Enabled {
		s.ccPrompts = make(map[string]bool)
		for _, r := range policy.CCRules {
			if r.Enabled && r.Action == "challenge" {
				s.ccPrompts[r.SiteID] = true
			}
		}
		s.stages = append(s.stages, stage{"cc", cc})
	}
	s.stages = append(s.stages, stage{"trap", trap.Detector{}}, stage{"vibeguard", v})
	custom, err := s.compileCustom(policy.CustomRules)
	if err != nil {
		return nil, err
	}
	// Reload defaults an empty standalone config to enabled. An omitted
	// policy must keep the stage disabled.
	if policy.Semantic == (model.SemanticConfig{}) {
		policy.Semantic.Mode = "block"
	}
	sem := semantic.New()
	if err := sem.Reload(policy.Semantic); err != nil { // Reload validates before publication.
		return nil, err
	}
	c := &coraza.Adapter{}
	if cfg := sem.Config(); cfg.Enabled && cfg.VerifyCorazaFP {
		c.SetFPVerifier(func(site model.Site, r *http.Request, ids []int) bool {
			return site.Engines.Semantic && sem.VerifyCorazaFP(r, ids)
		})
		c.SetDocumentChecks(coraza.DocumentChecks{
			CanonicalXML: true,
			JSONNames:    sem.VerifyJSONNames,
			Program:      sem.VerifyCorazaProgram,
			Math:         sem.VerifyCorazaMath,
			Isolated:     sem.VerifyIsolated,
			UnicodeText:  sem.VerifyCorazaText,
			Aggregate:    semantic.VerifyAggregateReport,
			Display: func(site model.Site, r *http.Request, matches []coraza.DocumentMatch) bool {
				if len(matches) != 2 || matches[0].ID != 932235 || matches[1].ID != 932260 {
					return false
				}
				first, second := matches[0], matches[1]
				return first.XML == second.XML && first.Key == second.Key && first.Value == second.Value &&
					sem.VerifyCorazaDisplay(site, r, first.Key, first.Value, first.XML)
			},
			Verify: func(site model.Site, r *http.Request, matches []coraza.DocumentMatch) bool {
				if len(matches) == 0 {
					return false
				}
				first := matches[0]
				for _, m := range matches {
					if (m.ID != 942100 && m.ID != 942360 && m.ID != 942230) || m.XML != first.XML || m.Key != first.Key || m.Value != first.Value {
						return false
					}
				}
				if first.XML {
					return sem.VerifyCorazaXMLDocument(site, r, first.Key, first.Value)
				}
				return sem.VerifyCorazaDocument(site, r, first.Key, first.Value)
			},
		})
	}
	if err := c.ReloadPolicy(policy); err != nil {
		return nil, err
	}
	s.shield, err = apishield.Compile(policy.Schemas)
	if err != nil {
		return nil, err
	}
	s.stages = append(s.stages, stage{"apishield", s.shield})
	s.coraza = c
	var semanticStage Detector = sem
	for _, preset := range policy.Presets {
		if preset.ID == model.DiscoursePreset && preset.Enabled {
			semanticStage = semantic.Discourse{Adapter: sem, SiteID: preset.SiteID}
		}
	}
	s.stages = append(s.stages, stage{"custom", custom}, stage{"coraza", c}, stage{"semantic", semanticStage})
	return s, nil
}

func (p *Pipeline) Inspect(site model.Site, r *http.Request, ip string) (verdict model.Verdict) {
	if site.Mode == "bypass" {
		return model.Verdict{}
	}
	s := p.current.Load()
	if s.ccOnly != nil && !s.ccOnly[site.ID] {
		site.Engines.CC = false
	}
	if s.coraza == nil || s.coraza.RuleCount() == 0 || (s.corazaOnly != nil && !s.corazaOnly[site.ID]) {
		site.Engines.Coraza = false
	}
	ids := s.exceptions[route{site.ID, r.URL.Path}]
	if ids[ruleRef{}] {
		return model.Verdict{Action: "allow"}
	}
	smart := site.SmartBan && site.Mode == "protect"
	if site.SmartBan {
		site.VibeGuard.AdaptiveBan = false
	}
	if smart && r.URL.Path == "/__mogate_selftest__" && r.Header.Get("X-MoGate-Self-Test") != "" {
		addr, _ := netip.ParseAddr(ip)
		smart = !addr.IsLoopback()
	}
	var observation model.Verdict
	var mathReviewed bool
	for _, d := range s.stages {
		var except func(string) bool
		if ids != nil {
			// Older, unqualified exceptions predate numeric LAPI and CRS IDs.
			except = func(id string) bool { return ids[ruleRef{d.name, id}] || ids[ruleRef{id: id}] }
		}
		if d.name == "smartban" {
			if !smart {
				continue
			}
			defer func() { p.Smart.RecordRequest(site.ID, ip, verdict, r) }()
		}
		view := r
		grpc := site.WSGRPCInspect && (d.name == "coraza" || d.name == "semantic") && IsGRPC(r)
		if grpc {
			// Inspect the real request target and headers. The proxy supplies
			// decoded messages separately instead of parsing protobuf as HTTP.
			view = r.WithContext(r.Context())
			view.Body = http.NoBody
			view.ContentLength = 0
			// CRS does not list gRPC as an allowed MIME type by default.
			// Exempt that single protocol rule only on inspected RPC routes.
			base := except
			except = func(id string) bool { return id == "920420" || base != nil && base(id) }
		}
		if d.name == "coraza" && (ids != nil || grpc) {
			var exemptIDs []int
			for ref := range ids {
				if ref.engine == "coraza" || ref.engine == "" {
					if id, err := strconv.Atoi(ref.id); err == nil && id > 0 {
						exemptIDs = append(exemptIDs, id)
					}
				}
			}
			if grpc {
				exemptIDs = append(exemptIDs, 920420)
			}
			if len(exemptIDs) != 0 {
				view = view.WithContext(coraza.WithExemptRuleIDs(view.Context(), exemptIDs))
			}
		}
		var v model.Verdict
		if d.name == "coraza" {
			v, mathReviewed = s.coraza.DetectWithReview(site, view, ip, except)
		} else {
			// The strict scan has already checked every field and rejected
			// any unrelated subshell. Keep all other semantic rules active.
			if d.name == "semantic" && mathReviewed && except == nil {
				except = func(id string) bool { return id == "sem-cmdi-subshell" }
			}
			v = d.Detect(site, view, ip, except)
		}
		if view != r && !grpc {
			// WithContext shallow-copies the request. Propagate the replay
			// reader installed by Coraza to later stages and the origin.
			r.Body = view.Body
		}
		if v.Action != "" {
			if (d.name == "coraza" || d.name == "semantic") && v.RuleID == "inspection-capacity" {
				// Do not attribute local resource pressure to the visitor. Observe
				// mode still runs later detectors and retains any prior observation.
				if site.Mode == "protect" {
					return v
				}
				continue
			}
			if v.Action == "block" && v.RuleID != "vibe-adaptive-ban" {
				switch d.name {
				case "vibeguard", "apishield", "custom", "coraza", "semantic":
					p.vibe.RecordBlock(site, ip, v.Engine)
				case "trap":
					if v.AttackType == trap.Scored {
						p.vibe.RecordBlock(site, ip, v.Engine)
					}
				}
			}
			// Preserve the first observation without bypassing later defenses.
			if v.Action == "observe" && (d.name == "geo" || d.name == "apishield" || d.name == "custom" || d.name == "vibeguard" || d.name == "trap") {
				if observation.Action == "" {
					observation = v
				}
				continue
			}
			return v
		}
	}
	return observation
}

func (p *Pipeline) Decisions() []model.Decision { return p.bouncer.Cache.Decisions() }
func (p *Pipeline) DecisionPage(offset int) ([]model.Decision, int) {
	return p.bouncer.Cache.Page(offset, model.DecisionPageSize)
}
func (p *Pipeline) DeleteDecision(ctx context.Context, id string) (bool, error) {
	return p.bouncer.Delete(ctx, id)
}
func (p *Pipeline) ReplaceDecisions(items []model.Decision) error {
	return p.bouncer.Cache.Replace(items)
}
func (p *Pipeline) Ingest(r *http.Request) (model.AttackEvent, error) { return p.ingest.Ingest(r) }
func (p *Pipeline) SetFleetManaged(managed bool) {
	if p.managed.Swap(managed) != managed {
		p.bouncer.Reload(model.CrowdSecConfig{})
	}
}
func (p *Pipeline) OnCrowdSecChange(fn func())               { p.bouncer.OnChange = fn }
func (p *Pipeline) FleetCrowdSec() model.FleetCrowdSec       { return p.bouncer.FleetState() }
func (p *Pipeline) FleetCrowdSecSet() model.FleetCrowdSecSet { return p.bouncer.FleetSet() }
func (p *Pipeline) ApplyFleetCrowdSec(state model.FleetCrowdSec, items []model.Decision) error {
	if !p.managed.Load() {
		return fmt.Errorf("not a managed node")
	}
	return p.bouncer.ApplyFleet(state, items)
}
func (p *Pipeline) CrowdSecStatus() crowdsec.Health { return p.bouncer.Status() }
func (p *Pipeline) OpenAppSecStatus() string        { return p.ingest.Status() }

func (p *Pipeline) CorazaRuleCount() int {
	if c := p.current.Load().coraza; c != nil {
		return c.RuleCount()
	}
	return 0
}

type geoDetector struct{ global model.GeoRuleConfig }

func (d geoDetector) Detect(site model.Site, r *http.Request, ip string, except func(string) bool) model.Verdict {
	cfg, id := d.global, "geo-global"
	if site.Geo.Enabled {
		cfg, id = site.Geo, "geo-site"
	}
	if !cfg.Enabled || except != nil && except(id) {
		return model.Verdict{}
	}
	code, name := geoip.Lookup(ip)
	if !geoip.Match(cfg, code) || cfg.Action == "challenge" && challenge.Passed(r, site, ip) {
		return model.Verdict{}
	}
	return model.Verdict{Engine: "geo", AttackType: "GeoIP", RuleID: id, RuleMsg: "国家/地区访问控制 · " + name, MatchedPayload: code, Action: cfg.Action, StatusCode: http.StatusForbidden}
}

func (p *Pipeline) RecordEndpoint(site model.Site, method, path string, status int, blocked bool) {
	p.inventory.Record(site, method, path, status, blocked)
}
func (p *Pipeline) FilterEndpoints(rows []apishield.Endpoint, q string, shadowOnly bool) ([]apishield.Endpoint, int) {
	return p.current.Load().shield.Filter(rows, q, shadowOnly)
}
func (p *Pipeline) Endpoints(site, q string, shadowOnly bool) ([]apishield.Endpoint, int) {
	return p.inventory.List(p.current.Load().shield, site, q, shadowOnly)
}

// SetCluster is serialized with policy publication by the control plane.
// Disabled clusters leave no additional request stages.
func (p *Pipeline) SetCluster(c *cluster.Adapter) {
	p.cluster.Store(c)
	next := *p.current.Load()
	next.configureCluster(c)
	p.current.Store(&next)
}

func (s *snapshot) configureCluster(c *cluster.Adapter) {
	out := make([]stage, 0, len(s.stages)+1)
	for _, d := range s.stages {
		if _, ok := d.Detector.(*cluster.Adapter); ok {
			continue
		}
		if cc, ok := d.Detector.(*ratelimit.Detector); ok {
			d.Detector = cc.WithCluster(c)
		}
		if d.name == "smartban" && c != nil {
			out = append(out, stage{"ipfilter", c})
		}
		out = append(out, d)
	}
	s.stages = out
}

// MayChallenge limits browser instrumentation to enforcing sites with a
// challenge source. CC and custom challenges do not require always-on mode.
func (p *Pipeline) MayChallenge(site model.Site) bool {
	if site.Mode != "protect" {
		return false
	}
	s := p.current.Load()
	applies := func(ids map[string]bool) bool { return ids[""] || ids["*"] || ids[site.ID] }
	bots := site.VibeGuard.BotPolicies()
	return site.BotChallenge.SiteWide() ||
		site.Engines.CC && (s.ccOnly == nil || s.ccOnly[site.ID]) && applies(s.ccPrompts) ||
		applies(s.customPrompts) || site.Engines.CrowdSec && (s.crowdPrompt || p.managed.Load() && p.bouncer.Status().Status != "disabled") ||
		site.Geo.Enabled && site.Geo.Action == "challenge" || !site.Geo.Enabled && s.geoPrompt ||
		site.VibeGuard.Enabled && (site.VibeGuard.VerifyBotIP || bots.Search == "challenge" || bots.Training == "challenge" || bots.User == "challenge" || bots.Other == "challenge")
}
