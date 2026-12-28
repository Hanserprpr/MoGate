package main

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"time"

	"mogate/internal/engine"
	"mogate/internal/model"
	"mogate/internal/proxy"
)

// merge-panel is an explicit local hub operation. Opening the DB directly
// avoids bootstrap, demo seeding and schema migrations during a preview.
func mergePanel(args []string, out io.Writer) error {
	f := flag.NewFlagSet("merge-panel", flag.ContinueOnError)
	file := f.String("db", "", "existing controller database")
	node := f.String("node", "", "managed node ID")
	rev := f.Int64("revision", 0, "expected applied policy revision")
	backup := f.String("apply-backup", "", "apply after writing a new private rollback file (default: preview)")
	if err := f.Parse(args); err != nil {
		return err
	}
	if !filepath.IsAbs(*file) || *node == "" || *node == "*" || *node == "local" || *rev <= 0 || f.NArg() == 0 {
		return errors.New("merge-panel requires --db /path/mogate.db --node ID --revision N domain ...")
	}
	mode := "ro"
	if *backup != "" {
		mode = "rw"
	}
	u := url.URL{Scheme: "file", Path: *file, RawQuery: "mode=" + mode + "&_pragma=busy_timeout(5000)"}
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		return err
	}
	defer db.Close()
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var version string
	if err = tx.QueryRow(`SELECT version FROM fleet_nodes WHERE id=? AND status='online' AND last_error='' AND applied_revision=? AND (SELECT policy_revision FROM fleet_state WHERE id='hub')=?`, *node, *rev, *rev).Scan(&version); err != nil {
		return fmt.Errorf("节点离线或策略版本不符: %w", err)
	}
	if *backup != "" && version != model.Version {
		return fmt.Errorf("请先升级节点至 %s", model.Version)
	}
	saved := map[string]map[string]string{"sites": {}, "custom_rules": {}}
	pairs := map[string]map[int]model.Site{}
	for _, host := range f.Args() {
		if strings.ContainsAny(host, "* /:") || host == "" || pairs[host] != nil {
			return errors.New("需要不重复的明确域名")
		}
		pairs[host] = map[int]model.Site{}
	}
	rows, err := tx.Query("SELECT id,data FROM sites WHERE json_extract(data,'$.node_id')=?", *node)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id, data string
		if err = rows.Scan(&id, &data); err != nil {
			return err
		}
		var s model.Site
		if err = json.Unmarshal([]byte(data), &s); err != nil {
			return err
		}
		if len(s.Domains) != 1 || pairs[s.Domains[0]] == nil {
			continue
		}
		g := pairs[s.Domains[0]]
		dec := json.NewDecoder(strings.NewReader(data))
		dec.DisallowUnknownFields()
		if err = dec.Decode(&s); err != nil {
			return err
		}
		if s.ID != id || id == "" || g[s.ListenPort].ID != "" || s.ListenPort != 80 && s.ListenPort != 443 {
			return errors.New("站点 ID 或端口不唯一")
		}
		g[s.ListenPort] = s
		saved["sites"][id] = data
	}
	if err = rows.Err(); err != nil {
		return err
	}
	merged := map[string]model.Site{}
	for _, host := range f.Args() {
		pair := pairs[host]
		s, err := mergePair(pair[80], pair[443])
		if err != nil {
			return fmt.Errorf("%s: %w", host, err)
		}
		if err = proxy.ValidateSite(s); err != nil {
			return fmt.Errorf("%s: %w", host, err)
		}
		merged[host] = s
		fmt.Fprintf(out, "%s 80+443 redirect=%t guard=%t routes=%d default=%d\n", host, s.Web.PanelHTTP.RedirectRoot, s.Web.PanelGuard, len(s.Routes), len(s.Upstreams))
	}
	// A per-ID allowlist, schema or custom policy must never silently expand
	// from one protocol to the other. Only the TLS-only Discourse scope survives.
	for _, pair := range pairs {
		for port, s := range pair {
			for _, table := range []string{"ip_rules", "cc_rules", "engine_configs", "system_settings", "virtual_patches", "coraza_groups", "api_schemas", "presets"} {
				query := "select count(*) from " + table + " where (id=? or instr(data,?)>0)"
				if port == 443 && table == "presets" {
					query += " and id!='discourse'"
				}
				var n int
				if err := tx.QueryRow(query, s.ID, s.ID).Scan(&n); err != nil {
					return err
				}
				if n != 0 {
					return fmt.Errorf("存在单端口关联策略 %s，请先核对", table)
				}
			}
		}
	}
	rules, err := tx.Query("select id,data from custom_rules")
	if err != nil {
		return err
	}
	defer rules.Close()
	changes := map[string]string{}
	for rules.Next() {
		var id, raw string
		if err = rules.Scan(&id, &raw); err != nil {
			return err
		}
		next, err := mergeBindings(raw, pairs)
		if err != nil {
			return err
		}
		if next != raw {
			changes[id] = next
			saved["custom_rules"][id] = raw
		}
	}
	if err = rules.Err(); err != nil {
		return err
	}
	fmt.Fprintf(out, "pairs=%d scoped_rules=%d revision=%d node_version=%s\n", len(pairs), len(changes), *rev, version)
	if *backup == "" {
		fmt.Fprintln(out, "preview only")
		return nil
	}
	fileOut, err := os.OpenFile(*backup, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	err = json.NewEncoder(fileOut).Encode(saved)
	if err == nil {
		err = fileOut.Sync()
	}
	if closeErr := fileOut.Close(); err != nil {
		return err
	} else if closeErr != nil {
		return closeErr
	}
	for id, raw := range changes {
		if _, err = tx.Exec("UPDATE custom_rules SET data=? WHERE id=?", raw, id); err != nil {
			return err
		}
	}
	now := time.Now().UTC()
	for host, s := range merged {
		s.UpdatedAt = now
		data, err := json.Marshal(s)
		if err != nil {
			return err
		}
		if _, err = tx.Exec("UPDATE sites SET data=? WHERE id=?", string(data), s.ID); err != nil {
			return err
		}
		if _, err = tx.Exec("DELETE FROM sites WHERE id=?", pairs[host][80].ID); err != nil {
			return err
		}
	}
	var next int64
	if err = tx.QueryRow("UPDATE fleet_state SET policy_revision=policy_revision+1,updated_at=? WHERE id='hub' AND policy_revision=? RETURNING policy_revision", now.UnixNano(), *rev).Scan(&next); err != nil {
		return err
	}
	if _, err = tx.Exec("INSERT INTO audit_logs(id,timestamp,username,client_ip,action,target,detail,status) VALUES(?,?,?,?,?,?,?,?)", model.NewID("audit"), now.UnixNano(), "local-cli", "local", "site.merge-panel", *node, strings.Join(f.Args(), ","), "success"); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	fmt.Fprintf(out, "committed revision=%d\n", next)
	return nil
}

func mergeBindings(raw string, pairs map[string]map[int]model.Site) (string, error) {
	var rule model.CustomRule
	if err := json.Unmarshal([]byte(raw), &rule); err != nil {
		return "", err
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal([]byte(raw), &obj); err != nil {
		return "", err
	}
	delete(obj, "excluded_bindings")
	other, err := json.Marshal(obj)
	if err != nil {
		return "", err
	}
	keep := slices.Clone(rule.ExcludedBindings)
	for host, p := range pairs {
		a, b := model.RuleBinding{SiteID: p[80].ID, Domain: host}, model.RuleBinding{SiteID: p[443].ID, Domain: host}
		for _, x := range rule.ExcludedBindings {
			if (x.SiteID == a.SiteID || x.SiteID == b.SiteID) && x.Domain != host {
				return "", errors.New("排除域名不匹配")
			}
		}
		if bytes.Contains(other, []byte(a.SiteID)) || bytes.Contains(other, []byte(b.SiteID)) || slices.Contains(keep, a) != slices.Contains(keep, b) {
			return "", errors.New("自定义规则的 HTTP 和 HTTPS 范围不一致")
		}
		keep = slices.DeleteFunc(keep, func(x model.RuleBinding) bool { return x == a })
	}
	if len(keep) == len(rule.ExcludedBindings) {
		return raw, nil
	}
	obj["excluded_bindings"], err = json.Marshal(keep)
	if err != nil {
		return "", err
	}
	data, err := json.Marshal(obj)
	return string(data), err
}

func mergePair(a, b model.Site) (model.Site, error) {
	fail := func(msg string) (model.Site, error) { return model.Site{}, errors.New(msg) }
	if a.ListenPort != 80 || b.ListenPort != 443 || a.TLSEnabled || !b.TLSEnabled || !b.Enabled || b.Mode != "protect" || a.Web == nil || b.Web == nil || a.HasPanelHTTP() || b.HasPanelHTTP() || b.Web.DefaultProxy != nil || b.Web.PanelGuard || len(b.Upstreams) != 0 || b.Upstream != "" || len(b.SemanticEditors) > 0 || b.AutoTLS || len(b.ImportReview) > 0 {
		return fail("需要启用的宝塔 80/443 配对，且无额外默认上游和编辑器例外")
	}
	model.NormalizeSite(&a)
	model.NormalizeSite(&b)
	b.Web.PanelHTTP = &model.PanelHTTP{Addresses: a.ListenAddresses, RedirectRoot: a.Web.BaotaRedirectFirst}
	// Compare the cleartext reconstruction after lifting ONLY the common
	// security expressions. Refuse any unmodelled route, header or policy delta.
	for _, s := range []*model.Site{&a, &b} {
		first := slices.IndexFunc(s.Routes, func(r model.PathRoute) bool { return r.Regex })
		if first < 0 || first+3 > len(s.Routes) || !reflect.DeepEqual(s.Routes[first:first+3], engine.PanelRules()) {
			return fail("敏感路径规则内容或顺序不符")
		}
		s.Routes = slices.Delete(s.Routes, first, first+3)
	}
	view, err := b.HTTPView()
	if err != nil {
		return model.Site{}, err
	}
	view.ID, view.CreatedAt, view.UpdatedAt = a.ID, a.CreatedAt, a.UpdatedAt
	view.CertStatus, view.CertIssuer, view.CertExpiresAt, view.CertExpiringSoon = a.CertStatus, a.CertIssuer, a.CertExpiresAt, a.CertExpiringSoon
	view.MergedPlain = false
	// A panel import may persist [] while a derived redirect uses nil.
	// Only canonicalize empty upstream lists, never policy or allowlist fields.
	if len(view.Upstreams) == 0 && len(a.Upstreams) == 0 {
		view.Upstreams = a.Upstreams
	}
	if !reflect.DeepEqual(view, a) {
		x, y := reflect.ValueOf(view), reflect.ValueOf(a)
		for i := 0; i < x.NumField(); i++ {
			if !reflect.DeepEqual(x.Field(i).Interface(), y.Field(i).Interface()) {
				return fail("HTTP 重建不一致: " + x.Type().Field(i).Name)
			}
		}
	}
	b.Web.PanelGuard = true
	for i, r := range b.Routes {
		if r.Path != "/" || len(r.Upstreams) == 0 {
			continue
		}
		if r.Policy == nil || !reflect.DeepEqual(r, model.PathRoute{Path: "/", Priority: true, Upstreams: r.Upstreams, Policy: r.Policy}) {
			return fail("根代理有额外条件")
		}
		b.Web.DefaultProxy = r.Policy
		b.Upstreams, b.Upstream = r.Upstreams, r.Upstreams[0].URL
		b.Routes = slices.Delete(b.Routes, i, i+1)
		break
	}
	return b, nil
}
