package main

import (
	"bufio"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/bcrypt"
	"mogate/internal/config"
	"mogate/internal/engine/crowdsec"
	"mogate/internal/engine/semantic"
	"mogate/internal/fleet"
	"mogate/internal/model"
	"mogate/internal/nginximport"
	"mogate/internal/proxy"
	"mogate/internal/storage"
)

func readSecret(in io.Reader) (string, error) {
	scanner := bufio.NewScanner(in)
	if !scanner.Scan() {
		return "", errors.New("failed to read a secret from stdin")
	}
	return scanner.Text(), nil
}

// runAdmin does not construct the HTTP server, proxy listeners or sidecars.
func runAdmin(cfg config.Config, in io.Reader, out io.Writer) (result error) {
	cmd := cfg.Command
	if cmd.FromStdin {
		secret, err := readSecret(in)
		if err != nil {
			return err
		}
		cmd.Secret = secret
	}
	// Handle commands that do not require a writable database up front.
	switch cmd.Name {
	case "import-nginx":
		return importNginx(cfg, out)
	case "fleet-join":
		node, err := fleet.Join(context.Background(), cfg.DataDir, cmd.HubURL, cmd.Secret, cmd.CertPin,
			cmd.NodeName, cmd.NodeGroup, model.Version, semantic.Version())
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(out, "已接入主控 %s | 节点 %s (%s)\n", node.HubURL, node.NodeName, node.NodeID)
		return err
	case "fleet-leave":
		if err := fleet.Leave(cfg.DataDir); err != nil {
			return err
		}
		_, err := fmt.Fprintln(out, "已退出主控纳管，重启服务后将恢复单机模式")
		return err
	}
	if cmd.Name == "reset-password" && (!utf8.ValidString(cmd.Secret) || utf8.RuneCountInString(cmd.Secret) < 8 || len(cmd.Secret) > 72) {
		return errors.New("password must be at least 8 characters and at most 72 bytes (bcrypt limit)")
	}
	if cmd.Mode != nil && *cmd.Mode != "detect" && *cmd.Mode != "prevent" {
		return errors.New("-oa-mode must be detect or prevent")
	}
	opts := storage.InitOptions{AdminPassword: os.Getenv("MOGATE_ADMIN_PASSWORD")}
	if cmd.Name == "init-only" {
		if cmd.FromStdin {
			opts.AdminPassword = cmd.Secret
		}
		opts.NoDemoSite = cmd.NoDemoSite
		opts.DemoUpstream = controlURL(cfg.AdminAddr, cfg.AdminTLS()) + "/internal/echo"
	}
	store, err := storage.OpenWithOptions(cfg.DataDir, opts)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, store.Close()) }()
	switch cmd.Name {
	case "init-only":
		if store.FirstRun && store.InitialPassword != "" {
			_, err = fmt.Fprintln(out, store.InitialPassword)
		}
		return err
	case "disable-2fa":
		if err := store.DisableAdmin2FA(); err != nil {
			return err
		}
		fmt.Fprintln(out, "Administrator 2FA disabled successfully (admin).")
		return nil
	case "reset-password":
		hash, err := bcrypt.GenerateFromPassword([]byte(cmd.Secret), bcrypt.DefaultCost)
		if err != nil {
			return err
		}
		if err = store.ResetAdminPassword(string(hash)); err != nil {
			return err
		}
		_ = os.Remove(filepath.Join(cfg.DataDir, initialPasswordFile))
		fmt.Fprintln(out, "Administrator password reset successfully (admin).")
		return nil
	case "crowdsec":
		if agent, loadErr := fleet.LoadAgentConfig(cfg.DataDir); loadErr != nil {
			return loadErr
		} else if agent != nil {
			return errors.New("请在主控配置 CrowdSec")
		}
		err = storage.EditEngine(store, cmd.Name, func(c *model.CrowdSecConfig) error {
			if cmd.LAPIURL != nil && strings.TrimRight(c.LAPIURL, "/") != strings.TrimRight(*cmd.LAPIURL, "/") &&
				c.APIKey != "" && cmd.Secret == "" {
				return errors.New("provide a new bouncer key when changing the CrowdSec LAPI URL")
			}
			setIfProvided(&c.Enabled, cmd.Enable)
			setIfProvided(&c.LAPIURL, cmd.LAPIURL)
			setIfProvided(&c.LogFeedbackEnabled, cmd.Feedback)
			setIfProvided(&c.LogFilePath, cmd.LogPath)
			if cmd.Secret != "" {
				c.APIKey = cmd.Secret
			}
			return crowdsec.Validate(*c)
		})
	case "openappsec":
		err = storage.EditEngine(store, cmd.Name, func(c *model.OpenAppSecConfig) error {
			setIfProvided(&c.Enabled, cmd.Enable)
			setIfProvided(&c.Mode, cmd.Mode)
			setIfProvided(&c.LogIngestPath, cmd.LogPath)
			c.UpdateToken(cmd.Secret, cmd.ClearToken)
			return nil
		})
	default:
		return errors.New("unknown administration command")
	}
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "%s configuration saved. Reload MoGate to apply it.\n", cmd.Name)
	return nil
}

func setIfProvided[T any](dst, value *T) {
	if value != nil {
		*dst = *value
	}
}

// Opening a normal Store would initialize or migrate the database during preview.
func previewNginxSites(dir string) ([]model.Site, error) {
	path, err := filepath.Abs(filepath.Join(dir, "mogate.db"))
	if err != nil {
		return nil, err
	}
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	dsn := url.URL{Scheme: "file", Path: filepath.ToSlash(path), RawQuery: "mode=ro&_pragma=busy_timeout(5000)"}
	db, err := sql.Open("sqlite", dsn.String())
	if err != nil {
		return nil, err
	}
	defer db.Close()
	rows, err := db.Query("SELECT data FROM sites")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var sites []model.Site
	for rows.Next() {
		var raw []byte
		var site model.Site
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(raw, &site); err != nil {
			return nil, err
		}
		sites = append(sites, site)
	}
	return sites, rows.Err()
}

func importNginx(cfg config.Config, out io.Writer) (result error) {
	cmd := cfg.Command
	agent, err := nginxImportAgent(cfg)
	if err != nil {
		return err
	}
	if agent != nil {
		cmd.NginxNode = agent.NodeID
	}
	var paths []string
	for part := range strings.SplitSeq(cmd.NginxPath, ",") {
		if path := strings.TrimSpace(part); path != "" {
			paths = append(paths, path)
		}
	}
	plan, err := nginximport.ParseLocalNginx(paths, nginximport.ParseOptions{
		IncludeCerts: cmd.NginxCerts, DefaultMode: cmd.NginxMode, DefaultEnabled: cmd.NginxEnable, NodeID: cmd.NginxNode,
	})
	if err != nil {
		return err
	}
	var store *storage.Store
	var sites []model.Site
	switch {
	case agent != nil:
		// The node database is a replica. Only the Hub owns site bindings.
	case cmd.NginxDryRun:
		sites, err = previewNginxSites(cfg.DataDir)
	default:
		store, err = storage.OpenWithOptions(cfg.DataDir, storage.InitOptions{AdminPassword: os.Getenv("MOGATE_ADMIN_PASSWORD")})
		if err != nil {
			return err
		}
		defer func() { result = errors.Join(result, store.Close()) }()
		sites, err = store.Sites()
	}
	if err != nil {
		return err
	}
	selection := selectNginxSites(plan, sites, cmd.NginxNode, cmd.NginxDrafts)
	if agent != nil {
		if err := selection.checkHub(*agent, plan); err != nil {
			return err
		}
		fmt.Fprintf(out, "[受管节点] %s %s\n", agent.NodeID, agent.HubURL)
		fmt.Fprintln(out, "站点将以禁用状态保存到主控，由管理员核对后启用。")
		if cmd.NginxCerts {
			fmt.Fprintln(out, "预览不上传证书或私钥。确认导入后，已读取的证书和私钥将通过 HTTPS 提交给主控。")
		}
	}
	printNginxPlan(out, plan, selection.status, cmd.NginxVerbose)
	ready := selection.ready
	if cmd.NginxDryRun {
		fmt.Fprintln(out, "预览模式（--dry-run），未写入任何站点。")
		return nil
	}
	if len(ready) == 0 {
		fmt.Fprintln(out, "未找到可导入的新站点。")
		return nil
	}
	if agent != nil {
		response, err := fleet.ImportNginx(context.Background(), *agent, ready, false)
		if err != nil {
			return fmt.Errorf("未能确认主控导入结果，请在主控核对或重新预览，本机未写入站点：%w", err)
		}
		fmt.Fprintf(out, "主控已保存 %d 个禁用站点，策略版本 %d。请在主控「站点管理」中核对后启用。\n", response.Imported, response.PolicyRevision)
		return nil
	}
	for i, site := range ready {
		if err := store.SaveSite(site); err != nil {
			return fmt.Errorf("已导入 %d 个站点，保存 %s 失败：%w", i, site.Name, err)
		}
	}
	printImportSummary(out, ready, cmd.NginxEnable, cmd.NginxMode)
	if !cmd.NginxEnable {
		fmt.Fprint(out, "停掉或调整本机 Nginx 后，可在控制台启用站点；")
	}
	fmt.Fprintln(out, "请重载墨关使配置生效。")
	return nil
}

func printImportSummary(out io.Writer, ready []model.Site, enabled bool, httpMode string) {
	streams := 0
	for _, s := range ready {
		if s.Stream != nil {
			streams++
		}
	}
	state, mode := "禁用", "观察"
	if enabled {
		state = "启用"
	}
	if httpMode == "protect" {
		mode = "防护"
	}
	if streams == 0 {
		fmt.Fprintf(out, "已成功导入 %d 个站点（默认状态：%s/%s模式）。", len(ready), state, mode)
		return
	}
	fmt.Fprintf(out, "已成功导入 %d 个站点（默认%s）。", len(ready), state)
	if n := len(ready) - streams; n > 0 {
		fmt.Fprintf(out, "%d 个 HTTP 站点使用%s模式。", n, mode)
	}
	fmt.Fprintf(out, "%d 个 TCP/UDP 站点使用四层透传，不执行 HTTP 防护。", streams)
}

// Keep the original report index of each selected site. Hub conflicts are
// indexed within the validated batch, not the unfiltered Nginx configuration.
type nginxSelection struct {
	status  []string
	ready   []model.Site
	indexes []int
}

func selectNginxSites(plan *nginximport.ImportPlan, existing []model.Site, node string, drafts bool) nginxSelection {
	var bindings model.ListenerSet
	for _, s := range existing {
		bindings.Add(s)
	}
	selection := nginxSelection{status: make([]string, len(plan.Candidates))}
	now := time.Now().UTC()
	for i := range plan.Candidates {
		c := &plan.Candidates[i]
		s := c.Site
		status := "跳过-不支持"
		if c.Supported && !c.Recommended {
			status = "跳过-需核对"
		}
		draft := c.Supported && !c.Recommended && len(s.ImportReview) > 0
		if c.Recommended || drafts && draft {
			if draft {
				s.Enabled = false
			}
			s.NodeID = node
			if conflict := bindings.Conflict(s); conflict != "" {
				c.Conflicts = append(c.Conflicts, conflict)
			}
			s.ID = model.NewID("site")
			s.CreatedAt, s.UpdatedAt = now, now
			model.NormalizeSite(&s)
			if len(c.Conflicts) > 0 {
				status = "跳过-冲突"
			} else if err := proxy.ValidateSite(s); err != nil {
				status = "跳过-不支持"
				c.Warnings = append(c.Warnings, err.Error())
			} else {
				status = "可导入"
				if draft {
					status = "禁用草稿"
				}
				selection.ready = append(selection.ready, s)
				selection.indexes = append(selection.indexes, i)
				bindings.Add(s)
			}
		}
		selection.status[i] = status
	}
	return selection
}

func printNginxPlan(out io.Writer, plan *nginximport.ImportPlan, statuses []string, verbose bool) {
	summary := newNginxSummary()
	if verbose {
		fmt.Fprintf(out, "已扫描 %d 个配置文件：\n", len(plan.ScannedFiles))
		for _, path := range plan.ScannedFiles {
			fmt.Fprintln(out, "  ", path)
		}
		for _, row := range plan.Report {
			fmt.Fprintf(out, "  %s:%d %s %s %s\n", row.File, row.Line, row.Scope, row.Directive, row.Detail)
		}
		for _, warning := range plan.Warnings {
			fmt.Fprintln(out, "警告：", warning)
		}
	} else {
		summary.addReport(plan.Report)
		// Stream servers without a proxy target have a report but no candidate.
		for _, row := range plan.Report {
			if row.Status == "unsupported" && row.Directive == "server" {
				summary.counts["跳过-不支持"]++
			}
		}
		fmt.Fprintf(out, "墨关 MoGate · Nginx 导入\n已扫描 %d 个配置文件，发现 %d 个站点。\n", len(plan.ScannedFiles), len(plan.Candidates)+summary.counts["跳过-不支持"])
	}
	for i, c := range plan.Candidates {
		s := c.Site
		status := statuses[i]
		badge := "HTTP"
		if s.Stream != nil {
			badge = strings.ToUpper(s.Stream.Protocol)
		}
		if s.TLSEnabled {
			badge = "TLS/自动证书"
			if c.CertImported {
				badge = "TLS/本地证书"
			}
		}
		if s.ForceHTTPS {
			badge += "/HTTPS 重定向"
		}
		if !verbose {
			summary.site(out, c, status, badge)
			continue
		}
		dest := "未识别到目标"
		if s.Stream != nil {
			dest = fmt.Sprintf("%s（%d 条 SNI 分流）", s.Stream.Target, len(s.Stream.SNI))
		} else if len(s.Upstreams) > 0 {
			dest = upstreamSummary(s.Upstreams)
		} else if len(s.Routes) > 0 {
			dest = "按路径分流，未匹配返回 404"
		} else if s.Web != nil && len(s.Web.Rewrites) > 0 {
			dest = "按重写规则处理，未匹配返回 404"
		}
		fmt.Fprintf(out, "[%s] %s 端口 %d [%s] → %s\n", status, strings.Join(s.Domains, ", "), s.ListenPort, badge, dest)
		if len(s.ListenAddresses) > 0 {
			fmt.Fprintln(out, "  监听地址", strings.Join(s.ListenAddresses, ", "))
		}
		if s.Web != nil && s.Web.RealIP != nil {
			ip := s.Web.RealIP
			fmt.Fprintf(out, "  真实 IP 请求头 %s，递归 %t，可信代理 %v\n", ip.Header, ip.Recursive, ip.TrustedProxies)
		}
		for _, r := range s.Routes {
			match := "前缀"
			if !r.Regex && strings.HasPrefix(r.Path, "@") {
				match = "命名"
			} else if r.Regex {
				match = "正则"
			} else if r.Priority {
				match = "优先前缀"
			} else if r.Exact {
				match = "精确"
			}
			fmt.Fprintf(out, "  %s %s → %s\n", match, r.Path, routeSummary(r))
		}
		for _, row := range c.Report {
			state := map[string]string{"converted": "已转换", "changed": "行为有差异", "skipped": "未转换", "unsupported": "不支持"}[row.Status]
			fmt.Fprintf(out, "  [%s] %s:%d %s · %s %s\n", state, row.File, row.Line, row.Scope, row.Directive, row.Detail)
		}
		for _, warning := range append(c.Warnings, c.Conflicts...) {
			fmt.Fprintln(out, "  警告：", warning)
		}
	}
	if !verbose {
		summary.print(out, plan.Warnings)
	}
}

func upstreamSummary(nodes []model.Upstream) string {
	targets := make([]string, 0, len(nodes))
	for _, u := range nodes {
		target := u.URL
		if u.Backup {
			target += "（备用）"
		}
		if u.Weight > 1 {
			target += fmt.Sprintf("（权重 %d）", u.Weight)
		}
		targets = append(targets, target)
	}
	return strings.Join(targets, ", ")
}

func routeSummary(r model.PathRoute) string {
	if r.Redirect != nil {
		return fmt.Sprintf("%d 跳转 %s", r.Redirect.Code, r.Redirect.Location)
	}
	if r.Status > 0 {
		return fmt.Sprintf("返回 %d", r.Status)
	}
	if r.App != nil {
		return r.App.Protocol + " " + r.App.Address
	}
	if r.Root == "" {
		if r.StripPrefix {
			return "替换前缀 " + upstreamSummary(r.Upstreams)
		}
		return "保留路径 " + upstreamSummary(r.Upstreams)
	}
	kind := "root"
	if r.Alias {
		kind = "alias"
	}
	dest := kind + " " + r.Root + "，首页 " + r.Index
	if r.SPA {
		dest += "，SPA 回退"
	}
	if r.CacheSeconds > 0 {
		dest += fmt.Sprintf("，缓存 %d 秒", r.CacheSeconds)
	}
	return dest
}
