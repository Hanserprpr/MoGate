package api

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"mogate/internal/model"
)

func (s *Server) watchDigest() {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-s.Store.Closing():
			return
		case now := <-ticker.C:
			if err := s.scheduledDigest(now); err != nil {
				log.Printf("security digest: %v", err)
			}
		}
	}
}

func (s *Server) scheduledDigest(now time.Time) error {
	cfg := s.serviceSettings()
	if !cfg.DigestEnabled || cfg.DigestHour != now.Hour() || cfg.DigestSchedule == "weekly" && now.Weekday() != time.Monday {
		return nil
	}
	day := now.Format(time.DateOnly)
	claimed, err := s.Store.ClaimDigest(day)
	if err != nil || !claimed {
		return err
	}
	if err = s.sendDigest(context.Background(), cfg, now); err != nil {
		if releaseErr := s.Store.ReleaseDigest(day); releaseErr != nil {
			log.Printf("digest retry reservation: %v", releaseErr)
		}
	}
	return err
}

func (s *Server) testDigest(r *http.Request) (any, error) {
	if err := s.sendDigest(r.Context(), s.serviceSettings(), time.Now()); err != nil {
		return nil, err
	}
	return map[string]bool{"sent": true}, nil
}

func (s *Server) sendDigest(ctx context.Context, cfg model.Settings, now time.Time) error {
	if cfg.AlertWebhookURL == "" {
		return bad("alert_webhook_url required")
	}
	span := 24 * time.Hour
	if cfg.DigestSchedule == "weekly" {
		span *= 7
	}
	if err := s.Store.Flush(); err != nil {
		return err
	}
	o, err := s.Store.Overview(now.Add(-span))
	if err != nil {
		return err
	}
	sites, err := s.Store.Sites()
	if err != nil {
		return err
	}

	var attacks, ips, certs []string
	for _, a := range o.AttackTypes[:min(len(o.AttackTypes), 3)] {
		attacks = append(attacks, fmt.Sprintf("%.96q (%d)", a.Type, a.Count))
	}
	for _, ip := range o.TopIPs[:min(len(o.TopIPs), 3)] {
		ips = append(ips, fmt.Sprintf("%.64q (%d)", ip.IP, ip.Count))
	}
	expiring := 0
	view := observationView{server: s}
	for _, site := range sites {
		if site.TLSEnabled {
			status := view.certificate(ctx, site, "")
			if status.ExpiringSoon {
				expiring++
				if len(certs) < 5 {
					certs = append(certs, fmt.Sprintf("%.64q %s", site.Name, status.ExpiresAt))
				}
			}
		}
	}
	join := func(items []string) string {
		if len(items) == 0 {
			return "无"
		}
		return strings.Join(items, "、")
	}
	traffic := fmt.Sprintf("总请求 %d · 拦截 %d · 拦截率 %.2f%%", o.KPI.TotalRequests, o.KPI.BlockedRequests, o.KPI.BlockRate)
	switch o.TrafficState {
	case "partial":
		traffic += "（仅统计本机和已上报节点）"
	case "unavailable":
		traffic = "流量统计暂无数据"
	}
	message := fmt.Sprintf("墨关 MoGate 安全简报 · 最近 %d 小时\n%s\n攻击类型 Top 3 · %s\n来源 IP Top 3 · %s\n临期证书 %d · %s",
		int(span.Hours()), traffic, join(attacks), join(ips), expiring, join(certs))
	return sendWebhook(ctx, cfg, message)
}
