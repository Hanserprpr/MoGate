// Command mogate runs the 墨关 MoGate control and data planes in one process.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"syscall"
	"time"

	"mogate/internal/api"
	"mogate/internal/config"
	"mogate/internal/engine"
	"mogate/internal/engine/geoip"
	"mogate/internal/engine/semantic"
	"mogate/internal/fleet"
	"mogate/internal/hub"
	"mogate/internal/model"
	"mogate/internal/proxy"
	"mogate/internal/storage"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "merge-panel" {
		if err := mergePanel(os.Args[2:], os.Stdout); err != nil && !errors.Is(err, flag.ErrHelp) {
			log.Fatal(err)
		}
		return
	}
	cfg, err := config.Parse(os.Args[1:])
	if errors.Is(err, flag.ErrHelp) {
		return
	}
	if err != nil {
		log.Print(err)
		os.Exit(2)
	}
	if cfg.Command.Name != "" {
		if err := runAdmin(cfg, os.Stdin, os.Stdout); err != nil {
			log.Fatal(err)
		}
		return
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err = run(ctx, cfg); err != nil {
		log.Fatal(err)
	}
}

func controlURL(addr string, secure bool) string {
	scheme := "http://"
	if secure {
		scheme = "https://"
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil || port == "0" {
		return scheme + "127.0.0.1:9443"
	}
	if host == "" || net.ParseIP(host).IsUnspecified() {
		host = "127.0.0.1"
	}
	return scheme + net.JoinHostPort(host, port)
}

const initialPasswordFile = "initial-admin-password"

func writeInitialPasswordFile(dataDir, password string) (string, error) {
	path := filepath.Join(dataDir, initialPasswordFile)
	// Replace stale files without following a symlink or writing through a hard link.
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return "", err
	}
	if err = f.Chmod(0600); err == nil {
		_, err = f.WriteString(password + "\n")
	}
	if err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		_ = os.Remove(path)
		return "", err
	}
	return path, nil
}

func run(ctx context.Context, cfg config.Config) (result error) {
	listener, err := net.Listen("tcp", cfg.AdminAddr)
	if err != nil {
		return err
	}
	defer listener.Close()
	adminURL := controlURL(listener.Addr().String(), cfg.AdminTLS())
	var tlsConfig *tls.Config
	if cfg.AdminTLS() {
		cert, err := adminCertificate(cfg)
		if err != nil {
			return err
		}
		tlsConfig = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}
	}
	agentCfg, err := fleet.LoadAgentConfig(cfg.DataDir)
	if err != nil {
		return err
	}
	store, err := storage.OpenWithOptions(cfg.DataDir, storage.InitOptions{
		NoDemoSite:    agentCfg != nil,
		AdminPassword: os.Getenv("MOGATE_ADMIN_PASSWORD"), DemoUpstream: adminURL + "/internal/echo",
	})
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, store.Close()) }()
	if store.FirstRun && store.InitialPassword != "" {
		credPath, err := writeInitialPasswordFile(cfg.DataDir, store.InitialPassword)
		store.InitialPassword = ""
		if err != nil {
			return fmt.Errorf("failed to save initial admin password (use -reset-password-stdin to recover): %w", err)
		}
		log.Printf("=== 墨关 MoGate 首次启动 | 用户名 admin | 初始密码已写入 %s（权限 0600，首次修改密码后自动删除） ===", credPath)
	}
	h := hub.New()
	defer h.Close()
	pipeline := engine.New()
	defer pipeline.Close()
	telemetry := &api.Telemetry{Store: store, Hub: h}
	newManager := proxy.New
	if cfg.ProxyLoopback {
		newManager = proxy.NewLoopback
	}
	manager := newManager(pipeline, telemetry)
	var control *api.Server
	var agent *fleet.Agent
	if agentCfg != nil {
		// Disable local LAPI before api.New loads potentially pre-upgrade settings.
		pipeline.SetFleetManaged(true)
		// api.New starts proxy listeners. Install OnEvent before it can publish
		// events, then start the workers once control is ready.
		agent, err = fleet.NewAgent(fleet.AgentOptions{
			Config: *agentCfg, Version: model.Version, EngineVersion: semantic.Version(),
			Metrics: func() (float64, float64, float64, float64, int, model.DLPStats) {
				tick, _ := h.Current()
				sites, dlp := control.FleetSnapshotMetrics()
				return tick.CPUPercent, tick.MemoryRSSMB, tick.QPS, tick.BlockedPS, sites, dlp
			},
			TrafficPage:     store.LocalTrafficPage,
			DynamicBans:     pipeline.DynamicBans,
			SmartPage:       pipeline.Smart.Page,
			SmartNetworks:   pipeline.Smart.Networks,
			MergeSmart:      pipeline.Smart.Merge,
			ApplyGlobalBans: pipeline.SetFleetBans,
			ApplyCrowdSec:   pipeline.ApplyFleetCrowdSec,
			ApplySnapshot:   func(snap model.FleetSnapshot) error { return control.ApplyFleetSnapshot(snap) },
			Observations:    func() *model.FleetObservations { return control.FleetObservations() },
			RoomReport:      func() *model.FleetRoomReport { return control.FleetRoomReport() },
			RoomChanges:     manager.WaitingRoomChanges(),
			ApplyRoomClears: func(cmds []model.FleetRoomClear) []model.FleetRoomAck {
				return control.ApplyRoomClears(cmds)
			},
			RuntimeReport: func(ctx context.Context, query model.FleetRuntimeQuery) (any, error) {
				return control.FleetRuntimeReport(ctx, query)
			},
		})
		if err != nil {
			return err
		}
		telemetry.OnEvent = agent.EnqueueEvent
	}
	if tlsConfig != nil {
		host, _, _ := net.SplitHostPort(cfg.AdminAddr)
		_, port, _ := net.SplitHostPort(listener.Addr().String())
		manager.SetAdminEcho(adminURL, controlURL(net.JoinHostPort(host, port), true), tlsConfig.Certificates[0].Certificate[0])
	}
	control, err = api.New(telemetry, pipeline, manager, cfg.JWTSecret)
	if err != nil {
		return err
	}
	if tlsConfig != nil && len(tlsConfig.Certificates) > 0 && len(tlsConfig.Certificates[0].Certificate) > 0 {
		control.SetHubCertPin(certSHA256(tlsConfig.Certificates[0].Certificate[0]))
	}
	if agent != nil {
		control.SetFleetManaged(agentCfg)
		// Replace the standalone Hub's ban callback installed by api.New.
		pipeline.SetOnDynamicBan(func(model.FleetBan) { agent.NotifyBan() })
		agent.Start(ctx)
	}
	mux := http.NewServeMux()
	mux.Handle("/api/", control)
	mux.Handle("/metrics", control)
	mux.Handle("/internal/echo", control)
	mux.Handle("/", ui())
	server := &http.Server{TLSConfig: tlsConfig, Handler: mux, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 32 << 10}
	done := make(chan error, 1)
	go func() {
		if tlsConfig != nil {
			done <- server.ServeTLS(listener, "", "")
		} else {
			done <- server.Serve(listener)
		}
	}()
	log.Printf("墨关 MoGate control plane %s", adminURL)
	tick, _ := h.Current()
	if cfg.ProxyLoopback {
		log.Printf("Proxy loopback only | GOMAXPROCS=%d CRS=%d GeoIP=%d", runtime.GOMAXPROCS(0), pipeline.CorazaRuleCount(), geoip.EmbeddedRangeCount)
	}
	log.Printf("Active proxy ports %v | process RSS %.1f MiB", manager.Ports(), tick.MemoryRSSMB)
	reload := make(chan os.Signal, 1)
	signal.Notify(reload, syscall.SIGHUP)
	defer signal.Stop(reload)
serve:
	for {
		select {
		case <-ctx.Done():
			break serve
		case err = <-done:
			if !errors.Is(err, http.ErrServerClosed) {
				result = err
			}
			break serve
		case <-reload:
			if err := control.Reload(); err != nil {
				log.Printf("Reload failed, retaining current policy: %v", err)
			} else {
				log.Printf("Reloaded policy and proxy ports %v", manager.Ports())
			}
		}
	}
	log.Print("Shutting down listeners and flushing telemetry")
	if agent != nil {
		agent.Close() // Stop policy reloads before closing proxy listeners.
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	control.CloseFleetStreams()
	h.Close() // End long-lived streams before waiting for HTTP handlers.
	if err := server.Shutdown(shutdown); err != nil {
		result = errors.Join(result, err)
		server.Close()
	}
	result = errors.Join(result, manager.Shutdown(shutdown))
	if n := telemetry.Dropped(); n > 0 {
		log.Printf("Dropped %d events while the storage queue was full", n)
	}
	return result
}
