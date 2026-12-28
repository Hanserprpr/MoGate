// Package config parses startup options. Persistent policy lives in SQLite.
package config

import (
	"encoding/hex"
	"errors"
	"flag"
	"net"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
)

type Config struct {
	ProxyLoopback      bool
	AdminAddr          string
	AdminInsecureHTTP  bool
	AdminTLSSelfSigned bool
	AdminTLSCert       string
	AdminTLSKey        string
	DataDir            string
	JWTSecret          string
	Command            AdminCommand
}

func (c Config) AdminTLS() bool {
	return c.AdminTLSSelfSigned || c.AdminTLSCert != ""
}

// AdminIsLoopback accepts only localhost and literal loopback addresses, without DNS lookups.
func (c Config) AdminIsLoopback() bool {
	host, _, err := net.SplitHostPort(c.AdminAddr)
	if err != nil {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.IsLoopback()
}

// AdminCommand is a partial update. Nil means the operator omitted a flag,
// which must preserve the existing value, including on an engine disable.
type AdminCommand struct {
	Name         string
	Secret       string
	FromStdin    bool
	NoDemoSite   bool
	HubURL       string
	CertPin      string
	NodeName     string
	NodeGroup    string
	Enable       *bool
	LogPath      *string
	LAPIURL      *string
	Feedback     *bool
	Mode         *string
	ClearToken   bool
	NginxPath    string
	NginxMode    string
	NginxEnable  bool
	NginxDrafts  bool
	NginxCerts   bool
	NginxDryRun  bool
	NginxVerbose bool
	NginxNode    string
}

func Parse(args []string) (Config, error) {
	var c Config
	f := flag.NewFlagSet("mogate", flag.ContinueOnError)
	f.BoolVar(&c.ProxyLoopback, "proxy-loopback", false, "bind proxy listeners only to 127.0.0.1")
	f.StringVar(&c.AdminAddr, "admin-addr", "127.0.0.1:9443", "control plane listen address")
	f.BoolVar(&c.AdminInsecureHTTP, "admin-insecure-http", false, "allow remote admin HTTP only behind a trusted TLS reverse proxy")
	f.BoolVar(&c.AdminTLSSelfSigned, "admin-tls-self-signed", false, "generate and persist a self-signed admin HTTPS certificate")
	f.StringVar(&c.AdminTLSCert, "admin-tls-cert", os.Getenv("MOGATE_ADMIN_TLS_CERT"), "admin HTTPS certificate chain (PEM)")
	f.StringVar(&c.AdminTLSKey, "admin-tls-key", os.Getenv("MOGATE_ADMIN_TLS_KEY"), "admin HTTPS private key (PEM)")
	f.StringVar(&c.DataDir, "data-dir", "./data", "directory for the SQLite database")
	f.StringVar(&c.JWTSecret, "jwt-secret", "", "JWT signing secret (generated and persisted if omitted)")
	initOnly := f.Bool("init-only", false, "initialize storage and print only a newly generated password, then exit")
	noDemoSite := f.Bool("no-demo-site", false, "skip the demo site when creating a database with -init-only")
	initIn := f.Bool("init-password-stdin", false, "read the initial admin password from stdin with -init-only")
	disable2FA := f.Bool("disable-2fa", false, "disable admin TOTP for local recovery and exit")
	password := f.String("reset-password", "", "reset the admin password and exit")
	passwordIn := f.Bool("reset-password-stdin", false, "read the new admin password from stdin and exit")
	cs := f.Bool("configure-crowdsec", false, "update CrowdSec in SQLite and exit")
	csEnable := f.Bool("cs-enable", false, "enable or disable CrowdSec")
	csURL := f.String("cs-lapi-url", "", "CrowdSec Local API URL")
	csKey := f.String("cs-api-key", "", "CrowdSec bouncer key")
	csKeyIn := f.Bool("cs-api-key-stdin", false, "read the bouncer key from stdin")
	csFeedback := f.Bool("cs-feedback", false, "enable or disable CrowdSec log feedback")
	csLog := f.String("cs-log-path", "", "CrowdSec JSONL output path")
	oa := f.Bool("configure-openappsec", false, "update open-appsec in SQLite and exit")
	oaEnable := f.Bool("oa-enable", false, "enable or disable open-appsec")
	oaMode := f.String("oa-mode", "", "open-appsec mode (detect or prevent)")
	oaToken := f.String("oa-token", "", "official agent token (empty preserves the current token)")
	oaTokenIn := f.Bool("oa-token-stdin", false, "read the agent token from stdin")
	oaClear := f.Bool("oa-clear-token", false, "remove the saved agent token")
	oaLog := f.String("oa-log-path", "", "open-appsec log ingest path or glob")
	nginx := f.Bool("import-nginx", false, "import local Nginx reverse proxy sites and exit")
	imp := AdminCommand{Name: "import-nginx"}
	f.StringVar(&imp.NginxPath, "nginx-path", "", "comma-separated files, directories or globs (default: auto-discover)")
	f.StringVar(&imp.NginxMode, "nginx-mode", "observe", "imported site mode: observe or protect")
	f.BoolVar(&imp.NginxDrafts, "nginx-drafts", false, "also save reviewable sites as disabled drafts")
	f.BoolVar(&imp.NginxEnable, "nginx-enable", false, "enable imported sites immediately")
	f.BoolVar(&imp.NginxCerts, "nginx-certs", false, "read local TLS certificate and key files")
	f.BoolVar(&imp.NginxVerbose, "nginx-verbose", false, "show the full Nginx conversion report")
	f.BoolVar(&imp.NginxDryRun, "nginx-dry-run", false, "preview Nginx sites without writing SQLite")
	f.StringVar(&imp.NginxNode, "nginx-node", "", "target Fleet node ID")

	join := f.Bool("fleet-join", false, "join a MoGate Hub as a managed node and exit")
	leave := f.Bool("fleet-leave", false, "remove local fleet agent credentials and exit")
	hub := f.String("fleet-hub", "", "MoGate Hub HTTPS URL")
	token := f.String("fleet-token", "", "one-time Fleet join token (prefer -fleet-token-stdin)")
	tokenIn := f.Bool("fleet-token-stdin", false, "read the one-time Fleet join token from stdin")
	pin := f.String("fleet-pin", "", "Hub TLS certificate SHA-256 fingerprint (64 hex digits, required for self-signed certificates)")
	nodeName := f.String("fleet-name", "", "node display name (defaults to hostname)")
	nodeGroup := f.String("fleet-group", "", "optional node group label")
	if err := f.Parse(args); err != nil {
		return c, err
	}
	if f.NArg() != 0 {
		return c, errors.New("unexpected positional arguments")
	}
	seen := make(map[string]bool)
	f.Visit(func(v *flag.Flag) { seen[v.Name] = true })
	if raw := os.Getenv("MOGATE_ADMIN_TLS_SELF_SIGNED"); raw != "" && !seen["admin-tls-self-signed"] {
		enabled, err := strconv.ParseBool(raw)
		if err != nil {
			return c, errors.New("MOGATE_ADMIN_TLS_SELF_SIGNED must be a boolean")
		}
		c.AdminTLSSelfSigned = enabled
	}
	if raw := os.Getenv("MOGATE_ADMIN_INSECURE_HTTP"); raw != "" && !seen["admin-insecure-http"] {
		enabled, err := strconv.ParseBool(raw)
		if err != nil {
			return c, errors.New("MOGATE_ADMIN_INSECURE_HTTP must be a boolean")
		}
		c.AdminInsecureHTTP = enabled
	}
	if (c.AdminTLSCert == "") != (c.AdminTLSKey == "") {
		return c, errors.New("supply both -admin-tls-cert and -admin-tls-key")
	}
	if c.AdminTLSSelfSigned && c.AdminTLSCert != "" {
		return c, errors.New("choose either self-signed or custom admin TLS")
	}
	if c.AdminInsecureHTTP && c.AdminTLS() {
		return c, errors.New("-admin-insecure-http cannot be combined with admin TLS")
	}
	reset := seen["reset-password"] || *passwordIn
	for name := range seen {
		if strings.HasPrefix(name, "fleet-") && name != "fleet-leave" && !*join {
			return c, errors.New("fleet join flags require -fleet-join")
		}
		if (strings.HasPrefix(name, "nginx-") || name == "import-nginx") && !*nginx ||
			(strings.HasPrefix(name, "cs-") || name == "configure-crowdsec") && !*cs ||
			(strings.HasPrefix(name, "oa-") || name == "configure-openappsec") && !*oa ||
			(name == "fleet-leave" && !*leave) ||
			(name == "init-password-stdin" && (!*initOnly || !*initIn)) ||
			(name == "no-demo-site" && !*initOnly) ||
			(name == "init-only" && !*initOnly) ||
			(name == "reset-password-stdin" && !*passwordIn) {
			return c, errors.New("administration flags require the corresponding command")
		}
	}
	commands := 0
	for _, enabled := range []bool{*initOnly, *disable2FA, reset, *cs, *oa, *join, *leave, *nginx} {
		if enabled {
			commands++
		}
	}
	if commands > 1 {
		return c, errors.New("choose only one administration command")
	}
	if seen["reset-password"] && *passwordIn || seen["cs-api-key"] && *csKeyIn || seen["oa-token"] && *oaTokenIn ||
		seen["fleet-token"] && *tokenIn {
		return c, errors.New("supply a secret by flag or stdin, not both")
	}
	switch {
	case *nginx:
		if imp.NginxDrafts && imp.NginxEnable {
			return c, errors.New("-nginx-drafts cannot be combined with -nginx-enable")
		}
		if imp.NginxMode != "observe" && imp.NginxMode != "protect" {
			return c, errors.New("-nginx-mode must be observe or protect")
		}
		c.Command = imp
	case *initOnly:
		c.Command = AdminCommand{Name: "init-only", FromStdin: *initIn, NoDemoSite: *noDemoSite}
	case *disable2FA:
		c.Command = AdminCommand{Name: "disable-2fa"}
	case reset:
		c.Command = AdminCommand{Name: "reset-password", Secret: *password, FromStdin: *passwordIn}
	case *cs:
		c.Command = AdminCommand{Name: "crowdsec", Secret: *csKey, FromStdin: *csKeyIn,
			Enable: supplied(seen, "cs-enable", csEnable), LAPIURL: supplied(seen, "cs-lapi-url", csURL),
			Feedback: supplied(seen, "cs-feedback", csFeedback), LogPath: supplied(seen, "cs-log-path", csLog)}
	case *oa:
		c.Command = AdminCommand{Name: "openappsec", Secret: *oaToken, FromStdin: *oaTokenIn,
			Enable: supplied(seen, "oa-enable", oaEnable), Mode: supplied(seen, "oa-mode", oaMode),
			LogPath: supplied(seen, "oa-log-path", oaLog), ClearToken: *oaClear}
	case *join:
		u, err := url.Parse(*hub)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
			return c, errors.New("-fleet-join requires -fleet-hub with an HTTPS URL without credentials")
		}
		if !*tokenIn && strings.TrimSpace(*token) == "" {
			return c, errors.New("-fleet-join requires -fleet-token or -fleet-token-stdin")
		}
		if *pin != "" {
			if _, err := hex.DecodeString(*pin); len(*pin) != 64 || err != nil {
				return c, errors.New("-fleet-pin must be a SHA-256 fingerprint (64 hex digits)")
			}
		}
		if *nodeName == "" {
			*nodeName, err = os.Hostname()
			if err != nil {
				return c, errors.New("cannot determine hostname, supply -fleet-name")
			}
		}
		c.Command = AdminCommand{Name: "fleet-join", HubURL: *hub, Secret: *token, FromStdin: *tokenIn,
			CertPin: *pin, NodeName: *nodeName, NodeGroup: *nodeGroup}
	case *leave:
		c.Command = AdminCommand{Name: "fleet-leave"}
	}
	if c.Command.Name == "" && !c.AdminIsLoopback() && !c.AdminTLS() && !c.AdminInsecureHTTP {
		return c, errors.New("remote -admin-addr requires HTTPS (-admin-tls-self-signed or -admin-tls-cert and -admin-tls-key). Bind to 127.0.0.1:9443 for local HTTP or explicitly pass -admin-insecure-http only behind a trusted TLS reverse proxy")
	}
	return c, nil
}

func supplied[T any](seen map[string]bool, name string, value *T) *T {
	if seen[name] {
		return value
	}
	return nil
}
