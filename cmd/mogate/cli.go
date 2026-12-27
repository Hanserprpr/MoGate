package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/bcrypt"
	"mogate/internal/config"
	"mogate/internal/engine/crowdsec"
	"mogate/internal/engine/semantic"
	"mogate/internal/fleet"
	"mogate/internal/model"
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
	// Fleet credentials are independent of SQLite, including on a fresh node.
	switch cmd.Name {
	case "fleet-join":
		node, err := fleet.Join(context.Background(), cfg.DataDir, cmd.HubURL, cmd.Secret, cmd.CertPin,
			cmd.NodeName, cmd.NodeGroup, moGateVersion, semantic.Version())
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
