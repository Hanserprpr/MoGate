package crowdsec

import (
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"mogate/internal/model"
)

const feedbackLimit = 20 << 20

func (b *Bouncer) Feedback(e model.AttackEvent) error {
	c := b.config.Load()
	if c == nil || !c.LogFeedbackEnabled {
		return nil
	}
	return b.WriteFeedback(c.LogFilePath, e)
}

// WriteFeedback is also used by the async queue with the path from the policy
// in effect at capture time. Never log request bodies, cookies, or query strings.
func (b *Bouncer) WriteFeedback(path string, e model.AttackEvent) error {
	switch e.Engine {
	case "coraza", "cc", "openappsec":
	default:
		return nil // in particular, don't feed CrowdSec's own bans back
	}
	ip, err := netip.ParseAddr(e.ClientIP)
	if err != nil || ip.Zone() != "" {
		return errors.New("invalid feedback client_ip")
	}
	if e.Timestamp.IsZero() {
		e.Timestamp = time.Now().UTC()
	}
	if path == "" {
		path = "./data/crowdsec-mogate.jsonl"
	}
	severity := "medium"
	if e.Action == "blocked" || e.Action == "challenged" {
		severity = "high"
	}
	line, err := json.Marshal(struct {
		Source     string    `json:"source"`
		Timestamp  time.Time `json:"timestamp"`
		ClientIP   string    `json:"client_ip"`
		Engine     string    `json:"engine"`
		AttackType string    `json:"attack_type"`
		RuleID     string    `json:"rule_id"`
		Action     string    `json:"action"`
		Severity   string    `json:"severity"`
		SiteID     string    `json:"site_id"`
	}{"mogate", e.Timestamp.UTC(), ip.Unmap().String(), e.Engine, e.AttackType, e.RuleID, e.Action, severity, e.SiteID})
	if err != nil {
		return err
	}
	if len(line) > 64<<10 {
		return errors.New("oversized feedback event")
	}
	line = append(line, '\n')

	b.fileMu.Lock()
	defer b.fileMu.Unlock()
	if err := os.MkdirAll(filepath.Dir(path), 0750); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_APPEND|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0640)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Sys().(*syscall.Stat_t).Nlink != 1 {
		return errors.New("feedback destination must be a regular file with one link")
	}
	if info.Size() > 0 {
		const prefix = `{"source":"mogate",`
		var header [len(prefix)]byte
		if _, err := f.ReadAt(header[:], 0); err != nil || string(header[:]) != prefix {
			return errors.New("refusing to overwrite a non-MoGate feedback file")
		}
	}
	// Keep the same inode for single-file Docker bind mounts and CrowdSec's
	// tailer. No archive names, unrelated files or symlinks are overwritten.
	if info.Size()+int64(len(line)) > feedbackLimit {
		if err := f.Truncate(0); err != nil {
			return err
		}
	}
	_, err = f.Write(line)
	return err
}
