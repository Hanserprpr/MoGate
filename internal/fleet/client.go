// Package fleet connects a managed MoGate node to its Hub.
package fleet

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"mogate/internal/model"
)

const (
	agentFile = "fleet-agent.json"
	osArch    = runtime.GOOS + "/" + runtime.GOARCH
)

func LoadAgentConfig(dataDir string) (*model.FleetAgentConfig, error) {
	name := filepath.Join(dataDir, agentFile)
	data, err := os.ReadFile(name)
	if errors.Is(err, os.ErrNotExist) {
		// A broken credentials link must not silently turn an agent into a Hub.
		if _, statErr := os.Lstat(name); errors.Is(statErr, os.ErrNotExist) {
			return nil, nil
		}
	}
	if err != nil {
		return nil, err
	}
	var cfg model.FleetAgentConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("decode fleet credentials: %w", err)
	}
	if cfg.HubURL == "" || cfg.NodeID == "" || cfg.NodeToken == "" {
		return nil, errors.New("incomplete fleet credentials")
	}
	return &cfg, nil
}

func SaveAgentConfig(dataDir string, cfg model.FleetAgentConfig) error {
	f, err := os.CreateTemp(dataDir, ".fleet-agent-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err = f.Chmod(0600); err == nil {
		err = json.NewEncoder(f).Encode(cfg)
	}
	if err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), filepath.Join(dataDir, agentFile))
}

func DeleteAgentConfig(dataDir string) error {
	err := os.Remove(filepath.Join(dataDir, agentFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func Leave(dataDir string) error { return DeleteAgentConfig(dataDir) }

func NewHTTPClient(hubURL, certPin string) (*http.Client, error) {
	u, err := url.Parse(hubURL)
	if err != nil || u.Hostname() == "" || u.User != nil || strings.ContainsAny(hubURL, "?#") {
		return nil, errors.New("invalid fleet Hub base URL")
	}
	host := strings.ToLower(u.Hostname())
	loopback := host == "127.0.0.1" || host == "localhost" || host == "::1"
	if u.Scheme != "https" && !(u.Scheme == "http" && loopback && certPin == "") {
		return nil, errors.New("fleet Hub requires HTTPS")
	}

	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	if certPin != "" {
		pin, err := hex.DecodeString(certPin)
		if err != nil || len(pin) != sha256.Size {
			return nil, errors.New("invalid fleet Hub SHA-256 certificate pin")
		}
		// A pinned leaf replaces chain/hostname verification for self-signed Hubs.
		tlsConfig.InsecureSkipVerify = true
		tlsConfig.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return errors.New("missing fleet Hub certificate")
			}
			sum := sha256.Sum256(rawCerts[0])
			if subtle.ConstantTimeCompare(sum[:], pin) != 1 {
				return errors.New("fleet Hub certificate pin mismatch")
			}
			return nil
		}
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = tlsConfig
	return &http.Client{
		Transport:     transport,
		Timeout:       15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}

func SnapshotDigest(snap model.FleetSnapshot) (string, error) {
	snap.SHA256 = ""
	raw, err := json.Marshal(snap)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

func request(ctx context.Context, client *http.Client, cfg model.FleetAgentConfig, endpoint string, input, output any) error {
	var raw []byte
	if input != nil {
		var err error
		raw, err = json.Marshal(input)
		if err != nil {
			return err
		}
	}
	return send(ctx, client, cfg, endpoint, raw, output)
}

type hubStatusError struct {
	endpoint string
	status   int
}

func (e *hubStatusError) Error() string {
	return fmt.Sprintf("fleet %s: HTTP %d", e.endpoint, e.status)
}

// Never include the Hub's error body in logs or CLI errors. It could echo credentials.
func send(ctx context.Context, client *http.Client, cfg model.FleetAgentConfig, endpoint string, input []byte, output any) error {
	var body io.Reader
	method := http.MethodGet
	if input != nil {
		method, body = http.MethodPost, bytes.NewReader(input)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(cfg.HubURL, "/")+"/api/v1/fleet/"+endpoint, body)
	if err != nil {
		return err
	}
	if input != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if cfg.NodeToken != "" {
		req.Header.Set("X-MoGate-Node-ID", cfg.NodeID)
		req.Header.Set("Authorization", "Bearer "+cfg.NodeToken)
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return &hubStatusError{endpoint, resp.StatusCode}
	}
	var envelope struct {
		Code *int            `json:"code"`
		Data json.RawMessage `json:"data"`
	}
	// Snapshots can contain large rule sets, but responses must stay bounded.
	maxResponse := int64(1 << 20)
	if endpoint == "snapshot" || endpoint == "heartbeat" || endpoint == "crowdsec" {
		maxResponse = 64 << 20
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if err != nil {
		return err
	}
	if output == nil && len(raw) == 0 {
		return nil // The events endpoint may acknowledge with an empty HTTP 200.
	}
	if int64(len(raw)) > maxResponse || json.Unmarshal(raw, &envelope) != nil || envelope.Code == nil || *envelope.Code != 0 ||
		(output != nil && (bytes.Equal(envelope.Data, []byte("null")) || json.Unmarshal(envelope.Data, output) != nil)) {
		return fmt.Errorf("fleet %s: invalid or unsuccessful Hub response", endpoint)
	}
	return nil
}

func Join(ctx context.Context, dataDir, hubURL, token, certPin, name, group, version, engineVersion string) (model.FleetAgentConfig, error) {
	var cfg model.FleetAgentConfig
	if strings.TrimSpace(token) == "" {
		return cfg, errors.New("empty fleet join token")
	}
	client, err := NewHTTPClient(hubURL, certPin)
	if err != nil {
		return cfg, err
	}
	defer client.CloseIdleConnections()
	if err := os.MkdirAll(dataDir, 0700); err != nil {
		return cfg, err
	}
	cfg.HubURL = strings.TrimRight(hubURL, "/")
	req := model.FleetRegisterRequest{Token: token, Name: name, Group: group, Version: version, EngineVersion: engineVersion, OSArch: osArch}
	var resp model.FleetRegisterResponse
	if err := request(ctx, client, cfg, "register", req, &resp); err != nil {
		return model.FleetAgentConfig{}, err
	}
	if resp.NodeID == "" || resp.NodeToken == "" {
		return model.FleetAgentConfig{}, errors.New("missing fleet registration credentials")
	}
	cfg.NodeID, cfg.NodeName, cfg.NodeToken = resp.NodeID, resp.NodeName, resp.NodeToken
	cfg.HubCertPin, cfg.JoinedAt = certPin, time.Now().UTC()
	if err := SaveAgentConfig(dataDir, cfg); err != nil {
		return model.FleetAgentConfig{}, err
	}
	return cfg, nil
}
