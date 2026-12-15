package hypervisor

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// ProxmoxConfig is the server-side connection configuration. TokenSecret is
// decrypted only in memory right before building the client.
type ProxmoxConfig struct {
	BaseURL     string
	TokenID     string
	TokenSecret string
	CAPEM       string
	TLSInsecure bool
}

// Proxmox is a minimal Proxmox VE API client for discovery and guest power
// actions. It uses an API token header (PVEAPI...) and never shell-outs.
type Proxmox struct {
	baseURL     string
	tokenID     string
	tokenSecret string
	client      *http.Client
}

var proxmoxMACPattern = regexp.MustCompile(`(?i)\b(?:[0-9a-f]{2}:){5}[0-9a-f]{2}\b`)

func NewProxmox(cfg ProxmoxConfig) (*Proxmox, error) {
	base := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if base == "" {
		return nil, &ConfigError{Message: "Proxmox base URL is required (for example https://192.168.1.10:8006)"}
	}
	parsed, err := url.Parse(base)
	if err != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.Host == "" {
		return nil, &ConfigError{Message: "Proxmox base URL must be an http(s) URL with a host"}
	}
	tokenID := strings.TrimSpace(cfg.TokenID)
	tokenSecret := strings.TrimSpace(cfg.TokenSecret)
	if tokenID == "" || !strings.Contains(tokenID, "!") {
		return nil, &ConfigError{Message: "Proxmox API token id must look like user@realm!tokenname"}
	}
	if tokenSecret == "" {
		return nil, &ConfigError{Message: "Proxmox API token secret is required"}
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	if strings.TrimSpace(cfg.CAPEM) != "" {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(cfg.CAPEM)) {
			return nil, &ConfigError{Message: "Proxmox CA certificate PEM could not be parsed"}
		}
		tlsConfig.RootCAs = pool
	}
	if cfg.TLSInsecure {
		tlsConfig.InsecureSkipVerify = true // #nosec G402 -- explicit operator opt-in for lab/self-signed Proxmox.
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = tlsConfig
	return &Proxmox{
		baseURL:     base,
		tokenID:     tokenID,
		tokenSecret: tokenSecret,
		client: &http.Client{
			Timeout:   25 * time.Second,
			Transport: transport,
		},
	}, nil
}

func (p *Proxmox) Provider() string { return "proxmox" }

// doJSON calls the Proxmox API and decodes the envelope's data field into out.
func (p *Proxmox) doJSON(ctx context.Context, method, path string, body []byte, out any) error {
	requestURL := p.baseURL + "/api2/json" + path
	var reader io.Reader
	if len(body) > 0 {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, requestURL, reader)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "PVEAPIToken="+p.tokenID+"="+p.tokenSecret)
	req.Header.Set("Accept", "application/json")
	if len(body) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return fmt.Errorf("proxmox API request failed: %w", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return fmt.Errorf("proxmox API read response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		message := strings.TrimSpace(string(raw))
		if len(message) > 400 {
			message = message[:400]
		}
		// Never include request headers or the token secret; the response
		// body only comes from the configured Proxmox endpoint.
		return fmt.Errorf("proxmox API %s %s returned HTTP %d: %s", method, path, resp.StatusCode, message)
	}
	var envelope struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return fmt.Errorf("proxmox API returned invalid JSON: %w", err)
	}
	if out != nil {
		if err := json.Unmarshal(envelope.Data, out); err != nil {
			return fmt.Errorf("proxmox API data decode: %w", err)
		}
	}
	return nil
}

// Test calls /version and /cluster/resources?type=vm to prove the token can
// authenticate and read the cluster inventory.
func (p *Proxmox) Test(ctx context.Context) (*TestResult, error) {
	var version struct {
		Version string `json:"version"`
		Release string `json:"release"`
		RepoID  string `json:"repoid"`
	}
	if err := p.doJSON(ctx, http.MethodGet, "/version", nil, &version); err != nil {
		return nil, err
	}
	var resources []proxmoxResource
	if err := p.doJSON(ctx, http.MethodGet, "/cluster/resources?type=vm", nil, &resources); err != nil {
		return nil, err
	}
	guests := 0
	for _, resource := range resources {
		if !resource.supportedGuest() {
			continue
		}
		guests++
	}
	detail := strings.TrimSpace(strings.Join([]string{version.Version, version.Release, version.RepoID}, "/"))
	return &TestResult{Provider: "proxmox", Version: version.Version, Guests: guests, Detail: detail}, nil
}

type proxmoxResource struct {
	VMID     int    `json:"vmid"`
	Type     string `json:"type"`
	Node     string `json:"node"`
	Name     string `json:"name"`
	Status   string `json:"status"`
	Template int    `json:"template"`
}

func (r proxmoxResource) supportedGuest() bool {
	return r.Template == 0 && (r.Type == "lxc" || r.Type == "qemu") && r.VMID > 0 && strings.TrimSpace(r.Node) != ""
}

// ListGuests lists cluster VM/LXC resources and reads each guest config to
// collect NIC MAC addresses used to map enrolled endpoints to guests.
func (p *Proxmox) ListGuests(ctx context.Context) ([]Guest, error) {
	var resources []proxmoxResource
	if err := p.doJSON(ctx, http.MethodGet, "/cluster/resources?type=vm", nil, &resources); err != nil {
		return nil, err
	}
	guests := make([]Guest, 0, len(resources))
	for _, resource := range resources {
		if !resource.supportedGuest() {
			continue
		}
		guest := Guest{
			HostNode:  resource.Node,
			GuestType: resource.Type,
			VMID:      resource.VMID,
			Name:      resource.Name,
			Status:    resource.Status,
		}
		var config map[string]any
		configPath := fmt.Sprintf("/nodes/%s/%s/%d/config", url.PathEscape(resource.Node), resource.Type, resource.VMID)
		if err := p.doJSON(ctx, http.MethodGet, configPath, nil, &config); err != nil {
			return nil, fmt.Errorf("guest %s/%d config: %w", resource.Type, resource.VMID, err)
		}
		if name, ok := config["hostname"].(string); ok && strings.TrimSpace(name) != "" {
			guest.Name = strings.TrimSpace(name)
		} else if name, ok := config["name"].(string); ok && strings.TrimSpace(name) != "" {
			guest.Name = strings.TrimSpace(name)
		}
		seen := map[string]struct{}{}
		for key, value := range config {
			if !strings.HasPrefix(key, "net") {
				continue
			}
			text, ok := value.(string)
			if !ok {
				continue
			}
			for _, match := range proxmoxMACPattern.FindAllString(text, -1) {
				if mac := NormaliseMAC(match); mac != "" {
					if _, exists := seen[mac]; !exists {
						seen[mac] = struct{}{}
						guest.MACs = append(guest.MACs, mac)
					}
				}
			}
		}
		guests = append(guests, guest)
	}
	return guests, nil
}

// RebootGuest asks Proxmox to reboot one guest and returns the task UPID.
func (p *Proxmox) RebootGuest(ctx context.Context, guest Guest) (string, error) {
	if err := ValidateGuestType(guest.GuestType); err != nil {
		return "", err
	}
	if strings.TrimSpace(guest.HostNode) == "" || guest.VMID <= 0 {
		return "", errors.New("guest host node and vmid are required")
	}
	path := fmt.Sprintf("/nodes/%s/%s/%d/status/reboot", url.PathEscape(guest.HostNode), guest.GuestType, guest.VMID)
	var taskID string
	if err := p.doJSON(ctx, http.MethodPost, path, []byte("{}"), &taskID); err != nil {
		return "", err
	}
	if strings.TrimSpace(taskID) == "" {
		return "", errors.New("proxmox API did not return a task id")
	}
	return taskID, nil
}
