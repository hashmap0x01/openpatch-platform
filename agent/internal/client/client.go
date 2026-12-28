// Package client is the outbound-only agent transport. Every connection is
// initiated by the agent; the server never dials a node.
package client

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/openpatch/agent/internal/config"
)

type Client struct {
	cfg      *config.Config
	http     *http.Client
	compress bool
}

// SetCompress enables gzip request bodies for large payloads. It is turned on
// after a v2 sync handshake confirms the server understands compressed bodies.
func (c *Client) SetCompress(enabled bool) { c.compress = enabled }

// HTTPError carries the status code so callers can decide to fall back to the
// legacy protocol on 404/405 or back off on 429/5xx.
type HTTPError struct {
	Status  int
	Method  string
	Path    string
	Message string
}

func (e *HTTPError) Error() string {
	return fmt.Sprintf("%s %s returned %d: %s", e.Method, e.Path, e.Status, e.Message)
}

// SyncResult is one finished task included in a v2 sync request.
type SyncResult struct {
	TaskID   string `json:"task_id"`
	Status   string `json:"status"`
	ExitCode *int   `json:"exit_code,omitempty"`
	Output   string `json:"output,omitempty"`
}

// SyncResponse is the v2 sync reply.
type SyncResponse struct {
	Protocol                 string `json:"protocol"`
	ServerTime               string `json:"server_time"`
	Tasks                    []Task `json:"tasks"`
	HeartbeatIntervalSeconds int    `json:"heartbeat_interval_seconds"`
	JitterSeconds            int    `json:"jitter_seconds"`
	LongPollSeconds          int    `json:"long_poll_seconds"`
	ResultsAccepted          int    `json:"results_accepted"`
}

type Host struct {
	Hostname      string `json:"hostname,omitempty"`
	FQDN          string `json:"fqdn,omitempty"`
	ADOU          string `json:"ad_ou,omitempty"`
	OSType        string `json:"os_type,omitempty"`
	OSVersion     string `json:"os_version,omitempty"`
	OSBuild       string `json:"os_build,omitempty"`
	OSEcosystem   string `json:"os_ecosystem,omitempty"`
	KernelVersion string `json:"kernel_version,omitempty"`
	Arch          string `json:"arch,omitempty"`
	IPAddress     string `json:"ip_address,omitempty"`
	MACAddress    string `json:"mac_address,omitempty"`
	AgentVersion  string `json:"agent_version,omitempty"`
	// AgentPrivilege is "root" when the agent can install system packages,
	// otherwise "user". The console warns when a service is installed without
	// the rights a patch agent needs.
	AgentPrivilege string `json:"agent_privilege,omitempty"`
	NetworkMode    string `json:"network_mode,omitempty"`
	PendingReboot  bool   `json:"pending_reboot,omitempty"`
	// Virtualization is the host virtualization/container type reported by
	// systemd-detect-virt on Linux (for example "kvm", "lxc", or "" when bare
	// metal). Containers cannot reboot themselves; the host restarts them.
	Virtualization string `json:"virtualization,omitempty"`
	// BootID identifies the current OS boot (Linux boot_id). A change tells the
	// server the endpoint rebooted and lets it record reboot evidence.
	BootID string `json:"boot_id,omitempty"`
	// SnapshotProviders lists the rollback-point providers available on this
	// endpoint (btrfs, zfs, lvm-thin, apt-checkpoint). Empty means none; the
	// server refuses transactional patches in rings that require a provider.
	SnapshotProviders []string `json:"snapshot_providers,omitempty"`
}

type App struct {
	Name          string `json:"name"`
	Version       string `json:"version"`
	Publisher     string `json:"publisher,omitempty"`
	SourceManager string `json:"source_manager,omitempty"`
	CPE           string `json:"cpe_string,omitempty"`
	Ecosystem     string `json:"ecosystem,omitempty"`
}

type Check struct {
	CheckID         string `json:"check_id"`
	Category        string `json:"category"`
	Title           string `json:"title"`
	Status          string `json:"status"`
	Evidence        string `json:"evidence,omitempty"`
	RemediationHint string `json:"remediation_hint,omitempty"`
}

// Update is one package upgrade the host's own update source reports. The
// server turns these into available_patches rows so an operator can approve
// and push a real system update without uploading an installer first.
type Update struct {
	PackageName    string `json:"package_name"`
	CurrentVersion string `json:"current_version,omitempty"`
	TargetVersion  string `json:"target_version"`
	Severity       string `json:"severity,omitempty"`
	AdvisoryID     string `json:"advisory_id,omitempty"`
	IsSecurity     bool   `json:"is_security"`
	SourceManager  string `json:"source_manager,omitempty"`
}

type RegisterResult struct {
	NodeID                string `json:"node_id"`
	AgentSecret           string `json:"agent_secret"`
	HeartbeatIntervalSecs int    `json:"heartbeat_interval_seconds"`
	RootCA                string `json:"root_ca"`
	Certificate           *struct {
		CertPEM   string `json:"certificate"`
		KeyPEM    string `json:"private_key"`
		RootCAPEM string `json:"root_ca"`
		Serial    string `json:"serial"`
		ExpiresAt string `json:"expires_at"`
	} `json:"certificate"`
}

type Task struct {
	ID             string          `json:"id"`
	PatchID        string          `json:"patch_id"`
	Kind           string          `json:"kind"`
	Status         string          `json:"status"`
	PackageName    string          `json:"package_name"`
	CurrentVersion string          `json:"current_version"`
	TargetVersion  string          `json:"target_version"`
	AdvisoryID     string          `json:"advisory_id"`
	SHA256         string          `json:"sha256"`
	FileSize       int64           `json:"file_size_bytes"`
	CacheID        string          `json:"cache_id"`
	DownloadURL    string          `json:"download_url"`
	FileName       string          `json:"file_name,omitempty"`
	Payload        json.RawMessage `json:"payload,omitempty"`
}

func New(cfg *config.Config) (*Client, error) {
	if _, err := url.Parse(cfg.ServerURL); err != nil || cfg.ServerURL == "" {
		return nil, fmt.Errorf("OPENPATCH_SERVER_URL is not a valid URL")
	}
	client := &Client{cfg: cfg, http: &http.Client{Timeout: 90 * time.Second}}
	if err := client.reloadTransport(); err != nil {
		return nil, err
	}
	return client, nil
}

// reloadTransport rebuilds the TLS configuration after enrollment or rotation
// so the in-memory client immediately presents the new certificate.
func (c *Client) reloadTransport() error {
	cfg := c.cfg
	transport := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		MaxIdleConns:          10,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	if cfg.Insecure {
		tlsConfig.InsecureSkipVerify = true // explicit operator opt-in for lab setups
	}
	if cfg.RootCAPEM != "" {
		pool := x509.NewCertPool()
		if pool.AppendCertsFromPEM([]byte(cfg.RootCAPEM)) {
			tlsConfig.RootCAs = pool
		}
	}
	if cfg.ClientCertPEM != "" && cfg.ClientKeyPEM != "" {
		cert, err := tls.X509KeyPair([]byte(cfg.ClientCertPEM), []byte(cfg.ClientKeyPEM))
		if err != nil {
			return fmt.Errorf("loaded agent certificate is invalid: %w", err)
		}
		tlsConfig.Certificates = []tls.Certificate{cert}
	}
	transport.TLSClientConfig = tlsConfig
	c.http.Transport = transport
	return nil
}

func (c *Client) Register(ctx context.Context, token string, host Host) (*RegisterResult, error) {
	payload := map[string]any{
		"token": token, "hostname": host.Hostname, "fqdn": host.FQDN, "os_type": host.OSType,
		"os_version": host.OSVersion, "os_build": host.OSBuild, "kernel_version": host.KernelVersion,
		"arch": host.Arch, "ip_address": host.IPAddress, "mac_address": host.MACAddress,
		"agent_version": config.Version, "network_mode": host.NetworkMode, "ad_ou": host.ADOU,
		"agent_privilege": host.AgentPrivilege,
	}
	var out RegisterResult
	if err := c.doJSON(ctx, http.MethodPost, "/api/v1/agents/register", "", payload, &out); err != nil {
		return nil, err
	}
	if out.AgentSecret == "" || out.NodeID == "" {
		return nil, errors.New("server returned an incomplete enrollment")
	}
	c.cfg.NodeID = out.NodeID
	c.cfg.AgentSecret = out.AgentSecret
	if out.Certificate != nil {
		c.cfg.ClientCertPEM = out.Certificate.CertPEM
		c.cfg.ClientKeyPEM = out.Certificate.KeyPEM
		c.cfg.RootCAPEM = out.Certificate.RootCAPEM
	}
	if c.cfg.RootCAPEM == "" {
		c.cfg.RootCAPEM = out.RootCA
	}
	if err := c.cfg.Save(); err != nil {
		return nil, fmt.Errorf("could not store enrollment state: %w", err)
	}
	return &out, nil
}

// CertificateExpiresAt reports the NotAfter of the stored client certificate.
func (c *Client) CertificateExpiresAt() (time.Time, bool) {
	if strings.TrimSpace(c.cfg.ClientCertPEM) == "" {
		return time.Time{}, false
	}
	block, _ := pem.Decode([]byte(c.cfg.ClientCertPEM))
	if block == nil {
		return time.Time{}, false
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return time.Time{}, false
	}
	return cert.NotAfter, true
}

// NeedsRotation keeps a safety margin so a laptop that was offline for a while
// still renews before its certificate expires.
func (c *Client) NeedsRotation() bool {
	expires, ok := c.CertificateExpiresAt()
	if !ok {
		return false
	}
	return time.Until(expires) < 14*24*time.Hour
}

// RotateCertificate exchanges the long-lived agent secret for a fresh client
// certificate. The server revokes the previous serial as superseded.
func (c *Client) RotateCertificate(ctx context.Context) error {
	if c.cfg.NodeID == "" || c.cfg.AgentSecret == "" {
		return errors.New("agent is not enrolled")
	}
	var out struct {
		CertPEM     string `json:"certificate"`
		KeyPEM      string `json:"private_key"`
		RootCAPEM   string `json:"root_ca"`
		Serial      string `json:"serial"`
		Fingerprint string `json:"fingerprint"`
		ExpiresAt   string `json:"expires_at"`
	}
	path := "/api/v1/agents/" + url.PathEscape(c.cfg.NodeID) + "/certificate"
	if err := c.doJSON(ctx, http.MethodPost, path, c.cfg.AgentSecret, map[string]any{}, &out); err != nil {
		return err
	}
	if out.CertPEM == "" || out.KeyPEM == "" {
		return errors.New("server returned an incomplete certificate rotation")
	}
	c.cfg.ClientCertPEM = out.CertPEM
	c.cfg.ClientKeyPEM = out.KeyPEM
	if out.RootCAPEM != "" {
		c.cfg.RootCAPEM = out.RootCAPEM
	}
	if err := c.cfg.Save(); err != nil {
		return err
	}
	return c.reloadTransport()
}

func (c *Client) Heartbeat(ctx context.Context, host Host, pendingReboot bool) error {
	payload := map[string]any{
		"status": "online", "pending_reboot": pendingReboot,
		"ip_address": host.IPAddress, "os_build": host.OSBuild,
		"agent_version": config.Version, "kernel_version": host.KernelVersion,
		"arch": host.Arch, "os_type": host.OSType,
		"agent_privilege": host.AgentPrivilege,
	}
	return c.doJSON(ctx, http.MethodPost, "/api/v1/agents/heartbeat", c.cfg.AgentSecret, payload, nil)
}

func (c *Client) Inventory(ctx context.Context, host Host, apps []App, checks []Check, updates []Update, updatesComplete ...bool) error {
	complete := true
	if len(updatesComplete) > 0 {
		complete = updatesComplete[0]
	}
	payload := map[string]any{
		"node_id": c.cfg.NodeID, "host": host, "apps": apps, "checks": checks,
		"updates": updates, "updates_complete": complete,
	}
	return c.doJSONBody(ctx, http.MethodPost, "/api/v1/agents/inventory", c.cfg.AgentSecret, payload, nil, c.compress)
}

func (c *Client) Tasks(ctx context.Context) ([]Task, error) {
	var response struct {
		Tasks []Task `json:"tasks"`
	}
	if err := c.doJSON(ctx, http.MethodGet, "/api/v1/agents/tasks", c.cfg.AgentSecret, nil, &response); err != nil {
		return nil, err
	}
	return response.Tasks, nil
}

func (c *Client) Complete(ctx context.Context, taskID, status string, exitCode *int, output string) error {
	payload := map[string]any{"status": status, "exit_code": exitCode, "output": output}
	return c.doJSON(ctx, http.MethodPost, "/api/v1/agents/tasks/"+url.PathEscape(taskID)+"/result", c.cfg.AgentSecret, payload, nil)
}

// Sync sends presence, metadata, finished task results and asks for new work
// in one request (agent protocol v2). Bodies are gzip-compressed.
func (c *Client) Sync(ctx context.Context, host Host, pendingReboot bool, results []SyncResult, longPoll bool) (*SyncResponse, error) {
	payload := map[string]any{
		"node_id":         c.cfg.NodeID,
		"status":          "online",
		"pending_reboot":  pendingReboot,
		"arch":            host.Arch,
		"os_type":         host.OSType,
		"ip_address":      host.IPAddress,
		"os_build":        host.OSBuild,
		"agent_version":   config.Version,
		"kernel_version":  host.KernelVersion,
		"agent_privilege": host.AgentPrivilege,
		"network_mode":    host.NetworkMode,
		"protocol":        "v2",
		"long_poll":       longPoll,
	}
	if len(results) > 0 {
		payload["results"] = results
	}
	var out SyncResponse
	if err := c.doJSONBody(ctx, http.MethodPost, "/api/v1/agents/sync", c.cfg.AgentSecret, payload, &out, true); err != nil {
		return nil, err
	}
	return &out, nil
}

// Download streams a patch into the agent data directory, resuming from a
// .part file when the connection drops. The returned path is verified against
// the task's SHA-256 before the caller installs it.
func (c *Client) Download(ctx context.Context, task Task) (string, error) {
	if task.CacheID == "" || task.DownloadURL == "" {
		return "", errors.New("task has no cached object")
	}
	dir := filepath.Join(c.cfg.DataDir, "downloads")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return "", err
	}
	name := safeFilename(task.FileName)
	if name == "" || name == "patch" {
		name = safeFilename(task.PackageName + "-" + task.TargetVersion + "-" + task.CacheID)
	}
	finalPath := filepath.Join(dir, name)
	partPath := finalPath + ".part"
	if matchesSHA256(finalPath, task.SHA256) {
		return finalPath, nil
	}
	var offset int64
	if info, err := os.Stat(partPath); err == nil {
		offset = info.Size()
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, task.DownloadURL, nil)
	if err != nil {
		return "", err
	}
	request.Header.Set("Authorization", "Bearer "+c.cfg.AgentSecret)
	if offset > 0 {
		request.Header.Set("Range", "bytes="+strconv.FormatInt(offset, 10)+"-")
	}
	response, err := c.http.Do(request)
	if err != nil {
		return "", err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK && response.StatusCode != http.StatusPartialContent {
		return "", fmt.Errorf("download returned %s", response.Status)
	}
	flags := os.O_CREATE | os.O_WRONLY
	if response.StatusCode == http.StatusPartialContent && offset > 0 {
		flags |= os.O_APPEND
	} else {
		flags |= os.O_TRUNC
	}
	file, err := os.OpenFile(partPath, flags, 0o640)
	if err != nil {
		return "", err
	}
	hasher := sha256.New()
	if offset > 0 && response.StatusCode == http.StatusPartialContent {
		existing, err := os.Open(partPath)
		if err != nil {
			file.Close()
			return "", err
		}
		_, copyErr := io.Copy(hasher, existing)
		existing.Close()
		if copyErr != nil {
			file.Close()
			return "", copyErr
		}
	}
	if _, err := io.Copy(io.MultiWriter(file, hasher), response.Body); err != nil {
		file.Close()
		return "", err
	}
	if err := file.Close(); err != nil {
		return "", err
	}
	actual := hex.EncodeToString(hasher.Sum(nil))
	if task.SHA256 != "" && !strings.EqualFold(actual, task.SHA256) {
		_ = os.Remove(partPath)
		return "", fmt.Errorf("checksum mismatch: expected %s, received %s", task.SHA256, actual)
	}
	if err := os.Rename(partPath, finalPath); err != nil {
		return "", err
	}
	return finalPath, nil
}

// FetchAsset streams a release asset URL (relative to the server or absolute).
// It is used by the self-update task; the same TLS client (mTLS/insecure/CA)
// that talks to the control plane is reused.
func (c *Client) FetchAsset(ctx context.Context, rawURL string) (io.ReadCloser, error) {
	target := strings.TrimSpace(rawURL)
	if target == "" {
		return nil, errors.New("empty asset URL")
	}
	parsed, err := url.Parse(target)
	if err != nil {
		return nil, err
	}
	if !parsed.IsAbs() {
		target = strings.TrimRight(c.cfg.ServerURL, "/") + "/" + strings.TrimLeft(target, "/")
		parsed, err = url.Parse(target)
		if err != nil {
			return nil, err
		}
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return nil, fmt.Errorf("unsupported asset URL scheme %q", parsed.Scheme)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, parsed.String(), nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("User-Agent", "OpenPatch-Agent/"+config.Version)
	response, err := c.http.Do(request)
	if err != nil {
		return nil, err
	}
	if response.StatusCode != http.StatusOK {
		defer response.Body.Close()
		message, _ := io.ReadAll(io.LimitReader(response.Body, 2048))
		return nil, fmt.Errorf("asset download returned %s: %s", response.Status, strings.TrimSpace(string(message)))
	}
	return response.Body, nil
}

func matchesSHA256(path, expected string) bool {
	if expected == "" {
		_, err := os.Stat(path)
		return err == nil
	}
	file, err := os.Open(path)
	if err != nil {
		return false
	}
	defer file.Close()
	hasher := sha256.New()
	if _, err := io.Copy(hasher, file); err != nil {
		return false
	}
	return strings.EqualFold(hex.EncodeToString(hasher.Sum(nil)), expected)
}

func safeFilename(value string) string {
	replacer := strings.NewReplacer("/", "_", "\\", "_", ":", "_", " ", "_", "..", "")
	name := strings.TrimSpace(replacer.Replace(value))
	if name == "" {
		name = "patch"
	}
	return name
}

func (c *Client) doJSON(ctx context.Context, method, path, secret string, payload, out any) error {
	return c.doJSONBody(ctx, method, path, secret, payload, out, false)
}

func (c *Client) doJSONBody(ctx context.Context, method, path, secret string, payload, out any, compress bool) error {
	var body io.Reader
	if payload != nil {
		encoded, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		if compress && len(encoded) > 0 {
			var buf bytes.Buffer
			writer := gzip.NewWriter(&buf)
			if _, err := writer.Write(encoded); err != nil {
				return err
			}
			if err := writer.Close(); err != nil {
				return err
			}
			body = &buf
		} else {
			body = bytes.NewReader(encoded)
		}
	}
	request, err := http.NewRequestWithContext(ctx, method, c.cfg.ServerURL+path, body)
	if err != nil {
		return err
	}
	if payload != nil {
		request.Header.Set("Content-Type", "application/json")
		if compress && body != nil {
			if _, ok := body.(*bytes.Buffer); ok {
				request.Header.Set("Content-Encoding", "gzip")
			}
		}
	}
	if secret != "" {
		request.Header.Set("Authorization", "Bearer "+secret)
	}
	request.Header.Set("User-Agent", "OpenPatch-Agent/"+config.Version)
	response, err := c.http.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	limited := io.LimitReader(response.Body, 8<<20)
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		message, _ := io.ReadAll(io.LimitReader(limited, 4096))
		return &HTTPError{Status: response.StatusCode, Method: method, Path: path, Message: strings.TrimSpace(string(message))}
	}
	if out == nil {
		return nil
	}
	return json.NewDecoder(limited).Decode(out)
}
