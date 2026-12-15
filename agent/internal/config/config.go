// Package config loads the agent's enrolment state from its environment and
// on-disk JSON. The file is written 0600 and contains the agent secret plus
// optional client certificate material; nothing is printed to stdout.
package config

import (
	"bufio"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// Version is the agent release version. Release builds inject the tag with
// -ldflags "-X github.com/openpatch/agent/internal/config.Version=<version>".
var Version = "0.4.1"

type Config struct {
	ServerURL      string        `json:"server_url"`
	NodeID         string        `json:"node_id,omitempty"`
	AgentSecret    string        `json:"agent_secret,omitempty"`
	ClientCertPEM  string        `json:"client_cert_pem,omitempty"`
	ClientKeyPEM   string        `json:"client_key_pem,omitempty"`
	RootCAPEM      string        `json:"root_ca_pem,omitempty"`
	DataDir        string        `json:"data_dir,omitempty"`
	Insecure       bool          `json:"insecure,omitempty"`
	HeartbeatEvery time.Duration `json:"-"`
	StateFile      string        `json:"-"`
}

func DefaultDataDir() string {
	switch runtime.GOOS {
	case "windows":
		if base := os.Getenv("ProgramData"); base != "" {
			return filepath.Join(base, "OpenPatch", "data")
		}
		return `C:\ProgramData\OpenPatch\data`
	case "darwin":
		return "/Library/Application Support/OpenPatch"
	default:
		return "/var/lib/openpatch"
	}
}

func Load() (*Config, error) {
	cfg := &Config{HeartbeatEvery: 30 * time.Second}
	if file := strings.TrimSpace(os.Getenv("OPENPATCH_CONFIG_FILE")); file != "" {
		if err := loadEnvFile(file); err != nil {
			return nil, err
		}
	}
	cfg.ServerURL = strings.TrimRight(env("OPENPATCH_SERVER_URL"), "/")
	cfg.NodeID = env("OPENPATCH_NODE_ID")
	cfg.AgentSecret = env("OPENPATCH_AGENT_SECRET")
	cfg.Insecure = envBool("OPENPATCH_INSECURE")
	if raw := env("OPENPATCH_HEARTBEAT_SECONDS"); raw != "" {
		if seconds, err := strconv.Atoi(raw); err == nil && seconds >= 10 {
			cfg.HeartbeatEvery = time.Duration(seconds) * time.Second
		}
	}
	if dir := env("OPENPATCH_DATA_DIR"); dir != "" {
		cfg.DataDir = dir
	} else {
		cfg.DataDir = DefaultDataDir()
	}
	stateSuffix := env("OPENPATCH_STATE_FILE")
	if stateSuffix == "" {
		stateSuffix = "agent.json"
	}
	if filepath.IsAbs(stateSuffix) {
		cfg.StateFile = stateSuffix
	} else {
		cfg.StateFile = filepath.Join(cfg.DataDir, stateSuffix)
	}
	if err := os.MkdirAll(filepath.Dir(cfg.StateFile), 0o700); err != nil {
		return nil, err
	}
	if err := cfg.mergeStateFile(); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	return cfg, nil
}

func (c *Config) mergeStateFile() error {
	raw, err := os.ReadFile(c.StateFile)
	if err != nil {
		return err
	}
	stored := Config{}
	if err := json.Unmarshal(raw, &stored); err != nil {
		return err
	}
	if c.ServerURL == "" {
		c.ServerURL = stored.ServerURL
	}
	if c.NodeID == "" {
		c.NodeID = stored.NodeID
	}
	if c.AgentSecret == "" {
		c.AgentSecret = stored.AgentSecret
	}
	if c.ClientCertPEM == "" {
		c.ClientCertPEM = stored.ClientCertPEM
	}
	if c.ClientKeyPEM == "" {
		c.ClientKeyPEM = stored.ClientKeyPEM
	}
	if c.RootCAPEM == "" {
		c.RootCAPEM = stored.RootCAPEM
	}
	if c.DataDir == "" {
		c.DataDir = stored.DataDir
	}
	return nil
}

func (c *Config) Save() error {
	encoded, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(c.StateFile), 0o700); err != nil {
		return err
	}
	tmp := c.StateFile + ".tmp"
	if err := os.WriteFile(tmp, encoded, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, c.StateFile)
}

func loadEnvFile(path string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	scanner := bufio.NewScanner(strings.NewReader(string(raw)))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, found := strings.Cut(line, "=")
		if !found {
			continue
		}
		key = strings.TrimSpace(key)
		value = strings.Trim(strings.TrimSpace(value), `"'`)
		if os.Getenv(key) == "" {
			_ = os.Setenv(key, value)
		}
	}
	return scanner.Err()
}

func env(key string) string {
	return strings.TrimSpace(os.Getenv(key))
}

func envBool(key string) bool {
	value := strings.ToLower(env(key))
	return value == "1" || value == "true" || value == "yes"
}
