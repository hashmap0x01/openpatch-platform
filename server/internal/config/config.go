package config

import (
	"os"
	"strconv"
	"strings"
	"time"
)

// Config is deliberately small: every value comes from the environment so the
// same binary runs in Docker, on a staging host and on an air-gapped server.
type Config struct {
	Addr            string
	PublicURL       string
	WebDir          string
	DatabaseURL     string
	RedisAddr       string
	AdminToken      string
	LocalAutoLogin  bool
	AllowedOrigin   string
	MigrationsDir   string
	MigrateOnStart  bool
	HeartbeatEvery  time.Duration
	NodeStaleAfter  time.Duration
	ShutdownTimeout time.Duration

	// Agent sync v2, presence batching and per-agent rate limits.
	SyncLongPoll       time.Duration
	SyncJitter         time.Duration
	WindowJitter       time.Duration
	PresenceFlushEvery time.Duration
	AgentRatePerMinute int
	AgentRateBurst     int
	DatabaseMaxConns   int

	// Local object cache. The server owns the bytes and exposes them over the
	// same authenticated API, so a fresh install does not depend on MinIO.
	CacheDir    string
	AgentDir    string
	MasterKey   string
	CADir       string
	TLSCertFile string
	TLSKeyFile  string
	ClientCA    string

	// Air-gap transfer archives and the optional trust anchor used to verify a
	// staging server's bundle signature on an isolated server.
	BundleDir       string
	BundleTrustFile string

	// Generated remote-deployment artifacts (zip archives with a one-use token
	// sealed inside). They are written with mode 0600 and never listed publicly.
	DeploymentDir string

	// PipelineTestRetention bounds how long old pipeline self-test rows and
	// cached self-test scripts are kept after a newer test has been recorded.
	PipelineTestRetention time.Duration
	EvidenceRetentionDays int

	// Bootstrap administrator. Both values must be set; they are only used to
	// create the first account and never overwrite an existing one.
	BootstrapEmail    string
	BootstrapPassword string
	SessionTTL        time.Duration
	LoginMaxAttempts  int
	LoginWindow       time.Duration

	FeedSync         bool
	FeedSyncInterval time.Duration
	OSVEndpoint      string
	KEVEndpoint      string
	EPSSEndpoint     string
	ArchASAEndpoint  string
	OllamaEndpoint   string
	OllamaModel      string
	OllamaAPIKey     string

	// Defaults used by the Deploy / Directory probe before an integration has
	// been saved. They are intentionally environment-driven so a new install
	// points at the site's directory without editing source.
	DirectoryHost   string
	DirectoryPort   int
	DirectoryBaseDN string
}

func Load() Config {
	return Config{
		Addr:            env("OPENPATCH_ADDR", ":3000"),
		PublicURL:       strings.TrimRight(env("OPENPATCH_PUBLIC_URL", "http://localhost:3000"), "/"),
		WebDir:          env("OPENPATCH_WEB_DIR", ""),
		DatabaseURL:     env("DATABASE_URL", "postgres://openpatch:openpatch_dev_change_me@localhost:5432/openpatch?sslmode=disable"),
		RedisAddr:       env("REDIS_ADDR", "localhost:6379"),
		AdminToken:      env("OPENPATCH_ADMIN_TOKEN", ""),
		LocalAutoLogin:  envBool("OPENPATCH_LOCAL_AUTOLOGIN", true),
		AllowedOrigin:   env("OPENPATCH_ALLOWED_ORIGIN", "http://localhost:3000"),
		MigrationsDir:   env("MIGRATIONS_DIR", ""),
		MigrateOnStart:  envBool("MIGRATE_ON_START", true),
		HeartbeatEvery:  envDuration("OPENPATCH_HEARTBEAT_INTERVAL", 30*time.Second),
		NodeStaleAfter:  envDuration("OPENPATCH_NODE_STALE_AFTER", 5*time.Minute),
		ShutdownTimeout: envDuration("OPENPATCH_SHUTDOWN_TIMEOUT", 10*time.Second),

		SyncLongPoll:       envDuration("OPENPATCH_SYNC_LONGPOLL", 25*time.Second),
		SyncJitter:         envDuration("OPENPATCH_SYNC_JITTER", 15*time.Second),
		WindowJitter:       envDuration("OPENPATCH_WINDOW_JITTER", 10*time.Minute),
		PresenceFlushEvery: envDuration("OPENPATCH_PRESENCE_FLUSH", 5*time.Second),
		AgentRatePerMinute: envInt("OPENPATCH_AGENT_RATE_LIMIT", 120),
		AgentRateBurst:     envInt("OPENPATCH_AGENT_RATE_BURST", 20),
		DatabaseMaxConns:   envInt("OPENPATCH_DB_MAX_CONNS", 40),

		CacheDir:    env("OPENPATCH_CACHE_DIR", "./data/patch-cache"),
		AgentDir:    env("OPENPATCH_AGENT_DIR", "./dist/agent"),
		MasterKey:   env("OPENPATCH_MASTER_KEY", ""),
		CADir:       env("OPENPATCH_CA_DIR", ""),
		TLSCertFile: env("OPENPATCH_TLS_CERT_FILE", ""),
		TLSKeyFile:  env("OPENPATCH_TLS_KEY_FILE", ""),
		ClientCA:    env("OPENPATCH_CLIENT_CA_FILE", ""),

		BundleDir:             env("OPENPATCH_BUNDLE_DIR", "./data/bundles"),
		BundleTrustFile:       env("OPENPATCH_BUNDLE_TRUST_PEM", ""),
		DeploymentDir:         env("OPENPATCH_DEPLOYMENT_DIR", "./data/deployments"),
		PipelineTestRetention: envDuration("OPENPATCH_PIPELINE_TEST_RETENTION", 7*24*time.Hour),
		EvidenceRetentionDays: envInt("OPENPATCH_EVIDENCE_RETENTION_DAYS", 365),

		BootstrapEmail:    strings.ToLower(env("OPENPATCH_BOOTSTRAP_EMAIL", "")),
		BootstrapPassword: env("OPENPATCH_BOOTSTRAP_PASSWORD", ""),
		SessionTTL:        envDuration("OPENPATCH_SESSION_TTL", 12*time.Hour),
		LoginMaxAttempts:  envInt("OPENPATCH_LOGIN_MAX_ATTEMPTS", 8),
		LoginWindow:       envDuration("OPENPATCH_LOGIN_WINDOW", 10*time.Minute),

		FeedSync:         envBool("OPENPATCH_FEED_SYNC", true),
		FeedSyncInterval: envDuration("OPENPATCH_FEED_SYNC_INTERVAL", 6*time.Hour),
		OSVEndpoint:      env("OPENPATCH_OSV_URL", "https://api.osv.dev"),
		KEVEndpoint:      env("OPENPATCH_KEV_URL", "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"),
		EPSSEndpoint:     env("OPENPATCH_EPSS_URL", "https://epss.cyentia.com/epss_scores-current.csv.gz"),
		ArchASAEndpoint:  env("OPENPATCH_ARCH_ASA_URL", "https://security.archlinux.org/issues/all.json"),
		OllamaEndpoint:   strings.TrimRight(env("OPENPATCH_OLLAMA_URL", ""), "/"),
		OllamaModel:      env("OPENPATCH_OLLAMA_MODEL", "llama3.2"),
		OllamaAPIKey:     env("OPENPATCH_OLLAMA_API_KEY", ""),

		DirectoryHost:   env("OPENPATCH_DIRECTORY_HOST", "192.0.2.10"),
		DirectoryPort:   envInt("OPENPATCH_DIRECTORY_PORT", 389),
		DirectoryBaseDN: env("OPENPATCH_DIRECTORY_BASE_DN", ""),
	}
}

func env(key, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(key)); value != "" {
		return value
	}
	return fallback
}

func envBool(key string, fallback bool) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(key))) {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	default:
		return fallback
	}
}

func envDuration(key string, fallback time.Duration) time.Duration {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback
	}
	parsed, err := time.ParseDuration(raw)
	if err != nil {
		return fallback
	}
	return parsed
}

func envInt(key string, fallback int) int {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback
	}
	parsed, err := strconv.Atoi(raw)
	if err != nil {
		return fallback
	}
	return parsed
}
