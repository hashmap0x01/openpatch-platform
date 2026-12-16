package model

import "time"

// CatalogueApp is one third-party application definition in the patching
// catalogue. Releases are operator-published, checksum-verified installers
// from the local patch cache; seeded apps start with no releases.
type CatalogueApp struct {
	AppKey      string       `json:"app_key"`
	Name        string       `json:"name"`
	Vendor      string       `json:"vendor"`
	Category    string       `json:"category"`
	Description string       `json:"description"`
	Homepage    string       `json:"homepage"`
	Platforms   []string     `json:"platforms"`
	DetectNames []string     `json:"detect_names"`
	Releases    []AppRelease `json:"releases"`
	CreatedAt   time.Time    `json:"created_at"`
	UpdatedAt   time.Time    `json:"updated_at"`
}

// AppRelease publishes one platform/version installer artifact from the local
// patch cache with silent install and rollback recipe fields.
type AppRelease struct {
	ID            string    `json:"id"`
	AppKey        string    `json:"app_key"`
	AppName       string    `json:"app_name,omitempty"`
	Platform      string    `json:"platform"`
	Version       string    `json:"version"`
	CacheID       string    `json:"cache_id"`
	FileName      string    `json:"file_name"`
	SHA256        string    `json:"sha256"`
	SilentArgs    []string  `json:"silent_args"`
	UninstallArgs []string  `json:"uninstall_args"`
	RollbackMode  string    `json:"rollback_mode"`
	Published     bool      `json:"published"`
	PublishedBy   string    `json:"published_by"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

type AppCatalogueInput struct {
	AppKey      string   `json:"app_key"`
	Name        string   `json:"name"`
	Vendor      string   `json:"vendor"`
	Category    string   `json:"category"`
	Description string   `json:"description"`
	Homepage    string   `json:"homepage"`
	Platforms   []string `json:"platforms"`
	DetectNames []string `json:"detect_names"`
}

type AppReleaseInput struct {
	AppKey        string   `json:"app_key"`
	Platform      string   `json:"platform"`
	Version       string   `json:"version"`
	CacheID       string   `json:"cache_id"`
	FileName      string   `json:"file_name"`
	SilentArgs    []string `json:"silent_args"`
	UninstallArgs []string `json:"uninstall_args"`
	RollbackMode  string   `json:"rollback_mode"`
}
