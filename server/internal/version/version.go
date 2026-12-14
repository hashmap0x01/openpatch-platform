// Package version is the one place that names this build.
//
// Release builds override Version with -ldflags:
//
//	go build -ldflags "-X github.com/openpatch/server/internal/version.Version=0.3.0"
//
// The dashboard reads the value from /api/v1/health, so the server and the
// browser can never disagree about what is running.
package version

// Version is the semantic version of the server and dashboard.
var Version = "0.3.0"

// Commit may be set at build time to the short git revision.
var Commit = ""

// String returns the version with an optional short revision suffix.
func String() string {
	if Commit == "" {
		return Version
	}
	return Version + "+" + Commit
}
