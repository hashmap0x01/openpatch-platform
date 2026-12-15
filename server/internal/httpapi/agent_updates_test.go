package httpapi

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/openpatch/server/internal/agentrelease"
	"github.com/openpatch/server/internal/config"
)

const testReleaseManifest = `{
  "version": "9.9.9",
  "assets": [
    {
      "version": "9.9.9",
      "os": "linux",
      "arch": "amd64",
      "url": "/api/v1/agents/openpatch-agent-linux-amd64",
      "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      "size": 123,
      "signature": "c2ln"
    }
  ]
}`

func TestAgentReleaseManifestEndpointPublishesSignedFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, agentrelease.ManifestName)
	if err := os.WriteFile(path, []byte(testReleaseManifest), 0o644); err != nil {
		t.Fatal(err)
	}
	api := &API{cfg: config.Config{AgentDir: dir}, log: slog.Default()}
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/api/v1/agents/releases/manifest", nil)
	api.agentReleaseManifest(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("manifest status = %d, body=%s", recorder.Code, recorder.Body.String())
	}
	if strings.TrimSpace(recorder.Body.String()) != strings.TrimSpace(testReleaseManifest) {
		t.Fatalf("manifest body changed: %s", recorder.Body.String())
	}
}

func TestAgentReleaseManifestMissingIs404(t *testing.T) {
	api := &API{cfg: config.Config{AgentDir: t.TempDir()}, log: slog.Default()}
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/api/v1/agents/releases/manifest", nil)
	api.agentReleaseManifest(recorder, request)
	if recorder.Code != http.StatusNotFound || !strings.Contains(recorder.Body.String(), "manifest_missing") {
		t.Fatalf("missing manifest response = %d %s", recorder.Code, recorder.Body.String())
	}
}

func TestNodeAgentUpdateNeedsManifestBeforeDatabase(t *testing.T) {
	api := &API{cfg: config.Config{AgentDir: t.TempDir()}, log: slog.Default()}
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/api/v1/nodes/n1/agent-update", nil)
	request.SetPathValue("id", "n1")
	api.nodeAgentUpdate(recorder, request)
	if recorder.Code != http.StatusConflict || !strings.Contains(recorder.Body.String(), "manifest_missing") {
		t.Fatalf("agent update without manifest = %d %s", recorder.Code, recorder.Body.String())
	}
}
