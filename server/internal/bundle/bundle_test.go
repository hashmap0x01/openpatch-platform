package bundle

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/openpatch/server/internal/cache"
	"github.com/openpatch/server/internal/pki"
)

func newCA(t *testing.T) *pki.CA {
	t.Helper()
	ca, err := pki.LoadOrCreate(filepath.Join(t.TempDir(), "ca"))
	if err != nil {
		t.Fatalf("create CA: %v", err)
	}
	return ca
}

func TestExportAndImportRoundTrip(t *testing.T) {
	dir := t.TempDir()
	ca := newCA(t)
	artifactPath := filepath.Join(dir, "patch.deb")
	if err := os.WriteFile(artifactPath, []byte("verified binary"), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := Export(ExportOptions{
		Dir: filepath.Join(dir, "bundles"),
		ID:  "test-bundle",
		Catalog: map[string][]byte{
			"nodes.json": []byte(`[{"hostname":"lab-01"}]`),
		},
		Artifacts: []Artifact{{ObjectKey: "linux/patch.deb", Path: artifactPath}},
		CA:        ca,
		Now:       time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	if result.ArtifactCount != 1 || result.FileCount != 2 {
		t.Fatalf("unexpected counts: %+v", result)
	}

	patchCache, err := cache.New(filepath.Join(dir, "cache"))
	if err != nil {
		t.Fatal(err)
	}
	report, err := VerifyAndImport(ImportOptions{
		ArchivePath:         result.Path,
		Cache:               patchCache,
		Dir:                 filepath.Join(dir, "imports"),
		TrustedFingerprints: []string{ca.RootFingerprint()},
	})
	if err != nil {
		t.Fatalf("import: %v", err)
	}
	if !report.Trusted || report.Artifacts != 1 || report.Files != 2 {
		t.Fatalf("unexpected report: %+v", report)
	}
	stored, err := patchCache.Path("linux/patch.deb")
	if err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(stored)
	if err != nil {
		t.Fatalf("artifact was not stored: %v", err)
	}
	if string(body) != "verified binary" {
		t.Fatalf("artifact content %q", body)
	}
	catalog, err := os.ReadFile(filepath.Join(dir, "imports", "imports", "test-bundle", "catalog", "nodes.json"))
	if err != nil || !strings.Contains(string(catalog), "lab-01") {
		t.Fatalf("catalog was not stored: %v %q", err, catalog)
	}
}

func TestImportRefusesUntrustedSigner(t *testing.T) {
	dir := t.TempDir()
	result, err := Export(ExportOptions{
		Dir:     filepath.Join(dir, "bundles"),
		ID:      "untrusted",
		Catalog: map[string][]byte{"nodes.json": []byte(`[]`)},
		CA:      newCA(t),
	})
	if err != nil {
		t.Fatal(err)
	}
	patchCache, err := cache.New(filepath.Join(dir, "cache"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = VerifyAndImport(ImportOptions{
		ArchivePath: result.Path,
		Cache:       patchCache,
		Dir:         filepath.Join(dir, "imports"),
	})
	if err == nil || !strings.Contains(err.Error(), "not trusted") {
		t.Fatalf("expected an untrusted signer error, got %v", err)
	}
}

func TestImportRejectsGarbage(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "garbage.tar.zst")
	if err := os.WriteFile(path, []byte("this is not a zstd archive"), 0o600); err != nil {
		t.Fatal(err)
	}
	patchCache, err := cache.New(filepath.Join(dir, "cache"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyAndImport(ImportOptions{
		ArchivePath: path,
		Cache:       patchCache,
		Dir:         filepath.Join(dir, "imports"),
	}); err == nil {
		t.Fatal("expected garbage to be rejected")
	}
}
