// Package bundle creates and verifies signed OpenPatch air-gap transfer
// archives.
//
// An archive is a zstd-compressed tar holding catalog snapshots, approved
// cached binaries, a manifest that names every member with its SHA-256, a
// detached ECDSA signature and the signing root CA. Import verifies the
// signature and every checksum before a byte reaches the patch cache. The
// trust anchor is explicit: an operator either distributes the staging root
// CA to the isolated server (OPENPATCH_BUNDLE_TRUST_PEM) or acknowledges the
// signer fingerprint for that one import.
package bundle

import (
	"archive/tar"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/klauspost/compress/zstd"

	"github.com/openpatch/server/internal/cache"
	"github.com/openpatch/server/internal/pki"
)

const (
	FormatVersion = "openpatch-airgap-v1"
	ManifestName  = "manifest.json"
	SignatureName = "manifest.sig"
	SignerName    = "signer.crt"

	maxMembers      = 20000
	maxArchiveBytes = int64(4 << 30)
)

var ErrUntrusted = errors.New("bundle signer is not trusted")

// Artifact is a cached patch binary that should travel with the archive.
type Artifact struct {
	ObjectKey string
	Path      string
}

type ExportOptions struct {
	Dir           string
	ID            string
	SourceURL     string
	Catalog       map[string][]byte
	Artifacts     []Artifact
	CA            *pki.CA
	Now           time.Time
	MaxTotalBytes int64
}

type File struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

type Manifest struct {
	Format    string         `json:"format"`
	ID        string         `json:"id"`
	CreatedAt time.Time      `json:"created_at"`
	SourceURL string         `json:"source_url"`
	Files     []File         `json:"files"`
	Counts    map[string]int `json:"counts,omitempty"`
}

type ExportResult struct {
	Path              string
	Filename          string
	Size              int64
	SHA256            string
	FileCount         int
	ArtifactCount     int
	SignerFingerprint string
	Manifest          Manifest
}

type ImportOptions struct {
	ArchivePath         string
	Cache               *cache.Store
	Dir                 string
	TrustedFingerprints []string
	AllowUntrusted      bool
	MaxTotalBytes       int64
}

type ImportReport struct {
	ID                string         `json:"id"`
	Format            string         `json:"format"`
	CreatedAt         time.Time      `json:"created_at"`
	SourceURL         string         `json:"source_url"`
	SignerFingerprint string         `json:"signer_fingerprint"`
	Trusted           bool           `json:"trusted"`
	Files             int            `json:"files"`
	Artifacts         int            `json:"artifacts"`
	ArtifactBytes     int64          `json:"artifact_bytes"`
	CatalogFiles      []string       `json:"catalog_files"`
	Counts            map[string]int `json:"counts,omitempty"`
	Warnings          []string       `json:"warnings"`
}

func safeRel(name string) (string, error) {
	clean := filepath.Clean("/" + strings.ReplaceAll(name, "\\", "/"))
	rel := strings.TrimPrefix(clean, "/")
	if rel == "" || rel == "." || strings.HasPrefix(rel, "..") || strings.Contains(rel, "/../") {
		return "", fmt.Errorf("unsafe archive path %q", name)
	}
	return filepath.FromSlash(rel), nil
}

func hashBytes(value []byte) string {
	sum := sha256.Sum256(value)
	return hex.EncodeToString(sum[:])
}

func hashFile(path string) (string, int64, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer file.Close()
	hash := sha256.New()
	size, err := io.Copy(hash, file)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(hash.Sum(nil)), size, nil
}

// Export writes a signed .tar.zst archive and returns its metadata.
func Export(opts ExportOptions) (*ExportResult, error) {
	if opts.CA == nil || opts.CA.Key == nil || opts.CA.Cert == nil {
		return nil, errors.New("air-gap export needs the internal CA; set OPENPATCH_CA_DIR")
	}
	if strings.TrimSpace(opts.Dir) == "" {
		return nil, errors.New("bundle directory is required")
	}
	if err := os.MkdirAll(opts.Dir, 0o750); err != nil {
		return nil, fmt.Errorf("create bundle directory: %w", err)
	}
	if opts.Now.IsZero() {
		opts.Now = time.Now().UTC()
	}
	if opts.MaxTotalBytes <= 0 {
		opts.MaxTotalBytes = int64(2 << 30)
	}
	if opts.ID == "" {
		opts.ID = "bundle-" + opts.Now.Format("20060102T150405") + "-" + randomSuffix()
	}

	files := make([]File, 0, len(opts.Catalog)+len(opts.Artifacts))
	type member struct {
		name string
		data []byte
		path string
	}
	members := make([]member, 0, len(opts.Catalog)+len(opts.Artifacts))
	var total int64
	for name, body := range opts.Catalog {
		rel, err := safeRel("catalog/" + name)
		if err != nil {
			return nil, err
		}
		rel = filepath.ToSlash(rel)
		files = append(files, File{Path: rel, SHA256: hashBytes(body), Size: int64(len(body))})
		members = append(members, member{name: rel, data: body})
		total += int64(len(body))
	}
	artifactCount := 0
	for _, artifact := range opts.Artifacts {
		rel, err := safeRel("artifacts/" + artifact.ObjectKey)
		if err != nil {
			return nil, err
		}
		rel = filepath.ToSlash(rel)
		checksum, size, err := hashFile(artifact.Path)
		if err != nil {
			continue
		}
		if size < 0 || total+size > opts.MaxTotalBytes {
			continue
		}
		files = append(files, File{Path: rel, SHA256: checksum, Size: size})
		members = append(members, member{name: rel, path: artifact.Path})
		total += size
		artifactCount++
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	sort.Slice(members, func(i, j int) bool { return members[i].name < members[j].name })

	manifest := Manifest{
		Format:    FormatVersion,
		ID:        opts.ID,
		CreatedAt: opts.Now,
		SourceURL: opts.SourceURL,
		Files:     files,
		Counts: map[string]int{
			"catalog":   len(opts.Catalog),
			"artifacts": artifactCount,
		},
	}
	manifestBody, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(manifestBody)
	signature, err := ecdsa.SignASN1(rand.Reader, opts.CA.Key, digest[:])
	if err != nil {
		return nil, fmt.Errorf("sign bundle manifest: %w", err)
	}

	filename := opts.ID + ".tar.zst"
	finalPath := filepath.Join(opts.Dir, filename)
	tmp, err := os.CreateTemp(opts.Dir, ".export-*")
	if err != nil {
		return nil, err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)

	fileHash := sha256.New()
	encoder, err := zstd.NewWriter(io.MultiWriter(tmp, fileHash), zstd.WithEncoderLevel(zstd.SpeedDefault))
	if err != nil {
		tmp.Close()
		return nil, err
	}
	tw := tar.NewWriter(encoder)

	writeMember := func(name string, body []byte, mode int64) error {
		header := &tar.Header{
			Name:     name,
			Mode:     mode,
			Size:     int64(len(body)),
			ModTime:  opts.Now,
			Typeflag: tar.TypeReg,
		}
		if err := tw.WriteHeader(header); err != nil {
			return err
		}
		_, err := tw.Write(body)
		return err
	}
	if err := writeMember(ManifestName, manifestBody, 0o644); err != nil {
		return nil, err
	}
	if err := writeMember(SignatureName, []byte(base64.StdEncoding.EncodeToString(signature)+"\n"), 0o644); err != nil {
		return nil, err
	}
	if err := writeMember(SignerName, opts.CA.RootPEM, 0o644); err != nil {
		return nil, err
	}
	for _, item := range members {
		if item.path == "" {
			if err := writeMember(item.name, item.data, 0o644); err != nil {
				return nil, err
			}
			continue
		}
		file, err := os.Open(item.path)
		if err != nil {
			return nil, err
		}
		info, err := file.Stat()
		if err != nil {
			file.Close()
			return nil, err
		}
		if err := tw.WriteHeader(&tar.Header{
			Name:     item.name,
			Mode:     0o640,
			Size:     info.Size(),
			ModTime:  opts.Now,
			Typeflag: tar.TypeReg,
		}); err != nil {
			file.Close()
			return nil, err
		}
		_, copyErr := io.Copy(tw, file)
		file.Close()
		if copyErr != nil {
			return nil, copyErr
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	if err := encoder.Close(); err != nil {
		return nil, err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return nil, err
	}
	if err := tmp.Close(); err != nil {
		return nil, err
	}
	if err := os.Rename(tmpName, finalPath); err != nil {
		return nil, err
	}
	info, err := os.Stat(finalPath)
	if err != nil {
		return nil, err
	}
	return &ExportResult{
		Path:              finalPath,
		Filename:          filename,
		Size:              info.Size(),
		SHA256:            hex.EncodeToString(fileHash.Sum(nil)),
		FileCount:         len(files),
		ArtifactCount:     artifactCount,
		SignerFingerprint: opts.CA.RootFingerprint(),
		Manifest:          manifest,
	}, nil
}

func randomSuffix() string {
	raw := make([]byte, 4)
	if _, err := rand.Read(raw); err != nil {
		return "00000000"
	}
	return hex.EncodeToString(raw)
}

// VerifyAndImport checks the signature and every file hash, then copies the
// verified artifacts into the local patch cache and keeps the catalogs under
// the bundle directory for inspection.
func VerifyAndImport(opts ImportOptions) (*ImportReport, error) {
	if opts.Cache == nil {
		return nil, errors.New("patch cache is required")
	}
	if opts.MaxTotalBytes <= 0 {
		opts.MaxTotalBytes = maxArchiveBytes
	}
	archive, err := os.Open(opts.ArchivePath)
	if err != nil {
		return nil, err
	}
	defer archive.Close()
	info, err := archive.Stat()
	if err != nil {
		return nil, err
	}
	if info.Size() > opts.MaxTotalBytes {
		return nil, fmt.Errorf("bundle exceeds the %d byte limit", opts.MaxTotalBytes)
	}
	if err := os.MkdirAll(opts.Dir, 0o750); err != nil {
		return nil, err
	}
	work, err := os.MkdirTemp(opts.Dir, ".import-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(work)

	decoder, err := zstd.NewReader(archive)
	if err != nil {
		return nil, fmt.Errorf("read zstd stream: %w", err)
	}
	defer decoder.Close()
	tr := tar.NewReader(decoder)
	var extracted int64
	count := 0
	for {
		header, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read archive: %w", err)
		}
		if header.Typeflag != tar.TypeReg {
			return nil, fmt.Errorf("archive contains a non-regular entry %q", header.Name)
		}
		rel, err := safeRel(header.Name)
		if err != nil {
			return nil, err
		}
		count++
		if count > maxMembers {
			return nil, fmt.Errorf("archive has more than %d members", maxMembers)
		}
		extracted += header.Size
		if extracted > opts.MaxTotalBytes {
			return nil, fmt.Errorf("uncompressed bundle exceeds the %d byte limit", opts.MaxTotalBytes)
		}
		dest := filepath.Join(work, rel)
		if err := os.MkdirAll(filepath.Dir(dest), 0o750); err != nil {
			return nil, err
		}
		file, err := os.OpenFile(dest, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return nil, err
		}
		_, copyErr := io.Copy(file, io.LimitReader(tr, header.Size))
		closeErr := file.Close()
		if copyErr != nil {
			return nil, copyErr
		}
		if closeErr != nil {
			return nil, closeErr
		}
	}

	manifestBody, err := os.ReadFile(filepath.Join(work, ManifestName))
	if err != nil {
		return nil, errors.New("bundle is missing manifest.json")
	}
	var manifest Manifest
	if err := json.Unmarshal(manifestBody, &manifest); err != nil {
		return nil, fmt.Errorf("parse manifest: %w", err)
	}
	if manifest.Format != FormatVersion {
		return nil, fmt.Errorf("unsupported bundle format %q", manifest.Format)
	}
	signatureBody, err := os.ReadFile(filepath.Join(work, SignatureName))
	if err != nil {
		return nil, errors.New("bundle is missing manifest.sig")
	}
	signature, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(signatureBody)))
	if err != nil {
		return nil, errors.New("manifest signature is not valid base64")
	}
	signerPEM, err := os.ReadFile(filepath.Join(work, SignerName))
	if err != nil {
		return nil, errors.New("bundle is missing signer.crt")
	}
	signerCert, err := parseCert(signerPEM)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(manifestBody)
	publicKey, ok := signerCert.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return nil, errors.New("bundle signer is not an ECDSA certificate")
	}
	if !ecdsa.VerifyASN1(publicKey, digest[:], signature) {
		return nil, errors.New("bundle signature does not match its manifest")
	}
	fingerprint := Fingerprint(signerCert)
	trusted := false
	for _, candidate := range opts.TrustedFingerprints {
		if normalizeFingerprint(candidate) == normalizeFingerprint(fingerprint) {
			trusted = true
			break
		}
	}
	if !trusted && !opts.AllowUntrusted {
		return nil, fmt.Errorf("%w: %s (add its root CA to OPENPATCH_BUNDLE_TRUST_PEM or acknowledge the signer)", ErrUntrusted, fingerprint)
	}

	expected := make(map[string]File, len(manifest.Files))
	for _, file := range manifest.Files {
		rel, err := safeRel(file.Path)
		if err != nil {
			return nil, err
		}
		key := filepath.ToSlash(rel)
		if _, duplicate := expected[key]; duplicate {
			return nil, fmt.Errorf("manifest lists %q twice", key)
		}
		expected[key] = File{Path: key, SHA256: file.SHA256, Size: file.Size}
	}
	// Every extracted file must be declared, and every declared file must be
	// present. This refuses an archive that smuggles an extra object inside.
	actual := make(map[string]bool)
	err = filepath.Walk(work, func(path string, entry os.FileInfo, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(work, path)
		if err != nil {
			return err
		}
		key := filepath.ToSlash(rel)
		if key == ManifestName || key == SignatureName || key == SignerName {
			return nil
		}
		if _, ok := expected[key]; !ok {
			return fmt.Errorf("archive contains undeclared file %q", key)
		}
		actual[key] = true
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(actual) != len(expected) {
		return nil, errors.New("archive is missing one or more files listed in its manifest")
	}

	report := &ImportReport{
		ID:                manifest.ID,
		Format:            manifest.Format,
		CreatedAt:         manifest.CreatedAt,
		SourceURL:         manifest.SourceURL,
		SignerFingerprint: fingerprint,
		Trusted:           trusted,
		Files:             len(manifest.Files),
		CatalogFiles:      []string{},
		Counts:            manifest.Counts,
		Warnings:          []string{},
	}
	if !trusted {
		report.Warnings = append(report.Warnings, "signer was accepted explicitly and is not in the trust store")
	}
	for _, file := range manifest.Files {
		path := filepath.Join(work, filepath.FromSlash(file.Path))
		checksum, size, err := hashFile(path)
		if err != nil {
			return nil, err
		}
		if size != file.Size {
			return nil, fmt.Errorf("%s is %d bytes, manifest says %d", file.Path, size, file.Size)
		}
		if checksum != strings.ToLower(file.SHA256) {
			return nil, fmt.Errorf("%s failed its SHA-256 check", file.Path)
		}
	}

	catalogDir := filepath.Join(opts.Dir, "imports", sanitiseID(manifest.ID), "catalog")
	for _, file := range manifest.Files {
		path := filepath.Join(work, filepath.FromSlash(file.Path))
		switch {
		case strings.HasPrefix(file.Path, "catalog/"):
			name := strings.TrimPrefix(file.Path, "catalog/")
			dest, err := safeRel(name)
			if err != nil {
				return nil, err
			}
			dest = filepath.Join(catalogDir, dest)
			if err := os.MkdirAll(filepath.Dir(dest), 0o750); err != nil {
				return nil, err
			}
			if err := copyFile(path, dest); err != nil {
				return nil, err
			}
			report.CatalogFiles = append(report.CatalogFiles, name)
		case strings.HasPrefix(file.Path, "artifacts/"):
			key := strings.TrimPrefix(file.Path, "artifacts/")
			if _, err := safeRel(key); err != nil {
				return nil, err
			}
			source, err := os.Open(path)
			if err != nil {
				return nil, err
			}
			if _, _, err := opts.Cache.Save(key, source, file.Size); err != nil {
				source.Close()
				return nil, fmt.Errorf("store artifact %s: %w", key, err)
			}
			source.Close()
			report.Artifacts++
			report.ArtifactBytes += file.Size
		}
	}
	sort.Strings(report.CatalogFiles)
	return report, nil
}

func copyFile(source, dest string) error {
	in, err := os.Open(source)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dest, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o640)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(out, in)
	closeErr := out.Close()
	if copyErr != nil {
		return copyErr
	}
	return closeErr
}

func parseCert(body []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(body)
	if block == nil {
		return nil, errors.New("signer.crt is not a PEM certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse signer certificate: %w", err)
	}
	return cert, nil
}

// FingerprintsFromPEM returns the SHA-256 fingerprints of every certificate in
// a PEM bundle, so an operator can pin one or more staging roots.
func FingerprintsFromPEM(body []byte) ([]string, error) {
	rest := body
	out := []string{}
	for {
		block, remaining := pem.Decode(rest)
		if block == nil {
			break
		}
		rest = remaining
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		out = append(out, Fingerprint(cert))
	}
	if len(out) == 0 {
		return nil, errors.New("no certificates found in trust PEM")
	}
	return out, nil
}

func Fingerprint(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	encoded := hex.EncodeToString(sum[:])
	parts := make([]string, 0, len(encoded)/2)
	for i := 0; i < len(encoded); i += 2 {
		parts = append(parts, encoded[i:i+2])
	}
	return strings.Join(parts, ":")
}

func normalizeFingerprint(value string) string {
	return strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(value), ":", ""))
}

func sanitiseID(value string) string {
	clean := strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
			return r
		default:
			return '-'
		}
	}, value)
	clean = strings.Trim(clean, "-")
	if clean == "" {
		return "bundle"
	}
	return clean
}

// MarshalManifest is exposed for tests that want to tamper deterministically.
func MarshalManifest(manifest Manifest) ([]byte, error) {
	return json.MarshalIndent(manifest, "", "  ")
}
