// Command sign-manifest creates or updates agent release manifests.
//
// Build a signed manifest from a directory of cross-built agents:
//
//	cd agent && go run ./cmd/sign-manifest \
//	  -dir ../dist/agent -version 0.4.2 -key-file /secure/release.key
//
// The private key is a base64-encoded Ed25519 seed (32 bytes). Generate one:
//
//	go run ./cmd/sign-manifest -generate-key
//
// In CI the key comes from the OPENPATCH_RELEASE_SIGNING_KEY secret (-key-env).
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/openpatch/agent/internal/selfupdate"
)

var agentFilename = regexp.MustCompile(`^openpatch-agent-(linux|darwin|windows)-(amd64|arm64)(\.exe)?$`)

func main() {
	dir := flag.String("dir", "dist/agent", "directory containing the cross-built agent binaries")
	version := flag.String("version", "", "release version written into the manifest")
	output := flag.String("output", "", "manifest output path (default <dir>/openpatch-agent-manifest.json)")
	keyFile := flag.String("key-file", "", "file containing the base64 Ed25519 signing key")
	keyEnv := flag.String("key-env", "", "environment variable holding the base64 signing key")
	keyValue := flag.String("key", "", "base64 signing key")
	urlPrefix := flag.String("url-prefix", "/api/v1/agents/", "URL prefix for asset downloads (must end in /)")
	generateKey := flag.Bool("generate-key", false, "print a new base64 Ed25519 seed to stdout and exit")
	flag.Parse()

	if *generateKey {
		seed := make([]byte, ed25519.SeedSize)
		if _, err := rand.Read(seed); err != nil {
			fail(err)
		}
		fmt.Println(base64.StdEncoding.EncodeToString(seed))
		return
	}
	versionValue := strings.TrimSpace(*version)
	if versionValue == "" {
		fail(fmt.Errorf("-version is required"))
	}
	encodedKey, err := resolveKey(*keyValue, *keyEnv, *keyFile)
	if err != nil {
		fail(err)
	}
	privateKey, err := selfupdate.DecodePrivateKey(encodedKey)
	if err != nil {
		fail(err)
	}
	if *output == "" {
		*output = filepath.Join(*dir, "openpatch-agent-manifest.json")
	}
	manifest, err := buildManifest(*dir, versionValue, *urlPrefix, privateKey)
	if err != nil {
		fail(err)
	}
	body, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		fail(err)
	}
	body = append(body, '\n')
	if err := os.WriteFile(*output, body, 0o644); err != nil {
		fail(err)
	}
	fmt.Printf("signed %d agent asset(s) for v%s -> %s\n", len(manifest.Assets), versionValue, *output)
}

func resolveKey(value, envName, filePath string) (string, error) {
	switch {
	case strings.TrimSpace(value) != "":
		return strings.TrimSpace(value), nil
	case strings.TrimSpace(envName) != "":
		if envValue := strings.TrimSpace(os.Getenv(strings.TrimSpace(envName))); envValue != "" {
			return envValue, nil
		}
		return "", fmt.Errorf("environment variable %s is empty", strings.TrimSpace(envName))
	case strings.TrimSpace(filePath) != "":
		raw, err := os.ReadFile(strings.TrimSpace(filePath))
		if err != nil {
			return "", fmt.Errorf("read signing key: %w", err)
		}
		return strings.TrimSpace(string(raw)), nil
	default:
		return "", fmt.Errorf("provide -key-env, -key-file or -key (or use -generate-key)")
	}
}

func buildManifest(dir, version, urlPrefix string, privateKey ed25519.PrivateKey) (selfupdate.Manifest, error) {
	if !strings.HasSuffix(urlPrefix, "/") {
		urlPrefix += "/"
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return selfupdate.Manifest{}, fmt.Errorf("read agent directory: %w", err)
	}
	manifest := selfupdate.Manifest{Version: version}
	for _, item := range entries {
		if item.IsDir() {
			continue
		}
		match := agentFilename.FindStringSubmatch(item.Name())
		if match == nil {
			continue
		}
		path := filepath.Join(dir, item.Name())
		info, err := item.Info()
		if err != nil {
			return selfupdate.Manifest{}, err
		}
		digest, err := fileSHA256(path)
		if err != nil {
			return selfupdate.Manifest{}, err
		}
		entry := selfupdate.Entry{
			Version: version,
			OS:      match[1],
			Arch:    match[2],
			URL:     urlPrefix + item.Name(),
			SHA256:  digest,
			Size:    info.Size(),
		}
		signature, err := selfupdate.SignEntry(privateKey, entry)
		if err != nil {
			return selfupdate.Manifest{}, err
		}
		entry.Signature = signature
		manifest.Assets = append(manifest.Assets, entry)
	}
	sort.Slice(manifest.Assets, func(i, j int) bool {
		if manifest.Assets[i].OS == manifest.Assets[j].OS {
			return manifest.Assets[i].Arch < manifest.Assets[j].Arch
		}
		return manifest.Assets[i].OS < manifest.Assets[j].OS
	})
	if len(manifest.Assets) == 0 {
		return selfupdate.Manifest{}, fmt.Errorf("no openpatch-agent-<os>-<arch> binaries found in %s", dir)
	}
	return manifest, nil
}

func fileSHA256(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	hasher := sha256.New()
	if _, err := io.Copy(hasher, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(hasher.Sum(nil)), nil
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "sign-manifest:", err)
	os.Exit(1)
}
