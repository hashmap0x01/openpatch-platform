// Package report renders operator-facing downloads: CSV exports of the
// fleet tables and the Windows Group Policy package.
//
// Everything is generated on demand from data the caller already authorized,
// so no extra storage, queue or background job is involved. CSV cells are
// defanged so a value cannot start a spreadsheet formula.
package report

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"
)

// CSV writes a header row followed by rows. The caller controls ordering.
func CSV(w io.Writer, header []string, rows [][]string) error {
	writer := csv.NewWriter(w)
	clean := make([]string, len(header))
	for i, value := range header {
		clean[i] = safeCell(value)
	}
	if err := writer.Write(clean); err != nil {
		return err
	}
	for _, row := range rows {
		clean = clean[:0]
		for _, value := range row {
			clean = append(clean, safeCell(value))
		}
		if err := writer.Write(clean); err != nil {
			return err
		}
	}
	writer.Flush()
	return writer.Error()
}

// safeCell prevents a spreadsheet from evaluating a crafted field. The value
// stays readable; a single quote is the conventional neutraliser.
func safeCell(value string) string {
	value = strings.ReplaceAll(value, "\r\n", "\n")
	if value == "" {
		return value
	}
	switch value[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + value
	}
	return value
}

type GPOOptions struct {
	ServerURL       string
	EnrollmentToken string
	RootCAPEM       string
	Ring            string
	Now             time.Time
}

type gpoManifestFile struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Size   int    `json:"size"`
}

// BuildGPO returns a zip an administrator can drop into a Group Policy
// Central Store. It carries the administrative template, its English
// localisation, a startup script pre-filled with the server URL and a one-use
// enrollment token, the internal root CA and a checksum manifest.
func BuildGPO(opts GPOOptions) ([]byte, error) {
	if strings.TrimSpace(opts.ServerURL) == "" {
		return nil, fmt.Errorf("server URL is required")
	}
	if opts.Now.IsZero() {
		opts.Now = time.Now().UTC()
	}
	ring := strings.TrimSpace(opts.Ring)
	if ring == "" {
		ring = "canary"
	}
	serverURL := strings.TrimRight(strings.TrimSpace(opts.ServerURL), "/")

	files := map[string][]byte{
		"OpenPatch.admx":        []byte(admx(serverURL, ring)),
		"en-US/OpenPatch.adml":  []byte(adml()),
		"install-openpatch.ps1": []byte(powershell(serverURL, opts.EnrollmentToken, ring)),
		"README.txt":            []byte(readme(serverURL)),
	}
	if strings.TrimSpace(opts.RootCAPEM) != "" {
		files["openpatch-root-ca.pem"] = []byte(opts.RootCAPEM)
	}

	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	// Deterministic ordering keeps the manifest easy to diff between exports.
	for i := 0; i < len(names); i++ {
		for j := i + 1; j < len(names); j++ {
			if names[j] < names[i] {
				names[i], names[j] = names[j], names[i]
			}
		}
	}
	manifest := struct {
		Format    string            `json:"format"`
		CreatedAt time.Time         `json:"created_at"`
		ServerURL string            `json:"server_url"`
		Ring      string            `json:"ring"`
		HasToken  bool              `json:"has_enrollment_token"`
		Files     []gpoManifestFile `json:"files"`
	}{
		Format:    "openpatch-gpo-v1",
		CreatedAt: opts.Now,
		ServerURL: serverURL,
		Ring:      ring,
		HasToken:  strings.TrimSpace(opts.EnrollmentToken) != "",
	}
	for _, name := range names {
		body := files[name]
		sum := sha256.Sum256(body)
		manifest.Files = append(manifest.Files, gpoManifestFile{
			Path:   name,
			SHA256: hex.EncodeToString(sum[:]),
			Size:   len(body),
		})
	}
	manifestBody, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return nil, err
	}

	var buffer bytes.Buffer
	archive := zip.NewWriter(&buffer)
	write := func(name string, body []byte) error {
		header := &zip.FileHeader{Name: name, Method: zip.Deflate}
		header.SetModTime(opts.Now)
		header.SetMode(0o644)
		writer, err := archive.CreateHeader(header)
		if err != nil {
			return err
		}
		_, err = writer.Write(body)
		return err
	}
	if err := write("manifest.json", manifestBody); err != nil {
		return nil, err
	}
	for _, name := range names {
		if err := write(name, files[name]); err != nil {
			return nil, err
		}
	}
	if err := archive.Close(); err != nil {
		return nil, err
	}
	return buffer.Bytes(), nil
}

func admx(serverURL, ring string) string {
	ringDefault := "1"
	switch strings.ToLower(ring) {
	case "pilot":
		ringDefault = "2"
	case "production":
		ringDefault = "3"
	}
	return `<?xml version="1.0" encoding="utf-8"?>
<policyDefinitions xmlns="http://schemas.microsoft.com/GroupPolicy/2006/07/PolicyDefinitions"
                  revision="1.0" schemaVersion="1.0">
  <policyNamespaces>
    <target prefix="openpatch" namespace="OpenPatch.Policies" />
    <using prefix="windows" namespace="Microsoft.Policies.Windows" />
  </policyNamespaces>
  <resources minRequiredRevision="1.0" />
  <categories>
    <category name="OpenPatch" displayName="$(string.OpenPatch)" />
  </categories>
  <policies>
    <policy name="ServerURL" class="Machine" displayName="$(string.ServerURL)"
            explainText="$(string.ServerURLHelp)" presentation="$(presentation.ServerURL)"
            key="Software\Policies\OpenPatch" valueName="ServerURL">
      <parentCategory ref="OpenPatch" />
      <supportedOn ref="windows:SUPPORTED_Windows10" />
      <elements>
        <text id="ServerURL" valueName="ServerURL" required="true" />
      </elements>
    </policy>
    <policy name="EnrollmentToken" class="Machine" displayName="$(string.EnrollmentToken)"
            explainText="$(string.EnrollmentTokenHelp)" presentation="$(presentation.EnrollmentToken)"
            key="Software\Policies\OpenPatch" valueName="EnrollmentToken">
      <parentCategory ref="OpenPatch" />
      <supportedOn ref="windows:SUPPORTED_Windows10" />
      <elements>
        <text id="EnrollmentToken" valueName="EnrollmentToken" required="true" />
      </elements>
    </policy>
    <policy name="Ring" class="Machine" displayName="$(string.Ring)"
            explainText="$(string.RingHelp)" presentation="$(presentation.Ring)"
            key="Software\Policies\OpenPatch" valueName="Ring">
      <parentCategory ref="OpenPatch" />
      <supportedOn ref="windows:SUPPORTED_Windows10" />
      <elements>
        <enum id="Ring" valueName="Ring" required="true">
          <item displayName="$(string.RingCanary)"><value><decimal value="1" /></value></item>
          <item displayName="$(string.RingPilot)"><value><decimal value="2" /></value></item>
          <item displayName="$(string.RingProduction)"><value><decimal value="3" /></value></item>
        </enum>
      </elements>
    </policy>
  </policies>
  <presentationTable>
    <presentation id="ServerURL">
      <textBox refId="ServerURL"><label>%ServerURL%</label><defaultValue>` + xmlEscape(serverURL) + `</defaultValue></textBox>
    </presentation>
    <presentation id="EnrollmentToken">
      <textBox refId="EnrollmentToken"><label>%EnrollmentToken%</label></textBox>
    </presentation>
    <presentation id="Ring">
      <dropdownList refId="Ring" defaultItem="` + ringDefault + `" noSort="false"><label>%RingLabel%</label></dropdownList>
    </presentation>
  </presentationTable>
</policyDefinitions>
`
}

func adml() string {
	return `<?xml version="1.0" encoding="utf-8"?>
<policyDefinitionResources xmlns="http://schemas.microsoft.com/GroupPolicy/2006/07/PolicyDefinitions"
                           revision="1.0" schemaVersion="1.0">
  <displayName>OpenPatch</displayName>
  <description>OpenPatch agent enrollment and ring assignment.</description>
  <resources>
    <stringTable>
      <string id="OpenPatch">OpenPatch</string>
      <string id="ServerURL">Control plane URL</string>
      <string id="ServerURLHelp">HTTPS URL of the OpenPatch server the agent registers with.</string>
      <string id="EnrollmentToken">Enrollment token</string>
      <string id="EnrollmentTokenHelp">One-use enrollment token. Remove the policy after the fleet enrolls.</string>
      <string id="Ring">Patch ring</string>
      <string id="RingHelp">Ring the endpoint joins when it first registers.</string>
      <string id="RingLabel">Ring</string>
      <string id="RingCanary">Canary</string>
      <string id="RingPilot">Pilot</string>
      <string id="RingProduction">Production</string>
    </stringTable>
    <presentationTable>
      <presentation id="ServerURL" />
      <presentation id="EnrollmentToken" />
      <presentation id="Ring" />
    </presentationTable>
  </resources>
</policyDefinitionResources>
`
}

func powershell(serverURL, token, ring string) string {
	if strings.TrimSpace(token) == "" {
		token = "<create an enrollment token in the console>"
	}
	return `# OpenPatch agent bootstrap for Group Policy startup scripts.
# Generated by the OpenPatch control plane. Keep this file on a protected share.
$ErrorActionPreference = "Stop"
$ServerUrl = "` + psEscape(serverURL) + `"
$Token     = "` + psEscape(token) + `"
$Ring      = "` + psEscape(ring) + `"

$Root = Join-Path $env:ProgramData "OpenPatch"
New-Item -ItemType Directory -Force -Path $Root | Out-Null
$Marker = Join-Path $Root "enrolled.json"
if (Test-Path $Marker) { exit 0 }

$Installer = Join-Path $env:TEMP "openpatch-install.ps1"
Invoke-WebRequest -UseBasicParsing -Uri "$ServerUrl/api/v1/agents/install.ps1" -OutFile $Installer
& $Installer -ServerUrl $ServerUrl -Token $Token -Ring $Ring
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

@{ server = $ServerUrl; ring = $Ring; enrolled_at = (Get-Date).ToUniversalTime().ToString("o") } |
    ConvertTo-Json | Set-Content -Path $Marker
`
}

func readme(serverURL string) string {
	return `OpenPatch Group Policy package
==============================

1. Copy OpenPatch.admx into the Central Store policyDefinitions folder and
   en-US/OpenPatch.adml into policyDefinitions\en-US.
2. Create a GPO, then set Computer Configuration > Administrative Templates >
   OpenPatch > Control plane URL, Enrollment token and Patch ring.
3. Link the GPO to the OU that contains the computers you want to enroll.
4. copy install-openpatch.ps1 to a protected share and add it as a startup
   script, or wrap it with your software distribution tool.
5. import openpatch-root-ca.pem into Trusted Root Certification Authorities if
   your agents use the internal CA for mutual TLS.

Control plane: ` + serverURL + `

The enrollment token in this package is valid once. Removing the token policy
after the fleet has enrolled prevents reuse. The package manifest lists the
SHA-256 of every file; verify it before distributing the zip.
`
}

func xmlEscape(value string) string {
	replacer := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&apos;")
	return replacer.Replace(value)
}

func psEscape(value string) string {
	return strings.ReplaceAll(strings.ReplaceAll(value, "`", "``"), `"`, "`\"")
}
