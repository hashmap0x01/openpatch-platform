// Package deployment builds ready-to-run remote agent deployment plans for
// discovered Active Directory computers. It never connects to a target and it
// never stores credentials: an operator runs the generated script with their
// own WinRM/SSH rights, while OpenPatch records the target ring and tracks
// enrollment from the normal agent heartbeat.
package deployment

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"
)

type Method string

const (
	MethodGPO     Method = "gpo"
	MethodWinRM   Method = "winrm"
	MethodSSH     Method = "ssh"
	MethodAnsible Method = "ansible"
)

func ParseMethod(value string) (Method, error) {
	switch Method(strings.ToLower(strings.TrimSpace(value))) {
	case MethodGPO:
		return MethodGPO, nil
	case MethodWinRM:
		return MethodWinRM, nil
	case MethodSSH:
		return MethodSSH, nil
	case MethodAnsible:
		return MethodAnsible, nil
	default:
		return "", fmt.Errorf("unsupported deployment method %q (use gpo, winrm, ssh or ansible)", value)
	}
}

func (m Method) Label() string {
	switch m {
	case MethodGPO:
		return "Group Policy"
	case MethodWinRM:
		return "WinRM / PowerShell"
	case MethodSSH:
		return "SSH"
	case MethodAnsible:
		return "Ansible"
	default:
		return string(m)
	}
}

// Target is one discovered computer selected by the operator. Only hostname is
// used in a command; the rest is shown in the job ledger and the target CSV.
type Target struct {
	Hostname string `json:"hostname"`
	FQDN     string `json:"fqdn,omitempty"`
	OU       string `json:"ou,omitempty"`
	OS       string `json:"os,omitempty"`
	Ring     string `json:"ring,omitempty"`
}

// Command is one copy-paste block in the console.
type Command struct {
	Label    string `json:"label"`
	Language string `json:"language"`
	Body     string `json:"body"`
	Note     string `json:"note,omitempty"`
}

// Plan is the generated, unsaved result. Token is deliberately excluded from
// JSON so it is only returned once in the create response and embedded in the
// operator's artifact archive.
type Plan struct {
	Method      Method            `json:"method"`
	Ring        string            `json:"ring"`
	ServerURL   string            `json:"server_url"`
	TokenPrefix string            `json:"token_prefix"`
	Targets     []Target          `json:"targets"`
	Commands    []Command         `json:"commands"`
	Warnings    []string          `json:"warnings,omitempty"`
	Files       map[string][]byte `json:"-"`
	Token       string            `json:"-"`
	CreatedAt   time.Time         `json:"created_at"`
}

type Options struct {
	Method          Method
	Ring            string
	ServerURL       string
	EnrollmentToken string
	TokenPrefix     string
	Targets         []Target
	CreatedAt       time.Time
}

var (
	hostnamePattern = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,251}[A-Za-z0-9])?$`)
	ringPattern     = regexp.MustCompile(`^[A-Za-z0-9._ -]{1,64}$`)
	tokenPattern    = regexp.MustCompile(`^[A-Za-z0-9_-]{8,256}$`)
	badURLChars     = regexp.MustCompile("[\\s'\"`$\\\\]")
)

// NormaliseTargets trims, de-duplicates and validates the operator selection.
// Hostnames become shell arguments, so anything outside the DNS/NetBIOS
// character set is rejected rather than escaped and hoped for.
func NormaliseTargets(in []Target) ([]Target, error) {
	out := make([]Target, 0, len(in))
	seen := map[string]bool{}
	for _, target := range in {
		host := strings.TrimSpace(target.Hostname)
		if host == "" {
			// A FQDN is an acceptable fallback for an imported AD object.
			host = strings.TrimSpace(strings.Split(target.FQDN, ".")[0])
		}
		if !hostnamePattern.MatchString(host) {
			return nil, fmt.Errorf("hostname %q is not a safe host name", target.Hostname)
		}
		key := strings.ToLower(host)
		if seen[key] {
			continue
		}
		seen[key] = true
		target.Hostname = host
		target.FQDN = strings.TrimSpace(target.FQDN)
		target.OU = strings.TrimSpace(target.OU)
		target.OS = strings.TrimSpace(target.OS)
		target.Ring = strings.TrimSpace(target.Ring)
		out = append(out, target)
	}
	if len(out) == 0 {
		return nil, errors.New("select at least one computer to deploy")
	}
	if len(out) > 500 {
		return nil, errors.New("a deployment can target at most 500 computers")
	}
	sort.SliceStable(out, func(i, j int) bool {
		return strings.ToLower(out[i].Hostname) < strings.ToLower(out[j].Hostname)
	})
	return out, nil
}

// Build creates a plan without writing anything. The caller stores the archive
// and a hashed token; the plaintext token lives only in this struct and the
// returned archive.
func Build(opts Options) (*Plan, error) {
	method, err := ParseMethod(string(opts.Method))
	if err != nil {
		return nil, err
	}
	serverURL := strings.TrimRight(strings.TrimSpace(opts.ServerURL), "/")
	parsed, err := url.Parse(serverURL)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return nil, errors.New("a full http(s) server URL is required")
	}
	if badURLChars.MatchString(serverURL) {
		return nil, errors.New("the server URL contains characters that cannot be embedded in a script")
	}
	ring := strings.TrimSpace(opts.Ring)
	if ring == "" {
		ring = "production"
	}
	if !ringPattern.MatchString(ring) {
		return nil, errors.New("ring may only contain letters, digits, spaces, dots, dashes and underscores")
	}
	token := strings.TrimSpace(opts.EnrollmentToken)
	if !tokenPattern.MatchString(token) {
		return nil, errors.New("the enrollment token has an unexpected format")
	}
	targets, err := NormaliseTargets(opts.Targets)
	if err != nil {
		return nil, err
	}
	created := opts.CreatedAt
	if created.IsZero() {
		created = time.Now().UTC()
	}
	plan := &Plan{
		Method:      method,
		Ring:        ring,
		ServerURL:   serverURL,
		TokenPrefix: strings.TrimSpace(opts.TokenPrefix),
		Targets:     targets,
		Token:       token,
		CreatedAt:   created.UTC(),
	}
	if plan.TokenPrefix == "" {
		plan.TokenPrefix = token
		if len(plan.TokenPrefix) > 18 {
			plan.TokenPrefix = plan.TokenPrefix[:18] + "…"
		}
	}
	if len(targets) > 50 {
		plan.Warnings = append(plan.Warnings,
			"Large selections are best split by OU or ring so a failed push is easy to isolate.")
	}

	hosts := make([]string, 0, len(targets))
	for _, target := range targets {
		hosts = append(hosts, target.Hostname)
	}
	plan.Files = map[string][]byte{
		"targets.csv": []byte(targetCSV(targets, ring)),
		"README.txt":  []byte(readme(plan)),
	}

	switch method {
	case MethodGPO:
		plan.Commands = []Command{{
			Label:    "Publish the GPO package",
			Language: "powershell",
			Note:     "Open the downloaded archive, copy OpenPatch.admx/OpenPatch.adml into the Group Policy Central Store, then link install-openpatch.ps1 as a Computer Configuration startup script on the selected OU.",
			Body: fmt.Sprintf(`# OpenPatch GPO export — %d computer(s), ring %q
# 1. Extract openpatch-gpo.zip from this deployment archive.
# 2. Copy OpenPatch.admx to:
#      \\<domain>\SYSVOL\<domain>\Policies\PolicyDefinitions\
# 3. Copy en-US\OpenPatch.adml to the matching en-US folder.
# 4. In Group Policy Management, create or edit the policy linked to the
#    target OU and set:
#      Computer Configuration > Policies > Administrative Templates > OpenPatch
#      Startup script: install-openpatch.ps1
# 5. Move the computer object into the %q ring's OU (or map the OU to that ring).
#
# Server: %s
# Token prefix: %s (the full one-use token is inside the package)
`, len(hosts), ring, ring, serverURL, plan.TokenPrefix),
		}}
		plan.Files["gpo-startup.cmd"] = []byte(fmt.Sprintf(
			"@echo off\r\npowershell.exe -NoProfile -ExecutionPolicy Bypass -File \"%%~dp0install-openpatch.ps1\" -Token \"%s\" -ServerUrl \"%s\" -Ring \"%s\"\r\n",
			token, serverURL, ring))
		plan.Files["targets.txt"] = []byte(strings.Join(hosts, "\r\n") + "\r\n")

	case MethodWinRM:
		body := winRMScript(hosts, serverURL, token, ring)
		plan.Commands = []Command{{
			Label:    "Run from an elevated domain workstation",
			Language: "powershell",
			Note:     "Uses your current Windows credentials, which need local administrator (or WinRM remoting) rights on every target. No credential is sent to or stored by OpenPatch.",
			Body:     body,
		}}
		plan.Files["deploy-winrm.ps1"] = []byte(body)

	case MethodSSH:
		body := sshScript(hosts, serverURL, token, ring)
		plan.Commands = []Command{{
			Label:    "Run from a control host with SSH keys",
			Language: "bash",
			Note:     "The account needs passwordless sudo on each Linux/macOS host. The agent is outbound-only after registration, so no inbound port is opened.",
			Body:     body,
		}}
		plan.Files["deploy-ssh.sh"] = []byte(body)

	case MethodAnsible:
		playbook := ansiblePlaybook(serverURL, token, ring)
		inventory := ansibleInventory(hosts)
		plan.Commands = []Command{
			{
				Label:    "Run the generated playbook",
				Language: "bash",
				Note:     "Uses the ansible_user in inventory.ini and requires become: true (sudo) on each host.",
				Body: fmt.Sprintf(`# Save deploy-ansible.yml and inventory.ini from the deployment archive.
# Place your SSH private key in the agent or use an SSH agent.
ansible-playbook -i inventory.ini deploy-ansible.yml --limit %s
`, strings.Join(hosts, ",")),
			},
			{
				Label:    "Inventory",
				Language: "ini",
				Body:     inventory,
			},
		}
		plan.Files["deploy-ansible.yml"] = []byte(playbook)
		plan.Files["inventory.ini"] = []byte(inventory)
	}

	if len(plan.Commands) == 1 {
		plan.Commands[0].Body = strings.TrimRight(plan.Commands[0].Body, "\n")
	}
	return plan, nil
}

func winRMScript(hosts []string, serverURL, token, ring string) string {
	quoted := make([]string, 0, len(hosts))
	for _, host := range hosts {
		quoted = append(quoted, "'"+strings.ReplaceAll(host, "'", "''")+"'")
	}
	return fmt.Sprintf(`# OpenPatch WinRM agent deployment (%d host(s), ring %q)
# Run in an elevated PowerShell window on a domain-joined workstation.
$ErrorActionPreference = 'Stop'
$ServerUrl = '%s'
$Token     = '%s'
$Ring      = '%s'
$Targets   = @(%s)

$Installer = Join-Path $PSScriptRoot 'install.ps1'
if (-not (Test-Path $Installer)) {
  Invoke-WebRequest -Uri "$ServerUrl/api/v1/agents/install.ps1" -OutFile $Installer -UseBasicParsing
}
$Credential = Get-Credential -Message 'Account with local administrator rights on the selected computers'

$Succeeded = 0
$Failed = @()
foreach ($Computer in $Targets) {
  Write-Host "==> $Computer"
  if (-not (Test-WSMan -ComputerName $Computer -ErrorAction SilentlyContinue)) {
    Write-Warning "$Computer did not answer WinRM (5985/5986); skipping."
    $Failed += $Computer
    continue
  }
  try {
    $session = New-PSSession -ComputerName $Computer -Credential $Credential -Authentication Negotiate
    Copy-Item -Path $Installer -Destination 'C:\Windows\Temp\openpatch-install.ps1' -ToSession $session -Force
    Invoke-Command -Session $session -ScriptBlock {
      param($Token, $ServerUrl, $Ring)
      & 'C:\Windows\Temp\openpatch-install.ps1' -Token $Token -ServerUrl $ServerUrl -Ring $Ring
    } -ArgumentList $Token, $ServerUrl, $Ring
    Remove-PSSession $session
    $Succeeded++
  } catch {
    Write-Warning "$Computer failed: $($_.Exception.Message)"
    $Failed += $Computer
  }
}
Write-Host "WinRM deployment finished: $Succeeded succeeded, $($Failed.Count) failed."
if ($Failed.Count -gt 0) { Write-Host ("Failed: " + ($Failed -join ', ')) }
`, len(hosts), ring, serverURL, token, ring, strings.Join(quoted, ", "))
}

func sshScript(hosts []string, serverURL, token, ring string) string {
	quoted := make([]string, 0, len(hosts))
	for _, host := range hosts {
		quoted = append(quoted, fmt.Sprintf("%q", host))
	}
	return fmt.Sprintf(`#!/usr/bin/env bash
# OpenPatch SSH agent deployment (%d host(s), ring %s)
# Run from a control host that already holds SSH keys for the targets.
set -uo pipefail
SERVER_URL=%q
TOKEN=%q
RING=%q
HOSTS=(%s)
FAILED=()
for host in "${HOSTS[@]}"; do
  echo "==> ${host}"
  # The agent must run as a root system service. BatchMode SSH cannot answer a
  # sudo password prompt, so require passwordless sudo and say so clearly.
  if ! ssh -o BatchMode=yes -o ConnectTimeout=8 "$host" "sudo -n true" >/dev/null 2>&1; then
    echo "    needs passwordless sudo for the root agent service" >&2
    FAILED+=("$host")
    continue
  fi
  if ssh -o BatchMode=yes -o ConnectTimeout=8 "$host" \
      "curl -fsSL '$SERVER_URL/api/v1/agents/install.sh' -o /tmp/openpatch-install.sh && \
       sudo -n OPENPATCH_TOKEN='$TOKEN' OPENPATCH_RING='$RING' bash /tmp/openpatch-install.sh"; then
    echo "    enrolled as a root system service; waiting for first heartbeat"
  else
    echo "    failed" >&2
    FAILED+=("$host")
  fi
done
echo "SSH deployment finished: $(( ${#HOSTS[@]} - ${#FAILED[@]} )) succeeded, ${#FAILED[@]} failed."
if [ ${#FAILED[@]} -gt 0 ]; then printf 'Failed: %%s\n' "${FAILED[*]}"; exit 1; fi
`, len(hosts), ring, serverURL, token, ring, strings.Join(quoted, " "))
}

func ansiblePlaybook(serverURL, token, ring string) string {
	return fmt.Sprintf(`---
# OpenPatch agent deployment playbook. Linux and macOS hosts only.
- name: Install and enroll the OpenPatch agent
  hosts: openpatch_targets
  become: true
  gather_facts: true
  vars:
    openpatch_server: %q
    openpatch_token: %q
    openpatch_ring: %q
  tasks:
    - name: Download the installer
      ansible.builtin.get_url:
        url: "{{ openpatch_server }}/api/v1/agents/install.sh"
        dest: /tmp/openpatch-install.sh
        mode: "0755"
      check_mode: false

    - name: Enroll the agent (idempotent installer)
      ansible.builtin.command:
        cmd: /tmp/openpatch-install.sh
        creates: /etc/openpatch/agent.env
      environment:
        OPENPATCH_TOKEN: "{{ openpatch_token }}"
        OPENPATCH_RING: "{{ openpatch_ring }}"

    - name: Wait for the systemd unit on Linux
      ansible.builtin.systemd:
        name: openpatch-agent
        state: started
        enabled: true
      when: ansible_system == "Linux"
`, serverURL, token, ring)
}

func ansibleInventory(hosts []string) string {
	var b strings.Builder
	b.WriteString("[openpatch_targets]\n")
	for _, host := range hosts {
		b.WriteString(host)
		b.WriteString(" ansible_connection=ssh\n")
	}
	b.WriteString("\n[openpatch_targets:vars]\n")
	b.WriteString("ansible_user=CHANGE_ME\n")
	return b.String()
}

func targetCSV(targets []Target, ring string) string {
	var buffer bytes.Buffer
	writer := csv.NewWriter(&buffer)
	_ = writer.Write([]string{"hostname", "fqdn", "ou", "os", "assigned_ring", "agent_state"})
	for _, target := range targets {
		_ = writer.Write([]string{target.Hostname, target.FQDN, target.OU, target.OS, ring, "pending enrollment"})
	}
	writer.Flush()
	return buffer.String()
}

func readme(plan *Plan) string {
	hosts := make([]string, 0, len(plan.Targets))
	for _, target := range plan.Targets {
		hosts = append(hosts, target.Hostname)
	}
	return fmt.Sprintf(`OpenPatch remote agent deployment
=================================

Method      : %s
Ring        : %s
Server URL  : %s
Targets     : %d
Token prefix: %s
Created     : %s

What is in this archive
-----------------------
- README.txt          this file
- targets.csv         selected computers, OU, OS and assigned ring
%s
- install.ps1         Windows agent installer (when the server supplied it)
- install.sh          Linux/macOS agent installer (when the server supplied it)
- openpatch-gpo.zip   Central Store package (GPO method)

Important operational notes
---------------------------
1. A discovered AD computer is NOT managed yet. It only becomes Online after
   the installer runs, registers with a one-use token and the agent sends its
   first heartbeat. Until then the console labels it "Pending enrollment".
2. The enrollment token in these files is short-lived and use-limited. Do not
   email it or commit it to source control. Generate a new deployment when it
   expires.
3. Remote execution (WinRM/SSH/Ansible) uses the operator's own rights. This
   server never stores Windows or SSH credentials for push deployment.
4. The target ring is applied at registration and by the directory OU mapping.
   Confirm the ring in Deploy > Deployments after the hosts appear Online.

Targets
-------
%s
`, plan.Method.Label(), plan.Ring, plan.ServerURL, len(plan.Targets), plan.TokenPrefix,
		plan.CreatedAt.Format(time.RFC3339), methodFileList(plan.Method), strings.Join(hosts, "\n"))
}

func methodFileList(method Method) string {
	switch method {
	case MethodWinRM:
		return "- deploy-winrm.ps1    PowerShell/WinRM remote execution"
	case MethodSSH:
		return "- deploy-ssh.sh       SSH remote execution"
	case MethodAnsible:
		return "- deploy-ansible.yml  Ansible playbook\n- inventory.ini       generated inventory"
	case MethodGPO:
		return "- gpo-startup.cmd     startup wrapper the GPO can call"
	default:
		return ""
	}
}

// Archive packages a plan and any caller-supplied extras (the existing
// installer scripts and GPO zip) into a deterministic zip. Extra keys are
// reduced to base names so a caller bug cannot write outside the archive.
func Archive(plan *Plan, extra map[string][]byte) ([]byte, error) {
	if plan == nil {
		return nil, errors.New("plan is required")
	}
	files := map[string][]byte{}
	for name, body := range plan.Files {
		files[name] = body
	}
	for name, body := range extra {
		base := strings.TrimSpace(strings.ReplaceAll(name, "\\", "/"))
		if base == "" || strings.Contains(base, "..") {
			return nil, fmt.Errorf("invalid artifact name %q", name)
		}
		base = base[strings.LastIndex(base, "/")+1:]
		if base == "" || base == "." {
			return nil, fmt.Errorf("invalid artifact name %q", name)
		}
		files[base] = body
	}

	manifest := struct {
		Format      string            `json:"format"`
		Method      string            `json:"method"`
		Ring        string            `json:"ring"`
		ServerURL   string            `json:"server_url"`
		TokenPrefix string            `json:"token_prefix"`
		Targets     int               `json:"targets"`
		CreatedAt   time.Time         `json:"created_at"`
		Files       map[string]string `json:"files"`
	}{
		Format:      "openpatch-deployment-v1",
		Method:      string(plan.Method),
		Ring:        plan.Ring,
		ServerURL:   plan.ServerURL,
		TokenPrefix: plan.TokenPrefix,
		Targets:     len(plan.Targets),
		CreatedAt:   plan.CreatedAt,
		Files:       map[string]string{},
	}
	names := make([]string, 0, len(files))
	for name, body := range files {
		names = append(names, name)
		sum := sha256.Sum256(body)
		manifest.Files[name] = hex.EncodeToString(sum[:])
	}
	sort.Strings(names)
	manifestBody, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return nil, err
	}
	names = append(names, "manifest.json")
	sort.Strings(names)

	var buffer bytes.Buffer
	archive := zip.NewWriter(&buffer)
	for _, name := range names {
		body := files[name]
		if name == "manifest.json" {
			body = manifestBody
		}
		header := &zip.FileHeader{Name: name, Method: zip.Deflate}
		header.SetModTime(plan.CreatedAt)
		mode := os.FileMode(0o644)
		if strings.HasSuffix(name, ".sh") || strings.HasSuffix(name, ".ps1") || strings.HasSuffix(name, ".cmd") {
			mode = 0o755
		}
		header.SetMode(mode)
		writer, err := archive.CreateHeader(header)
		if err != nil {
			return nil, err
		}
		if _, err := writer.Write(body); err != nil {
			return nil, err
		}
	}
	if err := archive.Close(); err != nil {
		return nil, err
	}
	return buffer.Bytes(), nil
}
