// Package evidence builds, signs, renders and verifies OpenPatch evidence
// packs. Signing uses Ed25519; the public key and signature are embedded in the
// downloaded JSON so an auditor can verify the pack offline without the server.
package evidence

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html"
	"sort"
	"strings"
	"time"

	"github.com/openpatch/server/internal/model"
)

const Format = "openpatch-evidence-pack/v1"

// Envelope is the signed file structure. Payload is the exact canonical JSON
// bytes that were signed; Signature is the base64 Ed25519 signature over them.
type Envelope struct {
	Format        string          `json:"format"`
	KeyID         string          `json:"key_id"`
	PublicKey     string          `json:"public_key_base64"`
	PayloadSHA256 string          `json:"payload_sha256"`
	Signature     string          `json:"signature_base64"`
	Payload       json.RawMessage `json:"payload"`
}

type Pack struct {
	Format               string               `json:"format"`
	GeneratedAt          time.Time            `json:"generated_at"`
	GeneratedBy          string               `json:"generated_by"`
	RetentionDays        int                  `json:"retention_days"`
	ExpiresAt            time.Time            `json:"expires_at"`
	ServerVersion        string               `json:"server_version"`
	Scope                string               `json:"scope"`
	Note                 string               `json:"note,omitempty"`
	Disclaimer           string               `json:"disclaimer"`
	Node                 NodeEvidence         `json:"node"`
	PatchLedger          PatchLedger          `json:"patch_ledger"`
	RebootProof          RebootProof          `json:"reboot_proof"`
	VulnerabilityPosture VulnerabilityPosture `json:"vulnerability_posture"`
	Hardening            Hardening            `json:"hardening"`
	AuditExcerpt         []AuditEntry         `json:"audit_excerpt"`
	ChangeManagement     ChangeManagement     `json:"change_management"`
	Frameworks           []FrameworkMapping   `json:"frameworks"`
	SignerKeyID          string               `json:"signer_key_id"`
}

type NodeEvidence struct {
	ID             string     `json:"id"`
	Hostname       string     `json:"hostname"`
	FQDN           string     `json:"fqdn,omitempty"`
	OS             string     `json:"os"`
	OSVersion      string     `json:"os_version,omitempty"`
	KernelCurrent  string     `json:"kernel_current,omitempty"`
	KernelBefore   string     `json:"kernel_before,omitempty"`
	Arch           string     `json:"arch,omitempty"`
	IPAddress      string     `json:"ip_address,omitempty"`
	MACAddress     string     `json:"mac_address,omitempty"`
	AgentVersion   string     `json:"agent_version,omitempty"`
	Virtualization string     `json:"virtualization,omitempty"`
	RingID         string     `json:"ring_id,omitempty"`
	Status         string     `json:"status"`
	PendingReboot  bool       `json:"pending_reboot"`
	BootID         string     `json:"boot_id,omitempty"`
	RebootedAt     *time.Time `json:"rebooted_at,omitempty"`
	LastSeen       *time.Time `json:"last_seen,omitempty"`
}

type PatchEvidence struct {
	ID            string     `json:"id"`
	PackageName   string     `json:"package_name"`
	BeforeVersion string     `json:"before_version"`
	AfterVersion  string     `json:"after_version"`
	AdvisoryID    string     `json:"advisory_id,omitempty"`
	Severity      string     `json:"severity,omitempty"`
	IsSecurity    bool       `json:"is_security"`
	Status        string     `json:"status"`
	InstalledAt   *time.Time `json:"installed_at,omitempty"`
	ExitCode      *int       `json:"exit_code,omitempty"`
	ErrorLog      string     `json:"error_log,omitempty"`
	VerifiedBy    string     `json:"verified_by,omitempty"`
	CreatedAt     time.Time  `json:"created_at"`
	UpdatedAt     time.Time  `json:"updated_at"`
}

type PatchLedger struct {
	Summary PatchSummary    `json:"summary"`
	Patches []PatchEvidence `json:"patches"`
}

type PatchSummary struct {
	Total          int `json:"total"`
	Installed      int `json:"installed"`
	Failed         int `json:"failed"`
	Pending        int `json:"pending"`
	RolledBack     int `json:"rolled_back"`
	Security       int `json:"security"`
	InstalledToday int `json:"installed_last_24h"`
}

type RebootProof struct {
	PendingReboot       bool         `json:"pending_reboot"`
	PendingRebootState  string       `json:"pending_reboot_state"`
	LastRebootCompleted *time.Time   `json:"last_reboot_completed_at,omitempty"`
	KernelBefore        string       `json:"kernel_before,omitempty"`
	KernelCurrent       string       `json:"kernel_current,omitempty"`
	KernelChanged       bool         `json:"kernel_changed"`
	BootID              string       `json:"boot_id,omitempty"`
	PendingSince        *time.Time   `json:"pending_since,omitempty"`
	PendingForHours     float64      `json:"pending_for_hours,omitempty"`
	SLAHours            int          `json:"sla_hours,omitempty"`
	Overdue             bool         `json:"overdue"`
	DeferralCount       int          `json:"deferral_count"`
	DeferredUntil       *time.Time   `json:"deferred_until,omitempty"`
	Events              []AuditEntry `json:"events"`
	EvidenceNote        string       `json:"evidence_note"`
}

type VulnerabilityPosture struct {
	OpenTotal   int              `json:"open_total"`
	KEV         int              `json:"kev_open"`
	Critical    int              `json:"critical_open"`
	High        int              `json:"high_open"`
	Findings    []model.NodeVuln `json:"findings"`
	SummaryNote string           `json:"summary_note"`
}

type Hardening struct {
	Total    int                     `json:"total_checks"`
	Passed   int                     `json:"passed"`
	Failed   int                     `json:"failed"`
	ScorePct float64                 `json:"score_percent"`
	Checks   []model.ComplianceCheck `json:"checks"`
}

type AuditEntry struct {
	ID         int64           `json:"id"`
	CreatedAt  time.Time       `json:"created_at"`
	ActorID    string          `json:"actor_id,omitempty"`
	ActorType  string          `json:"actor_type"`
	Action     string          `json:"action"`
	TargetType string          `json:"target_type,omitempty"`
	TargetID   string          `json:"target_id,omitempty"`
	IPAddress  string          `json:"ip_address,omitempty"`
	Metadata   json.RawMessage `json:"metadata,omitempty"`
}

type ChangeManagement struct {
	FourEyesApprovals []map[string]any `json:"four_eyes_approvals"`
	ChangeTickets     []map[string]any `json:"change_tickets"`
	PolicyNote        string           `json:"policy_note"`
}

type FrameworkMapping struct {
	Framework        string   `json:"framework"`
	FrameworkName    string   `json:"framework_name"`
	ControlID        string   `json:"control_id"`
	ControlTitle     string   `json:"control_title"`
	EvidenceSections []string `json:"evidence_sections"`
	Coverage         string   `json:"coverage"`
	Notes            string   `json:"notes"`
}

const MappingDisclaimer = "Framework mappings organise the recorded evidence against common control themes. They are not a certification, audit opinion or attestation of compliance. Validate applicability, wording and gaps with your auditor before relying on this pack."

type BuildInput struct {
	Node            *model.Node
	AuditLogs       []model.AuditLog
	GeneratedAt     time.Time
	ExpiresAt       time.Time
	GeneratedBy     string
	Note            string
	RetentionDays   int
	ServerVersion   string
	SignerKeyID     string
	FrameworkFilter string
	RebootSLAHours  int
}

func BuildPack(in BuildInput) Pack {
	node := in.Node
	if in.GeneratedAt.IsZero() {
		in.GeneratedAt = time.Now().UTC()
	}
	pack := Pack{
		Format:        Format,
		GeneratedAt:   in.GeneratedAt,
		GeneratedBy:   in.GeneratedBy,
		RetentionDays: in.RetentionDays,
		ExpiresAt:     in.ExpiresAt,
		ServerVersion: in.ServerVersion,
		Scope:         "node",
		Note:          strings.TrimSpace(in.Note),
		Disclaimer:    MappingDisclaimer,
		SignerKeyID:   in.SignerKeyID,
	}
	if node == nil {
		return pack
	}
	pack.Node = NodeEvidence{
		ID: node.ID, Hostname: node.Hostname, FQDN: node.FQDN, OS: node.OSType,
		OSVersion: node.OSVersion, KernelCurrent: node.KernelVersion, KernelBefore: node.KernelBefore,
		Arch: node.Arch, IPAddress: node.IPAddress, MACAddress: node.MACAddress,
		AgentVersion: node.AgentVersion, Virtualization: node.Virtualization, RingID: node.RingID,
		Status: node.Status, PendingReboot: node.PendingReboot, BootID: node.BootID,
		RebootedAt: node.RebootedAt, LastSeen: node.LastSeen,
	}
	// Patch ledger: every patch row with explicit before/target versions and
	// agent verification note for installed rows.
	now := in.GeneratedAt
	today := in.GeneratedAt.Add(-24 * time.Hour)
	summary := PatchSummary{}
	patches := make([]PatchEvidence, 0, len(node.Patches))
	for _, patch := range node.Patches {
		if strings.EqualFold(patch.AdvisoryID, "OPENPATCH-SELFTEST") {
			continue
		}
		ev := PatchEvidence{
			ID: patch.ID, PackageName: patch.PackageName, BeforeVersion: patch.CurrentVersion,
			AfterVersion: patch.TargetVersion, AdvisoryID: patch.AdvisoryID, Severity: patch.Severity,
			IsSecurity: patch.IsSecurity, Status: patch.Status, InstalledAt: patch.InstalledAt,
			ExitCode: patch.ExitCode, ErrorLog: patch.ErrorLog, CreatedAt: patch.CreatedAt, UpdatedAt: patch.UpdatedAt,
		}
		switch strings.ToLower(patch.Status) {
		case "installed":
			summary.Installed++
			ev.VerifiedBy = "agent package-manager version check (installed >= target)"
			if patch.InstalledAt != nil && !patch.InstalledAt.Before(today) && !patch.InstalledAt.After(now) {
				summary.InstalledToday++
			}
		case "failed":
			summary.Failed++
		case "rolled_back":
			summary.RolledBack++
		default:
			summary.Pending++
		}
		if patch.IsSecurity {
			summary.Security++
		}
		summary.Total++
		patches = append(patches, ev)
	}
	pack.PatchLedger = PatchLedger{Summary: summary, Patches: patches}

	// Audit excerpt and reboot / change-management slices.
	entries := make([]AuditEntry, 0, len(in.AuditLogs))
	for _, log := range in.AuditLogs {
		entries = append(entries, AuditEntry{
			ID: log.ID, CreatedAt: log.CreatedAt, ActorID: log.ActorID, ActorType: log.ActorType,
			Action: log.Action, TargetType: log.TargetType, TargetID: log.TargetID,
			IPAddress: log.IPAddress, Metadata: log.Metadata,
		})
	}
	pack.AuditExcerpt = entries
	rebootEvents := []AuditEntry{}
	change := ChangeManagement{
		FourEyesApprovals: []map[string]any{},
		ChangeTickets:     []map[string]any{},
		PolicyNote:        "Ring policy can require a second approver (four-eyes) and a Jira/ServiceNow change ticket for patch pushes, reboots and host restarts. Approved requests, both operator identities, decisions, change tickets and execution outcomes are extracted from audit records below; signed evidence pack integrity protects the excerpt.",
	}
	for _, item := range entries {
		if strings.Contains(item.Action, "reboot") {
			rebootEvents = append(rebootEvents, item)
		}
		if len(item.Metadata) > 0 {
			var meta map[string]any
			if json.Unmarshal(item.Metadata, &meta) == nil {
				if ticket, ok := meta["change_ticket"].(string); ok && strings.TrimSpace(ticket) != "" {
					entry := map[string]any{
						"audit_id": item.ID, "action": item.Action, "created_at": item.CreatedAt,
						"change_ticket": ticket, "actor": item.ActorID,
					}
					for _, key := range []string{"request_action", "approval_id", "requested_by", "approved_by", "success", "summary"} {
						if value, exists := meta[key]; exists {
							entry[key] = value
						}
					}
					change.ChangeTickets = append(change.ChangeTickets, entry)
				}
				if approvedBy, ok := meta["approved_by"]; ok && fmt.Sprint(approvedBy) != "" {
					entry := map[string]any{
						"audit_id": item.ID, "action": item.Action, "created_at": item.CreatedAt,
						"approved_by": approvedBy, "requested_by": meta["requested_by"],
					}
					for _, key := range []string{"change_ticket", "request_action", "approval_id", "decision", "status", "success", "executed_by", "note", "error"} {
						if value, exists := meta[key]; exists {
							entry[key] = value
						}
					}
					change.FourEyesApprovals = append(change.FourEyesApprovals, entry)
				}
			}
		}
	}
	pack.ChangeManagement = change
	state := "pending_reboot=false at pack generation; no reboot marker reported by the agent"
	if node.PendingReboot {
		state = "pending_reboot=true at pack generation; agent reports a reboot marker; completion is not yet evidenced"
	}
	slaHours := in.RebootSLAHours
	if slaHours <= 0 {
		slaHours = 24
	}
	pendingForHours := 0.0
	overdueReboot := false
	if node.PendingReboot && node.PendingRebootSince != nil {
		pendingForHours = in.GeneratedAt.Sub(*node.PendingRebootSince).Hours()
		if pendingForHours < 0 {
			pendingForHours = 0
		}
		notDeferred := node.RebootDeferredUntil == nil || !node.RebootDeferredUntil.After(in.GeneratedAt)
		overdueReboot = pendingForHours > float64(slaHours) && notDeferred
	}
	pack.RebootProof = RebootProof{
		PendingReboot: node.PendingReboot, PendingRebootState: state,
		LastRebootCompleted: node.RebootedAt, KernelBefore: node.KernelBefore,
		KernelCurrent: node.KernelVersion, KernelChanged: node.KernelBefore != "" && node.KernelBefore != node.KernelVersion,
		BootID: node.BootID, PendingSince: node.PendingRebootSince, PendingForHours: pendingForHours,
		SLAHours: slaHours, Overdue: overdueReboot, DeferralCount: node.RebootDeferrals,
		DeferredUntil: node.RebootDeferredUntil, Events: rebootEvents,
		EvidenceNote: "Kernel reboot completion is derived from the agent-reported boot_id changing between inventories; classic reboot-required markers are cleared when the rebooted agent reports back.",
	}

	// Vulnerability posture.
	vp := VulnerabilityPosture{Findings: node.Vulnerabilities, SummaryNote: "Open findings from the local OSV/KEV/EPSS catalog matched to the reported package inventory at pack time."}
	if vp.Findings == nil {
		vp.Findings = []model.NodeVuln{}
	}
	for _, finding := range vp.Findings {
		if finding.Status == "remediated" || finding.Status == "closed" {
			continue
		}
		vp.OpenTotal++
		if finding.IsCisaKEV {
			vp.KEV++
		}
		switch strings.ToLower(finding.Severity) {
		case "critical":
			vp.Critical++
		case "high":
			vp.High++
		}
	}
	pack.VulnerabilityPosture = vp

	// Hardening.
	h := Hardening{Total: len(node.ComplianceChecks), Checks: node.ComplianceChecks}
	if h.Checks == nil {
		h.Checks = []model.ComplianceCheck{}
	}
	for _, check := range h.Checks {
		if check.Status == "pass" {
			h.Passed++
		} else {
			h.Failed++
		}
	}
	if h.Total > 0 {
		h.ScorePct = float64(h.Passed) / float64(h.Total) * 100
	}
	pack.Hardening = h

	pack.Frameworks = frameworkMappings(in.FrameworkFilter)
	return pack
}

func frameworkMappings(filter string) []FrameworkMapping {
	disabled := map[string]bool{}
	for _, part := range strings.Split(strings.ToLower(strings.TrimSpace(filter)), ",") {
		if part != "" && part != "all" {
			disabled[part] = true
		}
	}
	all := []FrameworkMapping{
		{Framework: "rbi_csf", FrameworkName: "RBI Cyber Security Framework (BFSI control themes)", ControlID: "RBI-CSF-PM", ControlTitle: "Patch and vulnerability management", EvidenceSections: []string{"patch_ledger", "vulnerability_posture", "reboot_proof"}, Coverage: "partial", Notes: "Evidence demonstrates patch lifecycle, version verification and open CVE posture; validate control wording with your RBI CSF mapping."},
		{Framework: "rbi_csf", FrameworkName: "RBI Cyber Security Framework (BFSI control themes)", ControlID: "RBI-CSF-CM", ControlTitle: "Change management and approval trail", EvidenceSections: []string{"audit_excerpt", "change_management"}, Coverage: "partial", Notes: "Operator actions are audited; per-ring four-eyes approvals and Jira/ServiceNow change tickets are enforced when enabled and extracted into change_management."},
		{Framework: "rbi_csf", FrameworkName: "RBI Cyber Security Framework (BFSI control themes)", ControlID: "RBI-CSF-LM", ControlTitle: "Logging, monitoring and audit trail", EvidenceSections: []string{"audit_excerpt"}, Coverage: "covered", Notes: "Append-only operator/agent audit rows and export metadata."},
		{Framework: "rbi_csf", FrameworkName: "RBI Cyber Security Framework (BFSI control themes)", ControlID: "RBI-CSF-AM", ControlTitle: "Asset inventory, configuration and resilience", EvidenceSections: []string{"node", "hardening", "reboot_proof"}, Coverage: "partial", Notes: "Endpoint inventory, hardening checks and reboot evidence; CMDB/asset criticality enrichment is on the roadmap."},
		{Framework: "iso_27001", FrameworkName: "ISO/IEC 27001:2022 Annex A", ControlID: "A.8.8", ControlTitle: "Management of technical vulnerabilities", EvidenceSections: []string{"patch_ledger", "vulnerability_posture"}, Coverage: "partial", Notes: "Shows patch timeliness and open vulnerability posture; risk-treatment SLA is a customer policy."},
		{Framework: "iso_27001", FrameworkName: "ISO/IEC 27001:2022 Annex A", ControlID: "A.8.9", ControlTitle: "Configuration management", EvidenceSections: []string{"node", "hardening"}, Coverage: "partial", Notes: "CIS-aligned checks from the endpoint; full configuration baseline/change control needs customer policy."},
		{Framework: "iso_27001", FrameworkName: "ISO/IEC 27001:2022 Annex A", ControlID: "A.8.32", ControlTitle: "Change management", EvidenceSections: []string{"change_management", "audit_excerpt"}, Coverage: "partial", Notes: "Audited operator actions with per-ring four-eyes approvals and Jira/ServiceNow ticket references extracted into change_management."},
		{Framework: "iso_27001", FrameworkName: "ISO/IEC 27001:2022 Annex A", ControlID: "A.8.15", ControlTitle: "Logging", EvidenceSections: []string{"audit_excerpt", "reboot_proof"}, Coverage: "covered", Notes: "Append-only audit excerpt and signed pack integrity."},
		{Framework: "pci_dss", FrameworkName: "PCI DSS v4.0", ControlID: "6.3.3", ControlTitle: "All system components protected from known vulnerabilities; patches installed", EvidenceSections: []string{"patch_ledger", "vulnerability_posture", "reboot_proof"}, Coverage: "partial", Notes: "Patch ledger with before/after verification and reboot completion; customer determines risk ranking/installation timeframe."},
		{Framework: "pci_dss", FrameworkName: "PCI DSS v4.0", ControlID: "2.2", ControlTitle: "Configuration standards for system components", EvidenceSections: []string{"hardening", "node"}, Coverage: "partial", Notes: "CIS-aligned checks and inventory; baseline sign-off belongs to the customer."},
		{Framework: "pci_dss", FrameworkName: "PCI DSS v4.0", ControlID: "6.5", ControlTitle: "Changes to all system components managed securely", EvidenceSections: []string{"change_management", "audit_excerpt"}, Coverage: "partial", Notes: "Change evidence, approval identities, decisions and ticket references are linked through the audit trail in change_management."},
		{Framework: "pci_dss", FrameworkName: "PCI DSS v4.0", ControlID: "10.2", ControlTitle: "Audit logs recorded and protected", EvidenceSections: []string{"audit_excerpt"}, Coverage: "covered", Notes: "Append-only audit excerpt included and protected by the signed pack."},
	}
	if len(disabled) == 0 {
		return all
	}
	out := make([]FrameworkMapping, 0, len(all))
	for _, item := range all {
		if !disabled[item.Framework] {
			out = append(out, item)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Framework != out[j].Framework {
			return out[i].Framework < out[j].Framework
		}
		return out[i].ControlID < out[j].ControlID
	})
	return out
}

// RenderHTML produces a self-contained printable report (use browser Print / Save as PDF).
func RenderHTML(pack Pack, envelope Envelope) string {
	var b strings.Builder
	esc := html.EscapeString
	b.WriteString("<!doctype html><html><head><meta charset='utf-8'><title>OpenPatch evidence pack</title>")
	b.WriteString("<style>body{font:12px/1.45 system-ui,Segoe UI,Arial,sans-serif;color:#172033;margin:32px;}h1{font-size:22px;margin:0 0 4px;}h2{font-size:15px;margin:22px 0 6px;border-bottom:1px solid #d9e0ea;padding-bottom:3px;}table{width:100%;border-collapse:collapse;margin:6px 0 14px;}th,td{border:1px solid #d9e0ea;padding:4px 6px;text-align:left;vertical-align:top;font-size:10.5px;}th{background:#f4f7fb;}.muted{color:#667085;}.pill{display:inline-block;padding:1px 6px;border:1px solid #cfd7e3;border-radius:9px;font-size:10px;}.box{border:1px solid #d9e0ea;border-radius:8px;padding:10px 12px;margin:8px 0;}code{font-family:ui-monospace,Menlo,monospace;font-size:10px;word-break:break-all;}@media print{body{margin:12mm;}}</style></head><body>")
	b.WriteString("<h1>OpenPatch evidence pack</h1>")
	b.WriteString("<div class='muted'>" + esc(pack.Format) + " · generated " + esc(pack.GeneratedAt.UTC().Format(time.RFC3339)) + " by " + esc(pack.GeneratedBy) + " · expires " + esc(pack.ExpiresAt.UTC().Format(time.RFC3339)) + "</div>")
	b.WriteString("<div class='box'><b>Mapping disclaimer:</b> " + esc(pack.Disclaimer) + "</div>")
	b.WriteString("<h2>Endpoint</h2><table><tbody>")
	for _, row := range [][2]string{{"Hostname", pack.Node.Hostname}, {"FQDN", pack.Node.FQDN}, {"OS", pack.Node.OS + " " + pack.Node.OSVersion}, {"Kernel", pack.Node.KernelCurrent}, {"Kernel before", pack.Node.KernelBefore}, {"Arch", pack.Node.Arch}, {"IP", pack.Node.IPAddress}, {"MAC", pack.Node.MACAddress}, {"Agent", pack.Node.AgentVersion}, {"Virtualization", pack.Node.Virtualization}, {"Ring", pack.Node.RingID}, {"Status", pack.Node.Status}, {"Pending reboot", fmt.Sprintf("%v", pack.Node.PendingReboot)}, {"Boot id", pack.Node.BootID}} {
		b.WriteString("<tr><th style='width:140px'>" + esc(row[0]) + "</th><td>" + esc(row[1]) + "</td></tr>")
	}
	b.WriteString("</tbody></table>")
	b.WriteString("<h2>Patch ledger (before → after proof)</h2>")
	b.WriteString(fmt.Sprintf("<div class='box'>Total %d · installed %d · failed %d · pending %d · rolled back %d · security %d · installed last 24h %d</div>", pack.PatchLedger.Summary.Total, pack.PatchLedger.Summary.Installed, pack.PatchLedger.Summary.Failed, pack.PatchLedger.Summary.Pending, pack.PatchLedger.Summary.RolledBack, pack.PatchLedger.Summary.Security, pack.PatchLedger.Summary.InstalledToday))
	b.WriteString("<table><thead><tr><th>Package</th><th>Before</th><th>After/target</th><th>Status</th><th>Installed at</th><th>Verification / output</th></tr></thead><tbody>")
	limit := len(pack.PatchLedger.Patches)
	if limit > 200 {
		limit = 200
	}
	for _, patch := range pack.PatchLedger.Patches[:limit] {
		installed := ""
		if patch.InstalledAt != nil {
			installed = patch.InstalledAt.UTC().Format(time.RFC3339)
		}
		b.WriteString("<tr><td>" + esc(patch.PackageName) + "<br><span class='muted'>" + esc(patch.AdvisoryID) + "</span></td><td>" + esc(patch.BeforeVersion) + "</td><td>" + esc(patch.AfterVersion) + "</td><td>" + esc(patch.Status) + "</td><td>" + esc(installed) + "</td><td>" + esc(patch.VerifiedBy) + " " + esc(patch.ErrorLog) + "</td></tr>")
	}
	b.WriteString("</tbody></table>")
	if len(pack.PatchLedger.Patches) > limit {
		b.WriteString(fmt.Sprintf("<div class='muted'>Showing first %d of %d patches; full ledger is in the signed JSON.</div>", limit, len(pack.PatchLedger.Patches)))
	}
	b.WriteString("<h2>Reboot proof (pending vs completed)</h2><div class='box'>" + esc(pack.RebootProof.PendingRebootState) + "<br>Last completed: " + esc(timeText(pack.RebootProof.LastRebootCompleted)) + " · kernel " + esc(pack.RebootProof.KernelBefore) + " → " + esc(pack.RebootProof.KernelCurrent) + " · boot id " + esc(pack.RebootProof.BootID) + "<br><span class='muted'>" + esc(pack.RebootProof.EvidenceNote) + "</span></div>")
	if len(pack.RebootProof.Events) > 0 {
		b.WriteString("<table><thead><tr><th>Time</th><th>Action</th><th>Actor</th><th>Metadata</th></tr></thead><tbody>")
		for _, ev := range pack.RebootProof.Events {
			b.WriteString("<tr><td>" + esc(ev.CreatedAt.UTC().Format(time.RFC3339)) + "</td><td>" + esc(ev.Action) + "</td><td>" + esc(ev.ActorID) + "</td><td><code>" + esc(string(ev.Metadata)) + "</code></td></tr>")
		}
		b.WriteString("</tbody></table>")
	}
	b.WriteString("<h2>Vulnerability posture</h2><div class='box'>" + fmt.Sprintf("Open %d · KEV %d · Critical %d · High %d", pack.VulnerabilityPosture.OpenTotal, pack.VulnerabilityPosture.KEV, pack.VulnerabilityPosture.Critical, pack.VulnerabilityPosture.High) + "<br><span class='muted'>" + esc(pack.VulnerabilityPosture.SummaryNote) + "</span></div>")
	b.WriteString("<table><thead><tr><th>CVE</th><th>Severity</th><th>CVSS</th><th>EPSS</th><th>KEV</th><th>Status</th></tr></thead><tbody>")
	vlimit := len(pack.VulnerabilityPosture.Findings)
	if vlimit > 100 {
		vlimit = 100
	}
	for _, v := range pack.VulnerabilityPosture.Findings[:vlimit] {
		b.WriteString(fmt.Sprintf("<tr><td>%s</td><td>%s</td><td>%.1f</td><td>%.3f</td><td>%v</td><td>%s</td></tr>", esc(v.CVEID), esc(v.Severity), v.CVSSV3Score, v.EPSSScore, v.IsCisaKEV, esc(v.Status)))
	}
	b.WriteString("</tbody></table>")
	b.WriteString("<h2>Hardening</h2><div class='box'>" + fmt.Sprintf("Score %.1f%% · passed %d · failed %d · total %d", pack.Hardening.ScorePct, pack.Hardening.Passed, pack.Hardening.Failed, pack.Hardening.Total) + "</div>")
	b.WriteString("<table><thead><tr><th>Check</th><th>Status</th><th>Evidence</th></tr></thead><tbody>")
	for _, c := range pack.Hardening.Checks {
		b.WriteString("<tr><td>" + esc(c.Title) + "<br><span class='muted'>" + esc(c.CheckID) + "</span></td><td>" + esc(c.Status) + "</td><td>" + esc(c.Evidence) + "</td></tr>")
	}
	b.WriteString("</tbody></table>")
	b.WriteString("<h2>Framework mapping</h2><table><thead><tr><th>Framework</th><th>Control</th><th>Title</th><th>Coverage</th><th>Evidence sections</th></tr></thead><tbody>")
	for _, fw := range pack.Frameworks {
		b.WriteString("<tr><td>" + esc(fw.FrameworkName) + "</td><td>" + esc(fw.ControlID) + "</td><td>" + esc(fw.ControlTitle) + "</td><td>" + esc(fw.Coverage) + "</td><td>" + esc(strings.Join(fw.EvidenceSections, ", ")) + "</td></tr>")
	}
	b.WriteString("</tbody></table>")
	b.WriteString("<h2>Change management / approvals</h2><div class='box'>" + esc(pack.ChangeManagement.PolicyNote) + "<br>Recorded approvals: " + fmt.Sprintf("%d", len(pack.ChangeManagement.FourEyesApprovals)) + " · change tickets: " + fmt.Sprintf("%d", len(pack.ChangeManagement.ChangeTickets)) + "</div>")
	b.WriteString("<h2>Integrity</h2><div class='box'>Format: " + esc(envelope.Format) + "<br>Signer key: <code>" + esc(envelope.KeyID) + "</code><br>Payload SHA-256: <code>" + esc(envelope.PayloadSHA256) + "</code><br>Signature: <code>" + esc(envelope.Signature) + "</code></div>")
	b.WriteString("<h2>Audit excerpt</h2><table><thead><tr><th>Time</th><th>Actor</th><th>Action</th><th>Target</th></tr></thead><tbody>")
	for _, ev := range pack.AuditExcerpt {
		b.WriteString("<tr><td>" + esc(ev.CreatedAt.UTC().Format(time.RFC3339)) + "</td><td>" + esc(ev.ActorID) + " (" + esc(ev.ActorType) + ")</td><td>" + esc(ev.Action) + "</td><td>" + esc(ev.TargetID) + "</td></tr>")
	}
	b.WriteString("</tbody></table></body></html>")
	return b.String()
}

func timeText(value *time.Time) string {
	if value == nil {
		return "unknown"
	}
	return value.UTC().Format(time.RFC3339)
}

// VerifyEnvelope verifies the signature and payload hash offline.
func VerifyEnvelope(env Envelope, publicKeyBase64 string) error {
	if env.Format != Format {
		return fmt.Errorf("unsupported evidence format %q", env.Format)
	}
	if publicKeyBase64 == "" {
		publicKeyBase64 = env.PublicKey
	}
	if env.PublicKey != "" && publicKeyBase64 != "" && env.PublicKey != publicKeyBase64 {
		return fmt.Errorf("envelope public key does not match the trusted key")
	}
	// The payload was signed as compact canonical JSON. Compact again so a pack
	// whose outer JSON was re-indented by an editor/tool still verifies.
	var compact bytes.Buffer
	if err := json.Compact(&compact, env.Payload); err != nil {
		return fmt.Errorf("payload is not valid JSON: %w", err)
	}
	payload := compact.Bytes()
	if err := VerifyBytes(payload, env.Signature, publicKeyBase64); err != nil {
		return err
	}
	if env.PayloadSHA256 != "" && SHA256Hex(payload) != env.PayloadSHA256 {
		return fmt.Errorf("payload sha256 does not match")
	}
	return nil
}
