package evidence

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/openpatch/server/internal/model"
)

func TestSignerEnvelopeVerifiesAndRejectsTamper(t *testing.T) {
	dir := t.TempDir()
	signer, err := LoadOrCreate(dir)
	if err != nil {
		t.Fatal(err)
	}
	// Reloading the same directory must keep the same key.
	again, err := LoadOrCreate(dir)
	if err != nil {
		t.Fatal(err)
	}
	if signer.KeyID != again.KeyID || signer.PublicBase64 != again.PublicBase64 {
		t.Fatal("signer key changed after reload")
	}
	node := &model.Node{
		ID: "node-1", Hostname: "web-1", OSType: "linux", KernelVersion: "6.8.0",
		KernelBefore: "6.1.0", BootID: "boot-b", PendingReboot: false,
		RebootedAt: ptrTime(time.Now().Add(-time.Hour)),
		Patches: []model.Patch{
			{ID: "p1", PackageName: "openssl", CurrentVersion: "3.0.1", TargetVersion: "3.0.2", Status: "installed", IsSecurity: true, InstalledAt: ptrTime(time.Now())},
			{ID: "p2", PackageName: "curl", CurrentVersion: "8.0", TargetVersion: "8.1", Status: "failed", ErrorLog: "mirror old"},
		},
		Vulnerabilities:  []model.NodeVuln{{CVEID: "CVE-2026-0001", CVSSV3Score: 9.8, EPSSScore: 0.9, Severity: "critical", IsCisaKEV: true, Status: "open"}},
		ComplianceChecks: []model.ComplianceCheck{{CheckID: "ssh_root", Title: "SSH root login disabled", Status: "pass"}},
	}
	now := time.Now().UTC()
	pack := BuildPack(BuildInput{
		Node: node, AuditLogs: []model.AuditLog{
			{ID: 1, Action: "node.reboot_completed", ActorType: "system", CreatedAt: now, Metadata: json.RawMessage(`{"change_ticket":"CHG-42","approved_by":"ops-lead"}`)},
		},
		GeneratedAt: now, ExpiresAt: now.AddDate(0, 0, 365), GeneratedBy: "admin@example.com",
		RetentionDays: 365, ServerVersion: "0.4.5", SignerKeyID: signer.KeyID,
	})
	if pack.PatchLedger.Summary.Installed != 1 || pack.PatchLedger.Summary.Failed != 1 {
		t.Fatalf("unexpected patch summary: %+v", pack.PatchLedger.Summary)
	}
	if pack.RebootProof.PendingReboot || !pack.RebootProof.KernelChanged || len(pack.RebootProof.Events) != 1 {
		t.Fatalf("unexpected reboot proof: %+v", pack.RebootProof)
	}
	if pack.VulnerabilityPosture.OpenTotal != 1 || pack.VulnerabilityPosture.KEV != 1 {
		t.Fatalf("unexpected vulnerability posture: %+v", pack.VulnerabilityPosture)
	}
	if pack.Hardening.Passed != 1 || pack.Hardening.ScorePct != 100 {
		t.Fatalf("unexpected hardening: %+v", pack.Hardening)
	}
	if len(pack.ChangeManagement.ChangeTickets) != 1 || len(pack.ChangeManagement.FourEyesApprovals) != 1 {
		t.Fatalf("change management did not capture audit metadata: %+v", pack.ChangeManagement)
	}
	if pack.ChangeManagement.FourEyesApprovals[0]["change_ticket"] != "CHG-42" ||
		pack.ChangeManagement.ChangeTickets[0]["approved_by"] != "ops-lead" {
		t.Fatalf("approval and ticket were not cross-linked: %+v", pack.ChangeManagement)
	}
	if strings.Contains(pack.ChangeManagement.PolicyNote, "P1.4") {
		t.Fatalf("policy note still describes approvals as planned: %s", pack.ChangeManagement.PolicyNote)
	}
	frameworks := map[string]bool{}
	for _, fw := range pack.Frameworks {
		frameworks[fw.Framework] = true
	}
	for _, required := range []string{"rbi_csf", "iso_27001", "pci_dss"} {
		if !frameworks[required] {
			t.Fatalf("framework %s missing from mapping", required)
		}
	}
	env, body, err := signer.SignEnvelope(pack)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyEnvelope(env, signer.PublicBase64); err != nil {
		t.Fatalf("valid pack failed verification: %v", err)
	}
	if err := VerifyEnvelope(env, ""); err != nil {
		t.Fatalf("embedded public key verification failed: %v", err)
	}
	// Tampered payload must fail.
	env.Payload = json.RawMessage(strings.Replace(string(env.Payload), `"web-1"`, `"web-2"`, 1))
	if err := VerifyEnvelope(env, signer.PublicBase64); err == nil {
		t.Fatal("tampered payload verified")
	}
	// Wrong trusted key must fail.
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	otherEnv, _, err := signer.SignEnvelope(pack)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyEnvelope(otherEnv, base64.StdEncoding.EncodeToString(otherPub)); err == nil {
		t.Fatal("pack verified with the wrong key")
	}
	if len(body) == 0 || !strings.Contains(string(body), "openpatch-evidence-pack/v1") {
		t.Fatal("signed body is empty or malformed")
	}
	// Round-trip the serialized file the way download/verify does.
	var parsed Envelope
	if err := json.Unmarshal(body, &parsed); err != nil {
		t.Fatalf("serialized envelope is not valid JSON: %v", err)
	}
	if err := VerifyEnvelope(parsed, ""); err != nil {
		t.Fatalf("serialized envelope failed verification: %v", err)
	}
	// Re-indenting the file must still verify (payload compaction).
	indented, err := json.MarshalIndent(parsed, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	var reparsed Envelope
	if err := json.Unmarshal(indented, &reparsed); err != nil {
		t.Fatal(err)
	}
	if err := VerifyEnvelope(reparsed, ""); err != nil {
		t.Fatalf("indented envelope failed verification: %v", err)
	}
}

func ptrTime(t time.Time) *time.Time { return &t }
