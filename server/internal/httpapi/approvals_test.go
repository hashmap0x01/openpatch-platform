package httpapi

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/openpatch/server/internal/model"
	"github.com/openpatch/server/internal/store"
)

func TestChangeTicketForRequiresTicketWhenRingPolicyAsks(t *testing.T) {
	api := &API{}
	rec := httptest.NewRecorder()
	policy := &store.ApprovalPolicy{RingName: "Production", RequireChangeTicket: true}
	if _, ok := api.changeTicketFor(rec, policy, "   "); ok {
		t.Fatal("blank ticket must be refused when the ring requires one")
	}
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "change_ticket_required") {
		t.Fatalf("unexpected response: code=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	ticket, ok := api.changeTicketFor(rec, policy, "  https://jira.example/browse/CHG-123  ")
	if !ok || ticket != "https://jira.example/browse/CHG-123" {
		t.Fatalf("valid ticket not accepted/trimmed: ok=%v ticket=%q", ok, ticket)
	}
	if _, ok := api.changeTicketFor(httptest.NewRecorder(), policy, strings.Repeat("x", 501)); ok {
		t.Fatal("over-long ticket must be refused")
	}
}

func TestGateSecondApprovalNoopWithoutPolicy(t *testing.T) {
	api := &API{}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/", nil)
	if api.gateSecondApproval(rec, req, nil, "patch.push", "summary", "", "", nil, "a", "127.0.0.1") {
		t.Fatal("nil policy must not gate")
	}
	if api.gateSecondApproval(rec, req, &store.ApprovalPolicy{RequireSecondApproval: false}, "patch.push", "summary", "", "", nil, "a", "127.0.0.1") {
		t.Fatal("disabled policy must not gate")
	}
}

func TestValidateRingUpdateChangeControl(t *testing.T) {
	update := model.RingUpdate{Name: "Prod"}
	if err := normalizeRingUpdate(&update, true, false); err != nil {
		t.Fatalf("normalize ring: %v", err)
	}
	if update.RequireSecondApproval != nil || update.RequireChangeTicket != nil {
		t.Fatal("unset change-control flags must remain nil so create defaults apply and PATCH preserves values")
	}
	yes, no := true, false
	update = model.RingUpdate{Name: "Prod", RequireSecondApproval: &yes, RequireChangeTicket: &no}
	if err := normalizeRingUpdate(&update, true, false); err != nil {
		t.Fatalf("normalize ring: %v", err)
	}
	if update.RequireSecondApproval == nil || !*update.RequireSecondApproval || update.RequireChangeTicket == nil || *update.RequireChangeTicket {
		t.Fatal("change-control flags were not preserved")
	}
}

func TestValidateRingUpdateRebootPolicy(t *testing.T) {
	bad := model.RingUpdate{Name: "Prod", RebootWindowCron: "not a cron"}
	if err := normalizeRingUpdate(&bad, true, false); err == nil {
		t.Fatal("invalid reboot window cron accepted")
	}
	tooLong := model.RingUpdate{Name: "Prod", RebootSLAHours: 169}
	if err := normalizeRingUpdate(&tooLong, true, false); err == nil {
		t.Fatal("reboot SLA above 168h accepted")
	}
	ok := model.RingUpdate{Name: "Prod", RebootWindowCron: "0 3 * * 0", RebootSLAHours: 12}
	if err := normalizeRingUpdate(&ok, true, false); err != nil {
		t.Fatalf("valid reboot policy rejected: %v", err)
	}
	created := model.RingUpdate{Name: "Prod"}
	if err := normalizeRingUpdate(&created, true, false); err != nil || created.RebootSLAHours != 24 {
		t.Fatalf("default reboot SLA not 24: %+v err=%v", created, err)
	}
}

func TestValidateRingUpdateClearRebootWindow(t *testing.T) {
	update := model.RingUpdate{Name: "Prod"}
	if err := normalizeRingUpdate(&update, false, false); err != nil {
		t.Fatalf("empty reboot window must be accepted to clear/fallback: %v", err)
	}
	if update.RebootWindowCron != "" {
		t.Fatalf("empty reboot window changed: %q", update.RebootWindowCron)
	}
}
