package httpapi

import (
	"testing"

	"github.com/openpatch/server/internal/model"
)

func TestValidateHealthProbeKinds(t *testing.T) {
	good := []model.HealthProbe{
		{Name: "nginx unit", Kind: "systemd-active", Target: "nginx.service", TimeoutSeconds: 10},
		{Name: "app process", Kind: "process-alive", Target: "gunicorn", TimeoutSeconds: 5},
		{Name: "web port", Kind: "tcp-port", Target: "127.0.0.1:8080", TimeoutSeconds: 3, Retries: 2},
		{Name: "health", Kind: "http-get", Target: "http://127.0.0.1:8080/healthz", Expected: "ok", TimeoutSeconds: 5},
	}
	for _, p := range good {
		p := p
		if err := ValidateHealthProbe(&p); err != nil {
			t.Fatalf("valid %s probe rejected: %v", p.Kind, err)
		}
	}
	// Default timeout applied when omitted.
	def := model.HealthProbe{Name: "unit", Kind: "systemd-active", Target: "sshd.service"}
	if err := ValidateHealthProbe(&def); err != nil || def.TimeoutSeconds != 10 {
		t.Fatalf("default timeout not applied: %+v err=%v", def, err)
	}
}

func TestValidateHealthProbeRejectsInjectionAndBadInput(t *testing.T) {
	bad := []model.HealthProbe{
		{Name: "x", Kind: "command", Target: "/bin/sh -c id"},
		{Name: "x", Kind: "systemd-active", Target: "nginx.service; rm -rf /"},
		{Name: "x", Kind: "systemd-active", Target: "nginx.service", Expected: "active"},
		{Name: "x", Kind: "process-alive", Target: "/usr/bin/nginx"},
		{Name: "x", Kind: "tcp-port", Target: "localhost"},
		{Name: "x", Kind: "tcp-port", Target: "localhost:70000"},
		{Name: "x", Kind: "http-get", Target: "file:///etc/passwd"},
		{Name: "x", Kind: "http-get", Target: "http://"},
		{Name: "bad;name", Kind: "systemd-active", Target: "nginx.service"},
		{Name: "x", Kind: "systemd-active", Target: "nginx.service", TimeoutSeconds: 61},
		{Name: "x", Kind: "systemd-active", Target: "nginx.service", Retries: 6},
	}
	for i, p := range bad {
		p := p
		if err := ValidateHealthProbe(&p); err == nil {
			t.Fatalf("case %d accepted but must be rejected: %+v", i, p)
		}
	}
}

func TestAutoRollbackRequiresTransactional(t *testing.T) {
	yes, no := true, false
	// Create: auto_rollback alone is rejected.
	create := model.RingUpdate{Name: "r", AutoApproveSeverity: "critical", MaintenanceWindowCron: "0 2 * * 6", AutoRollback: &yes}
	if err := normalizeRingUpdate(&create, true, false); err == nil {
		t.Fatal("create with auto_rollback and no transactional must be rejected")
	}
	// Update that leaves transactional unchanged while stored value is false: rejected.
	upd := model.RingUpdate{Name: "r", AutoApproveSeverity: "critical", MaintenanceWindowCron: "0 2 * * 6", AutoRollback: &yes}
	if err := normalizeRingUpdate(&upd, false, false); err == nil {
		t.Fatal("update enabling auto_rollback on a non-transactional ring must be rejected")
	}
	// Update that leaves transactional unchanged while stored value is true: allowed.
	ok := model.RingUpdate{Name: "r", AutoApproveSeverity: "critical", MaintenanceWindowCron: "0 2 * * 6", AutoRollback: &yes}
	if err := normalizeRingUpdate(&ok, false, true); err != nil {
		t.Fatalf("auto_rollback on a transactional ring rejected: %v", err)
	}
	// Explicit transactional=false with auto_rollback=true: rejected even if stored was true.
	bad := model.RingUpdate{Name: "r", AutoApproveSeverity: "critical", MaintenanceWindowCron: "0 2 * * 6", AutoRollback: &yes, Transactional: &no}
	if err := normalizeRingUpdate(&bad, false, true); err == nil {
		t.Fatal("transactional=false with auto_rollback=true must be rejected")
	}
	// Turning auto_rollback off is always allowed.
	off := model.RingUpdate{Name: "r", AutoApproveSeverity: "critical", MaintenanceWindowCron: "0 2 * * 6", AutoRollback: &no}
	if err := normalizeRingUpdate(&off, false, false); err != nil {
		t.Fatalf("disabling auto_rollback rejected: %v", err)
	}
}
