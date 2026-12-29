package tasks

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/openpatch/agent/internal/client"
)

func TestParseProbesReadsEmbeddedDefinitions(t *testing.T) {
	task := client.Task{Payload: json.RawMessage(`{"package":"nginx","probes":[{"name":"web","kind":"tcp-port","target":"127.0.0.1:1","timeout_seconds":1}]}`)}
	got := parseProbes(task)
	if len(got) != 1 || got[0].Kind != "tcp-port" || got[0].Name != "web" {
		t.Fatalf("unexpected probes %+v", got)
	}
}

func TestParseProbesIgnoresMissingOrMalformedPayload(t *testing.T) {
	for _, p := range []string{"", `{}`, `not json`, `{"probes":"oops"}`} {
		task := client.Task{Payload: json.RawMessage(p)}
		if got := parseProbes(task); len(got) != 0 {
			t.Fatalf("payload %q should yield no probes, got %+v", p, got)
		}
	}
}

// A successful install with a failing probe must be reported as failed, with
// the probe outcome in the output. This is the gate the ring failure budget uses.
func TestFailingProbeFailsSucceededInstall(t *testing.T) {
	task := client.Task{Payload: json.RawMessage(`{"probes":[{"name":"closed","kind":"tcp-port","target":"127.0.0.1:1","timeout_seconds":1}]}`)}
	res := applyProbes(context.Background(), task, Result{Status: "succeeded", Output: "installed"})
	if res.Status != "failed" {
		t.Fatalf("a failed probe must fail the task, got %s", res.Status)
	}
	if !strings.Contains(res.Output, "probe closed") || !strings.Contains(res.Output, "FAIL") {
		t.Fatalf("probe outcome missing from output: %s", res.Output)
	}
}

// With no probes in the payload the install result must pass through unchanged.
func TestNoProbesLeavesResultUnchanged(t *testing.T) {
	res := applyProbes(context.Background(), client.Task{}, Result{Status: "succeeded", Output: "installed"})
	if res.Status != "succeeded" || strings.Contains(res.Output, "health probes") {
		t.Fatalf("no probes must leave the result unchanged: %+v", res)
	}
}
