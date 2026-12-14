package metrics

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func TestRegistryWritesCountersHistogramAndGauges(t *testing.T) {
	registry := New()
	finish := registry.RequestStarted("GET")
	finish(200, 12*time.Millisecond)
	finish = registry.RequestStarted("GET")
	finish(500, 2*time.Second)
	finish = registry.RequestStarted("POST")
	finish(201, 300*time.Millisecond)

	var out bytes.Buffer
	registry.Write(&out, "9.9.9", []Gauge{
		{Name: "openpatch_nodes_total", Help: "Nodes.", Value: 128},
		{Name: "openpatch_database_up", Value: 1},
	})
	body := out.String()

	for _, want := range []string{
		`openpatch_build_info{version="9.9.9"} 1`,
		`openpatch_http_requests_total{method="GET",status="200"} 1`,
		`openpatch_http_requests_total{method="GET",status="500"} 1`,
		`openpatch_http_requests_total{method="POST",status="201"} 1`,
		`openpatch_http_in_flight_requests 0`,
		`openpatch_http_request_duration_seconds_count{method="GET"} 2`,
		`openpatch_http_request_duration_seconds_bucket{method="GET",le="0.025"} 1`,
		`openpatch_nodes_total 128`,
		`openpatch_database_up 1`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("scrape is missing %q\n%s", want, body)
		}
	}
	if strings.Contains(body, "openpatch_nodes_total 128.0") {
		t.Errorf("gauges should not print a trailing .0\n%s", body)
	}
}

func TestInFlightReturnsToZero(t *testing.T) {
	registry := New()
	first := registry.RequestStarted("GET")
	second := registry.RequestStarted("POST")
	first(200, time.Millisecond)
	second(200, time.Millisecond)

	var out bytes.Buffer
	registry.Write(&out, "test", nil)
	if !strings.Contains(out.String(), "openpatch_http_in_flight_requests 0") {
		t.Fatalf("in-flight gauge did not return to zero:\n%s", out.String())
	}
}
