// Package metrics exposes a small, dependency-free Prometheus text endpoint.
//
// It deliberately keeps labels bounded: method and status class for request
// counters, method for the latency histogram, and a fixed set of fleet gauges
// supplied by the handler that owns the database query. That is enough for
// latency, error-rate and fleet-size dashboards without turning node IDs or
// CVE IDs into unbounded label values.
package metrics

import (
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

var durationBuckets = []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10}

type duration struct {
	buckets []uint64
	sum     float64
	count   uint64
}

// Registry holds counters and histograms for one server process.
type Registry struct {
	mu        sync.Mutex
	started   time.Time
	requests  map[string]map[string]uint64 // method -> status -> count
	durations map[string]*duration
	inFlight  int64
}

// New returns a registry whose start time is now.
func New() *Registry {
	return &Registry{
		started:   time.Now(),
		requests:  make(map[string]map[string]uint64),
		durations: make(map[string]*duration),
	}
}

// RequestStarted marks one request in flight and returns a function that
// records it once the response status and elapsed time are known.
func (r *Registry) RequestStarted(method string) func(status int, elapsed time.Duration) {
	r.mu.Lock()
	r.inFlight++
	r.mu.Unlock()
	return func(status int, elapsed time.Duration) {
		seconds := elapsed.Seconds()
		r.mu.Lock()
		r.inFlight--
		if r.inFlight < 0 {
			r.inFlight = 0
		}
		byStatus := r.requests[method]
		if byStatus == nil {
			byStatus = make(map[string]uint64)
			r.requests[method] = byStatus
		}
		byStatus[strconv.Itoa(status)]++
		hist := r.durations[method]
		if hist == nil {
			hist = &duration{buckets: make([]uint64, len(durationBuckets))}
			r.durations[method] = hist
		}
		for i, upper := range durationBuckets {
			if seconds <= upper {
				hist.buckets[i]++
			}
		}
		hist.sum += seconds
		hist.count++
		r.mu.Unlock()
	}
}

// Gauge is one named value included in the scrape output.
type Gauge struct {
	Name  string
	Help  string
	Value float64
}

// Write emits the Prometheus text exposition format (version 0.0.4).
func (r *Registry) Write(w io.Writer, version string, gauges []Gauge) {
	r.mu.Lock()
	methods := make([]string, 0, len(r.requests))
	for method := range r.requests {
		methods = append(methods, method)
	}
	sort.Strings(methods)
	requests := make(map[string]map[string]uint64, len(r.requests))
	for method, byStatus := range r.requests {
		copied := make(map[string]uint64, len(byStatus))
		for status, count := range byStatus {
			copied[status] = count
		}
		requests[method] = copied
	}
	durations := make(map[string]duration, len(r.durations))
	for method, hist := range r.durations {
		durations[method] = duration{
			buckets: append([]uint64(nil), hist.buckets...),
			sum:     hist.sum,
			count:   hist.count,
		}
	}
	inFlight := r.inFlight
	started := r.started
	r.mu.Unlock()

	fmt.Fprintln(w, "# HELP openpatch_build_info Build identity of this server.")
	fmt.Fprintln(w, "# TYPE openpatch_build_info gauge")
	fmt.Fprintf(w, "openpatch_build_info{version=%q} 1\n", version)

	fmt.Fprintln(w, "# HELP openpatch_uptime_seconds Seconds since the server process started.")
	fmt.Fprintln(w, "# TYPE openpatch_uptime_seconds gauge")
	fmt.Fprintf(w, "openpatch_uptime_seconds %.0f\n", time.Since(started).Seconds())

	fmt.Fprintln(w, "# HELP openpatch_http_in_flight_requests Requests currently being served.")
	fmt.Fprintln(w, "# TYPE openpatch_http_in_flight_requests gauge")
	fmt.Fprintf(w, "openpatch_http_in_flight_requests %d\n", inFlight)

	fmt.Fprintln(w, "# HELP openpatch_http_requests_total HTTP requests by method and final status.")
	fmt.Fprintln(w, "# TYPE openpatch_http_requests_total counter")
	for _, method := range methods {
		statuses := make([]string, 0, len(requests[method]))
		for status := range requests[method] {
			statuses = append(statuses, status)
		}
		sort.Strings(statuses)
		for _, status := range statuses {
			fmt.Fprintf(w, "openpatch_http_requests_total{method=%q,status=%q} %d\n",
				method, status, requests[method][status])
		}
	}

	fmt.Fprintln(w, "# HELP openpatch_http_request_duration_seconds HTTP request latency by method.")
	fmt.Fprintln(w, "# TYPE openpatch_http_request_duration_seconds histogram")
	for _, method := range methods {
		hist, ok := durations[method]
		if !ok {
			continue
		}
		for i, upper := range durationBuckets {
			fmt.Fprintf(w, "openpatch_http_request_duration_seconds_bucket{method=%q,le=%q} %d\n",
				method, trimFloat(upper), hist.buckets[i])
		}
		fmt.Fprintf(w, "openpatch_http_request_duration_seconds_bucket{method=%q,le=\"+Inf\"} %d\n",
			method, hist.count)
		fmt.Fprintf(w, "openpatch_http_request_duration_seconds_sum{method=%q} %s\n",
			method, trimFloat(hist.sum))
		fmt.Fprintf(w, "openpatch_http_request_duration_seconds_count{method=%q} %d\n",
			method, hist.count)
	}

	for _, gauge := range gauges {
		if gauge.Name == "" {
			continue
		}
		if gauge.Help != "" {
			fmt.Fprintf(w, "# HELP %s %s\n", gauge.Name, gauge.Help)
			fmt.Fprintf(w, "# TYPE %s gauge\n", gauge.Name)
		}
		fmt.Fprintf(w, "%s %s\n", gauge.Name, trimFloat(gauge.Value))
	}
}

// trimFloat prints a float without a trailing ".0" so scrape output stays tidy.
func trimFloat(value float64) string {
	text := strconv.FormatFloat(value, 'f', -1, 64)
	if strings.Contains(text, ".") {
		return text
	}
	return text
}
