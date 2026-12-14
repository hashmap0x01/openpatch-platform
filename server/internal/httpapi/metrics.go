// Prometheus scrape endpoint.
//
// /metrics uses the same admin/session authentication as the API, so it is
// not an unauthenticated information leak on a LAN. A scraper sends
// `Authorization: Bearer <OPENPATCH_ADMIN_TOKEN>` (or a super-admin session).
// Fleet gauges are read from the same queries the dashboard uses; when the
// database is unreachable the endpoint still answers with request metrics and
// openpatch_database_up 0.

package httpapi

import (
	"context"
	"net/http"
	"time"

	"github.com/openpatch/server/internal/metrics"
	"github.com/openpatch/server/internal/version"
)

func (a *API) metricsPage(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
	defer cancel()

	cacheBytes, cacheErr := a.cache.Uses()
	streams := 0
	if a.events != nil {
		streams = a.events.Subscribers()
	}
	gauges := []metrics.Gauge{
		{Name: "openpatch_database_up", Help: "1 when PostgreSQL answered, 0 otherwise.", Value: 1},
		{Name: "openpatch_patch_cache_bytes", Help: "Bytes held in the local patch cache.", Value: float64(cacheBytes)},
		{Name: "openpatch_event_streams", Help: "Open dashboard event streams.", Value: float64(streams)},
	}
	if err := a.store.Ping(ctx); err != nil {
		gauges[0].Value = 0
	}
	if cacheErr != nil {
		gauges[1].Value = 0
	}
	if totals, err := a.store.Totals(ctx, cacheBytes); err == nil {
		gauges = append(gauges,
			metrics.Gauge{Name: "openpatch_nodes_total", Help: "Known endpoints.", Value: float64(totals.Nodes)},
			metrics.Gauge{Name: "openpatch_nodes_online_total", Help: "Endpoints seen inside the heartbeat window.", Value: float64(totals.Online)},
			metrics.Gauge{Name: "openpatch_vulnerabilities_open_total", Help: "Open vulnerability findings.", Value: float64(totals.OpenVulns)},
			metrics.Gauge{Name: "openpatch_vulnerabilities_kev_total", Help: "Open findings listed in CISA KEV.", Value: float64(totals.KEVVulns)},
		)
	}

	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	a.metricRegistry().Write(w, version.String(), gauges)
}
