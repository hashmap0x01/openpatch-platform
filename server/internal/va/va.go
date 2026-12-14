// Package va synchronises the free vulnerability feeds and maps their records
// into the local PostgreSQL catalog. Sync is best effort: a feed outage marks
// that feed as errored and never blocks the control plane.
package va

import (
	"compress/gzip"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/openpatch/server/internal/config"
	"github.com/openpatch/server/internal/model"
	"github.com/openpatch/server/internal/store"
)

type Syncer struct {
	cfg    config.Config
	store  *store.Store
	client *http.Client
	log    *slog.Logger
}

func New(cfg config.Config, st *store.Store, logger *slog.Logger) *Syncer {
	return &Syncer{
		cfg:    cfg,
		store:  st,
		client: &http.Client{Timeout: 90 * time.Second},
		log:    logger,
	}
}

type Result struct {
	Feed    string `json:"feed"`
	Records int    `json:"records"`
	OK      bool   `json:"ok"`
	Error   string `json:"error,omitempty"`
}

func (s *Syncer) SyncAll(ctx context.Context) []Result {
	results := []Result{
		s.syncKEV(ctx),
		s.syncEPSS(ctx),
		s.syncOSV(ctx),
	}
	for _, result := range results {
		status := "ok"
		if !result.OK {
			status = "error"
		}
		_ = s.store.SetFeedState(ctx, result.Feed, status, result.Records, result.Error)
	}
	if matched, nodes, err := s.store.MatchAllVulnerabilities(ctx); err != nil {
		s.log.Warn("rematch vulnerabilities", "error", err)
	} else if matched > 0 {
		s.log.Info("vulnerability rematch", "new_findings", matched, "nodes", nodes)
	}
	return results
}

func (s *Syncer) Run(ctx context.Context) {
	if !s.cfg.FeedSync {
		return
	}
	// A short delay keeps startup migrations and health checks responsive.
	select {
	case <-ctx.Done():
		return
	case <-time.After(20 * time.Second):
	}
	s.log.Info("feed sync started")
	s.SyncAll(ctx)
	ticker := time.NewTicker(s.cfg.FeedSyncInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.log.Info("feed sync started", "reason", "interval")
			s.SyncAll(ctx)
		}
	}
}

func (s *Syncer) get(ctx context.Context, url string) (io.ReadCloser, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("User-Agent", "OpenPatch/0.2 vulnerability-sync")
	response, err := s.client.Do(request)
	if err != nil {
		return nil, err
	}
	if response.StatusCode != http.StatusOK {
		response.Body.Close()
		return nil, fmt.Errorf("%s returned %d", url, response.StatusCode)
	}
	return response.Body, nil
}

type kevFeed struct {
	Vulnerabilities []struct {
		CVEID          string `json:"cveID"`
		Vendor         string `json:"vendorProject"`
		Product        string `json:"product"`
		Name           string `json:"vulnerabilityName"`
		DateAdded      string `json:"dateAdded"`
		Description    string `json:"shortDescription"`
		Ransomware     string `json:"knownRansomwareCampaignUse"`
		RequiredAction string `json:"requiredAction"`
	} `json:"vulnerabilities"`
}

func (s *Syncer) syncKEV(ctx context.Context) Result {
	result := Result{Feed: "cisa_kev"}
	body, err := s.get(ctx, s.cfg.KEVEndpoint)
	if err != nil {
		result.Error = err.Error()
		return result
	}
	defer body.Close()
	var feed kevFeed
	if err := json.NewDecoder(io.LimitReader(body, 64<<20)).Decode(&feed); err != nil {
		result.Error = err.Error()
		return result
	}
	for _, item := range feed.Vulnerabilities {
		cve := strings.TrimSpace(item.CVEID)
		if cve == "" {
			continue
		}
		published, _ := time.Parse("2006-01-02", item.DateAdded)
		description := strings.TrimSpace(item.Name + ". " + item.Description)
		if item.RequiredAction != "" {
			description += " Required action: " + item.RequiredAction
		}
		if strings.EqualFold(item.Ransomware, "known") {
			description += " Known ransomware campaign use."
		}
		cpe := cpeFor(item.Vendor, item.Product)
		record := model.Vulnerability{
			CVEID:       cve,
			Severity:    "high",
			Description: truncate(description, 1800),
			AffectedCPE: cpe,
			IsCisaKEV:   true,
			Source:      "cisa_kev",
			PublishedAt: timePtr(published),
		}
		if err := s.store.UpsertVulnerability(ctx, record); err != nil {
			result.Error = err.Error()
			return result
		}
		result.Records++
	}
	result.OK = true
	return result
}

func (s *Syncer) syncEPSS(ctx context.Context) Result {
	result := Result{Feed: "epss"}
	body, err := s.get(ctx, s.cfg.EPSSEndpoint)
	if err != nil {
		result.Error = err.Error()
		return result
	}
	defer body.Close()
	var reader io.Reader = body
	if strings.HasSuffix(strings.ToLower(s.cfg.EPSSEndpoint), ".gz") {
		gz, err := gzip.NewReader(body)
		if err != nil {
			result.Error = err.Error()
			return result
		}
		defer gz.Close()
		reader = gz
	}
	csvReader := csv.NewReader(io.LimitReader(reader, 256<<20))
	csvReader.FieldsPerRecord = -1
	var cves []string
	var scores []float64
	for {
		record, err := csvReader.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			result.Error = err.Error()
			return result
		}
		if len(record) < 2 || strings.HasPrefix(record[0], "#") {
			continue
		}
		cve := strings.TrimSpace(record[0])
		if !strings.HasPrefix(cve, "CVE-") {
			continue
		}
		score, err := strconv.ParseFloat(record[1], 64)
		if err != nil || score < 0 || score > 1 {
			continue
		}
		cves = append(cves, cve)
		scores = append(scores, score)
		if len(cves) >= 50000 {
			break
		}
	}
	applied, err := s.store.ApplyEPSSBatch(ctx, cves, scores)
	if err != nil {
		result.Error = err.Error()
		return result
	}
	result.Records = applied
	result.OK = true
	return result
}

type osvQuery struct {
	Package struct {
		Name      string `json:"name"`
		Ecosystem string `json:"ecosystem"`
	} `json:"package"`
	Version string `json:"version"`
}

type osvVuln struct {
	ID       string   `json:"id"`
	Aliases  []string `json:"aliases"`
	Summary  string   `json:"summary"`
	Details  string   `json:"details"`
	Severity []struct {
		Type  string `json:"type"`
		Score string `json:"score"`
	} `json:"severity"`
	DatabaseSpecific struct {
		Severity string `json:"severity"`
	} `json:"database_specific"`
	Affected []struct {
		Package struct {
			Name      string `json:"name"`
			Ecosystem string `json:"ecosystem"`
		} `json:"package"`
		Ranges []struct {
			Events []struct {
				Fixed string `json:"fixed"`
			} `json:"events"`
		} `json:"ranges"`
	} `json:"affected"`
	Published string `json:"published"`
}

// osvFixedVersion returns the first fixed version OSV lists for the queried
// package, so a catalog row carries real version guidance for the UI.
func osvFixedVersion(v *osvVuln, name, ecosystem string) string {
	for _, affected := range v.Affected {
		if !strings.EqualFold(strings.TrimSpace(affected.Package.Name), strings.TrimSpace(name)) {
			continue
		}
		if ecosystem != "" && affected.Package.Ecosystem != "" &&
			!strings.EqualFold(affected.Package.Ecosystem, ecosystem) {
			continue
		}
		for _, r := range affected.Ranges {
			for _, e := range r.Events {
				if fixed := strings.TrimSpace(e.Fixed); fixed != "" {
					return fixed
				}
			}
		}
	}
	return ""
}

func (s *Syncer) syncOSV(ctx context.Context) Result {
	result := Result{Feed: "osv"}
	apps, err := s.store.InventoryForOSV(ctx)
	if err != nil {
		result.Error = err.Error()
		return result
	}
	if len(apps) == 0 {
		result.OK = true
		result.Error = "no packages with a known OSV ecosystem yet"
		return result
	}
	// Deduplicate the same package/version across the fleet.
	type queryKey struct{ ecosystem, name, version string }
	queries := map[queryKey][]model.InstalledApp{}
	for _, app := range apps {
		key := queryKey{strings.TrimSpace(app.Ecosystem), app.Name, app.Version}
		if key.ecosystem == "" {
			continue
		}
		queries[key] = append(queries[key], app)
	}
	if len(queries) == 0 {
		result.OK = true
		return result
	}
	keys := make([]queryKey, 0, len(queries))
	for key := range queries {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].ecosystem != keys[j].ecosystem {
			return keys[i].ecosystem < keys[j].ecosystem
		}
		if keys[i].name != keys[j].name {
			return keys[i].name < keys[j].name
		}
		return keys[i].version < keys[j].version
	})
	if len(keys) > 250 {
		keys = keys[:250]
	}
	payload := struct {
		Queries []osvQuery `json:"queries"`
	}{}
	for _, key := range keys {
		q := osvQuery{Version: key.version}
		q.Package.Name = key.name
		q.Package.Ecosystem = key.ecosystem
		payload.Queries = append(payload.Queries, q)
	}
	encoded, _ := json.Marshal(payload)
	request, err := http.NewRequestWithContext(ctx, http.MethodPost,
		strings.TrimRight(s.cfg.OSVEndpoint, "/")+"/v1/querybatch", strings.NewReader(string(encoded)))
	if err != nil {
		result.Error = err.Error()
		return result
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("User-Agent", "OpenPatch/0.2 vulnerability-sync")
	response, err := s.client.Do(request)
	if err != nil {
		result.Error = err.Error()
		return result
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		result.Error = fmt.Sprintf("OSV querybatch returned %d", response.StatusCode)
		return result
	}
	var batch struct {
		Results []struct {
			Vulns []struct {
				ID string `json:"id"`
			} `json:"vulns"`
		} `json:"results"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 32<<20)).Decode(&batch); err != nil {
		result.Error = err.Error()
		return result
	}
	details := map[string]*osvVuln{}
	for i, item := range batch.Results {
		if i >= len(keys) {
			break
		}
		for _, summary := range item.Vulns {
			if _, exists := details[summary.ID]; exists || len(details) >= 300 {
				continue
			}
			vuln, err := s.osvDetail(ctx, summary.ID)
			if err != nil {
				s.log.Warn("osv detail failed", "id", summary.ID, "error", err)
				continue
			}
			details[summary.ID] = vuln
			result.Records++
		}
		// Only reconcile when every CVE OSV returned for this package resolved;
		// a failed detail fetch must never close a real finding.
		allResolved := true
		cves := make([]string, 0, len(item.Vulns))
		for _, summary := range item.Vulns {
			vuln := details[summary.ID]
			if vuln == nil {
				allResolved = false
				continue
			}
			cve := osvCVE(vuln)
			cves = append(cves, cve)
			record := model.Vulnerability{
				CVEID:        cve,
				Severity:     osvSeverity(vuln),
				Description:  truncate(strings.TrimSpace(vuln.Summary+" "+vuln.Details), 1800),
				AffectedCPE:  cpeFor("", keys[i].name),
				FixedVersion: osvFixedVersion(vuln, keys[i].name, keys[i].ecosystem),
				Source:       "osv",
				PublishedAt:  parseOSVTime(vuln.Published),
			}
			if err := s.store.UpsertVulnerability(ctx, record); err != nil {
				s.log.Warn("osv upsert failed", "id", cve, "error", err)
				continue
			}
			for _, app := range queries[keys[i]] {
				if err := s.store.RecordOSVFinding(ctx, app.NodeID, cve, app.ID); err != nil {
					s.log.Warn("osv finding failed", "cve", cve, "node", app.NodeID, "error", err)
				}
			}
		}
		if allResolved {
			for _, app := range queries[keys[i]] {
				if err := s.store.ReconcileOSVFindings(ctx, app.NodeID, app.ID, cves); err != nil {
					s.log.Warn("osv reconcile failed", "node", app.NodeID, "app", app.Name, "error", err)
				}
			}
		}
	}
	result.OK = true
	return result
}

func (s *Syncer) osvDetail(ctx context.Context, id string) (*osvVuln, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet,
		strings.TrimRight(s.cfg.OSVEndpoint, "/")+"/v1/vulns/"+id, nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("User-Agent", "OpenPatch/0.2 vulnerability-sync")
	response, err := s.client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("OSV detail returned %d", response.StatusCode)
	}
	var vuln osvVuln
	if err := json.NewDecoder(io.LimitReader(response.Body, 4<<20)).Decode(&vuln); err != nil {
		return nil, err
	}
	return &vuln, nil
}

func osvCVE(v *osvVuln) string {
	for _, alias := range v.Aliases {
		if strings.HasPrefix(alias, "CVE-") {
			return alias
		}
	}
	if strings.HasPrefix(v.ID, "CVE-") {
		return v.ID
	}
	return v.ID
}

func osvSeverity(v *osvVuln) string {
	raw := strings.ToUpper(v.DatabaseSpecific.Severity)
	if strings.Contains(raw, "CRITICAL") {
		return "critical"
	}
	if strings.Contains(raw, "HIGH") {
		return "high"
	}
	if strings.Contains(raw, "MEDIUM") || strings.Contains(raw, "MODERATE") {
		return "medium"
	}
	if strings.Contains(raw, "LOW") {
		return "low"
	}
	return "medium"
}

func parseOSVTime(raw string) *time.Time {
	if raw == "" {
		return nil
	}
	parsed, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return nil
	}
	return &parsed
}

func cpeFor(vendor, product string) string {
	vendor = cpePart(vendor)
	product = cpePart(product)
	if product == "" {
		return ""
	}
	if vendor == "" {
		vendor = "*"
	}
	return "cpe:2.3:a:" + vendor + ":" + product + ":*:*:*:*:*:*:*:*"
}

func cpePart(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	value = strings.NewReplacer(" ", "_", "/", "_", "\\", "_", ":", "_").Replace(value)
	return value
}

func truncate(value string, max int) string {
	if len(value) <= max {
		return value
	}
	return value[:max]
}

func timePtr(value time.Time) *time.Time {
	if value.IsZero() {
		return nil
	}
	return &value
}
