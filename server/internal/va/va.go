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
	"math"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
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
		s.syncArchASA(ctx),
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
		// The current EPSS file holds roughly 300k rows. Applying all of them
		// (the batch only updates CVEs already in the catalog) keeps scores
		// available for every finding instead of only the first slice of the
		// file.
		if len(cves) >= 400000 {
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
	EcosystemSpecific struct {
		Urgency string `json:"urgency"`
	} `json:"ecosystem_specific"`
	Affected []struct {
		Package struct {
			Name      string `json:"name"`
			Ecosystem string `json:"ecosystem"`
		} `json:"package"`
		Versions []string `json:"versions"`
		Ranges   []struct {
			Events []struct {
				Fixed string `json:"fixed"`
			} `json:"events"`
		} `json:"ranges"`
	} `json:"affected"`
	Published string `json:"published"`
}

// osvFixedVersion returns the fixed version OSV lists for the queried package.
// Debian records name a release ("Debian:13") while inventory only knows the
// family ("Debian"). The right entry is chosen by: the affected versions list
// containing the installed version, then a distro hint in the installed
// version ("deb13" -> Debian:13), then the first fixed version listed.
func osvFixedVersion(v *osvVuln, name, ecosystem, installed string) string {
	hint := releaseHint(installed)
	fallback, hintFixed := "", ""
	for _, affected := range v.Affected {
		if !strings.EqualFold(strings.TrimSpace(affected.Package.Name), strings.TrimSpace(name)) {
			continue
		}
		ae := strings.TrimSpace(affected.Package.Ecosystem)
		qe := strings.TrimSpace(ecosystem)
		if qe != "" && ae != "" && !strings.EqualFold(ae, qe) &&
			!strings.HasPrefix(strings.ToLower(ae), strings.ToLower(qe)+":") {
			continue
		}
		fixed := ""
		for _, r := range affected.Ranges {
			for _, e := range r.Events {
				if f := strings.TrimSpace(e.Fixed); f != "" {
					fixed = f
					break
				}
			}
			if fixed != "" {
				break
			}
		}
		if fixed == "" {
			continue
		}
		if installed != "" {
			for _, ver := range affected.Versions {
				if strings.TrimSpace(ver) == strings.TrimSpace(installed) {
					return fixed
				}
			}
		}
		if hint != "" && hintFixed == "" && strings.EqualFold(ae, hint) {
			hintFixed = fixed
		}
		if fallback == "" {
			fallback = fixed
		}
	}
	if hintFixed != "" {
		return hintFixed
	}
	return fallback
}

var debReleaseHint = regexp.MustCompile(`deb(\d+)`)

// releaseHint turns the Debian revision suffix of an installed version into the
// OSV ecosystem name it implies ("5.40.1-6+deb13u1" -> "Debian:13").
func releaseHint(installed string) string {
	if m := debReleaseHint.FindStringSubmatch(strings.ToLower(installed)); len(m) == 2 {
		return "Debian:" + m[1]
	}
	return ""
}

// osvQueryChunk is the number of queries OSV accepts in one querybatch call.
const osvQueryChunk = 1000

// osvMaxDetailFetches bounds how many detail documents one sync downloads.
// Findings are recorded from the querybatch answer either way; detail fetches
// only enrich the catalog row (description, severity, fixed version).
const osvMaxDetailFetches = 800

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
	// Deduplicate the same package/version across the fleet. OSV rejects a
	// whole querybatch with HTTP 400 when any query names an ecosystem it does
	// not index (Windows and macOS are two such names), so only supported
	// ecosystems are sent; the skipped ones are reported on the feed row.
	type queryKey struct{ ecosystem, name, version string }
	queries := map[queryKey][]model.InstalledApp{}
	skipped := map[string]bool{}
	for _, app := range apps {
		key := queryKey{strings.TrimSpace(app.Ecosystem), app.Name, app.Version}
		if key.ecosystem == "" || !osvEcosystems[key.ecosystem] {
			if key.ecosystem != "" {
				skipped[key.ecosystem] = true
			}
			continue
		}
		queries[key] = append(queries[key], app)
	}
	if len(skipped) > 0 {
		names := make([]string, 0, len(skipped))
		for name := range skipped {
			names = append(names, name)
		}
		sort.Strings(names)
		result.Error = "OSV has no feed for: " + strings.Join(names, ", ")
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

	// Every key gets queried, in chunks OSV accepts. idsByKey[i] holds all OSV
	// ids returned for keys[i]; a nil entry means the key was not answered.
	idsByKey := make([][]string, len(keys))
	answered := make([]bool, len(keys))
	for start := 0; start < len(keys); start += osvQueryChunk {
		end := start + osvQueryChunk
		if end > len(keys) {
			end = len(keys)
		}
		payload := struct {
			Queries []osvQuery `json:"queries"`
		}{}
		for _, key := range keys[start:end] {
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
		var batch struct {
			Results []struct {
				Vulns []struct {
					ID string `json:"id"`
				} `json:"vulns"`
			} `json:"results"`
		}
		decodeErr := json.NewDecoder(io.LimitReader(response.Body, 64<<20)).Decode(&batch)
		response.Body.Close()
		if decodeErr != nil {
			result.Error = decodeErr.Error()
			return result
		}
		if response.StatusCode != http.StatusOK {
			result.Error = fmt.Sprintf("OSV querybatch returned %d", response.StatusCode)
			return result
		}
		for i, item := range batch.Results {
			if start+i >= len(keys) {
				break
			}
			answered[start+i] = true
			for _, summary := range item.Vulns {
				idsByKey[start+i] = append(idsByKey[start+i], summary.ID)
			}
		}
	}

	// CVE-backed OSV ids embed the CVE, so findings can be recorded without
	// downloading the detail document for every id on every sync.
	osvIDToCVE := func(id string) string {
		id = strings.TrimSpace(id)
		if strings.HasPrefix(id, "CVE-") {
			return id
		}
		if rest, ok := strings.CutPrefix(id, "DEBIAN-CVE-"); ok && rest != "" {
			return "CVE-" + rest
		}
		return ""
	}

	// Download details only for ids whose CVE is not in the catalog yet, so
	// the enrichment backlog drains across syncs instead of re-fetching.
	existing := map[string]bool{}
	var lookup []string
	seenCVE := map[string]bool{}
	seenID := map[string]bool{}
	var queue []string
	for _, ids := range idsByKey {
		for _, id := range ids {
			if seenID[id] {
				continue
			}
			seenID[id] = true
			cve := osvIDToCVE(id)
			if cve != "" {
				if seenCVE[cve] {
					continue
				}
				seenCVE[cve] = true
				lookup = append(lookup, cve)
			}
			queue = append(queue, id)
		}
	}
	if len(lookup) > 0 {
		if found, err := s.store.EnrichedVulnerabilityIDs(ctx, lookup); err == nil {
			existing = found
		} else {
			s.log.Warn("osv enrichment lookup failed", "error", err)
		}
	}
	var fetch []string
	for _, id := range queue {
		cve := osvIDToCVE(id)
		if cve != "" && existing[cve] {
			continue
		}
		fetch = append(fetch, id)
	}
	if len(fetch) > osvMaxDetailFetches {
		fetch = fetch[:osvMaxDetailFetches]
	}
	details := map[string]*osvVuln{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	for _, id := range fetch {
		wg.Add(1)
		go func(id string) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			vuln, err := s.osvDetail(ctx, id)
			if err != nil {
				s.log.Warn("osv detail failed", "id", id, "error", err)
				return
			}
			mu.Lock()
			details[id] = vuln
			mu.Unlock()
		}(id)
	}
	wg.Wait()
	result.Records = len(details)

	// Record findings per package@version and reconcile anything OSV no longer
	// reports for that exact version.
	for i, key := range keys {
		appsForKey := queries[key]
		cves := make([]string, 0, len(idsByKey[i]))
		complete := answered[i]
		seen := map[string]bool{}
		for _, id := range idsByKey[i] {
			vuln := details[id]
			cve := ""
			if vuln != nil {
				cve = osvCVE(vuln)
			} else {
				cve = osvIDToCVE(id)
			}
			if cve == "" {
				// An id we cannot map to a CVE (no detail fetched): the answer
				// for this key is incomplete, so its findings are left alone.
				complete = false
				continue
			}
			if seen[cve] {
				continue
			}
			seen[cve] = true
			cves = append(cves, cve)
			record := model.Vulnerability{
				CVEID:       cve,
				Severity:    "medium",
				AffectedCPE: cpeFor("", key.name),
				Source:      "osv",
			}
			if vuln != nil {
				record.Severity, record.CVSSV3Score = osvSeverityFor(vuln)
				record.Description = truncate(strings.TrimSpace(vuln.Summary+" "+vuln.Details), 1800)
				record.FixedVersion = osvFixedVersion(vuln, key.name, key.ecosystem, key.version)
				record.PublishedAt = parseOSVTime(vuln.Published)
			}
			if err := s.store.UpsertVulnerability(ctx, record); err != nil {
				s.log.Warn("osv upsert failed", "id", cve, "error", err)
				complete = false
				continue
			}
			for _, app := range appsForKey {
				if err := s.store.RecordOSVFinding(ctx, app.NodeID, cve, app.ID); err != nil {
					s.log.Warn("osv finding failed", "cve", cve, "node", app.NodeID, "error", err)
				}
			}
		}
		if complete {
			for _, app := range appsForKey {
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
	// Debian OSV ids embed the CVE number: DEBIAN-CVE-2026-57432 is
	// CVE-2026-57432. Store the canonical CVE id so KEV and EPSS, both keyed by
	// CVE id, join the row.
	if rest, ok := strings.CutPrefix(v.ID, "DEBIAN-CVE-"); ok && rest != "" {
		return "CVE-" + rest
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
	return ""
}

// osvSeverityFor returns the triage severity of a record: a CVSS v3 vector when
// OSV ships one, then Debian's urgency, then database_specific, else medium.
// It also returns the CVSS base score when a vector was present.
func osvSeverityFor(v *osvVuln) (string, float64) {
	for _, sev := range v.Severity {
		if !strings.EqualFold(sev.Type, "CVSS_V3") {
			continue
		}
		if score, ok := cvss3BaseScore(sev.Score); ok {
			return severityForScore(score), score
		}
	}
	if s := severityFromUrgency(v.EcosystemSpecific.Urgency); s != "" {
		return s, 0
	}
	if s := osvSeverity(v); s != "" {
		return s, 0
	}
	return "medium", 0
}

func severityFromUrgency(urgency string) string {
	switch strings.ToLower(strings.TrimSpace(urgency)) {
	case "emergency":
		return "critical"
	case "high":
		return "high"
	case "medium":
		return "medium"
	case "low":
		return "low"
	}
	return ""
}

func severityForScore(score float64) string {
	switch {
	case score >= 9.0:
		return "critical"
	case score >= 7.0:
		return "high"
	case score >= 4.0:
		return "medium"
	default:
		return "low"
	}
}

// cvss3BaseScore computes the CVSS v3.0/3.1 base score from a vector string.
// Only the base metrics are needed; temporal and environmental are not part of
// an OSV severity entry.
func cvss3BaseScore(vector string) (float64, bool) {
	parts := strings.Split(strings.TrimSpace(vector), "/")
	if len(parts) < 3 || !strings.HasPrefix(parts[0], "CVSS:3") {
		return 0, false
	}
	m := map[string]string{}
	for _, part := range parts[1:] {
		key, value, ok := strings.Cut(part, ":")
		if ok {
			m[key] = value
		}
	}
	avWeights := map[string]float64{"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
	acWeights := map[string]float64{"L": 0.77, "H": 0.44}
	uiWeights := map[string]float64{"N": 0.85, "R": 0.62}
	ciaWeights := map[string]float64{"H": 0.56, "L": 0.22, "N": 0}
	av, ok1 := avWeights[m["AV"]]
	ac, ok2 := acWeights[m["AC"]]
	ui, ok3 := uiWeights[m["UI"]]
	c, ok4 := ciaWeights[m["C"]]
	i, ok5 := ciaWeights[m["I"]]
	a, ok6 := ciaWeights[m["A"]]
	scope := m["S"]
	ok7 := scope != ""
	scopeChanged := scope == "C"
	prWeights := map[string]float64{"N": 0.85, "L": 0.62, "H": 0.27}
	if scopeChanged {
		prWeights = map[string]float64{"N": 0.85, "L": 0.68, "H": 0.5}
	}
	pr, ok8 := prWeights[m["PR"]]
	if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || !ok6 || !ok7 || !ok8 {
		return 0, false
	}
	iss := 1 - (1-c)*(1-i)*(1-a)
	var impact float64
	if scopeChanged {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	} else {
		impact = 6.42 * iss
	}
	if impact <= 0 {
		return 0, true
	}
	exploitability := 8.22 * av * ac * pr * ui
	raw := impact + exploitability
	if scopeChanged {
		raw *= 1.08
	}
	if raw > 10 {
		raw = 10
	}
	// Roundup as defined by the CVSS v3.1 specification: ceiling to one decimal.
	return math.Ceil(raw*10-1e-9) / 10, true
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

// osvEcosystems are the OSV ecosystems the syncer may query. Anything else
// makes OSV reject the whole batch with HTTP 400.
var osvEcosystems = map[string]bool{
	"Debian": true, "Ubuntu": true, "Alpine": true, "Red Hat": true,
	"Rocky Linux": true, "AlmaLinux": true, "Homebrew": true,
}

type archIssue struct {
	Name     string   `json:"name"`
	Packages []string `json:"packages"`
	Status   string   `json:"status"`
	Severity string   `json:"severity"`
	Type     string   `json:"type"`
	Affected string   `json:"affected"`
	Fixed    string   `json:"fixed"`
	Issues   []string `json:"issues"`
}

// syncArchASA maps the Arch Linux security tracker onto installed pacman
// packages. OSV does not index Arch, so without this feed an Arch endpoint
// reports zero findings. A finding is only created when the advisory names a
// fixed version that is newer than the installed package.
func (s *Syncer) syncArchASA(ctx context.Context) Result {
	result := Result{Feed: "arch_asa"}
	body, err := s.get(ctx, s.cfg.ArchASAEndpoint)
	if err != nil {
		result.Error = err.Error()
		return result
	}
	defer body.Close()
	var issues []archIssue
	if err := json.NewDecoder(io.LimitReader(body, 32<<20)).Decode(&issues); err != nil {
		result.Error = err.Error()
		return result
	}
	apps, err := s.store.InventoryByManager(ctx, "pacman")
	if err != nil {
		result.Error = err.Error()
		return result
	}
	if len(apps) == 0 {
		result.OK = true
		return result
	}
	byPkg := map[string][]model.InstalledApp{}
	for _, app := range apps {
		byPkg[app.Name] = append(byPkg[app.Name], app)
	}
	found := map[string]map[string]bool{}
	for _, issue := range issues {
		fixed := strings.TrimSpace(issue.Fixed)
		if fixed == "" {
			continue
		}
		var cves []string
		for _, id := range issue.Issues {
			id = strings.TrimSpace(id)
			if strings.HasPrefix(id, "CVE-") {
				cves = append(cves, id)
			}
		}
		if len(cves) == 0 {
			continue
		}
		description := truncate(fmt.Sprintf(
			"Arch Linux security issue %s (%s, status %s). Packages: %s. Affected: %s. Fixed: %s.",
			issue.Name, issue.Type, issue.Status, strings.Join(issue.Packages, ", "),
			strings.TrimSpace(issue.Affected), fixed), 1800)
		severity := archSeverity(issue.Severity)
		for _, pkg := range issue.Packages {
			pkg = strings.TrimSpace(pkg)
			for _, app := range byPkg[pkg] {
				if !archVersionLess(app.Version, fixed) {
					continue
				}
				for _, cve := range cves {
					record := model.Vulnerability{
						CVEID:        cve,
						Severity:     severity,
						Description:  description,
						AffectedCPE:  cpeFor("arch", pkg),
						FixedVersion: fixed,
						Source:       "arch_asa",
					}
					if err := s.store.UpsertVulnerability(ctx, record); err != nil {
						s.log.Warn("arch advisory upsert failed", "cve", cve, "error", err)
						continue
					}
					if err := s.store.RecordFeedFinding(ctx, app.NodeID, cve, app.ID, "arch-asa"); err != nil {
						s.log.Warn("arch finding failed", "cve", cve, "node", app.NodeID, "error", err)
						continue
					}
					if found[app.ID] == nil {
						found[app.ID] = map[string]bool{}
					}
					found[app.ID][cve] = true
					result.Records++
				}
			}
		}
	}
	for _, app := range apps {
		keep := make([]string, 0, len(found[app.ID]))
		for cve := range found[app.ID] {
			keep = append(keep, cve)
		}
		if err := s.store.ReconcileFeedFindings(ctx, app.NodeID, app.ID, "arch-asa", keep); err != nil {
			s.log.Warn("arch reconcile failed", "node", app.NodeID, "app", app.Name, "error", err)
		}
	}
	result.OK = true
	return result
}

func archSeverity(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "critical":
		return "critical"
	case "high":
		return "high"
	case "low":
		return "low"
	case "medium":
		return "medium"
	}
	return "medium"
}

// archVersionLess compares two Arch package versions (epoch, release, pkgrel)
// by numeric runs, which is enough to answer "is the installed package older
// than the advisory's fixed version".
func archVersionLess(installed, fixed string) bool {
	installedEpoch, installedRest := archEpoch(installed)
	fixedEpoch, fixedRest := archEpoch(fixed)
	if installedEpoch != fixedEpoch {
		return installedEpoch < fixedEpoch
	}
	left, right := versionTuple(installedRest), versionTuple(fixedRest)
	if len(left) == 0 || len(right) == 0 {
		return false
	}
	n := len(left)
	if len(right) > n {
		n = len(right)
	}
	for i := 0; i < n; i++ {
		var l, r int64
		if i < len(left) {
			l = left[i]
		}
		if i < len(right) {
			r = right[i]
		}
		if l != r {
			return l < r
		}
	}
	return false
}

func versionTuple(value string) []int64 {
	var out []int64
	var cur int64
	inNumber := false
	for _, r := range value {
		if r >= '0' && r <= '9' {
			cur = cur*10 + int64(r-'0')
			inNumber = true
			continue
		}
		if inNumber {
			out = append(out, cur)
			cur = 0
			inNumber = false
		}
	}
	if inNumber {
		out = append(out, cur)
	}
	return out
}

func archEpoch(value string) (int64, string) {
	if idx := strings.Index(value, ":"); idx > 0 {
		if epoch, err := strconv.ParseInt(value[:idx], 10, 64); err == nil {
			return epoch, value[idx+1:]
		}
	}
	return 0, value
}
