// Package report gathers the endpoint inventory and hardening evidence the
// server stores. Collectors are intentionally read-only and bounded by short
// command timeouts so a slow package database never blocks heartbeats.
package report

import (
	"context"
	"errors"
	"net"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/openpatch/agent/internal/client"
	"github.com/openpatch/agent/internal/config"
)

type Snapshot struct {
	Host            client.Host
	Apps            []client.App
	Checks          []client.Check
	Updates         []client.Update
	UpdatesComplete bool
}

func Collect(ctx context.Context) Snapshot {
	host := baseHost()
	apps, err := collectApps(ctx)
	if err != nil {
		apps = []client.App{}
	}
	checks, err := collectChecks(ctx)
	if err != nil {
		checks = []client.Check{}
	}
	host.PendingReboot, _ = pendingReboot(ctx)
	updates, updatesComplete := collectUpdatesCached(ctx)
	return Snapshot{Host: host, Apps: apps, Checks: checks, Updates: updates, UpdatesComplete: updatesComplete}
}

// Update scans talk to package mirrors and can take several seconds, while a
// heartbeat runs every 30 seconds. Cache the result so a slow mirror is not
// contacted on every heartbeat; an install invalidates the cache so the next
// inventory reflects the new package set immediately.
var updateCache struct {
	at       time.Time
	items    []client.Update
	complete bool
}

const updateCacheTTL = 10 * time.Minute

func collectUpdatesCached(ctx context.Context) ([]client.Update, bool) {
	if !updateCache.at.IsZero() && time.Since(updateCache.at) < updateCacheTTL {
		return updateCache.items, updateCache.complete
	}
	items, err := collectUpdates(ctx)
	complete := err == nil
	if err != nil {
		items = []client.Update{}
	}
	if items == nil {
		items = []client.Update{}
	}
	updateCache.at = time.Now()
	updateCache.items = items
	updateCache.complete = complete
	return items, complete
}

// InvalidateUpdateCache forces the next Collect to ask the package manager
// again, for example right after a successful install.
func InvalidateUpdateCache() {
	updateCache.at = time.Time{}
	updateCache.items = nil
}

func baseHost() client.Host {
	hostname, _ := os.Hostname()
	host := client.Host{
		Hostname:       hostname,
		FQDN:           hostname,
		OSType:         normaliseOS(runtime.GOOS),
		Arch:           runtime.GOARCH,
		AgentVersion:   config.Version,
		AgentPrivilege: agentPrivilege(),
		NetworkMode:    networkMode(),
	}
	if fqdn, err := commandOutput(context.Background(), 3*time.Second, "hostname", "-f"); err == nil && strings.TrimSpace(fqdn) != "" {
		host.FQDN = strings.TrimSpace(fqdn)
	}
	host.IPAddress, host.MACAddress = primaryInterface()
	host.OSVersion, host.OSBuild, host.KernelVersion, host.OSEcosystem = osDetails(context.Background())
	host.Virtualization = detectVirtualization(context.Background())
	host.BootID = bootID()
	host.SnapshotProviders = snapshotProviders(context.Background())
	return host
}

// networkMode reflects how the endpoint reaches upstream content. The default
// is offline_lan because the control plane and cache are expected to run on the
// local network; set OPENPATCH_NETWORK_MODE=online only when the endpoint also
// reaches the public internet directly.
func networkMode() string {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("OPENPATCH_NETWORK_MODE"))) {
	case "online":
		return "online"
	case "offline_lan", "offline", "airgap", "air-gapped":
		return "offline_lan"
	default:
		return "offline_lan"
	}
}

func normaliseOS(value string) string {
	switch value {
	case "windows", "linux", "darwin":
		return value
	default:
		return "unknown"
	}
}

func primaryInterface() (string, string) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return "", ""
	}
	var ip, mac string
	for _, iface := range interfaces {
		if iface.Flags&net.FlagLoopback != 0 || iface.Flags&net.FlagUp == 0 {
			continue
		}
		addresses, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, address := range addresses {
			var candidate net.IP
			switch value := address.(type) {
			case *net.IPNet:
				candidate = value.IP
			case *net.IPAddr:
				candidate = value.IP
			}
			if candidate == nil || candidate.IsLoopback() {
				continue
			}
			if candidate.To4() != nil {
				if ip == "" {
					ip = candidate.String()
				}
				if mac == "" && iface.HardwareAddr != nil {
					mac = iface.HardwareAddr.String()
				}
			}
		}
	}
	return ip, mac
}

func commandOutput(ctx context.Context, timeout time.Duration, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := commandContext(ctx, name, args...)
	var out strings.Builder
	var stderr strings.Builder
	cmd.Stdout = &out
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		if stderr.Len() > 0 {
			return out.String(), errors.New(strings.TrimSpace(stderr.String()))
		}
		return out.String(), err
	}
	return out.String(), nil
}

func check(id, category, title string, pass bool, evidence, hint string) client.Check {
	status := "fail"
	if pass {
		status = "pass"
	}
	return client.Check{
		CheckID: id, Category: category, Title: title, Status: status,
		Evidence: truncate(evidence, 1200), RemediationHint: truncate(hint, 700),
	}
}

func truncate(value string, max int) string {
	value = strings.TrimSpace(value)
	if len(value) <= max {
		return value
	}
	return value[:max] + "…"
}
