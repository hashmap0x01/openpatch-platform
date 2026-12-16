package httpapi

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"
)

// pipelineTestSweepEvery is how often old self-test rows and their cached
// artifacts are pruned. One run happens immediately when the server starts.
const pipelineTestSweepEvery = time.Hour

// maintenanceWorker prunes old pipeline self-test rows and cache artifacts.
// The latest self-test per endpoint (and the newest installed one) is always
// kept so operators can still inspect the result or run the rollback test.
func (a *API) maintenanceWorker(ctx context.Context) {
	a.prunePipelineTests(ctx)
	a.pruneEvidencePacks(ctx)
	a.notifyOverdueReboots(ctx)
	ticker := time.NewTicker(pipelineTestSweepEvery)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			a.prunePipelineTests(ctx)
			a.pruneEvidencePacks(ctx)
		}
	}
}

func (a *API) prunePipelineTests(ctx context.Context) {
	if a.store == nil {
		return
	}
	jobCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	result, err := a.store.PrunePipelineTests(jobCtx, a.cfg.PipelineTestRetention)
	if err != nil {
		if ctx.Err() == nil && a.log != nil {
			a.log.Warn("prune pipeline self-tests", "error", err)
		}
		return
	}
	removedFiles := 0
	for _, key := range result.CacheKeys {
		if a.cache == nil {
			break
		}
		if err := a.cache.Remove(key); err != nil {
			if !errors.Is(err, os.ErrNotExist) && a.log != nil {
				a.log.Warn("remove pruned self-test artifact", "key", key, "error", err)
			}
			continue
		}
		removedFiles++
	}
	if result.PatchesRemoved > 0 || result.CacheEntriesRemoved > 0 {
		if a.log != nil {
			a.log.Info("pruned old pipeline self-tests",
				"patches", result.PatchesRemoved,
				"cache_entries", result.CacheEntriesRemoved,
				"files_removed", removedFiles)
		}
	}
}

func (a *API) pruneEvidencePacks(ctx context.Context) {
	if a.store == nil {
		return
	}
	jobCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	removed, err := a.store.PruneEvidencePacks(jobCtx, time.Now().UTC())
	if err != nil {
		if ctx.Err() == nil && a.log != nil {
			a.log.Warn("prune expired evidence packs", "error", err)
		}
		return
	}
	if removed > 0 && a.log != nil {
		a.log.Info("pruned expired evidence packs", "removed", removed)
	}
}

// notifyOverdueReboots alerts configured channels when pending_reboot exceeds
// the endpoint ring's reboot_sla_hours and is not deferred. Claim marks nodes
// notified so the check is safe across restarts and worker ticks (24h repeat).
func (a *API) notifyOverdueReboots(ctx context.Context) {
	if a.store == nil || a.notifier == nil {
		return
	}
	jobCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	overdue, err := a.store.ClaimOverdueReboots(jobCtx, time.Now().UTC())
	if err != nil {
		if ctx.Err() == nil && a.log != nil {
			a.log.Warn("claim overdue reboots", "error", err)
		}
		return
	}
	for _, item := range overdue {
		a.notifier.Notify(jobCtx, "reboot.overdue", "Reboot overdue: "+item.Hostname, map[string]any{
			"node_id": item.NodeID, "hostname": item.Hostname,
			"pending_reboot_since": item.Since, "sla_hours": item.SLAHours,
			"overdue_hours": fmt.Sprintf("%.1f", item.Overdue.Hours()),
			"deferrals":     item.Deferrals,
		})
	}
	if len(overdue) > 0 && a.log != nil {
		a.log.Info("reboot SLA notifications emitted", "count", len(overdue))
	}
}
