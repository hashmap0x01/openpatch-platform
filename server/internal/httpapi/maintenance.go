package httpapi

import (
	"context"
	"errors"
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
