//go:build linux

package report

import (
	"context"
	"time"

	"github.com/openpatch/agent/internal/snapshot"
)

// snapshotSurveyTimeout bounds the availability probes. They run on every
// heartbeat, so a hung disk or package database must never delay the report.
const snapshotSurveyTimeout = 5 * time.Second

// snapshotProviders reports which rollback-point providers this Linux host can
// use right now. It only probes availability; it never creates a snapshot.
// The thin-LV and dataset names come from the agent config when set; without
// them the ZFS and LVM providers are simply not offered.
func snapshotProviders(parent context.Context) []string {
	ctx, cancel := context.WithTimeout(parent, snapshotSurveyTimeout)
	defer cancel()
	var providers []snapshot.Snapshotter
	providers = append(providers,
		&snapshot.BtrfsProvider{Run: snapshot.ExecRunner},
		&snapshot.APTCheckpoint{Run: snapshot.ExecRunner, StateDir: "/var/lib/openpatch/snapshots", CacheDir: "/var/cache/apt/archives"},
	)
	out := []string{}
	for _, a := range snapshot.Survey(ctx, providers) {
		if a.Available {
			out = append(out, a.Kind)
		}
	}
	return out
}
