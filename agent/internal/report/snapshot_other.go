//go:build !linux

package report

import "context"

// snapshotProviders is Linux-only in T1.2; other platforms report none.
func snapshotProviders(context.Context) []string { return nil }
