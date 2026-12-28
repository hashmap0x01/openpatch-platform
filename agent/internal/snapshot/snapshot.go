// Package snapshot provides rollback points for transactional patching (T1.2).
//
// A Snapshotter captures a restorable state of a Linux host before a patch is
// installed. Providers are tried in order of how strong their rollback is:
// filesystem or volume snapshots restore the whole root state, while the
// package-level checkpoint only restores package versions. Every command is an
// argv array run without a shell, so a snapshot name can never inject shell.
package snapshot

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

// Kind names a provider. The values are stored on the server and shown in
// inventory, so they must stay stable.
const (
	KindBtrfs   = "btrfs"
	KindZFS     = "zfs"
	KindLVMThin = "lvm-thin"
	KindAPT     = "apt-checkpoint"
	KindNone    = "none"
)

// ErrNoProvider is returned when no provider is available on the host.
var ErrNoProvider = errors.New("no snapshot provider available on this host")

// Ref identifies one snapshot so it can be restored or deleted later.
type Ref struct {
	Kind      string    `json:"kind"`
	Name      string    `json:"name"`
	Target    string    `json:"target,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

// Snapshotter is the contract every provider implements.
type Snapshotter interface {
	Kind() string
	// Available reports whether the provider can take a snapshot on this host.
	Available(ctx context.Context) bool
	Create(ctx context.Context, name string) (Ref, error)
	Restore(ctx context.Context, ref Ref) error
	Delete(ctx context.Context, ref Ref) error
}

// Runner executes an argv command and returns its combined output. Tests
// substitute a fake; production uses ExecRunner.
type Runner func(ctx context.Context, argv ...string) ([]byte, error)

// ExecRunner runs argv directly with no shell.
func ExecRunner(ctx context.Context, argv ...string) ([]byte, error) {
	if len(argv) == 0 {
		return nil, errors.New("empty command")
	}
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	return out.Bytes(), err
}

// nameRe restricts snapshot names to a safe, short token set. Names become
// filesystem path components and ZFS/LVM identifiers, so anything else is refused.
var nameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// ValidName reports whether a snapshot name is safe to pass to a provider.
func ValidName(name string) bool { return nameRe.MatchString(name) }

// Select returns the first available provider from the list, or ErrNoProvider.
func Select(ctx context.Context, providers []Snapshotter) (Snapshotter, error) {
	for _, p := range providers {
		if p.Available(ctx) {
			return p, nil
		}
	}
	return nil, ErrNoProvider
}

// Availability is the inventory view: one entry per provider kind.
type Availability struct {
	Kind      string `json:"kind"`
	Available bool   `json:"available"`
}

// Survey reports every provider's availability for inventory.
func Survey(ctx context.Context, providers []Snapshotter) []Availability {
	out := make([]Availability, 0, len(providers))
	for _, p := range providers {
		out = append(out, Availability{Kind: p.Kind(), Available: p.Available(ctx)})
	}
	return out
}

func trimOut(b []byte) string {
	s := strings.TrimSpace(string(b))
	if len(s) > 400 {
		s = s[:400]
	}
	return s
}

func wrap(kind, op string, out []byte, err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%s %s: %v: %s", kind, op, err, trimOut(out))
}
