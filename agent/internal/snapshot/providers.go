package snapshot

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// BtrfsProvider snapshots the subvolume that holds the root filesystem.
// Restore works by making the snapshot the new default subvolume on the next
// boot is out of scope for T1.2; here Restore reports that a manual or
// bootloader step is required, so transactional tasks fail closed rather than
// pretend to roll back.
type BtrfsProvider struct {
	Run      Runner
	Mount    string // root mount point, normally "/"
	SnapRoot string // directory under the mount that holds snapshots
}

func (p *BtrfsProvider) Kind() string { return KindBtrfs }

func (p *BtrfsProvider) Available(ctx context.Context) bool {
	if p.Run == nil {
		return false
	}
	out, err := p.Run(ctx, "stat", "-f", "-c", "%T", p.mount())
	return err == nil && strings.TrimSpace(string(out)) == "btrfs"
}

func (p *BtrfsProvider) mount() string {
	if p.Mount == "" {
		return "/"
	}
	return p.Mount
}

func (p *BtrfsProvider) snapRoot() string {
	if p.SnapRoot == "" {
		return ".openpatch-snapshots"
	}
	return p.SnapRoot
}

func (p *BtrfsProvider) Create(ctx context.Context, name string) (Ref, error) {
	if !ValidName(name) {
		return Ref{}, fmt.Errorf("invalid snapshot name %q", name)
	}
	target := strings.TrimRight(p.mount(), "/") + "/" + p.snapRoot() + "/" + name
	if err := os.MkdirAll(strings.TrimRight(p.mount(), "/")+"/"+p.snapRoot(), 0o700); err != nil {
		return Ref{}, err
	}
	out, err := p.Run(ctx, "btrfs", "subvolume", "snapshot", "-r", p.mount(), target)
	if err := wrap(KindBtrfs, "create", out, err); err != nil {
		return Ref{}, err
	}
	return Ref{Kind: KindBtrfs, Name: name, Target: target, CreatedAt: time.Now().UTC()}, nil
}

func (p *BtrfsProvider) Restore(ctx context.Context, ref Ref) error {
	if ref.Kind != KindBtrfs || ref.Target == "" {
		return fmt.Errorf("btrfs restore needs a btrfs reference")
	}
	return fmt.Errorf("btrfs restore of %s requires a reboot into the snapshot; automatic subvolume swap is not enabled", ref.Name)
}

func (p *BtrfsProvider) Delete(ctx context.Context, ref Ref) error {
	if ref.Kind != KindBtrfs || ref.Target == "" {
		return fmt.Errorf("btrfs delete needs a btrfs reference")
	}
	out, err := p.Run(ctx, "btrfs", "subvolume", "delete", ref.Target)
	return wrap(KindBtrfs, "delete", out, err)
}

// ZFSProvider snapshots the dataset that holds the root filesystem.
type ZFSProvider struct {
	Run     Runner
	Dataset string // for example rpool/ROOT/debian
}

func (p *ZFSProvider) Kind() string { return KindZFS }

func (p *ZFSProvider) Available(ctx context.Context) bool {
	if p.Run == nil || p.Dataset == "" {
		return false
	}
	out, err := p.Run(ctx, "zfs", "list", "-H", "-o", "name", p.Dataset)
	return err == nil && strings.TrimSpace(string(out)) == p.Dataset
}

func (p *ZFSProvider) Create(ctx context.Context, name string) (Ref, error) {
	if !ValidName(name) {
		return Ref{}, fmt.Errorf("invalid snapshot name %q", name)
	}
	target := p.Dataset + "@" + name
	out, err := p.Run(ctx, "zfs", "snapshot", target)
	if err := wrap(KindZFS, "create", out, err); err != nil {
		return Ref{}, err
	}
	return Ref{Kind: KindZFS, Name: name, Target: target, CreatedAt: time.Now().UTC()}, nil
}

func (p *ZFSProvider) Restore(ctx context.Context, ref Ref) error {
	if ref.Kind != KindZFS || ref.Target == "" {
		return fmt.Errorf("zfs restore needs a zfs reference")
	}
	// zfs rollback discards every change after the snapshot, so it is only run
	// by the orchestrator after the operator-approved rollback path.
	out, err := p.Run(ctx, "zfs", "rollback", ref.Target)
	return wrap(KindZFS, "rollback", out, err)
}

func (p *ZFSProvider) Delete(ctx context.Context, ref Ref) error {
	if ref.Kind != KindZFS || ref.Target == "" {
		return fmt.Errorf("zfs delete needs a zfs reference")
	}
	out, err := p.Run(ctx, "zfs", "destroy", ref.Target)
	return wrap(KindZFS, "delete", out, err)
}

// LVMThinProvider takes a thin snapshot of the logical volume behind root.
type LVMThinProvider struct {
	Run Runner
	LV  string // volume group and logical volume, for example vg0/root
}

func (p *LVMThinProvider) Kind() string { return KindLVMThin }

func (p *LVMThinProvider) Available(ctx context.Context) bool {
	if p.Run == nil || !strings.Contains(p.LV, "/") {
		return false
	}
	out, err := p.Run(ctx, "lvs", "--noheadings", "-o", "segtype", p.LV)
	return err == nil && strings.TrimSpace(string(out)) == "thin"
}

func (p *LVMThinProvider) Create(ctx context.Context, name string) (Ref, error) {
	if !ValidName(name) {
		return Ref{}, fmt.Errorf("invalid snapshot name %q", name)
	}
	vg := strings.SplitN(p.LV, "/", 2)[0]
	target := vg + "/" + name
	out, err := p.Run(ctx, "lvcreate", "--snapshot", "--name", name, p.LV)
	if err := wrap(KindLVMThin, "create", out, err); err != nil {
		return Ref{}, err
	}
	return Ref{Kind: KindLVMThin, Name: name, Target: target, CreatedAt: time.Now().UTC()}, nil
}

func (p *LVMThinProvider) Restore(ctx context.Context, ref Ref) error {
	if ref.Kind != KindLVMThin || ref.Target == "" {
		return fmt.Errorf("lvm-thin restore needs an lvm-thin reference")
	}
	// lvconvert --merge applies at the next activation of the origin, which
	// means a reboot. The orchestrator must schedule that reboot explicitly.
	out, err := p.Run(ctx, "lvconvert", "--merge", ref.Target)
	return wrap(KindLVMThin, "merge", out, err)
}

func (p *LVMThinProvider) Delete(ctx context.Context, ref Ref) error {
	if ref.Kind != KindLVMThin || ref.Target == "" {
		return fmt.Errorf("lvm-thin delete needs an lvm-thin reference")
	}
	out, err := p.Run(ctx, "lvremove", "-y", ref.Target)
	return wrap(KindLVMThin, "delete", out, err)
}

// APTCheckpoint is the always-available fallback. It records the installed
// package versions and keeps the cached .deb files so the previous versions
// can be reinstalled. It restores package state only, not config or data.
type APTCheckpoint struct {
	Run      Runner
	StateDir string // directory that holds checkpoint manifests
	CacheDir string // apt archive dir, normally /var/cache/apt/archives
}

func (p *APTCheckpoint) Kind() string { return KindAPT }

func (p *APTCheckpoint) Available(ctx context.Context) bool {
	if p.Run == nil {
		return false
	}
	_, err := p.Run(ctx, "dpkg-query", "--show", "--showformat=${Package}\n", "bash")
	return err == nil
}

func (p *APTCheckpoint) Create(ctx context.Context, name string) (Ref, error) {
	if !ValidName(name) {
		return Ref{}, fmt.Errorf("invalid snapshot name %q", name)
	}
	if p.StateDir == "" {
		return Ref{}, fmt.Errorf("apt checkpoint needs a state directory")
	}
	out, err := p.Run(ctx, "dpkg-query", "--show", "--showformat=${Package}\\t${Version}\\n")
	if err := wrap(KindAPT, "list packages", out, err); err != nil {
		return Ref{}, err
	}
	manifest := p.StateDir + "/" + name + ".tsv"
	if err := os.MkdirAll(p.StateDir, 0o700); err != nil {
		return Ref{}, err
	}
	if err := os.WriteFile(manifest, out, 0o600); err != nil {
		return Ref{}, fmt.Errorf("write checkpoint manifest: %w", err)
	}
	return Ref{Kind: KindAPT, Name: name, Target: manifest, CreatedAt: time.Now().UTC()}, nil
}

// Restore reinstalls every package whose version changed since the checkpoint.
// Package names and versions are passed as argv elements, never a shell string.
// Downgrades are only attempted when the old .deb is still in the apt cache;
// otherwise the restore reports the packages it could not restore.
func (p *APTCheckpoint) Restore(ctx context.Context, ref Ref) error {
	if ref.Kind != KindAPT || ref.Target == "" {
		return fmt.Errorf("apt checkpoint restore needs an apt checkpoint reference")
	}
	data, err := os.ReadFile(ref.Target)
	if err != nil {
		return fmt.Errorf("read checkpoint manifest: %w", err)
	}
	var missing []string
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		parts := strings.SplitN(line, "\t", 2)
		if len(parts) != 2 || parts[0] == "" {
			continue
		}
		pkg, want := parts[0], parts[1]
		out, err := p.Run(ctx, "dpkg-query", "--show", "--showformat=${Version}", pkg)
		if err == nil && strings.TrimSpace(string(out)) == want {
			continue
		}
		// Look for the cached archive with a glob in Go, never a shell string.
		matches, _ := filepath.Glob(filepath.Join(p.CacheDir, pkg+"_"+want+"_*.deb"))
		if len(matches) == 0 {
			missing = append(missing, pkg+"="+want)
			continue
		}
		if out, err := p.Run(ctx, "apt-get", "install", "-y", "--allow-downgrades", pkg+"="+want); err != nil {
			return wrap(KindAPT, "restore "+pkg, out, err)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("apt checkpoint restore incomplete; no cached package for %s", strings.Join(missing, ", "))
	}
	return nil
}

func (p *APTCheckpoint) Delete(ctx context.Context, ref Ref) error {
	if ref.Kind != KindAPT || ref.Target == "" {
		return fmt.Errorf("apt checkpoint delete needs an apt checkpoint reference")
	}
	return os.Remove(ref.Target)
}
