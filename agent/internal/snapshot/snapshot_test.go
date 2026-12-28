package snapshot

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeRunner records argv calls and answers from a canned map keyed by the
// joined argv. Missing keys return an error so unexpected commands fail loudly.
type fakeRunner struct {
	answers map[string]string
	calls   [][]string
}

func (f *fakeRunner) run(_ context.Context, argv ...string) ([]byte, error) {
	f.calls = append(f.calls, argv)
	key := strings.Join(argv, " ")
	if out, ok := f.answers[key]; ok {
		return []byte(out), nil
	}
	return []byte("unexpected: " + key), errors.New("not found")
}

func (f *fakeRunner) fn() Runner { return f.run }

func TestValidName(t *testing.T) {
	for _, ok := range []string{"pre-patch-1", "op.snap_01", "A"} {
		if !ValidName(ok) {
			t.Fatalf("%q should be valid", ok)
		}
	}
	for _, bad := range []string{"", "-x", "a b", "a;rm", "a/../b", "$(id)", strings.Repeat("a", 65)} {
		if ValidName(bad) {
			t.Fatalf("%q must be rejected", bad)
		}
	}
}

func TestZFSCreateRestoreDeleteUsesArgv(t *testing.T) {
	f := &fakeRunner{answers: map[string]string{
		"zfs list -H -o name rpool/ROOT/debian": "rpool/ROOT/debian\n",
		"zfs snapshot rpool/ROOT/debian@pre-1":  "",
		"zfs rollback rpool/ROOT/debian@pre-1":  "",
		"zfs destroy rpool/ROOT/debian@pre-1":   "",
	}}
	p := &ZFSProvider{Run: f.fn(), Dataset: "rpool/ROOT/debian"}
	if !p.Available(context.Background()) {
		t.Fatal("zfs should be available when the dataset lists")
	}
	ref, err := p.Create(context.Background(), "pre-1")
	if err != nil || ref.Target != "rpool/ROOT/debian@pre-1" {
		t.Fatalf("create: %+v %v", ref, err)
	}
	if err := p.Restore(context.Background(), ref); err != nil {
		t.Fatalf("restore: %v", err)
	}
	if err := p.Delete(context.Background(), ref); err != nil {
		t.Fatalf("delete: %v", err)
	}
	last := f.calls[len(f.calls)-1]
	if last[0] != "zfs" || last[1] != "destroy" {
		t.Fatalf("expected zfs destroy as argv, got %v", last)
	}
}

func TestProviderRejectsUnsafeNames(t *testing.T) {
	f := &fakeRunner{answers: map[string]string{}}
	z := &ZFSProvider{Run: f.fn(), Dataset: "rpool/ROOT/debian"}
	if _, err := z.Create(context.Background(), "x;id"); err == nil {
		t.Fatal("zfs must refuse unsafe names")
	}
	if len(f.calls) != 0 {
		t.Fatalf("no command may run for an invalid name, ran %v", f.calls)
	}
}

func TestBtrfsRestoreFailsClosed(t *testing.T) {
	p := &BtrfsProvider{Run: (&fakeRunner{}).fn()}
	err := p.Restore(context.Background(), Ref{Kind: KindBtrfs, Name: "pre", Target: "/x/.openpatch-snapshots/pre"})
	if err == nil || !strings.Contains(err.Error(), "reboot") {
		t.Fatalf("btrfs restore must refuse without a reboot path, got %v", err)
	}
}

func TestLVMThinAvailabilityAndCreate(t *testing.T) {
	f := &fakeRunner{answers: map[string]string{
		"lvs --noheadings -o segtype vg0/root":      "  thin\n",
		"lvcreate --snapshot --name pre-2 vg0/root": "Logical volume \"pre-2\" created.",
	}}
	p := &LVMThinProvider{Run: f.fn(), LV: "vg0/root"}
	if !p.Available(context.Background()) {
		t.Fatal("thin LV should be available")
	}
	ref, err := p.Create(context.Background(), "pre-2")
	if err != nil || ref.Target != "vg0/pre-2" {
		t.Fatalf("lvm create: %+v %v", ref, err)
	}
}

func TestSelectPrefersFirstAvailableAndFailsClosed(t *testing.T) {
	none := &fakeRunner{answers: map[string]string{}}
	thin := &fakeRunner{answers: map[string]string{"lvs --noheadings -o segtype vg0/root": "thin"}}
	providers := []Snapshotter{
		&ZFSProvider{Run: none.fn(), Dataset: "rpool/ROOT/debian"},
		&LVMThinProvider{Run: thin.fn(), LV: "vg0/root"},
	}
	got, err := Select(context.Background(), providers)
	if err != nil || got.Kind() != KindLVMThin {
		t.Fatalf("expected lvm-thin, got %v %v", got, err)
	}
	if _, err := Select(context.Background(), providers[:1]); !errors.Is(err, ErrNoProvider) {
		t.Fatalf("no provider must fail closed with ErrNoProvider, got %v", err)
	}
}

func TestSurveyReportsEveryProvider(t *testing.T) {
	f := &fakeRunner{answers: map[string]string{}}
	list := []Snapshotter{
		&BtrfsProvider{Run: f.fn()},
		&ZFSProvider{Run: f.fn(), Dataset: "rpool/ROOT/debian"},
	}
	out := Survey(context.Background(), list)
	if len(out) != 2 || out[0].Kind != KindBtrfs || out[1].Available {
		t.Fatalf("unexpected survey %+v", out)
	}
}

func TestAPTCheckpointCreateWritesManifestAndRestoresFromCache(t *testing.T) {
	dir := t.TempDir()
	cache := filepath.Join(dir, "archives")
	if err := os.MkdirAll(cache, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cache, "nginx_1.22.1-9_amd64.deb"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	f := &fakeRunner{answers: map[string]string{
		"dpkg-query --show --showformat=${Package}\\t${Version}\\n": "nginx\t1.22.1-9\n",
		"dpkg-query --show --showformat=${Version} nginx":           "1.24.0-1",
		"apt-get install -y --allow-downgrades nginx=1.22.1-9":      "ok",
	}}
	p := &APTCheckpoint{Run: f.fn(), StateDir: filepath.Join(dir, "state"), CacheDir: cache}
	ref, err := p.Create(context.Background(), "pre-3")
	if err != nil {
		t.Fatalf("create checkpoint: %v", err)
	}
	manifest, _ := os.ReadFile(ref.Target)
	if !strings.Contains(string(manifest), "nginx\t1.22.1-9") {
		t.Fatalf("manifest missing package: %q", manifest)
	}
	if err := p.Restore(context.Background(), ref); err != nil {
		t.Fatalf("restore with cached deb: %v", err)
	}
	last := f.calls[len(f.calls)-1]
	if last[0] != "apt-get" || last[len(last)-1] != "nginx=1.22.1-9" {
		t.Fatalf("expected argv apt-get install nginx=1.22.1-9, got %v", last)
	}
}

func TestAPTCheckpointReportsMissingCacheInsteadOfGuessing(t *testing.T) {
	dir := t.TempDir()
	f := &fakeRunner{answers: map[string]string{
		"dpkg-query --show --showformat=${Version} openssl": "3.0.0",
	}}
	manifest := filepath.Join(dir, "m.tsv")
	if err := os.WriteFile(manifest, []byte("openssl\t3.0.1-1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	p := &APTCheckpoint{Run: f.fn(), CacheDir: filepath.Join(dir, "empty")}
	err := p.Restore(context.Background(), Ref{Kind: KindAPT, Target: manifest})
	if err == nil || !strings.Contains(err.Error(), "openssl=3.0.1-1") {
		t.Fatalf("missing cache must be reported explicitly, got %v", err)
	}
	for _, c := range f.calls {
		if c[0] == "apt-get" {
			t.Fatal("apt-get must not run without a cached archive")
		}
	}
}

func TestNoShellInvocationAnywhere(t *testing.T) {
	src, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range src {
		if !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		b, _ := os.ReadFile(e.Name())
		if strings.Contains(string(b), `"sh", "-c"`) || strings.Contains(string(b), `"bash", "-c"`) {
			t.Fatalf("%s invokes a shell", e.Name())
		}
	}
}
