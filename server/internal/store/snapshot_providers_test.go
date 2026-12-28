package store

import (
	"reflect"
	"testing"
)

func TestNormaliseSnapshotProvidersKeepsKnownKindsOnly(t *testing.T) {
	got := normaliseSnapshotProviders([]string{" ZFS ", "btrfs", "btrfs", "rm -rf /", "", "lvm-thin"})
	want := []string{"btrfs", "lvm-thin", "zfs"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
	if empty := normaliseSnapshotProviders(nil); empty == nil || len(empty) != 0 {
		t.Fatalf("nil input must yield an empty, non-nil slice, got %#v", empty)
	}
}
