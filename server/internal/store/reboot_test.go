package store

import (
	"testing"
	"time"
)

func TestClampRebootDelay(t *testing.T) {
	cases := map[int]int{
		0:   10,
		1:   5,
		5:   5,
		45:  45,
		120: 120,
		300: 120,
		-3:  5,
	}
	for input, want := range cases {
		if got := clampRebootDelay(input); got != want {
			t.Fatalf("clampRebootDelay(%d) = %d, want %d", input, got, want)
		}
	}
}

func TestRebootWindowJitterIsStableAndBounded(t *testing.T) {
	span := 2 * time.Minute
	first := rebootWindowJitter("node-1", span)
	second := rebootWindowJitter("node-1", span)
	if first != second {
		t.Fatalf("jitter changed between calls: %v vs %v", first, second)
	}
	if first < 0 || first >= span {
		t.Fatalf("jitter %v outside [0, %v)", first, span)
	}
	if rebootWindowJitter("node-1", 0) != 0 {
		t.Fatal("zero jitter span should produce zero offset")
	}
}
