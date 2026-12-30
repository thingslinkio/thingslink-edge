package mqtt

import (
	"testing"
	"time"
)

func TestBackoffExponentialWithJitterBounds(t *testing.T) {
	b := NewBackoff(1000*time.Millisecond, 8000*time.Millisecond, 0.15)
	expectedBases := []time.Duration{
		1000 * time.Millisecond,
		2000 * time.Millisecond,
		4000 * time.Millisecond,
		8000 * time.Millisecond,
		8000 * time.Millisecond, // capped
	}
	for i, base := range expectedBases {
		d := b.Next()
		low := time.Duration(float64(base) * 0.85)
		high := time.Duration(float64(base) * 1.15)
		if d < low || d > high {
			t.Fatalf("attempt %d: backoff %v outside ±15%% bounds [%v, %v]", i, d, low, high)
		}
	}
	if b.Attempt() != len(expectedBases) {
		t.Fatalf("Attempt() = %d, want %d", b.Attempt(), len(expectedBases))
	}
	b.Reset()
	if b.Attempt() != 0 {
		t.Fatalf("Attempt() after Reset = %d, want 0", b.Attempt())
	}
}
