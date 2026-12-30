package mqtt

import (
	"crypto/rand"
	"encoding/binary"
	"math"
	"sync"
	"time"
)

// Backoff implements capped exponential backoff with symmetric ±jitterFactor randomization.
type Backoff struct {
	mu      sync.Mutex
	initial time.Duration
	max     time.Duration
	jitter  float64
	attempt int
}

// NewBackoff creates a bounded exponential backoff schedule.
func NewBackoff(initial, max time.Duration, jitterFactor float64) *Backoff {
	if initial <= 0 {
		initial = time.Second
	}
	if max < initial {
		max = initial
	}
	if jitterFactor < 0 {
		jitterFactor = 0
	}
	if jitterFactor > 0.5 {
		jitterFactor = 0.5
	}
	return &Backoff{
		initial: initial,
		max:     max,
		jitter:  jitterFactor,
	}
}

// Next returns the next backoff duration with ±jitter applied and increments attempt count.
func (b *Backoff) Next() time.Duration {
	b.mu.Lock()
	attempt := b.attempt
	b.attempt++
	b.mu.Unlock()

	factor := math.Pow(2, float64(attempt))
	base := float64(b.initial) * factor
	if base > float64(b.max) || math.IsInf(base, 0) || math.IsNaN(base) {
		base = float64(b.max)
	}

	if b.jitter > 0 {
		u := cryptoUniformMinusOneToOne()
		base = base * (1.0 + u*b.jitter)
	}
	if base < float64(time.Millisecond) {
		base = float64(time.Millisecond)
	}
	return time.Duration(base)
}

// Reset resets the attempt counter back to zero after a successful connection.
func (b *Backoff) Reset() {
	b.mu.Lock()
	b.attempt = 0
	b.mu.Unlock()
}

// Attempt returns the current consecutive failure count.
func (b *Backoff) Attempt() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.attempt
}

func cryptoUniformMinusOneToOne() float64 {
	var buf [8]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return 0
	}
	// Map uint64 uniformly to [-1.0, 1.0].
	v := binary.BigEndian.Uint64(buf[:])
	f := float64(v) / float64(math.MaxUint64)
	return (f * 2.0) - 1.0
}
