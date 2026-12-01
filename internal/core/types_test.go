package core

import (
	"math"
	"testing"
	"time"
)

// derivedInflight never overflows, never goes negative and never drops below
// the 16-probe floor, whatever the rates say.
func TestDerivedInflight(t *testing.T) {
	for _, c := range []struct {
		pps     float64
		timeout time.Duration
		want    int
	}{
		{1000, time.Second, 1516},
		{0, time.Second, 16},
		{-1000, time.Second, 16},
		{math.NaN(), time.Second, 16},
		{math.Inf(1), time.Second, MaxInflightCap},
		{math.Inf(-1), time.Second, 16},
		{math.MaxFloat64, time.Second, MaxInflightCap},
		{math.Inf(1), 0, 16}, // 0 × Inf is NaN
	} {
		if got := derivedInflight(c.pps, c.timeout); got != c.want {
			t.Errorf("derivedInflight(%v, %v) = %d, want %d", c.pps, c.timeout, got, c.want)
		}
	}
}

// Defaults leaves MaxInflight positive and bounded when the config did not
// come from the command line validator.
func TestDefaultsMaxInflightClamped(t *testing.T) {
	c := &Config{PPS: math.MaxFloat64, Timeout: time.Second}
	c.Defaults()
	if c.MaxInflight != MaxInflightCap {
		t.Fatalf("MaxInflight %d, want %d", c.MaxInflight, MaxInflightCap)
	}
	c = &Config{PPS: 1e308, Timeout: time.Hour}
	c.Defaults()
	if c.MaxInflight != MaxInflightCap {
		t.Fatalf("MaxInflight %d, want %d", c.MaxInflight, MaxInflightCap)
	}
}
