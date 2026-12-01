package core

import (
	"encoding/json"
	"math"
	"strings"
	"testing"
	"time"
)

// The rate meter divides by the complete seconds since it started, not by
// the nominal five: right after a start it must not report a fifth of the
// rate. (The old code always divided by five.)
func TestRateMeterStartupWindow(t *testing.T) {
	var r rateMeter
	r.add(Mono(1500 * time.Millisecond)) // second 1
	if got := r.rate(Mono(2 * time.Second)); got != 1 {
		t.Fatalf("rate after one second of data: %v/s, want 1/s", got)
	}
	r.add(Mono(2500 * time.Millisecond)) // second 2
	if got := r.rate(Mono(3 * time.Second)); got != 1 {
		t.Fatalf("rate after two seconds of data: %v/s, want 1/s", got)
	}
	// Once five seconds of data exist, the window is the last five complete
	// seconds: seconds 1 and 2 have aged out, the probe in second 9 is one
	// of the five → 1/5.
	r.add(Mono(9500 * time.Millisecond))
	if got := r.rate(Mono(10 * time.Second)); got != 1.0/5 {
		t.Fatalf("rate over the last five seconds: %v/s, want %v/s", got, 1.0/5)
	}
}

// scheduler_lag_avg_ms keeps fractions of a millisecond: the sum is divided
// by the sample count before the unit conversion, not after.
func TestSnapshotLagAvgKeepsFractions(t *testing.T) {
	s := newSim(t, simpleCfg(), func(*Flow, Mono) *simPath { return nil })
	c := s.c
	c.M.LagSum, c.M.LagN = Mono(1_000_001), 2 // 500000.5 ns on average
	got := c.Snapshot(SnapOpts{}).LagAvgMs
	want := 0.5000005
	if math.Abs(got-want) > 1e-9 {
		t.Fatalf("scheduler_lag_avg_ms = %v, want %v", got, want)
	}
}

// A report-mode flow whose probes are all executed is complete, not stale:
// its last valid measurement may be older than the staleness threshold.
func TestReportModeNotStale(t *testing.T) {
	s, f := manualCore(t)
	c := s.c
	c.cfg.ReportCount = 5
	c.now = Mono(10 * time.Second)
	f.sm.monitoredSince, f.sm.lastValid = 0, 1 // older than staleAfter()
	f.Executed = c.cfg.ReportCount
	c.evalFlow(f, c.bucketNum(c.now))
	if f.sm.stale {
		t.Fatal("a report-mode flow that executed all its probes is stale")
	}
	f.Executed = 0 // the report did not finish: the old data is stale
	c.evalFlow(f, c.bucketNum(c.now))
	if !f.sm.stale {
		t.Fatal("a live flow with only old measurements is not stale")
	}
}

// The probe counters of a hop row are 64-bit: a run long enough to pass
// 2^32 probes must not wrap, and JSON must carry the value.
func TestHopCountersCarryPast32Bits(t *testing.T) {
	h := &HopSnap{Kind: KindHop, Sent: 1<<32 + 5, Replies: 1 << 32}
	b, err := json.Marshal(h)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"sent":4294967301`) || !strings.Contains(string(b), `"replies":4294967296`) {
		t.Fatalf("64-bit counters lost in JSON: %s", b)
	}
	if !lossElevated(3_000_000_000, 4_000_000_000) {
		t.Fatal("75% loss over 4e9 probes is not elevated")
	}
}
