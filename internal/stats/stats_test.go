package stats

import (
	"math"
	"testing"
)

func near(a, b, eps float64) bool { return math.Abs(a-b) < eps }

func TestWilson(t *testing.T) {
	// Reference values (Wilson 95%): k=0,n=30 → hi≈0.1135; k=3,n=100 → (0.0103,0.0845)
	lo, hi := Wilson(0, 30)
	if lo != 0 || !near(hi, 0.1135, 0.001) {
		t.Fatal(lo, hi)
	}
	lo, hi = Wilson(3, 100)
	if !near(lo, 0.0103, 0.001) || !near(hi, 0.0845, 0.001) {
		t.Fatal(lo, hi)
	}
	lo, hi = Wilson(10, 10)
	if hi != 1 || !near(lo, 0.7225, 0.001) {
		t.Fatal(lo, hi)
	}
	if lo, hi := Wilson(0, 0); lo != 0 || hi != 1 {
		t.Fatal("n=0")
	}
	if _, ok := Rate(0, 0); ok {
		t.Fatal("rate with n=0 must be unknown")
	}
}

func TestQuantiles(t *testing.T) {
	v := []uint32{5, 1, 4, 2, 3}
	if Median(v) != 3 {
		t.Fatal("median")
	}
	s := Summarize([]uint32{10, 20, 30, 40})
	if s.Min != 10 || s.Max != 40 || s.Median != 25 || s.Mean != 25 || s.HasP99 {
		t.Fatalf("%+v", s)
	}
	big := make([]uint32, 200)
	for i := range big {
		big[i] = uint32(i + 1)
	}
	s = Summarize(big)
	if !s.HasP99 || s.P95 < 189 || s.P95 > 191 || s.P99 < 197 {
		t.Fatalf("%+v", s)
	}
	if Summarize(nil).N != 0 {
		t.Fatal("empty")
	}
}

func TestJitter(t *testing.T) {
	var j Jitter
	j.Add(1000)
	if j.Valid() {
		t.Fatal("one sample")
	}
	for i := 0; i < 200; i++ {
		if i%2 == 0 {
			j.Add(1000)
		} else {
			j.Add(3000)
		}
	}
	if !near(j.J, 2000, 50) {
		t.Fatal(j.J)
	}
}

func TestRing(t *testing.T) {
	r := NewRing[int](3)
	for i := 1; i <= 5; i++ {
		r.Add(i)
	}
	var got []int
	r.Do(func(v int) { got = append(got, v) })
	if len(got) != 3 || got[0] != 3 || got[2] != 5 {
		t.Fatal(got)
	}
	if l, _ := r.Last(); l != 5 {
		t.Fatal(l)
	}
}

func TestTokenBucket(t *testing.T) {
	b := NewTokenBucket(2, 2)
	now := int64(0)
	if !b.Take(now) || !b.Take(now) || b.Take(now) {
		t.Fatal("burst")
	}
	if at := b.NextAt(now); at < 4.9e8 || at > 5.1e8 {
		t.Fatal(at)
	}
	now += 5e8
	if !b.Take(now) || b.Take(now) {
		t.Fatal("refill")
	}
	// No accumulation beyond burst after a long idle period: no catch-up burst.
	now += 100e9
	n := 0
	for b.Take(now) {
		n++
	}
	if n != 2 {
		t.Fatal("burst after idle", n)
	}
}

func TestTokenBucketNextAtLevel(t *testing.T) {
	b := NewTokenBucket(2, 4)
	now := int64(0)
	// The full bucket already holds every level up to its burst.
	for _, level := range []float64{1, 3, 4} {
		if at := b.NextAtLevel(now, level); at != now {
			t.Fatalf("level %v at full bucket: %d", level, at)
		}
	}
	for b.Take(now) {
	}
	// Below 1 token the level is reached after (level-tokens)/rate seconds.
	if at := b.NextAtLevel(now, 1); at < 4.9e8 || at > 5.1e8 {
		t.Fatal("level 1", at)
	}
	if at := b.NextAtLevel(now, 3); at < 1.49e9 || at > 1.51e9 {
		t.Fatal("level 3", at)
	}
	// A level at or below the current count is due now (no tokens were taken).
	b.refill(now)
	b.tokens = 2.5
	if at := b.NextAtLevel(now, 2); at != now {
		t.Fatal("level below the current count", at)
	}
	// Above the burst the level can never be reached, even after an idle
	// long enough to fill the bucket.
	b.tokens = 0
	if at := b.NextAtLevel(now, 4.5); at != math.MaxInt64 {
		t.Fatal("level above burst", at)
	}
	if at := b.NextAtLevel(now+100e9, 4.5); at != math.MaxInt64 {
		t.Fatal("level above burst after a long idle", at)
	}
	// NextAt is NextAtLevel(now, 1).
	b2 := NewTokenBucket(2, 2)
	b2.Take(0)
	b2.Take(0)
	if a, c := b2.NextAt(0), b2.NextAtLevel(0, 1); a != c {
		t.Fatal(a, c)
	}
}

func TestLevel(t *testing.T) {
	steady := func(n int, base uint32) []uint32 {
		v := make([]uint32, n)
		for i := range v {
			v[i] = base + uint32(i%5)*base/200 // ±1 %
		}
		return v
	}
	if _, _, ok := Level(steady(11, 1000), 4); ok {
		t.Fatal("11 samples judged with recent 4")
	}
	if sh, sp, ok := Level(steady(40, 170000), 8); !ok || sh || sp {
		t.Fatalf("steady series: shift %v spike %v ok %v", sh, sp, ok)
	}
	v := steady(40, 170000)
	v[39] = 400000
	if sh, sp, _ := Level(v, 8); sh || !sp {
		t.Fatalf("one late sample far above: shift %v spike %v", sh, sp)
	}
	for i := 32; i < 40; i++ {
		v[i] = 260000
	}
	if sh, sp, _ := Level(v, 8); !sh || sp {
		t.Fatalf("the last 8 samples half as high again: shift %v spike %v", sh, sp)
	}
	// 10 % up is inside what a path does by itself.
	v = steady(40, 170000)
	for i := 32; i < 40; i++ {
		v[i] = 187000
	}
	if sh, sp, _ := Level(v, 8); sh || sp {
		t.Fatalf("10 %% up: shift %v spike %v", sh, sp)
	}
	// A LAN hop of 100 µs: 0.2 ms more is noise, 2 ms is not.
	v = steady(16, 100)
	v[15] = 300
	if sh, sp, _ := Level(v, 4); sh || sp {
		t.Fatalf("0.1 → 0.3 ms: shift %v spike %v", sh, sp)
	}
	for i := 12; i < 16; i++ {
		v[i] = 2100
	}
	if sh, _, _ := Level(v, 4); !sh {
		t.Fatal("0.1 → 2.1 ms on the last 4 samples is not a shift")
	}
	// Getting faster is never an anomaly.
	v = steady(40, 170000)
	for i := 32; i < 40; i++ {
		v[i] = 60000
	}
	if sh, sp, _ := Level(v, 8); sh || sp {
		t.Fatalf("faster: shift %v spike %v", sh, sp)
	}
	// A perfectly steady series has a zero MAD: the spread floor (50 µs,
	// here 5 % of 5 ms) keeps a flicker from being called an anomaly, a
	// real jump still passes.
	v = make([]uint32, 40)
	for i := range v {
		v[i] = 5000
	}
	v[39] = 6000
	if sh, sp, _ := Level(v, 8); sh || sp {
		t.Fatalf("1 ms flicker on a steady 5 ms series: shift %v spike %v", sh, sp)
	}
	v[39] = 7000
	if sh, sp, _ := Level(v, 8); sh || !sp {
		t.Fatalf("2 ms jump on a steady 5 ms series: shift %v spike %v", sh, sp)
	}
}
