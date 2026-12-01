package core

import (
	"math"
	"math/rand/v2"
	"testing"
	"time"

	"github.com/hotid/mpmtr/internal/wire"
)

// The boot time is read off a server's clock as it would be sent without an
// offset: milliseconds since boot at 1000 Hz, jiffies (300 s before zero
// at boot) at the slower rates, the latest time a clock period can mean.
func TestBootTime(t *testing.T) {
	now := Wall(time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC).UnixNano())
	for _, tc := range []struct {
		hz ClockRate
		up time.Duration
	}{
		{Rate1000, 3*24*time.Hour + 5*time.Hour + 17*time.Second},
		{Rate250, 40*24*time.Hour + 7*time.Second},
		{Rate100, 2 * time.Hour},
		{Rate1000, 60 * 24 * time.Hour}, // past one period of 49.7 days: wraps
	} {
		ticks := float64(tc.up) / 1e9 * float64(tc.hz)
		if tc.hz != Rate1000 {
			ticks -= 300 * float64(tc.hz)
		}
		tsval := uint32(int64(ticks))
		got := acBootTime(acOffset(tsval, now, tc.hz), tc.hz, now)
		want := time.Unix(0, int64(now)).Add(-tc.up)
		period := time.Duration(float64(1<<32) / float64(tc.hz) * 1e9)
		for want.Before(time.Unix(0, int64(now)).Add(-period)) {
			want = want.Add(period)
		}
		if d := got.Sub(want); d < -time.Second || d > time.Second {
			t.Errorf("%v Hz, up %v: boot %v, want %v", tc.hz, tc.up, got.UTC(), want.UTC())
		}
	}
}

// A fleet of 250 Hz servers (Linux 4.9, HZ=250) answering the census partly
// with SYN cookies — a cookie's TSval is the clock rounded down to 64 ticks
// with the options in the low bits — is still 21 servers, all 250 Hz: one
// server's answers spread over a whole cookie quantum, and clocks booted
// a second apart stay apart. (With half a quantum of tolerance most of them
// were rejected and their answers made hundreds of 1000 and 100 Hz phantoms.)
func TestCensusCookieQuantum(t *testing.T) {
	const servers = 21
	rng := rand.New(rand.NewPCG(1, 2))
	offs := make([]uint32, servers)
	for i := range offs {
		offs[i] = uint32(rng.Uint64())
		if i%3 == 1 {
			offs[i] = offs[i-1] + 250 // booted a second after the previous one
		}
	}
	t0 := Wall(time.Date(2026, 12, 1, 14, 20, 0, 0, time.UTC).UnixNano())
	var ans []acAnswer
	for k := 0; k < 4800; k++ {
		port := wire.Port(20000 + k%1700)
		s := int(port) * 7919 % servers // the balancer's hash: a port keeps its server
		rt := t0 + Wall(k)*Wall(18*time.Millisecond) + Wall(rng.IntN(20))*Wall(time.Millisecond)
		ts := offs[s] + uint32(int64(math.Floor(float64(rt)*250/1e9)))
		if rng.IntN(10) < 6 {
			ts = ts&^63 | 7 // a SYN cookie
		}
		ans = append(ans, acAnswer{port: port, tsval: ts, rt: rt})
	}
	gs := acClusterTS(ans)
	n := 0
	for _, g := range gs {
		if g.hz != Rate250 {
			t.Fatalf("a %v Hz cluster of %d answers: the clocks are 250 Hz", g.hz, len(g.members))
		}
		n += len(g.members)
	}
	if len(gs) != servers || n != len(ans) {
		t.Fatalf("%d clusters holding %d of %d answers, want %d holding all", len(gs), n, len(ans), servers)
	}
}
