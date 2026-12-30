package core

import (
	"fmt"
	"testing"
	"time"
)

// Half of the flows lose everything for 8 s; their routes part before and
// after a router they all pass, and the destination is at different TTLs.
// The flows are OK again at the end, and the report still has the loss: over
// the run, at one time, behind one router.
func TestLossesOverTheRun(t *testing.T) {
	cfg := simpleCfg()
	cfg.Discovery, cfg.Flows, cfg.ReportCount = true, 4, 100
	shared := a4("192.0.2.183")
	paths := make([]*simPath, 4)
	for i := range paths {
		p := linear(2, 10*time.Millisecond)
		p.hops = append(p.hops, simHop{addr: a4(fmt.Sprintf("10.1.0.%d", 1+i)), rtt: 5 * time.Millisecond},
			simHop{addr: shared, rtt: 6 * time.Millisecond})
		for k := 0; k <= i; k++ {
			p.hops = append(p.hops, simHop{addr: a4(fmt.Sprintf("10.2.%d.%d", i, k+1)), rtt: 7 * time.Millisecond})
		}
		paths[i] = p
	}
	from, to := Mono(40*time.Second), Mono(48*time.Second)
	bad := func(f *Flow) bool { return f.SPort()%8 >= 4 }
	s := newSim(t, cfg, func(f *Flow, now Mono) *simPath {
		p := *paths[f.SPort()%4]
		if bad(f) && now >= from && now < to {
			p.loss = 1
		}
		return &p
	})
	ep := s.add(128)
	s.run(130 * time.Second)
	s.c.EvaluateNow()
	e := s.c.Snapshot(SnapOpts{Run: true, Only: AllEndpoints}).Endpoints[0]
	nbad, lost := 0, 0
	for _, f := range e.Flows {
		want := FOK
		if bad(ep.byPort[f.SPort]) {
			want = FLoss
			nbad++
			lost += int(f.Run.Failed)
			// 8 slots, of which a DOWN flow gives some to its traces
			if f.Run.Failed < 6 || f.Run.Failed > 8 || f.Run.Longest != int(f.Run.Failed) || f.Run.Downs != 1 {
				t.Errorf("%s: %+v", f.Name, f.Run)
			}
		}
		if f.State != FOK || f.Run.State != want {
			t.Errorf("%s sport %d: now %s, run %s, want OK and %s", f.Name, f.SPort, f.State, f.Run.State, want)
		}
	}
	L := e.Losses
	if nbad < 2 || nbad == len(e.Flows) || len(L.Flows) != nbad || L.Lost != lost || L.InBursts != L.Lost {
		t.Fatalf("%d of %d flows lose: %+v", nbad, len(e.Flows), L)
	}
	if len(L.Bursts) != 1 {
		t.Fatalf("one outage, got %+v", L.Bursts)
	}
	b := L.Bursts[0]
	if len(b.Flows) != nbad || b.AtOnce != nbad || b.Measured != len(e.Flows) {
		t.Errorf("burst %+v, want %d of %d flows, all at once", b, nbad, len(e.Flows))
	}
	start := Wall(s.rtBase).Time()
	if d := b.From.Sub(start); d < 40*time.Second || d > 41*time.Second {
		t.Errorf("burst from %s", d)
	}
	if d := b.To.Sub(start); d < 47*time.Second || d > 48*time.Second {
		t.Errorf("burst to %s", d)
	}
	sh := L.Shared
	if sh == nil || sh.Addr != shared || sh.TTL != 4 || sh.TTLTo != 0 || sh.LossRoutes != 4 ||
		sh.OKFlows != len(e.Flows)-nbad || sh.OKThrough != sh.OKFlows {
		t.Errorf("shared router %+v", sh)
	}
}

// Bursts at different times stay apart, single lost probes make none, and a
// flow measured later is not counted as measured before.
func TestMergeBursts(t *testing.T) {
	sec := Mono(time.Second)
	mk := func(num int, start Mono, fails ...int) *Flow {
		f := &Flow{Num: num}
		for i := 0; i < 60; i++ {
			o := OutSynAck
			for _, x := range fails {
				if x == i {
					o = OutTimeout
				}
			}
			at := start + Mono(i)*sec
			f.losses.add(&Probe{sentMono: at, sentRT: Wall(at)}, o, 4*sec, false)
		}
		return f
	}
	a := mk(1, 0, 10, 11, 12, 13, 30)
	b := mk(2, sec/2, 12, 13, 14, 40, 41, 42)
	c := mk(3, 35*sec)
	got := mergeBursts([]*Flow{a, b, c}, sec)
	if len(got) != 2 {
		t.Fatalf("%+v", got)
	}
	if x := got[0]; len(x.Flows) != 2 || x.AtOnce != 2 || x.Measured != 2 || x.Lost != 7 {
		t.Errorf("first %+v", x)
	}
	if x := got[1]; len(x.Flows) != 1 || x.Flows[0] != "F2" || x.Measured != 3 || x.Lost != 3 {
		t.Errorf("second %+v", x)
	}
	// a long gap without valid probes ends a run
	var l lossLog
	for _, at := range []Mono{0, 1, 10, 11} {
		l.add(&Probe{sentMono: at * sec}, OutTimeout, 4*sec, false)
	}
	if l.longest != 2 || len(l.all()) != 0 {
		t.Errorf("run across a gap: %+v", l)
	}
	l = lossLog{}
	for _, at := range []Mono{0, 1, 10, 11} { // DOWN: the slots between went to traces
		l.add(&Probe{sentMono: at * sec}, OutTimeout, 4*sec, true)
	}
	if l.longest != 4 || len(l.all()) != 1 {
		t.Errorf("run of a DOWN flow: %+v", l)
	}
	// the burst going on is reported, and only the latest are kept
	l = lossLog{}
	at := Mono(0)
	for i := 0; i < burstsKept+2; i++ {
		for _, o := range []Outcome{OutTimeout, OutTimeout, OutTimeout, OutSynAck} {
			at += sec
			l.add(&Probe{sentMono: at}, o, 4*sec, false)
		}
	}
	for i := 0; i < 3; i++ {
		at += sec
		l.add(&Probe{sentMono: at}, OutTimeout, 4*sec, false)
	}
	if len(l.bursts) != burstsKept || l.dropped != 2 || len(l.all()) != burstsKept+1 {
		t.Errorf("%d bursts, %d dropped, %d in all", len(l.bursts), l.dropped, len(l.all()))
	}
}

// Every flow loses its probes soon after an answered start: the report says
// that this may be the target's reaction to the probes. Not when the loss
// comes later, when some flows are fine, or when nothing ever answered.
func TestAllFlowsLostSoonAfterStart(t *testing.T) {
	run := func(from, to time.Duration, part, dead bool) float64 {
		cfg := simpleCfg()
		cfg.Flows, cfg.ReportCount = 7, 60
		s := newSim(t, cfg, func(f *Flow, now Mono) *simPath {
			p := *linear(3, 10*time.Millisecond)
			if dead || now >= Mono(from) && now < Mono(to) && !(part && f.SPort()%2 == 0) {
				p.loss = 1
			}
			return &p
		})
		s.add(16)
		s.run(100 * time.Second)
		s.c.EvaluateNow()
		return s.c.Snapshot(SnapOpts{Run: true, Only: AllEndpoints}).Endpoints[0].Losses.AllAfter
	}
	if d := run(8*time.Second, 20*time.Second, false, false); d < 7 || d > 9 {
		t.Errorf("all flows from 8 s on: %v", d)
	}
	for name, d := range map[string]float64{
		"later":          run(45*time.Second, 55*time.Second, false, false),
		"half the flows": run(8*time.Second, 20*time.Second, true, false),
		"dead target":    run(0, 0, false, true),
	} {
		if d != 0 {
			t.Errorf("%s: %v", name, d)
		}
	}
}
