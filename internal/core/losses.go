package core

import (
	"net/netip"
	"slices"
	"time"

	"github.com/hotid/mpmtr/internal/stats"
)

// What a report says about the run as a whole. The state of a flow is its
// state now: a flow that recovered is OK again, with its evaluation windows
// started over. A report is read for the period it covers, so it also needs
// what each flow lost over the run, when, and where the losing flows still
// had their path in common.

const (
	burstMin   = 3   // failures in a row that make a burst: a time to compare between flows
	burstsKept = 256 // bursts remembered per flow, the latest ones
)

// lossRun is a run of consecutive failed end-to-end probes of one flow, by
// the times its first and last probe were sent.
type lossRun struct {
	from, to     Mono
	fromRT, toRT Wall
	n            int
}

// lossLog is the loss history of a flow since its counters were last reset.
type lossLog struct {
	first, last Mono // when its first and last valid probes were sent
	firstRT     Wall
	any         bool
	cur         lossRun   // the run going on (n == 0: none)
	bursts      []lossRun // ended runs of burstMin failures or more, oldest first
	dropped     int       // bursts no longer kept
	longest     int
	downs       int // times the flow became DOWN
}

func (l *lossLog) endRun() {
	if l.cur.n >= burstMin {
		if len(l.bursts) >= burstsKept {
			l.bursts = slices.Delete(l.bursts, 0, 1)
			l.dropped++
		}
		l.bursts = append(l.bursts, l.cur)
	}
	l.cur = lossRun{}
}

// add takes the outcome of an end-to-end probe. As in availUpdate, a gap
// longer than maxGap without valid probes ends a run, and so does any answer.
// While the flow is DOWN only an answer does: it gives end-to-end slots to
// the traces, so its probes are further apart.
func (l *lossLog) add(p *Probe, o Outcome, maxGap Mono, down bool) {
	if !o.Valid() {
		if o == OutWeak || o == OutUnexpected {
			l.endRun()
		}
		return
	}
	if l.any && !down && p.sentMono-l.last > maxGap {
		l.endRun()
	}
	if !l.any {
		l.first, l.firstRT, l.any = p.sentMono, p.sentRT, true
	}
	l.last = p.sentMono
	if !o.Failure() {
		l.endRun()
		return
	}
	if l.cur.n == 0 {
		l.cur.from, l.cur.fromRT = p.sentMono, p.sentRT
	}
	l.cur.to, l.cur.toRT = p.sentMono, p.sentRT
	l.cur.n++
	l.longest = max(l.longest, l.cur.n)
}

// all is the ended bursts and the one going on.
func (l *lossLog) all() []lossRun {
	if l.cur.n < burstMin {
		return l.bursts
	}
	return append(slices.Clip(l.bursts), l.cur)
}

// RunSnap is a flow over the whole run (since its counters were last reset),
// where State and the windows of FlowSnap are the flow now.
type RunSnap struct {
	State   FState `json:"state"`            // OK, LOSS, DOWN (never answered), UNKNOWN
	Valid   uint64 `json:"valid"`            // TCP probes with a usable result
	Failed  uint64 `json:"failed"`           // of them failed
	Longest int    `json:"longest_loss_run"` // most failures in a row
	Downs   int    `json:"times_down"`       // how often it became DOWN
}

// runTCPLoss: the flow lost TCP probes over the run by the test LOSS uses
// (enough probes, lower bound of the failure rate above the limit), or its
// TCP was confirmed DOWN or LOSS at the end.
func (c *Core) runTCPLoss(f *Flow) bool {
	if f.tcpFailing() {
		return true
	}
	v, x := f.C.tcpValid(), f.C.Failures()
	if f.losses.downs > 0 && f.losses.longest >= c.cfg.DownAfter { // not DOWN by its application checks alone
		return true
	}
	lo, _ := stats.Wilson(int64(x), int64(v))
	return v >= uint64(c.cfg.LossMinValid) && lo > c.cfg.LossWilsonLow
}

// tcpValid is Valid without the application checks.
func (c *Counters) tcpValid() uint64 { return c.SynAck + c.Rst + c.Unreach + c.Timeout }

func (c *Core) runSnap(f *Flow) RunSnap {
	r := RunSnap{Valid: f.C.tcpValid(), Failed: f.C.Failures(), Longest: f.losses.longest, Downs: f.losses.downs}
	st := f.State()
	answered := f.C.SynAck+f.C.Rst > 0
	if f.C.AppFail > 0 && f.sm.appDown {
		answered = f.C.AppOK > 0 // the service is what does not answer
	}
	switch {
	case st == FInvalid:
		r.State = FInvalid
	case st == FDown && !answered:
		r.State = FDown
	case st == FDown || st == FLoss || f.losses.downs > 0 || c.runTCPLoss(f):
		r.State = FLoss
	case r.Valid >= uint64(c.cfg.LossMinValid):
		r.State = FOK
	default:
		r.State = FUnknown
	}
	return r
}

// LossBurst is a time when flows lost burstMin or more probes in a row:
// the bursts of single flows that overlap, taken together.
type LossBurst struct {
	From     time.Time `json:"from"` // the first and the last lost probe were sent
	To       time.Time `json:"to"`
	Flows    []string  `json:"flows"`
	AtOnce   int       `json:"flows_at_once"`  // most flows losing at the same moment
	Measured int       `json:"flows_measured"` // flows that were being measured then
	Lost     int       `json:"probes_lost"`
}

// SharedRouter is the last router that every losing flow passes.
type SharedRouter struct {
	Addr       netip.Addr `json:"addr"`
	TTL        TTL        `json:"ttl"`              // where the losing flows see it
	TTLTo      TTL        `json:"ttl_to,omitempty"` // the largest of the TTLs, when they differ
	OKThrough  int        `json:"ok_flows_through"` // flows without loss that pass it too
	OKFlows    int        `json:"ok_flows"`         // flows without loss with a known route
	NoRoute    int        `json:"losing_flows_without_route,omitempty"`
	LossRoutes int        `json:"losing_routes"` // routes the losing flows are on
}

// LossSummary is what was lost over the run, when and where.
type LossSummary struct {
	Flows    []string      `json:"flows"` // flows whose TCP probes were lost over the run
	Bursts   []LossBurst   `json:"bursts"`
	InBursts int           `json:"probes_lost_in_bursts"`
	Lost     int           `json:"probes_lost"`
	Dropped  int           `json:"bursts_dropped,omitempty"` // older bursts of single flows, not kept
	Shared   *SharedRouter `json:"last_shared_router,omitempty"`
	// AllAfter: seconds from the first probe to when every measured flow
	// began to lose, soon after a start that was answered (allLostSoon).
	AllAfter float64 `json:"all_flows_lost_after_s,omitempty"`
}

func (c *Core) lossSummary(ep *Endpoint) *LossSummary {
	s := &LossSummary{Flows: []string{}, Bursts: []LossBurst{}}
	var losing, fine, flows []*Flow
	for _, f := range ep.Flows {
		if !f.Role.Monitored() || f.invalid != ValidFlow {
			continue
		}
		flows = append(flows, f)
		s.Lost += int(f.C.Failures())
		s.Dropped += f.losses.dropped
		if c.runTCPLoss(f) {
			losing = append(losing, f)
			s.Flows = append(s.Flows, f.Name())
		} else if c.runSnap(f).State == FOK {
			fine = append(fine, f)
		}
	}
	s.Bursts = mergeBursts(flows, c.cfgDur(c.cfg.Interval))
	for _, b := range s.Bursts {
		s.InBursts += b.Lost
	}
	s.Shared = sharedRouter(losing, fine)
	s.AllAfter = allLostSoon(flows, s.Bursts).Seconds()
	return s
}

const (
	soonAfterStart = 30 * time.Second
	allLostMin     = 3 // flows; fewer say little about "all"
)

// allLostSoon is how long after the first probe every measured flow began to
// lose probes in a row, 0 when that is not what happened. The target
// answered at first and the flows fail together soon after the probing
// began: an outage, or the target's reaction to SYNs whose connections are
// never completed. The measurement cannot tell the two apart.
func allLostSoon(flows []*Flow, bursts []LossBurst) time.Duration {
	var start Mono
	var startRT time.Time
	any := false
	for _, f := range flows {
		if f.losses.any && (!any || f.losses.first < start) {
			start, startRT, any = f.losses.first, f.losses.firstRT.Time(), true
		}
	}
	for _, b := range bursts {
		d := b.From.Sub(startRT)
		if d > soonAfterStart {
			break // in order of time
		}
		// Bursts chained one after another are not one beginning: more than
		// half of the flows must have been losing at the same moment.
		if d > 0 && b.Measured >= allLostMin && len(b.Flows) == b.Measured && 2*b.AtOnce > b.Measured {
			return d
		}
	}
	return 0
}

// mergeBursts joins the bursts of the flows that overlap in time. Flows are
// probed at different moments of the interval, so bursts up to one interval
// apart may be the same outage.
func mergeBursts(flows []*Flow, interval Mono) []LossBurst {
	type item struct {
		f *Flow
		lossRun
	}
	var items []item
	for _, f := range flows {
		for _, r := range f.losses.all() {
			items = append(items, item{f, r})
		}
	}
	slices.SortStableFunc(items, func(a, b item) int { return int(max(-1, min(1, a.from-b.from))) })
	out := []LossBurst{}
	for i := 0; i < len(items); {
		from, to := items[i].from, items[i].to
		b := LossBurst{From: items[i].fromRT.Time(), To: items[i].toRT.Time()}
		in := map[*Flow]bool{}
		var ends []Mono // of the bursts going on where the current one begins
		j := i
		for ; j < len(items) && items[j].from <= to+interval; j++ {
			it := items[j]
			if it.to > to {
				to, b.To = it.to, it.toRT.Time()
			}
			b.Lost += it.n
			in[it.f] = true
			// The most flows losing at once is reached where a burst begins.
			ends = append(slices.DeleteFunc(ends, func(e Mono) bool { return e < it.from }), it.to)
			b.AtOnce = max(b.AtOnce, len(ends))
		}
		for _, f := range flows {
			if in[f] {
				b.Flows = append(b.Flows, f.Name())
			}
			if f.losses.any && f.losses.first <= to && f.losses.last >= from {
				b.Measured++
			}
		}
		out = append(out, b)
		i = j
	}
	return out
}

// sharedRouter finds the last router on the way of all the losing flows,
// whatever their routes do before and after it. nil with fewer than two such
// flows, or when no router is common to them.
func sharedRouter(losing, fine []*Flow) *SharedRouter {
	at := func(f *Flow, a netip.Addr) TTL {
		for i := len(f.sig.hops) - 1; i >= 0; i-- {
			if h := f.sig.hops[i]; h.kind == eKnown && h.addr == a {
				return TTL(i + 1)
			}
		}
		return 0
	}
	s := SharedRouter{}
	var known []*Flow
	routes := map[*Group]bool{}
	for _, f := range losing {
		if f.sig.known == 0 {
			s.NoRoute++
			continue
		}
		known = append(known, f)
		if f.group != nil {
			routes[f.group] = true
		}
	}
	if len(known) < 2 {
		return nil
	}
	s.LossRoutes = len(routes)
	for i := len(known[0].sig.hops) - 1; i >= 0 && !s.Addr.IsValid(); i-- {
		h := known[0].sig.hops[i]
		if h.kind != eKnown {
			continue
		}
		lo, hi, all := TTL(i+1), TTL(i+1), true
		for _, f := range known[1:] {
			t := at(f, h.addr)
			if t == 0 {
				all = false
				break
			}
			lo, hi = min(lo, t), max(hi, t)
		}
		if all {
			s.Addr, s.TTL = h.addr, lo
			if hi > lo {
				s.TTLTo = hi
			}
		}
	}
	if !s.Addr.IsValid() {
		return nil
	}
	for _, f := range fine {
		if f.sig.known == 0 {
			continue
		}
		s.OKFlows++
		if at(f, s.Addr) > 0 {
			s.OKThrough++
		}
	}
	return &s
}
