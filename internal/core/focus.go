package core

import "github.com/hotid/mpmtr/internal/wire"

// Focus: one port traced in full every interval.
//
// Normally the hops of every measured port are refreshed one TTL at a time,
// one probe per interval, so a hop of a path of N routers gets a fresh
// number every N intervals. With a port in focus all its TTLs are probed
// together every interval, and the hop refresh of the other ports pauses
// (their TCP measurements go on unchanged; their hop rows turn stale).
//
// A port whose path length is unknown (its destination does not answer)
// cannot be probed in parallel up to the end: a TTL that reaches the
// destination would put a second SYN of the 4-tuple there. Its TTLs up to
// the last router that answered on it are probed together every interval
// (a silent TTL in that pass would hold every round for its timeouts); the
// TTLs past them, up to the refresh limit, one per interval in turn.

// SetFocus puts the port sport of endpoint ep in focus (sport 0: nobody).
// It reports whether the focus is on a port now.
func (c *Core) SetFocus(ep EndpointID, sport wire.Port) bool {
	c.focus = nil
	if sport == 0 || ep < 0 || ep >= EndpointID(len(c.eps)) {
		return false
	}
	f := c.eps[ep].byPort[sport]
	if f == nil || f.invalid != ValidFlow {
		return false
	}
	c.focus = f
	f.focusAt = 0
	c.enqueue(f)
	return true
}

// focusSweep starts the next full trace of the focused port when it is due
// and ends the one whose TTLs have all been probed. wait > 0: not due yet.
func (c *Core) focusSweep(f *Flow) (wait Mono) {
	iv := c.cfgDur(c.cfg.Interval)
	if sw := f.sw; sw != nil {
		switch {
		case sw.focus && sw.burstDone && sw.ttl > sw.limit:
			f.sw = nil // the routers are done; the destination has its own probes
		case sw.focus && sw.burstDone && c.now-f.focusAt >= iv:
			// The tail's probe found no free slot this interval (the
			// port's own E2E probes take it): it goes in a later one, from
			// the same TTL; the parallel part does not wait for it.
			f.sw = nil
		default:
			return 0
		}
	}
	if f.focusAt != 0 && c.now-f.focusAt < iv {
		return f.focusAt + iv - c.now
	}
	f.focusAt = c.now
	var limit TTL
	if d := f.route.distance; d > 0 {
		limit = max(d-1, 1)
	} else {
		limit = c.refreshLimit(f)
	}
	f.sw = &sweep{class: ClassRefresh, pass: 1, passes: 1, ttl: 1, limit: limit, focus: true}
	return 0
}

// focusBurstEnd is the end (exclusive) of the TTLs a focus trace probes in
// parallel: up to its destination when the length is known, otherwise up
// to the last TTL a router answered on this port. 0: none.
func (c *Core) focusBurstEnd(f *Flow) TTL {
	if d := f.route.distance; d > 0 {
		return d
	}
	if b := f.route.maxReplied; b > 0 {
		return b + 1
	}
	return 0
}

// focusTail starts the serial part of a focus trace: the TTLs from start to
// the limit are probed one per interval, in turn, so it resumes where the
// previous trace stopped.
func (c *Core) focusTail(f *Flow, sw *sweep, start TTL) {
	sw.burstDone = true
	if f.focusTail >= start && f.focusTail <= sw.limit {
		sw.ttl = f.focusTail
	} else {
		sw.ttl = start
	}
}

// focusTailStep is called when the serial probe of a focus trace has gone
// out: that is the trace's one TTL of the tail. The next turn takes the TTL
// after it, and the trace is done at once, so the next one starts on time
// whatever this probe's answer takes; the answer is recorded when it comes.
func (c *Core) focusTailStep(f *Flow, sw *sweep) {
	next := sw.ttl + 1
	if next > sw.limit {
		next = 0 // past the end: the next turn starts again after the parallel part
	}
	f.focusTail = next
	sw.ttl = sw.limit + 1 // this trace is done
}
