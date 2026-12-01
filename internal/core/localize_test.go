package core

import (
	"net/netip"
	"testing"
)

// Segments are observed links between consecutive known responders: the
// source starts them, the destination ends the last one, and a hop that
// does not answer (a wildcard) breaks the chain instead of being named.
func TestSegmentInfoBoundaries(t *testing.T) {
	ad := func(x byte) netip.Addr { return netip.AddrFrom4([4]byte{10, 0, 0, x}) }
	known := func(a netip.Addr) hopElem { return hopElem{kind: eKnown, addr: a} }
	silent := hopElem{kind: eSilent}
	unstable := hopElem{kind: eUnstable}
	unknown := hopElem{kind: eUnknown}
	a, b, c := ad(1), ad(2), ad(3)
	keys := func(sig signature) []string {
		var out []string
		for _, sg := range segmentInfo(&sig) {
			out = append(out, sg.key.String())
		}
		return out
	}
	eq := func(name string, got, want []string) {
		t.Helper()
		if len(got) != len(want) {
			t.Fatalf("%s: segments %v, want %v", name, got, want)
		}
		for i := range want {
			if got[i] != want[i] {
				t.Fatalf("%s: segments %v, want %v", name, got, want)
			}
		}
	}
	eq("one hop to the destination", keys(signature{hops: []hopElem{known(a)}, distKnown: true}),
		[]string{"SRC→" + a.String(), a.String() + "→DST"})
	// Without a confirmed destination no DST segment is invented.
	eq("destination not reached", keys(signature{hops: []hopElem{known(a)}}), []string{"SRC→" + a.String()})
	// A silent hop between two known routers: no segment across the gap.
	eq("silent hop breaks the chain", keys(signature{hops: []hopElem{known(a), silent, known(c)}, distKnown: true}),
		[]string{"SRC→" + a.String(), c.String() + "→DST"})
	// An unknown or unstable first hop: the first segment starts at the
	// first router that is actually known.
	eq("unknown first hop", keys(signature{hops: []hopElem{unknown, known(b), known(c)}, distKnown: true}),
		[]string{b.String() + "→" + c.String(), c.String() + "→DST"})
	eq("unstable hop", keys(signature{hops: []hopElem{unstable, known(c)}}), nil)
}

// A segment is identified by its two ends: a route that passes the same
// pair of routers twice still has it once, and a segment of one failing
// group is not "in every failing group" because that route repeated it.
func TestSegmentsInAllCountsGroups(t *testing.T) {
	ad := func(x byte) netip.Addr { return netip.AddrFrom4([4]byte{10, 0, 0, x}) }
	known := func(a netip.Addr) hopElem { return hopElem{kind: eKnown, addr: a} }
	a, b, c, d := ad(1), ad(2), ad(3), ad(4)
	group := func(hs ...hopElem) *Group {
		return &Group{Sig: signature{hops: hs, distKnown: true}}
	}
	loop := group(known(a), known(b), known(a), known(b)) // A→B twice
	other := group(known(a), known(c), known(a), known(d))
	ab := segKey{from: segEnd{kind: segRouter, addr: a}, to: segEnd{kind: segRouter, addr: b}}

	n, detail := segmentsInAll([]*Group{loop})
	if n[ab] != 1 {
		t.Fatalf("a route that passes A→B twice counts as %d groups, want 1", n[ab])
	}
	if sg := detail[ab]; sg.FromTTL != 1 || sg.ToTTL != 2 {
		t.Fatalf("detail %+v, want the first occurrence at TTL 1→2", sg)
	}
	n, _ = segmentsInAll([]*Group{loop, other})
	if n[ab] != 1 {
		t.Fatalf("A→B in one of two failing groups counted %d times, want 1", n[ab])
	}
	// A segment really shared by both groups counts both.
	short := group(known(a), known(b))
	n, _ = segmentsInAll([]*Group{loop, short})
	if n[ab] != 2 {
		t.Fatalf("A→B in both groups counted %d times, want 2", n[ab])
	}
}

// A port's own observations can go past its route as the tree draws it (a
// trace to --max-ttl on a route whose end is not known): those TTLs pool
// the port alone instead of slicing past the route.
func TestTreeLayoutPoolPastRoute(t *testing.T) {
	g := &Group{ID: "G1"}
	h := &Group{ID: "G2"}
	f := &Flow{Num: 1, group: g}
	o := &Flow{Num: 2, group: h}
	g.Members, h.Members = []*Flow{f}, []*Flow{o}
	known := func(a byte) hopElem { return hopElem{kind: eKnown, addr: netip.AddrFrom4([4]byte{10, 0, a, 1})} }
	tl := treeLayout{groups: []*Group{g, h}, parts: [][]hopElem{
		{known(1), known(2), known(3)},
		{known(1), known(2), known(3), known(4), known(5), known(6), known(7), known(8)},
	}}
	for ttl := TTL(1); ttl <= 30; ttl++ {
		p := tl.pool(f, ttl)
		want := 2
		if ttl > 3 {
			want = 1 // its DST row, then past its route: alone
		}
		if len(p) != want {
			t.Fatalf("TTL %d: pool of %d ports, want %d", ttl, len(p), want)
		}
	}
}
