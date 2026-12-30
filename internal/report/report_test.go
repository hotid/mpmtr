package report

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/hotid/mpmtr/internal/wire"

	"github.com/hotid/mpmtr/internal/core"
)

// Tree rows keep the numeric columns aligned at any depth, and a route's
// result starts under the Loss% header.
func TestTreeAlignment(t *testing.T) {
	loss := 0.0
	full := 1.0
	lossAt := strings.Index(HopHeader, "Loss%")
	jitEnd := strings.Index(HopHeader, "Jttr") + len("Jttr")
	for _, prefix := range []string{"", "├─", "│ │ │ └─", "│ │ │ │ │ │ "} {
		for _, h := range []core.HopSnap{
			{TTL: 3, Kind: core.KindHop, Responder: netip.MustParseAddr("203.0.113.74"), Sent: 31, Replies: 31, Loss: &loss, Last: 124100, AgeMs: 644},
			{TTL: 6, TTLTo: 9, Kind: core.KindSilent, Sent: 185, Loss: &full, AgeMs: 8000},
		} {
			l := []rune(HopLineTree(h, nil, prefix))
			if got := strings.TrimRight(string(l[:min(jitEnd, len(l))]), " "); h.Replies > 0 && len([]rune(got)) != jitEnd {
				t.Errorf("prefix %q kind %s: Jttr column ends at %d, want %d\n%s\n%s", prefix, h.Kind, len([]rune(got)), jitEnd, HopHeader, string(l))
			}
			if l[lossAt+4] != '%' { // "Loss%" and " 0.0%" / "100.0%" end together
				t.Errorf("prefix %q kind %s: Loss%% misaligned\n%s\n%s", prefix, h.Kind, HopHeader, string(l))
			}
		}
		for _, g := range []core.GroupSnap{
			{ID: "G1", State: core.GOK, Flows: []string{"F1"}, Ports: []wire.Port{20001}, Monitored: 1, W5: core.WinSnap{Valid: 583}},
			{ID: "G2", State: core.GUnknown, Flows: []string{"F2"}, Ports: []wire.Port{20002}},
		} {
			l := []rune(RouteLineTree(g, "A", prefix+"└═"))
			if l[lossAt-1] != ' ' || l[lossAt] == ' ' {
				t.Errorf("prefix %q: route result not under Loss%%\n%s\n%s", prefix, HopHeader, string(l))
			}
		}
	}
}

func TestDstServerName(t *testing.T) {
	h := core.HopSnap{TTL: 10, Kind: core.KindDst, Responder: netip.MustParseAddr("198.51.100.99"), Name: "S20 (1000 Hz)", Replies: 1, Sent: 1}
	if l := HopLine(h, nil); !strings.Contains(l, "DST 198.51.100.99 → S20 (1000 Hz) ") {
		t.Fatalf("%q", l)
	}
	h.Responder = netip.MustParseAddr("2001:db8:1234:5678::a")
	if l := HopLine(h, nil); !strings.Contains(l, "DST 2001:db8:1234:5678::a → S20 ") {
		t.Fatalf("%q", l)
	}
}

type fakeNames map[string]string

func (f fakeNames) Name(netip.Addr) string    { return "" }
func (f fakeNames) Note(ip netip.Addr) string { return f[ip.String()] }

// Annotations show where they change along a branch; silent rows inherit
// the one above them, so the hop after a gap does not repeat it.
func TestTreeNotesOnChange(t *testing.T) {
	n := fakeNames{"1.1.1.1": "AS1 ONE", "1.1.1.2": "AS1 ONE", "2.2.2.1": "AS2 TWO", "2.2.2.2": "AS2 TWO", "3.3.3.3": "AS1 ONE"}
	rows := []core.TreeRow{
		{Path: ">1.1.1.1", Parent: -1, Hop: core.HopSnap{Kind: core.KindHop, Responder: netip.MustParseAddr("1.1.1.1")}},
		{Path: ">1.1.1.1>*", Parent: 0, Hop: core.HopSnap{Kind: core.KindSilent}},
		{Path: ">1.1.1.1>*>1.1.1.2", Parent: 1, Hop: core.HopSnap{Kind: core.KindHop, Responder: netip.MustParseAddr("1.1.1.2")}},
		{Path: ">1.1.1.1>*>1.1.1.2>2.2.2.1", Parent: 2, Hop: core.HopSnap{Kind: core.KindHop, Responder: netip.MustParseAddr("2.2.2.1")}},
		{Path: ">1.1.1.1>*>1.1.1.2>2.2.2.1>2.2.2.2", Parent: 3, Hop: core.HopSnap{Kind: core.KindDst, Responder: netip.MustParseAddr("2.2.2.2")}},
		{Path: ">1.1.1.1>*>1.1.1.2>3.3.3.3", Parent: 2, Hop: core.HopSnap{Kind: core.KindHop, Responder: netip.MustParseAddr("3.3.3.3")}},
	}
	got := TreeNotes(rows, n)
	want := []string{"AS1 ONE", "", "", "AS2 TWO", "", ""}
	if !slices.Equal(got, want) {
		t.Fatalf("notes %q, want %q", got, want)
	}
	if l := HopLineNote(rows[3].Hop, n, "", got[3]); !strings.HasSuffix(strings.TrimSpace(l), "AS2 TWO") {
		t.Fatalf("line %q", l)
	}
	hops := []core.HopSnap{rows[0].Hop, rows[2].Hop, rows[3].Hop, {Kind: core.KindHop, Responder: netip.MustParseAddr("3.3.3.3")}}
	if got := PathNotes(hops, n); !slices.Equal(got, []string{"AS1 ONE", "", "AS2 TWO", "AS1 ONE"}) {
		t.Fatalf("path notes %q", got)
	}
}

// The mpls flag: one stack is a/b, different stacks of different ports are
// separated by commas, and a label is never repeated per port.
func TestMPLSFlag(t *testing.T) {
	for _, tc := range []struct {
		h    core.HopSnap
		want string
	}{
		{core.HopSnap{MPLS: []uint32{20016}}, "mpls:20016"},
		{core.HopSnap{MPLS: []uint32{16001, 24005}}, "mpls:16001/24005"},
		{core.HopSnap{MPLS: []uint32{20015}, MPLSStacks: [][]uint32{{20015}, {20016}}}, "mpls:20015,20016"},
		{core.HopSnap{MPLS: []uint32{16001, 24005}, MPLSStacks: [][]uint32{{16001, 24005}, {16001}}}, "mpls:16001/24005,16001"},
	} {
		tc.h.TTL, tc.h.Responder, tc.h.Kind = 3, netip.MustParseAddr("192.0.2.1"), core.KindHop
		line := HopLineTree(tc.h, nil, "")
		if !strings.HasSuffix(strings.TrimSpace(line), tc.want) {
			t.Errorf("want %q at the end of %q", tc.want, line)
		}
	}
}

// A report has the state at the end and the whole run side by side, says
// when flows lost probes together and which router the losing flows share.
func TestReportLosses(t *testing.T) {
	at := time.Date(2026, 1, 2, 12, 0, 10, 0, time.Local)
	e := core.EPSnap{Target: "t", Addr: netip.MustParseAddr("198.51.100.10"), Port: 443, State: core.EPOK, Agg: core.EndpointAgg{Total: 2, OK: 2},
		Flows: []core.FlowSnap{
			{Name: "F23", SPort: 20022, State: core.FOK, Run: core.RunSnap{State: core.FLoss, Valid: 40, Failed: 6, Longest: 6, Downs: 1}},
			{Name: "F32", SPort: 20031, State: core.FOK, Run: core.RunSnap{State: core.FOK, Valid: 40}}},
		Losses: &core.LossSummary{Flows: []string{"F23", "F24"}, Lost: 13, InBursts: 12,
			Bursts: []core.LossBurst{{From: at, To: at.Add(7 * time.Second), Flows: []string{"F23", "F24"}, AtOnce: 2, Measured: 28, Lost: 12}},
			Shared: &core.SharedRouter{Addr: netip.MustParseAddr("192.0.2.183"), TTL: 9, LossRoutes: 2, OKThrough: 16, OKFlows: 16}}}
	var b strings.Builder
	Text(&b, &core.Snapshot{Endpoints: []core.EPSnap{e}}, nil, "")
	out := b.String()
	for _, want := range []string{
		"VERDICT t: LOSS DURING THE RUN on 1 of 2 flows (sport 20022), 1 of them DOWN for a time; 6 of 80 probes failed (7.5%). At the end: OK:",
		"12:00:10–12:00:17  2 of 28 flows (F23,F24), up to 2 at once, 12 probes lost",
		"the last router all 2 losing flows (2 routes) share: 192.0.2.183, TTL 9; 16 of 16 flows without loss pass it too",
		"F23   20022  OK        LOSS          6/40      6  ",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in\n%s", want, out)
		}
	}
	h, l := []rune(runFlowHeader), []rune(runFlowLine(e.Flows[0], "ROUTE"))
	if i, j := strings.Index(string(h), "ROUTE"), strings.Index(string(l), "ROUTE"); i < 0 || i != j {
		t.Errorf("ROUTE at %d in the header, %d in the row", i, j)
	}
	e.Losses = nil // the live screen and the periodic summaries
	b.Reset()
	Text(&b, &core.Snapshot{Endpoints: []core.EPSnap{e}}, nil, "")
	if out := b.String(); strings.Contains(out, "MAXRUN") || strings.Contains(out, "DURING THE RUN") {
		t.Errorf("run columns without a run summary:\n%s", out)
	}
}

// The verdict has the numbers of the whole run when the windows leave part of
// it out, and only then.
func TestRunVerdictNumbers(t *testing.T) {
	fl := func(state core.FState, failed, valid uint64) core.FlowSnap {
		return core.FlowSnap{SPort: 20000, State: state, Run: core.RunSnap{State: core.FLoss, Valid: valid, Failed: failed, Downs: 1}}
	}
	e := core.EPSnap{State: core.EPLoss, Losses: &core.LossSummary{Lost: 40},
		Flows: []core.FlowSnap{fl(core.FDown, 20, 45), fl(core.FUnknown, 20, 45)}, W5: core.WinSnap{Valid: 50, Timeout: 20}}
	want := "LOSS DURING THE RUN on 2 of 2 flows (sport 20000,20000), 2 of them DOWN for a time; 40 of 90 probes failed (44.4%)."
	if got := RunVerdict(e); got != want {
		t.Errorf("got  %q\nwant %q", got, want)
	}
	e.Flows[1].State, e.W5 = core.FLoss, core.WinSnap{Valid: 95, Timeout: 38, Unreach: 2, App: 5} // 5 application checks
	if got := RunVerdict(e); got != "" {
		t.Errorf("the same numbers twice: %q", got)
	}
}

func TestReportAllFlowsLost(t *testing.T) {
	var b strings.Builder
	L := &core.LossSummary{Lost: 10, AllAfter: 8.2}
	Losses(&b, core.EPSnap{Losses: L}, nil)
	if !strings.Contains(b.String(), "all flows began to lose probes 8 s after the start") {
		t.Errorf("no hint:\n%s", b.String())
	}
	b.Reset()
	L.AllAfter = 0
	if Losses(&b, core.EPSnap{Losses: L}, nil); strings.Contains(b.String(), "after the start") {
		t.Errorf("hint without its reason:\n%s", b.String())
	}
}
