package sys

import (
	"encoding/binary"
	"net/netip"
	"testing"

	"golang.org/x/sys/unix"
)

// A notification batch and a dropped-notifications error (ENOBUFS) both
// ask for a recheck of the routes; a receive timeout does not.
func TestWatchLoopSignals(t *testing.T) {
	type rx struct {
		n   int
		err error
	}
	for _, tc := range []struct {
		name string
		rx   rx
		want bool
	}{
		{"batch", rx{64, nil}, true},
		{"notifications dropped", rx{0, unix.ENOBUFS}, true},
		{"timeout", rx{0, unix.EAGAIN}, false},
		{"interrupted", rx{0, unix.EINTR}, false},
		{"empty", rx{0, nil}, false},
	} {
		ch := make(chan struct{}, 1)
		calls := 0
		watchLoop(func() (int, error) { calls++; return tc.rx.n, tc.rx.err }, ch, func() bool { return calls > 0 })
		got := len(ch) == 1
		if got != tc.want {
			t.Errorf("%s: signalled %v, want %v", tc.name, got, tc.want)
		}
	}
}

// The receive path asks the answer's size first and reads the datagram
// whole; a lookup on the loopback route still works.
func TestRouterLookupLoopback(t *testing.T) {
	r, err := NewRouter()
	if err != nil {
		t.Skipf("no netlink socket here: %v", err)
	}
	defer r.Close()
	res, err := r.Lookup(netip.MustParseAddr("127.0.0.1"), 40000, 443)
	if err != nil {
		t.Fatalf("lookup: %v", err)
	}
	if !res.Src.IsLoopback() {
		t.Fatalf("source %s for a loopback destination", res.Src)
	}
	if res.Oif <= 0 {
		t.Fatalf("no interface: %+v", res)
	}
}

// testNLMsg builds one netlink message; len is its length field, which the
// caller may make lie.
func testNLMsg(typ uint16, seq uint32, body []byte, length uint32) []byte {
	b := make([]byte, 16+len(body))
	binary.LittleEndian.PutUint32(b[0:], length)
	binary.LittleEndian.PutUint16(b[4:], typ)
	binary.LittleEndian.PutUint32(b[8:], seq)
	copy(b[16:], body)
	return b
}

// rta builds one route attribute; length may lie.
func testRTA(typ uint16, data []byte, length uint16) []byte {
	b := make([]byte, 4+len(data))
	binary.LittleEndian.PutUint16(b[0:], length)
	binary.LittleEndian.PutUint16(b[2:], typ)
	copy(b[4:], data)
	return b
}

// le32/be32 little helpers for the attribute payloads.
func testLE32(v uint32) []byte { b := make([]byte, 4); binary.LittleEndian.PutUint32(b, v); return b }

func TestSplitNetlink(t *testing.T) {
	seq := uint32(7)
	one := testNLMsg(unix.RTM_NEWROUTE, seq, []byte("abc"), 19) // 19-byte length, 20-byte stride
	// Padding must be present: the datagram carries the aligned message.
	got, err := splitNetlink(append(one, 0))
	if err != nil {
		t.Fatalf("aligned message: %v", err)
	}
	if len(got) != 1 || got[0].typ != unix.RTM_NEWROUTE || got[0].seq != seq || string(got[0].body) != "abc" {
		t.Fatalf("%+v", got)
	}
	// The length field says 19, the datagram is 19: the old code sliced
	// b[20:] here.
	if _, err := splitNetlink(one[:19]); err == nil {
		t.Fatal("unaligned stride past the datagram: no error")
	}
	// Trailing bytes shorter than a message header are left alone, as
	// before; the callers keep waiting for the rest.
	if got, err := splitNetlink([]byte{1, 2, 3}); err != nil || len(got) != 0 {
		t.Errorf("short datagram: %v %d", err, len(got))
	}
	if got, err := splitNetlink(testNLMsg(1, 1, nil, 16)); err != nil || len(got) != 1 || len(got[0].body) != 0 {
		t.Errorf("empty body: %v %d", err, len(got))
	}
	for name, b := range map[string][]byte{
		"short length": testNLMsg(1, 1, nil, 15),
		"length past":  testNLMsg(1, 1, []byte("ab"), 18),
		"zero length":  make([]byte, 16),
	} {
		if _, err := splitNetlink(b); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	// A matching error message reports its code through errno.
	e := netlinkMsg{body: testLE32(^uint32(0) - uint32(unix.ENETUNREACH) + 1)} // -ENETUNREACH
	if got := e.errno(); got != -int32(unix.ENETUNREACH) {
		t.Fatalf("errno %d", got)
	}
	if (netlinkMsg{}).errno() != 0 {
		t.Fatal("empty body: nonzero errno")
	}
}

func TestParseRoute(t *testing.T) {
	body := make([]byte, 12)
	body[7] = unix.RTN_UNICAST
	body = append(body, testRTA(unix.RTA_PREFSRC, []byte{10, 1, 2, 3}, 8)...)
	body = append(body, testRTA(unix.RTA_OIF, testLE32(7), 8)...)
	body = append(body, testRTA(unix.RTA_TABLE, testLE32(100), 8)...)
	body = append(body, testRTA(unix.RTA_GATEWAY, []byte{10, 0, 0, 1}, 8)...)
	res, err := parseRoute(body)
	if err != nil {
		t.Fatal(err)
	}
	if res.Src != netip.MustParseAddr("10.1.2.3") || res.Oif != 7 || res.Table != 100 ||
		res.Gateway != netip.MustParseAddr("10.0.0.1") {
		t.Fatalf("%+v", res)
	}
	if _, err := parseRoute(make([]byte, 8)); err == nil {
		t.Fatal("short rtmsg: no error")
	}
	bad := make([]byte, 12)
	bad[7] = unix.RTN_BLACKHOLE
	if _, err := parseRoute(bad); err == nil {
		t.Fatal("blackhole: no error")
	}
	// An attribute whose length is 17 with only 17 bytes left: the old
	// code advanced by the aligned 20 and panicked.
	a := make([]byte, 17)
	binary.LittleEndian.PutUint16(a[0:], 17)
	with := append(make([]byte, 12), a...)
	if _, err := parseRoute(with); err != nil {
		t.Fatalf("trailing malformed attribute must be dropped, got %v", err)
	}
	for _, lie := range []uint16{0, 3, 4, 65535} {
		b := append(make([]byte, 12), testRTA(unix.RTA_OIF, testLE32(1), lie)...)
		if _, err := parseRoute(b); err != nil {
			t.Errorf("attribute length %d: %v", lie, err)
		}
	}
}

func TestParseNexthops(t *testing.T) {
	// Two nexthops: oif 3; oif 4 with gateway 10.0.0.1.
	nh1 := make([]byte, 8)
	binary.LittleEndian.PutUint16(nh1[0:], 8)
	binary.LittleEndian.PutUint32(nh1[4:], 3)
	nh2 := make([]byte, 16)
	binary.LittleEndian.PutUint16(nh2[0:], 16)
	binary.LittleEndian.PutUint32(nh2[4:], 4)
	copy(nh2[8:], testRTA(unix.RTA_GATEWAY, []byte{10, 0, 0, 1}, 8))
	d := append(nh1, nh2...)
	body := append(make([]byte, 12), testRTA(unix.RTA_MULTIPATH, d, uint16(4+len(d)))...)
	got, ok, err := parseNexthops(body)
	if err != nil || !ok || len(got) != 2 || got[0].Oif != 3 || got[1].Oif != 4 ||
		got[1].Gateway != netip.MustParseAddr("10.0.0.1") {
		t.Fatalf("%+v %v %v", got, ok, err)
	}
	if _, _, err := parseNexthops(make([]byte, 5)); err == nil {
		t.Fatal("short rtmsg: no error")
	}
	// A nexthop of length 17 with 17 bytes left: alignment would run
	// past, so the multipath list is dropped (the plain single-nexthop
	// answer is what is left).
	bad := make([]byte, 17)
	binary.LittleEndian.PutUint16(bad[0:], 17)
	if nhs, _, _ := parseNexthops(append(make([]byte, 12), testRTA(unix.RTA_MULTIPATH, bad, 21)...)); len(nhs) != 1 || nhs[0].Oif != 0 {
		t.Fatalf("malformed multipath kept: %+v", nhs)
	}
	// A gateway attribute of length 5 inside a nexthop: its aligned
	// stride runs past the nexthop's body.
	nh := make([]byte, 13)
	binary.LittleEndian.PutUint16(nh[0:], 13)
	ga := make([]byte, 5)
	binary.LittleEndian.PutUint16(ga[0:], 5)
	binary.LittleEndian.PutUint16(ga[2:], unix.RTA_GATEWAY)
	copy(nh[8:], ga)
	if nhs, _, _ := parseNexthops(append(make([]byte, 12), testRTA(unix.RTA_MULTIPATH, nh, 17)...)); len(nhs) != 1 || nhs[0].Gateway.IsValid() {
		t.Fatalf("malformed nested attribute: %+v", nhs)
	}
}

// Fuzz the netlink parsers: no input may panic, and a split datagram's
// messages always lie inside it.
func FuzzNetlinkParsers(f *testing.F) {
	f.Add(testNLMsg(unix.RTM_NEWROUTE, 1, make([]byte, 12), 28))
	f.Add(testNLMsg(unix.NLMSG_ERROR, 1, testLE32(0), 20))
	body := make([]byte, 12)
	body[7] = unix.RTN_UNICAST
	body = append(body, testRTA(unix.RTA_PREFSRC, []byte{127, 0, 0, 1}, 8)...)
	f.Add(testNLMsg(unix.RTM_NEWROUTE, 2, body, uint32(16+len(body))))
	f.Add(testNLMsg(unix.RTM_NEWROUTE, 3, append(make([]byte, 12), testRTA(unix.RTA_MULTIPATH, make([]byte, 16), 20)...), 32))
	f.Fuzz(func(t *testing.T, b []byte) {
		msgs, err := splitNetlink(b)
		if err != nil {
			return
		}
		for _, m := range msgs {
			parseRoute(m.body)
			parseNexthops(m.body)
			m.errno()
		}
	})
}
