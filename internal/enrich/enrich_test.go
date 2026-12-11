package enrich

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// asnTSV is an ip2asn table: "first last AS country name" per line.
const asnTSV = "1.0.0.0\t1.0.0.255\t13335\tUS\tCLOUDFLARENET - Cloudflare, Inc.\n" +
	"1.0.1.0\t1.0.3.255\t0\tNone\tNot routed\n" +
	"8.0.0.0\t8.8.7.255\t3356\tUS\tLEVEL3 - Level 3 Parent, LLC\n" +
	"8.8.8.0\t8.8.8.255\t15169\tUS\tGOOGLE - Google LLC\n" +
	"9.9.9.0\t9.9.9.255\t19281\tUS\tQUAD9-AS-1 - Quad9\n" +
	"185.1.0.0\t185.1.0.255\t9002\tGB\tRETN-AS RETN Limited\n" +
	"2001:4860::\t2001:4860:1024:ffff:ffff:ffff:ffff:ffff\t15169\tUS\tGOOGLE - Google LLC\n" +
	"2001:4860:1025::\t2001:4860:1025:ffff:ffff:ffff:ffff:ffff\t32381\tUS\tGOOGLE CLOUD NETWORKING - Google Access LLC\n"

func gzipped(t *testing.T, s string) []byte {
	t.Helper()
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	w.Write([]byte(s))
	w.Close()
	return b.Bytes()
}

// asnServer serves the table and counts the downloads; fail makes it
// answer 403 like a proxy that refuses.
func asnServer(t *testing.T, body []byte) (url string, gets *atomic.Int32, fail *atomic.Bool) {
	t.Helper()
	gets, fail = &atomic.Int32{}, &atomic.Bool{}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gets.Add(1)
		if fail.Load() {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		w.Write(body)
	}))
	t.Cleanup(ts.Close)
	return ts.URL + "/ip2asn-combined.tsv.gz", gets, fail
}

// --asn looks the hops up in the downloaded table: the AS of the most
// specific range, IPv4 and IPv6, nothing for unrouted, private, shared or
// documentation addresses. The table is cached and not downloaded again
// while it is fresh.
func TestASNTable(t *testing.T) {
	url, gets, _ := asnServer(t, gzipped(t, asnTSV))
	dir := t.TempDir()
	var warns []string
	var mu sync.Mutex
	warn := func(s string) { mu.Lock(); warns = append(warns, s); mu.Unlock() }
	e, err := New(Options{ASN: true, ASNTable: url, CacheDir: dir, Warn: warn})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	e.Settle(5 * time.Second)
	for ip, want := range map[string]string{
		"8.8.8.8": "AS15169 GOOGLE", "8.8.4.4": "AS3356 LEVEL3", "9.9.9.9": "AS19281 QUAD9-AS-1",
		"2001:4860:1000::8888": "AS15169 GOOGLE", "8.0.0.1": "AS3356 LEVEL3", "185.1.0.9": "AS9002 RETN-AS", "2001:4860:1025::1": "AS32381 GOOGLE CLOUD NETWORKING",
		"1.0.2.1": "", "1.0.0.1": "AS13335 CLOUDFLARENET", "10.1.2.3": "", "100.64.0.1": "",
		"192.168.10.1": "", "fe80::1": "", "198.51.100.7": "", "2001:db8::1": "", "::ffff:8.8.8.8": "AS15169 GOOGLE",
	} {
		if n := e.Note(netip.MustParseAddr(ip)); n != want {
			t.Errorf("%s: note %q, want %q", ip, n, want)
		}
	}
	for ip, want := range map[string]string{"8.8.8.8": "8.8.8.0/24", "8.8.4.4": "8.8.0.0/21", "8.0.0.1": "8.0.0.0/13", "2001:4860:1000::8888": "2001:4860:1000::/43"} {
		if in := e.All()[netip.MustParseAddr(ip)]; in.Prefix != want {
			t.Errorf("%s: prefix %q, want %q", ip, in.Prefix, want)
		}
	}
	if in := e.All()[netip.MustParseAddr("8.8.8.8")]; in.ASName != "GOOGLE - Google LLC" {
		t.Errorf("info %+v", in)
	}
	if in := e.All()[netip.MustParseAddr("185.1.0.9")]; in.ASName != "RETN-AS - RETN Limited" {
		t.Errorf("a RIPE name: info %+v", in)
	}
	if len(warns) != 0 {
		t.Errorf("warnings %q", warns)
	}
	if fi, err := os.Stat(filepath.Join(dir, asnFile)); err != nil || fi.Size() == 0 {
		t.Fatalf("not cached: %v", err)
	}
	e2, _ := New(Options{ASN: true, ASNTable: url, CacheDir: dir})
	defer e2.Close()
	e2.Settle(5 * time.Second)
	if n := e2.Note(netip.MustParseAddr("8.8.8.8")); n != "AS15169 GOOGLE" || gets.Load() != 1 {
		t.Fatalf("from the cache: note %q, %d downloads", n, gets.Load())
	}
}

// A table that cannot be downloaded falls back to a stale cached copy and
// says so; without any copy, hops go without an AS and that is said too.
func TestASNTableDownloadFails(t *testing.T) {
	url, gets, fail := asnServer(t, gzipped(t, asnTSV))
	fail.Store(true)
	dir := t.TempDir()
	var msg atomic.Value
	e, _ := New(Options{ASN: true, ASNTable: url, CacheDir: dir, Warn: func(s string) { msg.Store(s) }})
	e.Settle(5 * time.Second)
	e.Close()
	if m, _ := msg.Load().(string); !strings.Contains(m, "HTTP 403 Forbidden: hops are shown without their AS") {
		t.Fatalf("warning %q", m)
	}
	if n := e.Note(netip.MustParseAddr("8.8.8.8")); n != "" {
		t.Fatalf("note %q without a table", n)
	}
	// a stale copy is used when the download fails
	p := filepath.Join(dir, asnFile)
	if err := os.WriteFile(p, gzipped(t, asnTSV), 0o644); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-48 * time.Hour)
	os.Chtimes(p, old, old)
	e, _ = New(Options{ASN: true, ASNTable: url, CacheDir: dir, Warn: func(s string) { msg.Store(s) }})
	defer e.Close()
	e.Settle(5 * time.Second)
	if n := e.Note(netip.MustParseAddr("8.8.8.8")); n != "AS15169 GOOGLE" {
		t.Fatalf("stale copy not used: note %q", n)
	}
	if m := msg.Load().(string); !strings.Contains(m, "using the table from "+old.Format("2006-01-02")) || gets.Load() != 2 {
		t.Fatalf("warning %q, %d downloads", m, gets.Load())
	}
	// garbage instead of a table is not cached
	fail.Store(false)
	url2, _, _ := asnServer(t, []byte("<html>blocked</html>"))
	os.Remove(p)
	e3, _ := New(Options{ASN: true, ASNTable: url2, CacheDir: dir, Warn: func(s string) {}})
	defer e3.Close()
	e3.Settle(5 * time.Second)
	if _, err := os.Stat(p); err == nil {
		t.Fatal("a page that is not a table was cached")
	}
}

func TestShortASName(t *testing.T) {
	for in, want := range map[string]string{
		"GOOGLE - Google LLC, US":               "GOOGLE",
		"CLOUDFLARENET, US":                     "CLOUDFLARENET",
		"Google LLC":                            "Google LLC",
		"TATA COMMUNICATIONS (AMERICA) INC, US": "TATA COMMUNICATIONS (AM…",
		"":                                      "",
	} {
		if got := shortASName(in); got != want {
			t.Errorf("%q -> %q, want %q", in, got, want)
		}
	}
}

func TestIXPeeringDB(t *testing.T) {
	var hits atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		switch r.URL.Path {
		case "/ix":
			fmt.Fprint(w, `{"data":[{"id":31,"name":"DE-CIX Frankfurt"},{"id":7,"name":"MSK-IX Moscow"}]}`)
		case "/ixlan":
			fmt.Fprint(w, `{"data":[{"id":31,"ix_id":31},{"id":8,"ix_id":7}]}`)
		case "/ixpfx":
			fmt.Fprint(w, `{"data":[{"prefix":"80.81.192.0/21","ixlan_id":31},{"prefix":"2001:7f8::/64","ixlan_id":31},{"prefix":"195.208.208.0/21","ixlan_id":8}]}`)
		case "/netixlan":
			fmt.Fprint(w, `{"data":[{"asn":15169,"ipaddr4":"80.81.193.108","ipaddr6":"2001:7f8::3b41:0:1"},{"asn":13238,"ipaddr4":"195.208.209.33","ipaddr6":null},{"asn":0,"ipaddr4":"80.81.193.1","ipaddr6":null}]}`)
		case "/net":
			fmt.Fprint(w, `{"data":[{"asn":15169,"name":"Google LLC"},{"asn":13238,"name":"YANDEX LLC"}]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()
	dir := t.TempDir()
	e, err := New(Options{IX: true, PDB: ts.URL, CacheDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	e.Settle(5 * time.Second)
	if n := e.Note(netip.MustParseAddr("80.81.194.12")); n != "IX:DE-CIX Frankfurt" {
		t.Fatalf("note %q", n)
	}
	if n := e.Note(netip.MustParseAddr("2001:7f8::1b1b:0:1")); n != "IX:DE-CIX Frankfurt" {
		t.Fatalf("v6 note %q", n)
	}
	if n := e.Note(netip.MustParseAddr("195.208.210.1")); n != "IX:MSK-IX Moscow" {
		t.Fatalf("note %q", n)
	}
	if n := e.Note(netip.MustParseAddr("8.8.8.8")); n != "" {
		t.Fatalf("non-IX address noted %q", n)
	}
	// Member addresses name the network whose router is there.
	for ip, want := range map[string]string{
		"80.81.193.108":      "IX:DE-CIX Frankfurt member AS15169 Google LLC",
		"2001:7f8::3b41:0:1": "IX:DE-CIX Frankfurt member AS15169 Google LLC",
		"195.208.209.33":     "IX:MSK-IX Moscow member AS13238 YANDEX LLC",
		"80.81.193.1":        "IX:DE-CIX Frankfurt", // ASN 0 in the list: no member
	} {
		if n := e.Note(netip.MustParseAddr(ip)); n != want {
			t.Errorf("%s: note %q, want %q", ip, n, want)
		}
	}
	if in, _ := e.Lookup(netip.MustParseAddr("80.81.193.108")); in.IXMemberASN != 15169 || in.IXMemberName != "Google LLC" {
		t.Errorf("member info %+v", in)
	}
	e.Close()
	if _, err := os.Stat(filepath.Join(dir, "peeringdb-ix.json")); err != nil {
		t.Fatal("no cache written")
	}
	// A fresh cache is used without asking PeeringDB again.
	before := hits.Load()
	e2, _ := New(Options{IX: true, PDB: ts.URL, CacheDir: dir})
	defer e2.Close()
	e2.Settle(5 * time.Second)
	if hits.Load() != before {
		t.Fatal("fresh cache ignored")
	}
	if n := e2.Note(netip.MustParseAddr("80.81.194.12")); n != "IX:DE-CIX Frankfurt" {
		t.Fatalf("from cache: %q", n)
	}
	if n := e2.Note(netip.MustParseAddr("195.208.209.33")); n != "IX:MSK-IX Moscow member AS13238 YANDEX LLC" {
		t.Fatalf("member from cache: %q", n)
	}
}

// PeeringDB throttles clients that ask often (HTTP 429). Without the member
// lists the prefixes still mark IX hops and are cached; a refused list is
// not asked again within the hour, and after that only that list is asked.
func TestIXMembersUnavailable(t *testing.T) {
	var mu sync.Mutex
	asked := map[string]int{}
	members := false
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		asked[r.URL.Path]++
		m := members
		mu.Unlock()
		switch r.URL.Path {
		case "/ix":
			fmt.Fprint(w, `{"data":[{"id":31,"name":"DE-CIX Frankfurt"}]}`)
		case "/ixlan":
			fmt.Fprint(w, `{"data":[{"id":31,"ix_id":31}]}`)
		case "/ixpfx":
			fmt.Fprint(w, `{"data":[{"prefix":"80.81.192.0/21","ixlan_id":31}]}`)
		case "/netixlan":
			if m {
				fmt.Fprint(w, `{"data":[{"asn":15169,"ipaddr4":"80.81.193.108","ipaddr6":null}]}`)
				return
			}
			http.Error(w, "throttled", http.StatusTooManyRequests)
		case "/net":
			fmt.Fprint(w, `{"data":[{"asn":15169,"name":"Google LLC"}]}`)
		}
	}))
	defer ts.Close()
	dir := t.TempDir()
	run := func() (note string, warn string, n map[string]int) {
		mu.Lock()
		clear(asked)
		mu.Unlock()
		var w atomic.Value
		w.Store("")
		e, err := New(Options{IX: true, PDB: ts.URL, CacheDir: dir, Warn: func(s string) { w.Store(s) }})
		if err != nil {
			t.Fatal(err)
		}
		defer e.Close()
		e.Settle(5 * time.Second)
		mu.Lock()
		defer mu.Unlock()
		return e.Note(netip.MustParseAddr("80.81.193.108")), w.Load().(string), maps.Clone(asked)
	}

	note, warn, n := run()
	if note != "IX:DE-CIX Frankfurt" || !strings.Contains(warn, "member list failed") {
		t.Fatalf("first run: note %q, warning %q", note, warn)
	}
	// The next try is an hour after this refusal, not after an earlier one.
	if next := time.Now().Add(ixRetry).Format("15:04"); !strings.Contains(warn, "asked again after "+next) &&
		!strings.Contains(warn, "asked again after "+time.Now().Add(ixRetry-time.Minute).Format("15:04")) {
		t.Fatalf("first run: warning %q, want the next try at %s", warn, next)
	}
	if _, err := os.Stat(filepath.Join(dir, "peeringdb-ix.json")); err != nil {
		t.Fatal("the prefixes were not cached")
	}
	note, warn, n = run()
	if len(n) != 0 || note != "IX:DE-CIX Frankfurt" || !strings.Contains(warn, "member list failed at") {
		t.Fatalf("within the hour: asked %v, note %q, warning %q", n, note, warn)
	}
	// An hour later the member list alone is asked again.
	path := filepath.Join(dir, "peeringdb-ix.json")
	b, _ := os.ReadFile(path)
	var c ixCache
	if err := json.Unmarshal(b, &c); err != nil {
		t.Fatal(err)
	}
	c.MembersTried = c.MembersTried.Add(-2 * time.Hour)
	b, _ = json.Marshal(c)
	os.WriteFile(path, b, 0o644)
	// The refusal is also remembered in the process: the test simulates the
	// hour by moving it back too.
	setIXRefused(ts.URL+"|members", c.MembersTried)
	mu.Lock()
	members = true
	mu.Unlock()
	note, _, n = run()
	if note != "IX:DE-CIX Frankfurt member AS15169 Google LLC" || n["/ixpfx"] != 0 || n["/netixlan"] != 1 {
		t.Fatalf("after the hour: asked %v, note %q", n, note)
	}
}

// A cache of the earlier format (version 1, prefixes only) is used for the
// prefixes; only the member lists are downloaded.
func TestIXCacheVersion1(t *testing.T) {
	var asked sync.Map
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Store(r.URL.Path, true)
		switch r.URL.Path {
		case "/netixlan":
			fmt.Fprint(w, `{"data":[{"asn":15169,"ipaddr4":"80.81.193.108","ipaddr6":null}]}`)
		case "/net":
			fmt.Fprint(w, `{"data":[{"asn":15169,"name":"Google LLC"}]}`)
		default:
			http.Error(w, "throttled", http.StatusTooManyRequests)
		}
	}))
	defer ts.Close()
	dir := t.TempDir()
	v1 := fmt.Sprintf(`{"version":1,"source":%q,"fetched":%q,"prefixes":[{"p":"80.81.192.0/21","ix":"DE-CIX Frankfurt"}]}`,
		ts.URL, time.Now().Add(-time.Hour).Format(time.RFC3339))
	os.WriteFile(filepath.Join(dir, "peeringdb-ix.json"), []byte(v1), 0o644)
	e, err := New(Options{IX: true, PDB: ts.URL, CacheDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	e.Settle(5 * time.Second)
	if n := e.Note(netip.MustParseAddr("80.81.193.108")); n != "IX:DE-CIX Frankfurt member AS15169 Google LLC" {
		t.Fatalf("note %q", n)
	}
	if _, ok := asked.Load("/ixpfx"); ok {
		t.Fatal("the cached prefixes were downloaded again")
	}
}

func TestPublic(t *testing.T) {
	for s, want := range map[string]bool{
		"8.8.8.8": true, "2a00:1450::1": true, "::ffff:8.8.8.8": true,
		"10.0.0.1": false, "172.16.100.1": false, "192.168.1.1": false, "100.100.1.1": false,
		"127.0.0.1": false, "169.254.1.1": false, "192.0.2.1": false, "198.18.0.1": false,
		"fd00::1": false, "fe80::1": false, "2001:db8::1": false, "224.0.0.1": false,
	} {
		if got := Public(netip.MustParseAddr(s)); got != want {
			t.Errorf("Public(%s) = %v", s, got)
		}
	}
}

// The PeeringDB "message" goes into warnings on a terminal: its control
// sequences are dropped and its length is bounded.
func TestPeeringDBMessageCleaned(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
		fmt.Fprint(w, `{"message":"\u001b[31mRequest was throttled.\u001b]0;x\u0007"}`)
	}))
	defer ts.Close()
	var v struct{}
	err := pdbGet(newHTTPClient(time.Second), ts.URL, "ix", &v)
	if err == nil || !strings.Contains(err.Error(), "throttled") {
		t.Fatalf("err %v", err)
	}
	for _, r := range err.Error() {
		if r < 0x20 || (r >= 0x7f && r < 0xa0) {
			t.Fatalf("control character %q in %q", r, err)
		}
	}
}

// The nil Enricher (no source enabled) knows nothing and never panics.
func TestNilEnricher(t *testing.T) {
	var e *Enricher
	if e.Note(netip.MustParseAddr("8.8.8.8")) != "" || e.All() != nil {
		t.Fatal("nil enricher answered")
	}
	e.Settle(time.Second)
	e.Close()
}

// Offline GeoIP/ASN from real .mmdb files (MaxMind GeoLite2, DB-IP lite):
// MPMTR_TEST_MMDB=country.mmdb,asn.mmdb go test ./internal/enrich
func TestMMDBFiles(t *testing.T) {
	files := os.Getenv("MPMTR_TEST_MMDB")
	if files == "" {
		t.Skip("MPMTR_TEST_MMDB not set")
	}
	e, err := New(Options{MMDB: strings.Split(files, ",")})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	for _, ip := range []string{"8.8.8.8", "2001:4860:4860::8888", "209.85.241.201", "77.88.8.8", "10.1.1.1"} {
		in, _ := e.Lookup(netip.MustParseAddr(ip))
		t.Logf("%-22s %q %+v", ip, e.Note(netip.MustParseAddr(ip)), in)
	}
	if in, _ := e.Lookup(netip.MustParseAddr("8.8.8.8")); in.Country == "" && in.ASN == 0 {
		t.Fatal("8.8.8.8 not found in the databases")
	}
	if n := e.Note(netip.MustParseAddr("10.1.1.1")); n != "" {
		t.Fatalf("private address noted %q", n)
	}
}

// The per-address tables are bounded: a long run over changing routes
// forgets the oldest addresses instead of growing without a limit.
func TestLookupTablesBounded(t *testing.T) {
	e := &Enricher{info: map[netip.Addr]Info{}, seen: map[netip.Addr]bool{}}
	first := netip.AddrFrom4([4]byte{10, 0, 0, 1})
	e.Lookup(first)
	for i := 0; i < addrCap+100; i++ {
		e.Lookup(netip.AddrFrom4([4]byte{11, 0, byte(i >> 8), byte(i)}))
	}
	if len(e.seen) != addrCap || len(e.info) != addrCap || len(e.order) != addrCap {
		t.Fatalf("seen %d info %d order %d, want %d", len(e.seen), len(e.info), len(e.order), addrCap)
	}
	if e.seen[first] {
		t.Fatal("the oldest address was remembered")
	}
}
