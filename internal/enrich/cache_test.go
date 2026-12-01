package enrich

import (
	"errors"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// resetIXRefused clears the process-wide memory of PeeringDB refusals, for
// the tests that depend on it.
func resetIXRefused(t *testing.T) {
	t.Helper()
	clear := func() {
		ixRefused.Lock()
		ixRefused.at = nil
		ixRefused.Unlock()
	}
	clear()
	t.Cleanup(clear)
}

// A FIFO at the cache path must not block the read: it is not a cache
// mpmtr wrote, and it is removed.
func TestIXCacheFIFODoesNotHang(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "peeringdb-ix.json")
	if err := unix.Mkfifo(p, 0o644); err != nil {
		t.Fatal(err)
	}
	e := &Enricher{opt: Options{IX: true, PDB: "https://pdb.invalid/api", CacheDir: dir}}
	done := make(chan ixCache, 1)
	go func() { done <- e.readIXCache() }()
	select {
	case c := <-done:
		if len(c.Prefixes) != 0 || len(c.Members) != 0 {
			t.Fatalf("a FIFO was read as a cache: %+v", c)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("reading a FIFO cache hangs")
	}
	if _, err := os.Lstat(p); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the FIFO was not removed: %v", err)
	}
}

// A cache file over the limit is refused (and not read whole) and removed.
func TestIXCacheTooLarge(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "peeringdb-ix.json")
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(ixCacheMax + 1); err != nil { // sparse: nothing is written
		t.Fatal(err)
	}
	f.Close()
	e := &Enricher{opt: Options{IX: true, PDB: "https://pdb.invalid/api", CacheDir: dir}}
	if c := e.readIXCache(); len(c.Prefixes) != 0 {
		t.Fatalf("an oversized file was read as a cache: %d prefixes", len(c.Prefixes))
	}
	if _, err := os.Lstat(p); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the oversized file was not removed: %v", err)
	}
}

// A symlink at the cache path is refused and removed; the file it points to
// is not read (and not removed).
func TestIXCacheSymlinkRefused(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "elsewhere")
	const good = `{"version":3,"source":"https://pdb.invalid/api","prefixes":[{"p":"80.81.192.0/21","ix":"DE-CIX Frankfurt"}]}`
	if err := os.WriteFile(target, []byte(good), 0o644); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "peeringdb-ix.json")
	if err := os.Symlink(target, p); err != nil {
		t.Fatal(err)
	}
	e := &Enricher{opt: Options{IX: true, PDB: "https://pdb.invalid/api", CacheDir: dir}}
	if c := e.readIXCache(); len(c.Prefixes) != 0 {
		t.Fatal("a symlinked file was read as a cache")
	}
	if _, err := os.Lstat(p); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the symlink was not removed: %v", err)
	}
	if b, err := os.ReadFile(target); err != nil || string(b) != good {
		t.Fatalf("the target was touched: %q %v", b, err)
	}
}

// Without a usable cache directory a refusal is remembered for the life of
// the process: a throttling PeeringDB is not asked again by a second load.
func TestIXRefusalKeptInMemory(t *testing.T) {
	resetIXRefused(t)
	var hits atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusTooManyRequests)
		io.WriteString(w, `{"message":"Request was throttled. Expected available in 55 minutes."}`)
	}))
	defer ts.Close()
	for i := 0; i < 2; i++ {
		e := &Enricher{opt: Options{IX: true, PDB: ts.URL}, ix: &ixTable{}}
		e.loadIX()
		if got := e.ix.find(netip.MustParseAddr("80.81.193.108")); got.IX != "" {
			t.Fatalf("load %d marked an IX from no data", i)
		}
	}
	if n := hits.Load(); n != 1 {
		t.Fatalf("%d requests: a refused PeeringDB was asked again", n)
	}
}

// A successful fetch is not affected by a refusal of another source.
func TestIXRefusalKeyedBySource(t *testing.T) {
	resetIXRefused(t)
	setIXRefused("https://other.invalid/api|ix", time.Now())
	var hits atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.Error(w, "nope", http.StatusBadGateway)
	}))
	defer ts.Close()
	e := &Enricher{opt: Options{IX: true, PDB: ts.URL}, ix: &ixTable{}}
	e.loadIX()
	if hits.Load() == 0 {
		t.Fatal("the refusal of another source suppressed this one")
	}
}

// Without a cache directory (no HOME or XDG_CACHE_HOME: cron, systemd) every
// run downloads PeeringDB again; the user is told once.
func TestIXCacheNoDirWarns(t *testing.T) {
	var warned []string
	e := &Enricher{opt: Options{IX: true, PDB: "https://pdb.invalid/api",
		Warn: func(s string) { warned = append(warned, s) }}}
	e.readIXCache()
	if len(warned) != 1 || !strings.Contains(warned[0], "no cache directory") ||
		!strings.Contains(warned[0], "downloaded on every run") {
		t.Fatalf("warnings %q", warned)
	}
}

// A cache directory that cannot be made or written (here a regular file is
// in the way, which fails even for root) gives one warning with the reason,
// and the download itself does not fall over.
func TestIXCacheWriteWarns(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(dir, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	var warned []string
	e := &Enricher{opt: Options{IX: true, PDB: "https://pdb.invalid/api", CacheDir: dir,
		Warn: func(s string) { warned = append(warned, s) }}}
	e.writeIXCache(ixCache{Version: ixCacheVersion, Source: e.opt.PDB})
	if len(warned) != 1 || !strings.Contains(warned[0], "ix: cache ") {
		t.Fatalf("warnings %q", warned)
	}
	e.writeIXCache(ixCache{Version: ixCacheVersion, Source: e.opt.PDB})
	if len(warned) != 1 {
		t.Fatalf("warned %d times, want once: %q", len(warned), warned)
	}
}

// Under sudo the cache in the invoking user's home is left to that user; a
// cache anywhere else (root's own, or a system directory) stays root's.
func TestCacheOwner(t *testing.T) {
	for _, tc := range []struct {
		name         string
		euid, su, sg int
		ancestor     int
		uid, gid     int
		ok           bool
	}{
		{"not root", 1000, 1000, 1000, 1000, 0, 0, false},
		{"root, user's home", 0, 1000, 1000, 1000, 1000, 1000, true},
		{"root, elsewhere", 0, 1000, 1000, 0, 0, 0, false},
		{"root, no SUDO_UID", 0, 0, 1000, 0, 0, 0, false},
		{"root, no SUDO_GID", 0, 1000, 0, 1000, 0, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			uid, gid, ok := cacheOwner(tc.euid, tc.su, tc.sg, tc.ancestor)
			if uid != tc.uid || gid != tc.gid || ok != tc.ok {
				t.Fatalf("got %d:%d ok=%v, want %d:%d ok=%v", uid, gid, ok, tc.uid, tc.gid, tc.ok)
			}
		})
	}
}
