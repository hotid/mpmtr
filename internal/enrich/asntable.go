package enrich

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// The origin AS of --asn comes from an IP-to-ASN table downloaded whole
// (iptoasn.com's ip2asn, built from the BGP tables of route collectors:
// "first address, last address, AS, country, AS name" per line, gzip,
// about 11 MB) and kept in the cache directory for asnFresh. A lookup is a
// search in memory: no hop address leaves the host, and an answer is there
// at once instead of after a query to a slow service per address. The
// table is fetched over HTTPS, through the proxy of the environment like
// the PeeringDB lists.

const (
	asnFresh   = 24 * time.Hour // the table is downloaded again after this
	asnTimeout = 3 * time.Minute
	asnFile    = "ip2asn.tsv.gz"
)

// asnTable is the loaded table; find answers "not known" until it is in.
type asnTable struct {
	done atomic.Bool
	data atomic.Pointer[asnData]
}

type asnData struct {
	v4    []asnRange4
	v6    []asnRange6
	names map[uint32]string
}

type asnRange4 struct{ lo, hi, as uint32 }

type asnRange6 struct {
	lo, hi u128
	as     uint32
}

type u128 struct{ hi, lo uint64 }

func (a u128) less(b u128) bool { return a.hi < b.hi || a.hi == b.hi && a.lo < b.lo }

func u128Of(a netip.Addr) u128 {
	b := a.As16()
	return u128{binary.BigEndian.Uint64(b[:8]), binary.BigEndian.Uint64(b[8:])}
}

func u32Of(a netip.Addr) uint32 {
	b := a.As4()
	return binary.BigEndian.Uint32(b[:])
}

// asnHit is what the table says about one address.
type asnHit struct {
	as     uint32
	name   string
	prefix string // the largest CIDR block around the address inside the range of this AS
}

func (t *asnTable) ready() bool { return t.done.Load() }

func (t *asnTable) set(d *asnData) {
	if d != nil {
		t.data.Store(d)
	}
	t.done.Store(true)
}

func (t *asnTable) find(a netip.Addr) (asnHit, bool) {
	d := t.data.Load()
	if d == nil {
		return asnHit{}, false
	}
	if a = a.Unmap(); a.Is4() {
		x := u32Of(a)
		i, _ := slices.BinarySearchFunc(d.v4, x, func(r asnRange4, x uint32) int {
			if r.lo > x {
				return 1
			}
			return -1
		})
		if i == 0 || x > d.v4[i-1].hi {
			return asnHit{}, false
		}
		r := d.v4[i-1]
		return asnHit{r.as, d.names[r.as], block4(x, r.lo, r.hi)}, true
	}
	x := u128Of(a)
	i, _ := slices.BinarySearchFunc(d.v6, x, func(r asnRange6, x u128) int {
		if x.less(r.lo) {
			return 1
		}
		return -1
	})
	if i == 0 || d.v6[i-1].hi.less(x) {
		return asnHit{}, false
	}
	r := d.v6[i-1]
	return asnHit{r.as, d.names[r.as], block6(x, r.lo, r.hi)}, true
}

// block4 is the largest CIDR block that holds x and lies inside [lo, hi].
func block4(x, lo, hi uint32) string {
	for b := 0; b <= 32; b++ {
		var m uint32
		if b > 0 {
			m = ^uint32(0) << (32 - b)
		}
		if f, l := x&m, x|^m; f >= lo && l <= hi {
			var a [4]byte
			binary.BigEndian.PutUint32(a[:], f)
			return netip.PrefixFrom(netip.AddrFrom4(a), b).String()
		}
	}
	return ""
}

func block6(x, lo, hi u128) string {
	for b := 0; b <= 128; b++ {
		var m u128
		switch {
		case b == 0:
		case b <= 64:
			m = u128{^uint64(0) << (64 - b), 0}
		default:
			m = u128{^uint64(0), ^uint64(0) << (128 - b)}
		}
		f := u128{x.hi & m.hi, x.lo & m.lo}
		l := u128{x.hi | ^m.hi, x.lo | ^m.lo}
		if !f.less(lo) && !hi.less(l) {
			var a [16]byte
			binary.BigEndian.PutUint64(a[:8], f.hi)
			binary.BigEndian.PutUint64(a[8:], f.lo)
			return netip.PrefixFrom(netip.AddrFrom16(a), b).String()
		}
	}
	return ""
}

// parseASNTable reads the gzip'd ip2asn TSV. Lines of AS 0 ("Not routed")
// and lines that do not parse are left out; a table without a single
// routed range is an error (an HTML error page, a truncated download).
func parseASNTable(gz []byte) (*asnData, error) {
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		return nil, err
	}
	d := &asnData{names: map[uint32]string{}}
	sc := bufio.NewScanner(zr)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		f := strings.SplitN(sc.Text(), "\t", 5)
		if len(f) < 3 {
			continue
		}
		as, err := strconv.ParseUint(f[2], 10, 32)
		if err != nil || as == 0 {
			continue
		}
		lo, err1 := netip.ParseAddr(f[0])
		hi, err2 := netip.ParseAddr(f[1])
		if err1 != nil || err2 != nil || lo.Is4() != hi.Is4() || hi.Less(lo) {
			continue
		}
		if len(f) == 5 {
			if _, ok := d.names[uint32(as)]; !ok {
				d.names[uint32(as)] = asName(f[4])
			}
		}
		if lo.Is4() {
			d.v4 = append(d.v4, asnRange4{u32Of(lo), u32Of(hi), uint32(as)})
		} else {
			d.v6 = append(d.v6, asnRange6{u128Of(lo), u128Of(hi), uint32(as)})
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(d.v4)+len(d.v6) == 0 {
		return nil, errors.New("no routed range in the table")
	}
	slices.SortFunc(d.v4, func(a, b asnRange4) int {
		if a.lo < b.lo {
			return -1
		}
		if a.lo > b.lo {
			return 1
		}
		return 0
	})
	slices.SortFunc(d.v6, func(a, b asnRange6) int {
		if a.lo.less(b.lo) {
			return -1
		}
		if b.lo.less(a.lo) {
			return 1
		}
		return 0
	})
	return d, nil
}

// asName writes every AS name as "HANDLE - description". The table has
// ARIN's names in that form ("GOOGLE - Google LLC") and the others as the
// handle and the description with only a space between them ("RETN-AS RETN
// Limited"); a handle has no space in it.
func asName(s string) string {
	s = strings.TrimSpace(s)
	if strings.Contains(s, " - ") {
		return s
	}
	if h, d, ok := strings.Cut(s, " "); ok {
		return h + " - " + strings.TrimSpace(d)
	}
	return s
}

func (e *Enricher) asnCachePath() string {
	if e.opt.CacheDir == "" {
		return ""
	}
	return filepath.Join(e.opt.CacheDir, asnFile)
}

// loadASN uses the cached table while it is younger than asnFresh and
// downloads it otherwise. A failed download falls back to an older copy.
func (e *Enricher) loadASN() {
	var d *asnData
	defer func() { e.asn.set(d) }()
	path := e.asnCachePath()
	var cached []byte
	var age time.Time
	if path == "" {
		e.warnOnce("asn-cache", "asn: no cache directory (HOME/XDG_CACHE_HOME unset): the IP-to-ASN table is downloaded on every run")
	} else if b, err := readCacheFile(path); err == nil {
		if fi, err := os.Stat(path); err == nil {
			cached, age = b, fi.ModTime()
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		e.warnOnce("asn-cache", "asn: cache "+path+": "+err.Error())
	}
	if cached != nil && time.Since(age) < asnFresh {
		if d, _ = parseASNTable(cached); d != nil {
			return
		}
		cached = nil // unreadable: downloaded again
	}
	b, err := fetchASNTable(newHTTPClient(asnTimeout), e.opt.ASNTable)
	if err == nil {
		if d, err = parseASNTable(b); err == nil {
			e.writeCache(path, b, "asn")
			return
		}
	}
	msg := "asn: IP-to-ASN table " + e.opt.ASNTable + ": " + err.Error()
	if cached != nil {
		if d, _ = parseASNTable(cached); d != nil {
			e.warnOnce("asn", msg+"; using the table from "+age.Format("2006-01-02"))
			return
		}
	}
	e.warnOnce("asn", msg+": hops are shown without their AS")
}

func fetchASNTable(cl *http.Client, url string) ([]byte, error) {
	r, err := cl.Get(url)
	if err != nil {
		return nil, err
	}
	defer r.Body.Close()
	if r.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %s", r.Status)
	}
	b, err := io.ReadAll(io.LimitReader(r.Body, ixCacheMax+1))
	if err != nil {
		return nil, err
	}
	if len(b) > ixCacheMax {
		return nil, fmt.Errorf("more than %d bytes", ixCacheMax)
	}
	return b, nil
}
