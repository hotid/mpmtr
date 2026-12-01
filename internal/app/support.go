package app

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/hotid/mpmtr/internal/core"
	"github.com/hotid/mpmtr/internal/enrich"
)

// eventWriter writes JSONL events to a file or stdout. The core goroutine
// only queues a marshalled event: a slow consumer of --events - or a file
// on a slow filesystem never delays the measurement. The queue is bounded;
// events that do not fit are counted and reported, never waited for.
type eventWriter struct {
	ch   chan []byte
	done chan struct{}
	once sync.Once
	warn func(string)

	mu        sync.Mutex
	closed    bool
	err       error  // first write error
	errWarned bool   // the write error was already shown
	lost      uint64 // events dropped: the queue was full

	w    *bufio.Writer
	f    *os.File
	name string
}

// eventQueue is how many events may wait for the writer; a burst beyond it
// is counted lost rather than delaying the core.
const eventQueue = 1024

func newEventWriter(path string, toStdout bool, stdout io.Writer, warn func(string)) (*eventWriter, error) {
	ew := &eventWriter{ch: make(chan []byte, eventQueue), done: make(chan struct{}), warn: warn, name: path}
	if toStdout {
		ew.name = "standard output"
		ew.w = bufio.NewWriter(stdout)
	} else {
		// O_NOFOLLOW: a symlink here could be planted by another local
		// user and turn a root-run mpmtr into a writer of their file.
		f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND|unix.O_NOFOLLOW, 0o600)
		if err != nil {
			if errors.Is(err, unix.ELOOP) {
				return nil, fmt.Errorf("events file %s is a symbolic link: refusing to write through it", path)
			}
			return nil, err
		}
		ew.f, ew.w = f, bufio.NewWriter(f)
	}
	go ew.run()
	return ew, nil
}

// write queues one event. It runs on the core goroutine and never blocks.
func (e *eventWriter) write(ev core.Event) {
	b, err := json.Marshal(ev)
	if err != nil {
		return
	}
	b = append(b, '\n')
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return
	}
	select {
	case e.ch <- b:
	default:
		if e.lost == 0 && e.warn != nil {
			e.warn("events: the output is slower than the measurement: events are being dropped")
		}
		e.lost++
	}
}

// run is the writer goroutine: it owns the buffered writer.
func (e *eventWriter) run() {
	defer close(e.done)
	for b := range e.ch {
		if _, err := e.w.Write(b); err != nil {
			e.fail(err)
			continue
		}
		if err := e.w.Flush(); err != nil {
			e.fail(err)
		}
	}
	if err := e.w.Flush(); err != nil {
		e.fail(err)
	}
	if e.f != nil {
		if err := e.f.Close(); err != nil {
			e.fail(err)
		}
	}
}

func (e *eventWriter) fail(err error) {
	e.mu.Lock()
	if e.err == nil {
		e.err = err
	}
	warn := !e.errWarned
	e.errWarned = true
	e.mu.Unlock()
	if warn && e.warn != nil {
		e.warn(fmt.Sprintf("events: write to %s failed: %v", e.name, err))
	}
}

// close stops the writer after the queue has drained and returns the first
// failure: a write error or the number of events that were lost. It is
// safe to call more than once and after a failed write.
func (e *eventWriter) close() error {
	e.once.Do(func() {
		e.mu.Lock()
		e.closed = true
		e.mu.Unlock()
		close(e.ch)
		<-e.done
	})
	e.mu.Lock()
	defer e.mu.Unlock()
	switch {
	case e.err != nil && e.lost > 0:
		return fmt.Errorf("events: %v; %d events lost", e.err, e.lost)
	case e.err != nil:
		return fmt.Errorf("events: %v", e.err)
	case e.lost > 0:
		return fmt.Errorf("events: %d events lost: the output was slower than the measurement", e.lost)
	}
	return nil
}

// Resolver is an asynchronous, cached reverse-DNS resolver (disabled by
// default, MTR -n semantics) plus the optional network annotations of hop
// addresses (AS, IX, location).
type Resolver struct {
	on      bool
	mu      sync.Mutex
	cache   map[netip.Addr]string
	pending int
	q       chan netip.Addr
	closed  bool
	once    sync.Once // Close is idempotent
	wg      sync.WaitGroup
	ctx     context.Context    // cancelled by Close: pending lookups end at once
	cancel  context.CancelFunc //
	lookup  func(context.Context, string) ([]string, error)
	Info    *enrich.Enricher // nil = no annotations
	Hops    *HopInfo         // nil = no hop-information plugins
	AppW    func() int       // width of the application plugin's notes; nil = no such plugin
	warns   []string
}

// NewResolver creates a resolver; when on is false Name returns "".
func NewResolver(on bool) *Resolver {
	ctx, cancel := context.WithCancel(context.Background())
	res := &net.Resolver{PreferGo: true}
	r := &Resolver{on: on, cache: map[netip.Addr]string{}, q: make(chan netip.Addr, 256),
		ctx: ctx, cancel: cancel, lookup: res.LookupAddr}
	if on {
		for i := 0; i < 4; i++ {
			r.wg.Add(1)
			go r.worker()
		}
	}
	return r
}

func (r *Resolver) worker() {
	defer r.wg.Done()
	for ip := range r.q {
		if r.ctx.Err() != nil {
			// Closed: what is still queued is nobody's to wait for. The
			// lookup is not started, so Close does not wait for answers
			// the caller will never see.
			r.mu.Lock()
			r.pending--
			r.mu.Unlock()
			continue
		}
		ctx, cancel := context.WithTimeout(r.ctx, 2*time.Second)
		names, err := r.lookup(ctx, ip.String())
		cancel()
		name := ""
		if err == nil && len(names) > 0 {
			// A PTR record is somebody else's text on its way to a terminal.
			name = strings.Map(func(r rune) rune {
				if r <= 0x20 || r >= 0x7f {
					return -1
				}
				return r
			}, strings.TrimSuffix(names[0], "."))
		}
		r.mu.Lock()
		r.cache[ip] = name
		r.pending--
		r.mu.Unlock()
	}
}

// Name returns the cached name of ip (possibly "" while pending).
func (r *Resolver) Name(ip netip.Addr) string {
	if n := r.Hops.Name(ip); n != "" {
		return n // what a plugin was told by the device itself
	}
	if !r.on || !ip.IsValid() {
		return ""
	}
	r.mu.Lock()
	n, ok := r.cache[ip]
	if !ok && !r.closed {
		r.cache[ip] = ""
		r.pending++
		select {
		case r.q <- ip:
		default: // the queue is full: this address goes without a name
			delete(r.cache, ip)
			r.pending--
		}
	}
	r.mu.Unlock()
	return n
}

// Note returns the network annotation of ip ("" = none or not yet known).
func (r *Resolver) Note(ip netip.Addr) string { return r.Info.Note(ip) }

// PluginNote is what the hop-information plugins say about ip.
func (r *Resolver) PluginNote(ip netip.Addr) string { return r.Hops.Note(ip) }

// PluginWidth is the width of the plugins' column (0 = no plugins).
func (r *Resolver) PluginWidth() int {
	w := r.Hops.width()
	if r.AppW == nil {
		return w
	}
	a := r.AppW()
	switch {
	case a == 0:
		return w
	case w == 0:
		return max(a, len("PLUGIN"))
	}
	return w + 1 + a // a DST row may carry both
}

// Settle waits (at most d) for the lookups already asked for, so that a
// final report shows the answers.
func (r *Resolver) Settle(d time.Duration) {
	end := time.Now().Add(d)
	r.Info.Settle(d)
	for time.Now().Before(end) {
		r.mu.Lock()
		p := r.pending
		r.mu.Unlock()
		if p <= 0 && r.Hops.idle() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func (r *Resolver) warn(s string) {
	r.mu.Lock()
	r.warns = append(r.warns, s)
	r.mu.Unlock()
}

// Warnings are the problems of the annotation sources so far.
func (r *Resolver) Warnings() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.warns...)
}

// Close stops the annotation sources: the queues are closed, the lookups
// in flight are cancelled, and the workers waited for, so none is left
// behind and Close does not wait for the whole queue.
func (r *Resolver) Close() {
	r.Info.Close()
	r.Hops.Close()
	r.once.Do(func() {
		r.mu.Lock()
		r.closed = true
		close(r.q) // no send can be in flight: Name sends under mu
		r.mu.Unlock()
		r.cancel() // a lookup in flight returns at once; the rest is skipped
		r.wg.Wait()
	})
}
