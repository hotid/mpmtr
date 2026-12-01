package app

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hotid/mpmtr/internal/core"
)

// warnLog collects the warnings of a writer.
type warnLog struct {
	mu sync.Mutex
	s  []string
}

func (w *warnLog) warn(s string) {
	w.mu.Lock()
	w.s = append(w.s, s)
	w.mu.Unlock()
}

func (w *warnLog) get() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]string(nil), w.s...)
}

// errWriter fails every write, like a full disk.
type errWriter struct{ err error }

func (w errWriter) Write(p []byte) (int, error) { return 0, w.err }

// slowWriter blocks every write until released.
type slowWriter struct{ release chan struct{} }

func (w *slowWriter) Write(p []byte) (int, error) {
	<-w.release
	return len(p), nil
}

// A write error is not lost: it is shown as a warning and returned by
// close, so the exit status can tell the events output is incomplete.
func TestEventWriterReportsWriteError(t *testing.T) {
	var wl warnLog
	ew, err := newEventWriter("", true, errWriter{errors.New("disk full")}, wl.warn)
	if err != nil {
		t.Fatal(err)
	}
	ew.write(core.Event{})
	err = ew.close()
	if err == nil || !strings.Contains(err.Error(), "disk full") {
		t.Fatalf("close: %v", err)
	}
	if w := wl.get(); len(w) != 1 || !strings.Contains(w[0], "disk full") {
		t.Fatalf("warnings: %v", w)
	}
}

// A slow consumer never delays the core: write queues and returns, and
// what does not fit is counted lost and reported by close.
func TestEventWriterDoesNotBlock(t *testing.T) {
	var wl warnLog
	sw := &slowWriter{release: make(chan struct{})}
	ew, err := newEventWriter("", true, sw, wl.warn)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	for i := 0; i < eventQueue+50; i++ {
		ew.write(core.Event{})
	}
	if el := time.Since(start); el > time.Second {
		t.Fatalf("write blocked for %v", el)
	}
	closed := make(chan error, 1)
	go func() { closed <- ew.close() }()
	select {
	case <-closed:
		t.Fatal("close returned with the writer still blocked")
	case <-time.After(50 * time.Millisecond):
	}
	close(sw.release)
	err = <-closed
	if err == nil || !strings.Contains(err.Error(), "events lost") {
		t.Fatalf("close: %v", err)
	}
	if w := wl.get(); len(w) != 1 || !strings.Contains(w[0], "dropped") {
		t.Fatalf("warnings: %v", w)
	}
}

// The events file is created with mode 0600, appended to, and a symlink is
// refused: the file is written by mpmtr, often as root.
func TestEventWriterFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "events.jsonl")
	ew, err := newEventWriter(path, false, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	ew.write(core.Event{Type: core.EvFlowDown})
	if err := ew.close(); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := st.Mode().Perm(); perm != 0o600 {
		t.Fatalf("mode %o, want 600", perm)
	}
	b, _ := os.ReadFile(path)
	if len(b) == 0 || b[len(b)-1] != '\n' {
		t.Fatalf("file %q", b)
	}

	link := filepath.Join(dir, "link.jsonl")
	target := filepath.Join(dir, "target.jsonl")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := newEventWriter(link, false, nil, nil); err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Fatalf("symlink: %v", err)
	}
	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Fatal("the symlink target was created")
	}
}

// A plugin's stderr is shown on a terminal: control sequences are dropped,
// and a line over the scanner's limit does not block the plugin (the pipe
// keeps being drained).
func TestTailCleansAndDrains(t *testing.T) {
	var tl tail
	tl.max = 5
	pr, pw := io.Pipe()
	done := make(chan struct{})
	go func() {
		tl.read(pr)
		close(done)
	}()
	if _, err := pw.Write([]byte("\x1b]0;x\x07\x1b[2Jred\n")); err != nil {
		t.Fatal(err)
	}
	wrote := make(chan error, 1)
	go func() {
		_, err := pw.Write(bytes.Repeat([]byte("y"), 1<<20)) // no newline
		wrote <- err
	}()
	select {
	case err := <-wrote:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a plugin writing much to stderr would block")
	}
	pw.Close()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("tail.read did not return")
	}
	got := tl.String()
	if !strings.Contains(got, "red") || hasControl(got) {
		t.Fatalf("tail %q", got)
	}
}

// Close stops the resolver's workers and is idempotent; a name asked for
// after Close is answered without sending on the closed queue.
func TestResolverCloseStopsWorkers(t *testing.T) {
	r := NewResolver(true)
	for i := 1; i <= 4; i++ {
		r.Name(netip.AddrFrom4([4]byte{192, 0, 2, byte(i)}))
	}
	r.Close()
	done := make(chan struct{})
	go func() { r.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the resolver workers are still running after Close")
	}
	r.Close()
	if got := r.Name(netip.MustParseAddr("192.0.2.50")); got != "" {
		t.Fatalf("name after Close: %q", got)
	}
	r.mu.Lock()
	pending := r.pending
	r.mu.Unlock()
	if pending != 0 {
		t.Fatalf("pending %d after Close", pending)
	}
}

// Close does not wait out the whole queue when DNS is slow: the lookups in
// flight are cancelled and the addresses still queued are not looked up at
// all, so the exit is quick however many addresses were asked for.
func TestResolverCloseCancelsLookups(t *testing.T) {
	r := NewResolver(true)
	var calls atomic.Int64
	r.lookup = func(ctx context.Context, host string) ([]string, error) {
		calls.Add(1)
		<-ctx.Done() // a resolver that never answers
		return nil, ctx.Err()
	}
	const queued = 256 // the queue holds this many
	for i := 0; i < queued; i++ {
		r.Name(netip.AddrFrom4([4]byte{198, 51, 100, byte(i)}))
	}
	start := time.Now()
	r.Close()
	if el := time.Since(start); el > time.Second {
		t.Fatalf("Close took %v with %d addresses queued", el, queued)
	}
	if n := calls.Load(); n > 8 {
		t.Fatalf("%d lookups started after Close: the queue was drained", n)
	}
	r.mu.Lock()
	pending := r.pending
	r.mu.Unlock()
	if pending != 0 {
		t.Fatalf("pending %d after Close", pending)
	}
}
