package ui

import (
	"errors"
	"strings"
	"testing"
)

// The input reader must deliver everything it read before an error and
// then close the channel: the UI treats the close as the end of input.
func TestReadInputEnds(t *testing.T) {
	ch := make(chan []byte, 8)
	go readInput(strings.NewReader("abc\x1b[A"), ch)
	var got string
	for b := range ch {
		got += string(b)
	}
	if got != "abc\x1b[A" {
		t.Errorf("read %q, want the input as typed", got)
	}

	ch = make(chan []byte, 8)
	go readInput(&errReader{}, ch)
	got = ""
	for b := range ch {
		got += string(b)
	}
	if got != "xy" {
		t.Errorf("a failing reader delivered %q, want the bytes read before the error", got)
	}
}

// errReader gives two bytes with an error at once, then an error. Both
// must end the input, and the bytes must not be lost.
type errReader struct{ done bool }

func (r *errReader) Read(p []byte) (int, error) {
	if r.done {
		return 0, errors.New("read: boom")
	}
	r.done = true
	n := copy(p, "xy")
	return n, errors.New("read: boom")
}

// A panic in the UI or in one of its goroutines must give the terminal
// back and stop the measurement before the process dies; a normal return
// must call neither.
func TestGuardRestore(t *testing.T) {
	var restored, released int
	func() {
		defer func() {
			if recover() == nil {
				t.Error("the panic did not go on")
			}
		}()
		defer guardRestore(func() { restored++ }, func() { released++ })
		panic("boom")
	}()
	if restored != 1 || released != 1 {
		t.Errorf("after a panic: restored %d, released %d, want 1 and 1", restored, released)
	}

	restored, released = 0, 0
	func() {
		defer guardRestore(func() { restored++ }, func() { released++ })
	}()
	if restored != 0 || released != 0 {
		t.Errorf("a normal return ran the restore: %d, %d", restored, released)
	}
}
