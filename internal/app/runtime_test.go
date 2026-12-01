package app

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/hotid/mpmtr/internal/core"
	"github.com/hotid/mpmtr/internal/wire"
)

type nopTransport struct{}

func (nopTransport) Send(*core.Flow, uint32, uint8, uint16) error { return nil }

type nopEnv struct{}

func (nopEnv) Route(netip.Addr, wire.Port, wire.Port) (core.Route, error) {
	return core.Route{Src: netip.MustParseAddr("192.0.2.100")}, nil
}
func (nopEnv) Reserve(netip.Addr, wire.Port) error { return nil }

// Do does not wait forever for a core goroutine that is gone: after Loop
// returns it says so, and a request already taken by the loop is run and
// seen through.
func TestDoAfterLoopReturns(t *testing.T) {
	rt := &Runtime{C: core.New(core.Config{}, nopTransport{}, nopEnv{}, clock{start: time.Now()}),
		reqs: make(chan func(*core.Core), 16), stopped: make(chan struct{}),
		routeCh: make(chan struct{}, 1), sink: &sink{}, start: time.Now()}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		rt.Loop(ctx, nil)
		close(done)
	}()
	if err := rt.Do(func(c *core.Core) {}); err != nil {
		t.Fatalf("before the loop ends: %v", err)
	}

	// A request the loop has taken is not lost when it exits right after.
	started := make(chan struct{})
	res := make(chan error, 1)
	go func() {
		res <- rt.Do(func(c *core.Core) {
			close(started)
			time.Sleep(20 * time.Millisecond)
		})
	}()
	<-started
	cancel()
	<-done
	if err := <-res; err != nil {
		t.Fatalf("a request taken by the loop: %v", err)
	}

	ran := false
	if err := rt.Do(func(c *core.Core) { ran = true }); !errors.Is(err, ErrStopped) {
		t.Fatalf("after the loop: %v", err)
	}
	if ran {
		t.Fatal("a request ran after the loop had returned")
	}
}
