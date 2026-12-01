package app

import (
	"strings"
	"testing"
	"unsafe"

	"github.com/hotid/mpmtr/internal/sys"
	"github.com/hotid/mpmtr/internal/wire"
)

// The ring knobs of the capture are checked, not silently ignored: a bad
// value would change what the run measures without a word.
func TestApplyRingEnv(t *testing.T) {
	co := sys.CaptureOpts{}
	t.Setenv("MPMTR_RING_BLOCK_SIZE", "4096")
	t.Setenv("MPMTR_RING_BLOCKS", "2")
	if err := applyRingEnv(&co); err != nil {
		t.Fatal(err)
	}
	if co.BlockSize != 4096 || co.BlockNr != 2 {
		t.Fatalf("%+v", co)
	}
	for _, v := range []string{"", "x", "0", "-1", "1.5", "999999999999999999999"} {
		t.Setenv("MPMTR_RING_BLOCKS", v)
		if err := applyRingEnv(&sys.CaptureOpts{}); err == nil || !strings.Contains(err.Error(), "MPMTR_RING_BLOCKS") {
			t.Errorf("%q: %v", v, err)
		}
	}
}

// The capture queue is bounded by volume: a lagging core cannot queue
// gigabytes of parsed packets, and what is dropped is counted as capture
// loss, never as network loss.
func TestSinkBoundsQueueByVolume(t *testing.T) {
	s := &sink{ch: make(chan msg, 4096)}
	batch := make([]wire.Packet, 1024)
	for i := 0; i < appQueuePackets/len(batch)+10; i++ {
		s.Packets(batch)
	}
	q := s.queued.Load()
	if q > appQueuePackets {
		t.Fatalf("queued %d packets, cap %d", q, appQueuePackets)
	}
	if q == 0 {
		t.Fatal("nothing was queued")
	}
	if s.userDrops.Load() == 0 {
		t.Fatal("the overflow was not counted as capture loss")
	}
	var queued int64
	for {
		select {
		case m := <-s.ch:
			if m.wm {
				t.Fatal("an unexpected watermark message")
			}
			queued += int64(len(m.pkts))
			s.queued.Add(-int64(len(m.pkts)))
		default:
			if queued != q || s.queued.Load() != 0 {
				t.Fatalf("queued %d, counted %d, left %d", q, queued, s.queued.Load())
			}
			return
		}
	}
}

// The volume bound is a memory bound only while wire.Packet stays small:
// at the size it has today (~216 bytes) the queue keeps under 16 MiB.
func TestQueuedPacketsMemoryBound(t *testing.T) {
	size := int(unsafe.Sizeof(wire.Packet{}))
	if total := size * appQueuePackets; total > 16<<20 {
		t.Fatalf("%d packets of %d bytes: %d bytes, over 16 MiB", appQueuePackets, size, total)
	}
}
