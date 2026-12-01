package sys

import (
	"encoding/binary"
	"testing"

	"golang.org/x/sys/unix"
)

// A capture ring's geometry is checked before any socket is opened: a size
// the kernel's uint32 fields cannot hold, or a product that would overflow
// into a wrong mmap length, is an error.
func TestRingSize(t *testing.T) {
	if n, err := ringSize(1<<20, 32); err != nil || n != 32<<20 {
		t.Fatalf("defaults: %d %v", n, err)
	}
	if n, err := ringSize(4096, 2); err != nil || n != 8192 { // the integration test's ring
		t.Fatalf("small ring: %d %v", n, err)
	}
	cases := []struct {
		block, blocks int
	}{
		{1000, 2}, // not a page multiple
		{4096, 0}, // no blocks
		{4096, maxRingBlocks + 1},
		{maxRingBlock + 4096, 1},
		{maxRingBlock, maxRingBlocks}, // the product is over the limit
	}
	for _, c := range cases {
		if n, err := ringSize(c.block, c.blocks); err == nil {
			t.Errorf("%d bytes x %d blocks: accepted (%d), want an error", c.block, c.blocks, n)
		}
	}
}

func TestBlockFrameCount(t *testing.T) {
	blk := make([]byte, 2*tpFrameSize)
	binary.NativeEndian.PutUint32(blk[bdNumPkts:], 60) // the block fits 60 minimal frames
	if n, ok := blockFrameCount(blk); !ok || n != 60 {
		t.Fatalf("%d %v", n, ok)
	}
	for _, lie := range []uint32{61, 1 << 20, ^uint32(0)} {
		binary.NativeEndian.PutUint32(blk[bdNumPkts:], lie)
		if _, ok := blockFrameCount(blk); ok {
			t.Errorf("%d frames in a %d-frame block: accepted", lie, 60)
		}
	}
}

// A TPACKET_V3 frame's fields are checked against its block before they
// are read: a corrupt offset, snaplen or header length never panics and
// never produces data outside the block.
func TestTPFrameAt(t *testing.T) {
	const frames = 3
	blk := make([]byte, frames*tpFrameSize)
	const dataOff = tpHdrLen + 20 // tpacket3_hdr (aligned) + sockaddr_ll
	off := tpFrameSize            // the second frame
	binary.NativeEndian.PutUint32(blk[off+tpStatus:], tpStatusUser)
	binary.NativeEndian.PutUint32(blk[off+tpSnaplen:], 100)
	binary.NativeEndian.PutUint32(blk[off+tpLen:], 1500)
	binary.NativeEndian.PutUint16(blk[off+tpMac:], dataOff)
	binary.NativeEndian.PutUint16(blk[off+tpNet:], 2)
	binary.NativeEndian.PutUint16(blk[off+tpHdrLen+sllHatype:], 1)
	blk[off+tpHdrLen+sllPkttype] = unix.PACKET_OUTGOING
	binary.NativeEndian.PutUint32(blk[off+tpHdrLen+sllIfindex:], 3)
	binary.NativeEndian.PutUint32(blk[off+tpSec:], 11)
	binary.NativeEndian.PutUint32(blk[off+tpNsec:], 12)
	for i := 0; i < 100; i++ {
		blk[off+dataOff+i] = byte(i)
	}
	f, ok := tpFrameAt(blk, off)
	if !ok || !f.dataOK || f.snap != 100 || f.mac != dataOff || f.len != 1500 ||
		f.hatype != 1 || f.pkttype != unix.PACKET_OUTGOING || f.ifindex != 3 ||
		f.sec != 11 || f.nsec != 12 || f.net != 2 || f.status != tpStatusUser {
		t.Fatalf("%+v ok=%v", f, ok)
	}
	if len(f.data) != 100 || f.data[5] != 5 || f.data[99] != 99 {
		t.Fatalf("data %d bytes", len(f.data))
	}
	// Positions that leave no room for a frame header and sockaddr_ll.
	for _, bad := range []int{-1, len(blk) - tpMinFrame + 1, len(blk), len(blk) + 1} {
		if _, ok := tpFrameAt(blk, bad); ok {
			t.Errorf("offset %d: accepted", bad)
		}
	}
	// Frames whose data does not fit into the block. TPACKET_V3 frames
	// are of variable length, so the bound is the block, not the frame
	// size of the ring request.
	binary.NativeEndian.PutUint32(blk[off+tpSnaplen:], 1<<20)
	if f, ok := tpFrameAt(blk, off); !ok || f.dataOK {
		t.Errorf("huge snaplen: ok=%v dataOK=%v", ok, f.dataOK)
	}
	binary.NativeEndian.PutUint32(blk[off+tpSnaplen:], 100)
	binary.NativeEndian.PutUint16(blk[off+tpMac:], uint16(len(blk)-off-100+1))
	if f, ok := tpFrameAt(blk, off); !ok || f.dataOK {
		t.Errorf("mac past the block: ok=%v dataOK=%v", ok, f.dataOK)
	}
	binary.NativeEndian.PutUint16(blk[off+tpMac:], dataOff)
	binary.NativeEndian.PutUint32(blk[off+tpSnaplen:], 0)
	if f, ok := tpFrameAt(blk, off); !ok || f.dataOK {
		t.Errorf("zero snaplen: ok=%v dataOK=%v", ok, f.dataOK)
	}
}

// TPACKET_V3 packs frames of variable length into a block: a block of many
// short frames, the last one ending at the block's very end, is walked
// whole. Bounds are the block's, not the ring request's frame size.
func TestTPFramesDenseBlock(t *testing.T) {
	const (
		frames   = 600
		stride   = 160 // header (68) + data (92)
		firstOff = 32  // past the block header
		dataLen  = stride - tpMinFrame
	)
	blk := make([]byte, firstOff+frames*stride)
	binary.NativeEndian.PutUint32(blk[bdNumPkts:], frames)
	binary.NativeEndian.PutUint32(blk[bdFirstOff:], firstOff)
	off := firstOff
	for i := 0; i < frames; i++ {
		binary.NativeEndian.PutUint32(blk[off+tpNext:], stride)
		binary.NativeEndian.PutUint32(blk[off+tpSnaplen:], dataLen)
		binary.NativeEndian.PutUint16(blk[off+tpMac:], tpMinFrame)
		for j := 0; j < dataLen; j++ {
			blk[off+tpMinFrame+j] = byte(i)
		}
		off += stride
	}
	if off != len(blk) {
		t.Fatalf("the last frame ends at %d, the block at %d", off, len(blk))
	}
	n, ok := blockFrameCount(blk)
	if !ok || n != frames {
		t.Fatalf("frame count %d %v", n, ok)
	}
	off = int(binary.NativeEndian.Uint32(blk[bdFirstOff:]))
	for i := 0; i < n; i++ {
		f, ok := tpFrameAt(blk, off)
		if !ok || !f.dataOK || f.snap != dataLen || len(f.data) != dataLen || f.data[0] != byte(i) {
			t.Fatalf("frame %d at %d: ok=%v dataOK=%v snap=%d", i, off, ok, f.dataOK, f.snap)
		}
		if i == n-1 {
			break
		}
		off += int(binary.NativeEndian.Uint32(blk[off:]))
	}

	// The frame chain's next offset is checked too: zero or past the
	// block is malformed.
	last := len(blk) - stride
	binary.NativeEndian.PutUint32(blk[last+tpNext:], 0)
	if _, ok := tpNextOffset(blk, last); ok {
		t.Error("a zero next offset: accepted")
	}
	binary.NativeEndian.PutUint32(blk[last+tpNext:], stride+1)
	if _, ok := tpNextOffset(blk, last); ok {
		t.Error("a next offset past the block: accepted")
	}
	binary.NativeEndian.PutUint32(blk[last+tpNext:], stride)
	if n, ok := tpNextOffset(blk, last); !ok || n != len(blk) {
		t.Errorf("next offset to the block end: %d %v", n, ok)
	}
}
