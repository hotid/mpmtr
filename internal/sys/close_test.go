package sys

import (
	"net/netip"
	"testing"

	"golang.org/x/sys/unix"
)

// A second Close must not close the socket that took the freed descriptor
// number in between.
func TestSenderCloseTwice(t *testing.T) {
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(pair[1])
	s := &Sender{fd4: pair[0], fd6: -1}
	s.Close()
	dup, err := unix.Dup(0)
	if err != nil {
		t.Fatal(err)
	}
	if dup != pair[0] {
		unix.Close(dup)
		t.Skipf("the freed descriptor %d was not reused (got %d)", pair[0], dup)
	}
	defer unix.Close(dup)
	s.Close()
	if _, err := unix.FcntlInt(uintptr(dup), unix.F_GETFD, 0); err != nil {
		t.Fatalf("a second Close closed descriptor %d: %v", dup, err)
	}
}

func TestRouterCloseTwice(t *testing.T) {
	r, err := NewRouter()
	if err != nil {
		t.Skipf("no netlink socket here: %v", err)
	}
	fd := r.fd
	r.Close()
	if _, err := r.Lookup(netip.MustParseAddr("192.0.2.1"), 40000, 443); err == nil {
		t.Fatal("a lookup on a closed router succeeded")
	}
	dup, err := unix.Dup(0)
	if err != nil {
		t.Fatal(err)
	}
	if dup != fd {
		unix.Close(dup)
		t.Skipf("the freed descriptor %d was not reused (got %d)", fd, dup)
	}
	defer unix.Close(dup)
	r.Close()
	if _, err := unix.FcntlInt(uintptr(dup), unix.F_GETFD, 0); err != nil {
		t.Fatalf("a second Close closed descriptor %d: %v", dup, err)
	}
}
