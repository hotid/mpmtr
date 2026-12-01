package main

import (
	"bytes"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/hotid/mpmtr/plugin"
)

func TestParse(t *testing.T) {
	for _, c := range []struct {
		args []string
		want options
		bad  bool
	}{
		{nil, options{path: "/", agent: "mpmtr"}, false},
		{[]string{"--get"}, options{get: true, path: "/", agent: "mpmtr"}, false},
		{[]string{"--get", "--verify"}, options{get: true, verify: true, path: "/", agent: "mpmtr"}, false},
		{[]string{"--get", "/index.php?a=1"}, options{get: true, path: "/index.php?a=1", agent: "mpmtr"}, false},
		{[]string{"--verify", "--get", "example.com/index.php"}, options{get: true, verify: true, host: "example.com", path: "/index.php", agent: "mpmtr"}, false},
		{[]string{"--get", "example.com"}, options{get: true, host: "example.com", path: "/", agent: "mpmtr"}, false},
		{[]string{"--get", "https://example.com:8443/x"}, options{get: true, tls: true, host: "example.com", path: "/x", agent: "mpmtr"}, false},
		{[]string{"--get", "http://example.com/x", "--host", "other.example"}, options{get: true, plain: true, host: "other.example", path: "/x", agent: "mpmtr"}, false},
		{[]string{"--tls", "--get", "http://example.com/"}, options{get: true, tls: true, host: "example.com", path: "/", agent: "mpmtr"}, false},
		{[]string{"--user-agent", "Mozilla/5.0 (X11; Linux x86_64)", "--get"}, options{get: true, path: "/", agent: "Mozilla/5.0 (X11; Linux x86_64)"}, false},
		{[]string{"--get", "ftp://example.com/"}, options{}, true},
		{[]string{"--tls", "--plain"}, options{}, true},
		{[]string{"stray"}, options{}, true},
	} {
		got, err := parse(c.args)
		if c.bad {
			if err == nil {
				t.Errorf("%v: accepted", c.args)
			}
			continue
		}
		if err != nil || got != c.want {
			t.Errorf("%v: %+v %v, want %+v", c.args, got, err, c.want)
		}
	}
}

// A server that never ends its status line must not make the plugin read
// it to the end: the check fails at once, at the bound.
func TestStatusLineTooLong(t *testing.T) {
	srv, c := tcpPair(t)
	defer srv.Close()
	defer c.Close()
	go func() { // 1 MiB without a newline
		srv.SetWriteDeadline(time.Now().Add(5 * time.Second))
		srv.Write(bytes.Repeat([]byte("x"), 1<<20))
	}()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	start := time.Now()
	res := check(c, plugin.Request{Dst: netip.MustParseAddrPort(c.RemoteAddr().String())}, options{plain: true, path: "/", agent: "mpmtr"})
	if res.OK || res.Stage != "answer" || res.Err == nil || !strings.Contains(res.Err.Error(), "status line too long") {
		t.Fatalf("result %+v", res)
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("took %v", d)
	}
}

// A normal answer still yields the status code.
func TestStatusLine(t *testing.T) {
	srv, c := tcpPair(t)
	defer srv.Close()
	defer c.Close()
	go func() {
		srv.SetDeadline(time.Now().Add(5 * time.Second))
		srv.Write([]byte("HTTP/1.1 204 No Content\r\n\r\n"))
	}()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	res := check(c, plugin.Request{Dst: netip.MustParseAddrPort(c.RemoteAddr().String())}, options{plain: true, path: "/", agent: "mpmtr"})
	if !res.OK || res.Note != "204" {
		t.Fatalf("result %+v", res)
	}
}

// A status line just under the bound is read whole.
func TestStatusLineAtBound(t *testing.T) {
	srv, c := tcpPair(t)
	defer srv.Close()
	defer c.Close()
	line := "HTTP/1.1 200 " + strings.Repeat("x", statusLineMax-len("HTTP/1.1 200 ")-1) + "\n"
	go func() {
		srv.SetDeadline(time.Now().Add(5 * time.Second))
		srv.Write([]byte(line))
	}()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if got, err := readStatusLine(c); err != nil || got != line {
		t.Fatalf("%d bytes: %v", len(got), err)
	}
}

func tcpPair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	done := make(chan net.Conn, 1)
	go func() {
		s, err := l.Accept()
		if err != nil {
			done <- nil
			return
		}
		done <- s
	}()
	c, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	s := <-done
	if s == nil {
		t.Fatal("accept failed")
	}
	return s, c
}
