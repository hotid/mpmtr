package enrich

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// TestProxyHelper is not a check of its own: the proxy tests run it as a
// child process with only the proxy environment they want. net/http caches
// the proxy environment once per process, so a test that changes it in
// place would either not be seen or would leak into the other tests, whose
// servers are local.
func TestProxyHelper(t *testing.T) {
	mode := os.Getenv("MPMTR_PROXY_HELPER")
	if mode == "" {
		t.Skip("child of TestHTTPClientUsesEnvironmentProxy and TestWhoisUsesEnvironmentProxy")
	}
	switch mode {
	case "http":
		cl := newHTTPClient(5 * time.Second)
		r, err := cl.Get("http://pdb.invalid/api/test")
		if err != nil {
			t.Fatal(err)
		}
		defer r.Body.Close()
		b, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatal(err)
		}
		if r.StatusCode != http.StatusOK || string(b) != "proxied" {
			t.Fatalf("status %d body %q: the request did not come through the proxy", r.StatusCode, b)
		}
	case "whois":
		got, err := whoisBulk(os.Getenv("MPMTR_WHOIS_SERVER"), []netip.Addr{netip.MustParseAddr("8.8.8.8")})
		if err != nil {
			t.Fatal(err)
		}
		if in := got[netip.MustParseAddr("8.8.8.8")]; in.ASN != 13335 {
			t.Fatalf("answer %+v: the whois request did not come through the proxy", in)
		}
	case "noproxy":
		p, err := http.ProxyFromEnvironment(&http.Request{URL: &url.URL{Scheme: "https", Host: "whois.invalid:43"}})
		if err != nil {
			t.Fatal(err)
		}
		if p != nil {
			t.Fatalf("no_proxy ignored: proxy %s", p)
		}
	default:
		t.Fatalf("unknown helper mode %q", mode)
	}
}

// runProxyHelper runs this test binary as a child with a clean proxy
// environment plus env.
func runProxyHelper(t *testing.T, mode string, env ...string) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestProxyHelper$", "-test.timeout=30s")
	var clean []string
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		switch strings.ToUpper(k) {
		case "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY", "REQUEST_METHOD":
			continue // the environment of the developer must not decide
		}
		clean = append(clean, kv)
	}
	cmd.Env = append(clean, append([]string{"MPMTR_PROXY_HELPER=" + mode}, env...)...)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Run(); err != nil {
		t.Fatalf("helper %s: %v\n%s", mode, err, out.String())
	}
}

// The client of the PeeringDB requests must take the proxy from the
// environment (--ix behind a proxy-only network).
func TestHTTPClientUsesEnvironmentProxy(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Host != "pdb.invalid" || r.URL.Path != "/api/test" {
			http.Error(w, "unexpected "+r.URL.String(), http.StatusBadGateway)
			return
		}
		io.WriteString(w, "proxied")
	}))
	defer ts.Close()
	runProxyHelper(t, "http", "HTTP_PROXY="+ts.URL, "NO_PROXY=")
}

// whois is not HTTP: behind a proxy-only network it must be tunnelled with
// CONNECT through the proxy the environment names (--asn behind a proxy).
func TestWhoisUsesEnvironmentProxy(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serveWhoisProxy(c)
		}
	}()
	proxy := "http://" + ln.Addr().String()
	// https_proxy is where a CONNECT tunnel is configured; a host that sets
	// only http_proxy must work as well.
	for _, env := range []string{"HTTPS_PROXY=" + proxy, "HTTP_PROXY=" + proxy} {
		runProxyHelper(t, "whois", env, "NO_PROXY=", "MPMTR_WHOIS_SERVER=whois.invalid:43")
	}
}

// serveWhoisProxy accepts one CONNECT tunnel and answers the whois dialogue
// behind it.
func serveWhoisProxy(c net.Conn) {
	defer c.Close()
	br := bufio.NewReader(c)
	line, err := br.ReadString('\n')
	if err != nil || !strings.HasPrefix(line, "CONNECT whois.invalid:43 ") {
		return
	}
	if !skipHeaders(br) {
		return
	}
	io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n")
	io.WriteString(c, "Bulk mode; whois.cymru.com:43\n")
	for {
		l, err := br.ReadString('\n')
		if err != nil {
			return
		}
		if strings.TrimSpace(l) == "end" {
			break
		}
	}
	io.WriteString(c, "13335 | 8.8.8.8 | 8.8.8.0/24 | US | arin | 1992-12-01 | CLOUDFLARENET, US\n")
}

func skipHeaders(br *bufio.Reader) bool {
	for {
		l, err := br.ReadString('\n')
		if err != nil {
			return false
		}
		if l == "\r\n" || l == "\n" {
			return true
		}
	}
}

// no_proxy must still turn the proxy off.
func TestProxyNoProxyEnvironment(t *testing.T) {
	runProxyHelper(t, "noproxy", "HTTPS_PROXY=http://127.0.0.1:1", "NO_PROXY=whois.invalid")
}

// The bytes that came with the CONNECT answer (a whois banner is sent at
// once) must not be lost in the tunnel's reader.
func TestDialConnectTunnel(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got := make(chan []string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		line, err := br.ReadString('\n')
		if err != nil || !strings.HasPrefix(line, "CONNECT whois.invalid:43 ") {
			return
		}
		if !skipHeaders(br) {
			return
		}
		io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\nBulk mode; test\n")
		var lines []string
		for {
			l, err := br.ReadString('\n')
			if err != nil {
				break
			}
			lines = append(lines, strings.TrimSpace(l))
			if strings.TrimSpace(l) == "end" {
				break
			}
		}
		io.WriteString(c, "13335 | 8.8.8.8 | 8.8.8.0/24 | US | arin | 1992-12-01 | CLOUDFLARENET, US\n")
		got <- lines
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := dialConnect(ctx, &url.URL{Scheme: "http", Host: ln.Addr().String()}, "whois.invalid:43")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := io.WriteString(conn, "begin\nverbose\n8.8.8.8\nend\n"); err != nil {
		t.Fatal(err)
	}
	sc := bufio.NewScanner(conn)
	var answer []string
	for sc.Scan() {
		answer = append(answer, sc.Text())
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	want := []string{"Bulk mode; test", "13335 | 8.8.8.8 | 8.8.8.0/24 | US | arin | 1992-12-01 | CLOUDFLARENET, US"}
	if fmt.Sprint(answer) != fmt.Sprint(want) {
		t.Fatalf("answer %q, want %q", answer, want)
	}
	select {
	case lines := <-got:
		if strings.Join(lines, ",") != "begin,verbose,8.8.8.8,end" {
			t.Fatalf("proxy saw %q", lines)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("proxy did not get the query")
	}
}

// A proxy that refuses CONNECT is an error, not a hung connection.
func TestDialConnectRefused(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	auth := make(chan string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		if _, err := br.ReadString('\n'); err != nil {
			return
		}
		var h string
		for {
			l, err := br.ReadString('\n')
			if err != nil {
				return
			}
			if l == "\r\n" || l == "\n" {
				break
			}
			if v, ok := strings.CutPrefix(l, "Proxy-Authorization: "); ok {
				h = strings.TrimSpace(v)
			}
		}
		auth <- h
		io.WriteString(c, "HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err = dialConnect(ctx, &url.URL{Scheme: "http", User: url.UserPassword("u", "p"), Host: ln.Addr().String()}, "whois.invalid:43")
	if err == nil || !strings.Contains(err.Error(), "407") {
		t.Fatalf("err %v", err)
	}
	select {
	case h := <-auth:
		if h != "Basic dTpw" { // u:p
			t.Fatalf("Proxy-Authorization %q", h)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("proxy did not get the request")
	}
}

// The proxy's CONNECT answer is read with bounds: an endless line or
// endless headers fail the request instead of growing memory until the
// deadline.
func TestDialConnectAnswerBounded(t *testing.T) {
	for _, tc := range []struct {
		name string
		head func(net.Conn)
	}{
		{"long line", func(c net.Conn) {
			io.WriteString(c, "HTTP/1.1 200 "+strings.Repeat("x", proxyHeadLineMax+1))
		}},
		{"many headers", func(c net.Conn) {
			io.WriteString(c, "HTTP/1.1 200 Connection established\r\n")
			for i := 0; i < proxyHeadLines; i++ {
				io.WriteString(c, "X-A: b\r\n")
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			go func() {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				defer c.Close()
				br := bufio.NewReader(c)
				if _, err := br.ReadString('\n'); err != nil {
					return
				}
				skipHeaders(br)
				tc.head(c)
				io.Copy(io.Discard, c) // hold the connection until dialConnect gives up
			}()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			start := time.Now()
			_, err = dialConnect(ctx, &url.URL{Scheme: "http", Host: ln.Addr().String()}, "whois.invalid:43")
			if err == nil {
				t.Fatal("the answer was accepted")
			}
			if d := time.Since(start); d > 2*time.Second {
				t.Fatalf("took %v: the answer was not bounded", d)
			}
		})
	}
}

// The proxy's status line goes into a warning shown on the terminal: no
// terminal escapes, and a long line is cut short.
func TestDialConnectAnswerSanitized(t *testing.T) {
	long := "HTTP/1.1 403 " + strings.Repeat("y", 500) + "\r\n\r\n"
	for _, tc := range []struct {
		name string
		head string
		want string
	}{
		{"escapes", "HTTP/1.1 403 \x1b]0;x\adenied\r\n\r\n", "denied"},
		{"long", long, "HTTP/1.1 403 yyy"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			go func() {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				defer c.Close()
				br := bufio.NewReader(c)
				if _, err := br.ReadString('\n'); err != nil {
					return
				}
				if !skipHeaders(br) {
					return
				}
				io.WriteString(c, tc.head)
			}()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_, err = dialConnect(ctx, &url.URL{Scheme: "http", Host: ln.Addr().String()}, "whois.invalid:43")
			if err == nil {
				t.Fatal("the answer was accepted")
			}
			msg := err.Error()
			if strings.ContainsFunc(msg, func(r rune) bool {
				return r < 0x20 || (r >= 0x7f && r < 0xa0)
			}) {
				t.Fatalf("error %q has control characters", msg)
			}
			if !strings.Contains(msg, tc.want) {
				t.Fatalf("error %q, want %q", msg, tc.want)
			}
			if n := len([]rune(msg)); n > 400 {
				t.Fatalf("error is %d runes: the status line was not cut short: %q", n, msg)
			}
		})
	}
}
