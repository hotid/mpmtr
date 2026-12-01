package enrich

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// newHTTPClient returns the client of the enrichment's own HTTP requests
// (PeeringDB). The proxy comes from the environment (http_proxy,
// https_proxy, no_proxy), as with http.DefaultTransport. Setting it on the
// transport says so explicitly: a host whose only way out is a proxy works,
// and the policy of outbound requests is stated in one place.
func newHTTPClient(timeout time.Duration) *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = http.ProxyFromEnvironment
	return &http.Client{Timeout: timeout, Transport: tr}
}

// dialWhois connects to a whois server. When the environment names a proxy
// for it (https_proxy, or http_proxy when only that is set, and no_proxy —
// whois is not plain HTTP), the connection is tunnelled through the proxy
// with CONNECT: a host that reaches the Internet only through an HTTP proxy
// cannot open port 43 directly.
func dialWhois(ctx context.Context, server string) (net.Conn, error) {
	p, err := proxyForWhois(server)
	if err != nil {
		return nil, fmt.Errorf("proxy for %s: %w", server, err)
	}
	if p == nil {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", server)
	}
	return dialConnect(ctx, p, server)
}

// proxyForWhois asks the proxy environment about the whois server. The
// CONNECT tunnel is configured under https_proxy; http_proxy is the fallback
// for a host that sets only that one.
func proxyForWhois(server string) (*url.URL, error) {
	req := func(scheme string) *http.Request {
		return &http.Request{URL: &url.URL{Scheme: scheme, Host: server}}
	}
	p, err := http.ProxyFromEnvironment(req("https"))
	if err != nil || p != nil {
		return p, err
	}
	return http.ProxyFromEnvironment(req("http"))
}

// The proxy's CONNECT answer is read with bounds: an answer without a line
// break, or with endless headers, must fail the whois request instead of
// growing memory until the deadline.
const (
	proxyHeadLineMax = 8 << 10 // one line of the answer
	proxyHeadLines   = 64      // the status line and the headers
)

// readProxyLine reads one line of the CONNECT answer, refusing a line that
// does not end within proxyHeadLineMax bytes.
func readProxyLine(br *bufio.Reader) (string, error) {
	l, err := br.ReadSlice('\n')
	if errors.Is(err, bufio.ErrBufferFull) {
		return "", errors.New("a line of the CONNECT answer is too long")
	}
	if err != nil {
		return "", err
	}
	return string(l), nil
}

// dialConnect opens a tunnel to target through the HTTP proxy p.
func dialConnect(ctx context.Context, p *url.URL, target string) (net.Conn, error) {
	if p.Scheme != "http" {
		return nil, fmt.Errorf("proxy %s: only an http proxy is supported for whois, not %q", p.Redacted(), p.Scheme)
	}
	addr := p.Host
	if p.Port() == "" {
		addr = net.JoinHostPort(p.Hostname(), "80")
	}
	var d net.Dialer
	c, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	if dl, ok := ctx.Deadline(); ok {
		c.SetDeadline(dl)
	}
	req := "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n"
	if p.User != nil {
		pass, _ := p.User.Password()
		cred := base64.StdEncoding.EncodeToString([]byte(p.User.Username() + ":" + pass))
		req += "Proxy-Authorization: Basic " + cred + "\r\n"
	}
	if _, err := c.Write([]byte(req + "\r\n")); err != nil {
		c.Close()
		return nil, err
	}
	br := bufio.NewReaderSize(c, proxyHeadLineMax)
	line, err := readProxyLine(br)
	if err != nil {
		c.Close()
		return nil, fmt.Errorf("proxy %s: %w", p.Redacted(), err)
	}
	if f := strings.Fields(line); len(f) < 2 || f[1] != "200" {
		c.Close()
		// The proxy's answer ends up in a warning on the terminal: keep
		// terminal escapes out of it and cut it short, as with PeeringDB's
		// message in pdbGet.
		msg := printable(strings.TrimSpace(line))
		if r := []rune(msg); len(r) > 200 {
			msg = string(r[:199]) + "…"
		}
		return nil, fmt.Errorf("proxy %s: CONNECT %s: %s", p.Redacted(), target, msg)
	}
	for i := 1; ; i++ { // the rest of the proxy's answer headers
		if i >= proxyHeadLines {
			c.Close()
			return nil, fmt.Errorf("proxy %s: CONNECT %s: more than %d lines", p.Redacted(), target, proxyHeadLines)
		}
		l, err := readProxyLine(br)
		if err != nil {
			c.Close()
			return nil, fmt.Errorf("proxy %s: %w", p.Redacted(), err)
		}
		if l == "\r\n" || l == "\n" {
			return &proxyConn{Conn: c, r: br}, nil
		}
	}
}

// proxyConn is a tunnel whose first bytes may have come together with the
// proxy's CONNECT answer and wait in that answer's reader.
type proxyConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *proxyConn) Read(p []byte) (int, error) { return c.r.Read(p) }
