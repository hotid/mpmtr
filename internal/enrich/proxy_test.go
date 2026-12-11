package enrich

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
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
		t.Skip("child of TestHTTPClientUsesEnvironmentProxy and TestProxyNoProxyEnvironment")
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
	case "noproxy":
		p, err := http.ProxyFromEnvironment(&http.Request{URL: &url.URL{Scheme: "https", Host: "pdb.invalid"}})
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

// no_proxy must still turn the proxy off.
func TestProxyNoProxyEnvironment(t *testing.T) {
	runProxyHelper(t, "noproxy", "HTTPS_PROXY=http://127.0.0.1:1", "NO_PROXY=pdb.invalid")
}
