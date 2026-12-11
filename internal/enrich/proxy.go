package enrich

import (
	"net/http"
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
