package client_test

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"

	"github.com/middle-management/patchlog/internal/client"
)

// Spec v0.95 §7 Transport, TOOLS §11, scenario 136: the address checked
// is the one the connection uses, connected directly, never through a
// proxy (HTTP_PROXY ignored); a redirect carries the credential only to
// the same origin (scheme, host and port), a subdomain or another port of
// the host never.
func TestPlainHTTPOriginConnection(t *testing.T) {
	ctx := context.Background()
	var proxied, other atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxied.Add(1)
		w.WriteHeader(502)
	}))
	defer proxy.Close()
	t.Setenv("HTTP_PROXY", proxy.URL)
	t.Setenv("http_proxy", proxy.URL)
	t.Setenv("NO_PROXY", "")
	otherSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			other.Add(1)
		}
		w.Write([]byte(`{}`))
	}))
	defer otherSrv.Close()
	_, otherPort, _ := net.SplitHostPort(otherSrv.Listener.Addr().String())
	var got atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got.Store(r.Header.Get("Authorization"))
		switch r.URL.Path {
		case "/elsewhere":
			// Another port of the same host: another origin.
			http.Redirect(w, r, "http://localhost:"+otherPort+"/x", http.StatusFound)
		case "/here":
			http.Redirect(w, r, "/x", http.StatusFound)
		default:
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"origin":"http://patchlog:8080","spec":"0.95","auth":"grants"}`))
		}
	}))
	defer srv.Close()
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	origin := "http://localhost:" + port
	loop := []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")}
	c, err := client.New(origin, client.WithBearer("tok"), client.WithPlainHTTPOrigin(origin, loop...))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Root(ctx); err != nil || got.Load() != "Bearer tok" || proxied.Load() != 0 {
		t.Fatalf("direct: %v, Authorization %v, proxied %d", err, got.Load(), proxied.Load())
	}

	p := c.PlainHTTPOrigins()
	hc := &http.Client{Transport: p.RoundTripper(nil), CheckRedirect: p.CheckRedirect}
	do := func(path string) (*http.Response, error) {
		req, _ := http.NewRequest("GET", origin+path, nil)
		req.Header.Set("Authorization", "Bearer tok")
		if err := c.CheckCredentials(req); err != nil {
			return nil, err
		}
		return hc.Do(req)
	}
	// Within the origin: followed, checked again.
	if r, err := do("/here"); err != nil || r.StatusCode != 200 {
		t.Fatalf("same-origin redirect: %v", err)
	} else {
		r.Body.Close()
	}
	// To another origin with the credential: not followed.
	if _, err := do("/elsewhere"); !errors.Is(err, client.ErrPlainHTTP) || other.Load() != 0 {
		t.Fatalf("redirect to another origin: %v, sent there %d", err, other.Load())
	}
	if proxied.Load() != 0 {
		t.Errorf("%d requests went through HTTP_PROXY", proxied.Load())
	}
}
