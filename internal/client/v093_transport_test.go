package client_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"

	"github.com/middle-management/patchlog/internal/client"
)

// Spec v0.93 §7 Transport, TOOLS §11 (CONFORMANCE scenario 127): a client
// sends a credential over plain http to loopback only. Given the base
// http://cms.example and a grant, every request is refused before it is
// sent; to localhost, 127.0.0.1 or [::1], or over https, it goes. Without
// a credential, plain http is the caller's business. A verifier trusts no
// key read over plain http from another host.
func TestV093CredentialsOverPlainHTTP(t *testing.T) {
	ctx := context.Background()
	var sent atomic.Int32
	refuse := client.WithTransport(func(http.RoundTripper) http.RoundTripper {
		return roundTrip(func(r *http.Request) (*http.Response, error) {
			sent.Add(1)
			return nil, errors.New("not sent here")
		})
	})
	for _, base := range []string{"http://cms.example", "http://cms.example:8080", "http://10.0.0.1", "http://localhost.example"} {
		for name, opt := range map[string]client.Option{
			"bearer":               client.WithBearer("tok"),
			"Source-Authorization": client.WithSourceAuthorization("tok"),
		} {
			c, err := client.New(base, opt, refuse)
			if err != nil {
				t.Fatal(err)
			}
			_, err = c.CreateDoc(ctx, "ns", "a", map[string]any{"x": 1.0})
			if !errors.Is(err, client.ErrPlainHTTP) {
				t.Errorf("%s with %s: %v, want ErrPlainHTTP", base, name, err)
			}
		}
	}
	if n := sent.Load(); n != 0 {
		t.Fatalf("%d requests sent", n)
	}
	// Loopback and https go; so does plain http without a credential.
	for _, c := range []struct {
		base   string
		bearer string
	}{{"http://localhost:8080", "tok"}, {"http://127.0.0.1", "tok"}, {"http://127.1.2.3:9", "tok"}, {"http://[::1]:80", "tok"}, {"https://cms.example", "tok"}, {"http://cms.example", ""}} {
		var opts []client.Option
		if c.bearer != "" {
			opts = append(opts, client.WithBearer(c.bearer))
		}
		cl, err := client.New(c.base, append(opts, refuse)...)
		if err != nil {
			t.Fatal(err)
		}
		before := sent.Load()
		_, err = cl.Root(ctx)
		if errors.Is(err, client.ErrPlainHTTP) || sent.Load() != before+1 {
			t.Errorf("%s (bearer %q): %v, not sent", c.base, c.bearer, err)
		}
	}

	for host, want := range map[string]bool{"localhost": true, "LOCALHOST:1": true, "127.0.0.1": true, "127.255.0.9:80": true, "[::1]:8080": true, "::1": true,
		"cms.example": false, "10.0.0.1": false, "localhost.example": false, "[::2]": false, "0.0.0.0": false} {
		if client.Loopback(host) != want {
			t.Errorf("Loopback(%q) = %v", host, !want)
		}
	}
	for raw, want := range map[string]bool{"https://cms.example": true, "http://localhost": true, "http://cms.example": false, "ftp://localhost": false} {
		u, _ := url.Parse(raw)
		if client.SecureURL(u) != want {
			t.Errorf("SecureURL(%s) = %v", raw, !want)
		}
	}

	// A GET / naming a jwks_uri over plain http on another host: no key
	// is read over it.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"origin":"https://cms.example","spec":"0.93","auth":"grants","jwks_uri":"http://keys.example/jwks"}`))
	}))
	defer srv.Close()
	c, err := client.New(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.OperatorKeys(ctx); !errors.Is(err, client.ErrPlainHTTP) {
		t.Errorf("an http jwks_uri on another host: %v, want ErrPlainHTTP", err)
	}
}
