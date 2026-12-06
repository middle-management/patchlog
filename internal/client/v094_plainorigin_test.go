package client_test

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/middle-management/patchlog/internal/client"
)

// WithPlainHTTPOrigin (spec v0.94 §7 Transport, TOOLS §11, Grant scope
// scenario 127): credentials go over plain http only to an origin the
// client is configured for with its declared network's ranges, only at an
// address in them, never by default for every host; that origin's
// operator keys are read so, a jwks_uri outside it never.
func TestPlainHTTPOrigin(t *testing.T) {
	ctx := context.Background()
	var auth atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth.Store(r.Header.Get("Authorization"))
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/patchlog-keys":
			w.Write([]byte(`{"keys":[]}`))
		default:
			w.Write([]byte(`{"origin":"http://patchlog:8080","spec":"0.94","auth":"grants"}`))
		}
	}))
	defer srv.Close()
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	origin := "http://localhost:" + port
	loop := []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")}
	ten := netip.MustParsePrefix("10.0.0.0/8")

	// Not configured: refused before anything is sent, for a host that
	// isn't loopback.
	plain, err := client.New("http://patchlog.invalid:8080", client.WithBearer("tok"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := plain.Root(ctx); !errors.Is(err, client.ErrPlainHTTP) {
		t.Fatalf("default: %v", err)
	}
	if _, err := plain.OperatorKeys(ctx); !errors.Is(err, client.ErrPlainHTTP) {
		t.Fatalf("default keys: %v", err)
	}

	// Configured, at an address outside the ranges: nothing sent.
	out, err := client.New(origin, client.WithBearer("tok"), client.WithPlainHTTPOrigin(origin, ten))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := out.Root(ctx); !errors.Is(err, client.ErrPlainHTTP) || auth.Load() != nil {
		t.Fatalf("outside the ranges: %v, sent %v", err, auth.Load())
	}

	// Inside them: sent, With copies too, and the operator keys read.
	c, err := client.New(origin, client.WithBearer("tok"), client.WithPlainHTTPOrigin(origin, loop...))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Root(ctx); err != nil || auth.Load() != "Bearer tok" {
		t.Fatalf("configured: %v, Authorization %v", err, auth.Load())
	}
	d := c.With(client.WithBearer("other"))
	if _, err := d.Head(ctx, "ns", "a"); errors.Is(err, client.ErrPlainHTTP) || auth.Load() != "Bearer other" {
		t.Fatalf("With: %v %v", err, auth.Load())
	}
	if _, err := c.OperatorKeys(ctx); err != nil {
		t.Errorf("operator keys of the configured origin: %v", err)
	}
	// A request of the consumer's own, to another origin: refused; to the
	// configured one, allowed (and sent through PlainHTTPOrigins).
	req, _ := http.NewRequest("GET", "http://index.invalid:8081/x", nil)
	req.Header.Set("Authorization", "Bearer tok")
	if err := c.CheckCredentials(req); !errors.Is(err, client.ErrPlainHTTP) {
		t.Errorf("another origin: %v", err)
	}
	req, _ = http.NewRequest("GET", origin+"/x", nil)
	req.Header.Set("Authorization", "Bearer tok")
	if err := c.CheckCredentials(req); err != nil {
		t.Errorf("the configured origin: %v", err)
	}
	// Given another HTTP client, the routing is gone: loopback or https
	// only.
	h, _ := client.New("http://patchlog.invalid:8080", client.WithBearer("tok"), client.WithPlainHTTPOrigin("http://patchlog.invalid:8080", ten), client.WithHTTPClient(&http.Client{}))
	if _, err := h.Root(ctx); !errors.Is(err, client.ErrPlainHTTP) {
		t.Errorf("WithHTTPClient: %v", err)
	}

	// Forms: an https origin, one not canonical, none of the ranges.
	for _, bad := range []client.Option{
		client.WithPlainHTTPOrigin("https://patchlog", ten),
		client.WithPlainHTTPOrigin("http://patchlog:80", ten),
		client.WithPlainHTTPOrigin("http://Patchlog", ten),
		client.WithPlainHTTPOrigin("http://patchlog"),
		client.WithPlainHTTPOriginSpecs("http://patchlog"),
		client.WithPlainHTTPOriginSpecs("http://patchlog=10.0.0.1/8"),
	} {
		if _, err := client.New("http://patchlog", bad); err == nil {
			t.Error("a bad configuration accepted")
		}
	}

	// A jwks_uri on another host is read over https or loopback only,
	// its origin configured or not.
	foreign := client.WithTransport(func(http.RoundTripper) http.RoundTripper {
		return roundTrip(func(r *http.Request) (*http.Response, error) {
			body := `{"origin":"http://patchlog:8080","spec":"0.94","auth":"grants","jwks_uri":"http://keys.invalid/jwks"}`
			return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: readCloser(body), Request: r}, nil
		})
	})
	f, err := client.New("http://patchlog.invalid:8080", foreign, client.WithPlainHTTPOrigin("http://patchlog.invalid:8080", ten), client.WithPlainHTTPOrigin("http://keys.invalid", ten))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.OperatorKeys(ctx); !errors.Is(err, client.ErrPlainHTTP) {
		t.Errorf("a jwks_uri on another host: %v, want ErrPlainHTTP", err)
	}
}

type stringReader struct{ *strings.Reader }

func (stringReader) Close() error { return nil }

func readCloser(s string) stringReader { return stringReader{strings.NewReader(s)} }

// SignOut (TOOLS §11): the keys a client holds are forgotten, its
// recipient key pair kept.
func TestSignOutForgetsKeys(t *testing.T) {
	k := client.NewKeys(nil)
	k.AddView("ns#1", "v", make([]byte, 32))
	c, err := client.New("https://cms.example", client.WithKeys(k))
	if err != nil {
		t.Fatal(err)
	}
	k.Add("ns#1", make([]byte, 32))
	if k.Len() == 0 {
		t.Fatal("no keys")
	}
	c.SignOut()
	if k.Len() != 0 {
		t.Errorf("%d keys left", k.Len())
	}
}
