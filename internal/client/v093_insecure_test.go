package client_test

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/middle-management/patchlog/internal/client"
)

// WithInsecureCredentialTransport, a deviation from §7 Transport for a
// network that is otherwise protected: credentials go over plain http to
// any host, on copies made with With too, and the base URL's operator
// keys are read over it; a jwks_uri on another host is still refused.
func TestInsecureCredentialTransport(t *testing.T) {
	ctx := context.Background()
	var sent atomic.Int32
	var auth atomic.Value
	fake := client.WithTransport(func(http.RoundTripper) http.RoundTripper {
		return roundTrip(func(r *http.Request) (*http.Response, error) {
			sent.Add(1)
			auth.Store(r.Header.Get("Authorization"))
			body := `{"origin":"http://patchlog:8080","spec":"0.93","auth":"grants"}`
			switch r.URL.Path {
			case "/.well-known/patchlog-keys":
				body = `{"keys":[]}`
			}
			return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: readCloser(body), Request: r}, nil
		})
	})
	plain, err := client.New("http://patchlog:8080", client.WithBearer("tok"), fake)
	if err != nil {
		t.Fatal(err)
	}
	if plain.InsecureCredentialTransport() {
		t.Fatal("on by default")
	}
	if _, err := plain.Root(ctx); !errors.Is(err, client.ErrPlainHTTP) {
		t.Fatalf("default: %v", err)
	}
	if _, err := plain.OperatorKeys(ctx); !errors.Is(err, client.ErrPlainHTTP) {
		t.Fatalf("default keys: %v", err)
	}
	if sent.Load() != 0 {
		t.Fatal("sent by default")
	}

	c, err := client.New("http://patchlog:8080", client.WithBearer("tok"), fake, client.WithInsecureCredentialTransport())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Root(ctx); err != nil || auth.Load() != "Bearer tok" {
		t.Fatalf("opted in: %v, Authorization %v", err, auth.Load())
	}
	// With keeps it.
	d := c.With(client.WithBearer("other"))
	if _, err := d.Head(ctx, "ns", "a"); errors.Is(err, client.ErrPlainHTTP) {
		t.Fatalf("With: %v", err)
	}
	if !d.InsecureCredentialTransport() || auth.Load() != "Bearer other" {
		t.Fatalf("With lost it: %v", auth.Load())
	}
	req, _ := http.NewRequest("GET", "http://index:8081/x", nil)
	req.Header.Set("Authorization", "Bearer tok")
	if err := d.CheckCredentials(req); err != nil {
		t.Errorf("CheckCredentials: %v", err)
	}
	if err := plain.CheckCredentials(req); !errors.Is(err, client.ErrPlainHTTP) {
		t.Errorf("CheckCredentials by default: %v", err)
	}
	if _, err := c.OperatorKeys(ctx); err != nil {
		t.Errorf("operator keys of the base: %v", err)
	}
	// A jwks_uri on another host is still read over https or loopback only.
	foreign := client.WithTransport(func(http.RoundTripper) http.RoundTripper {
		return roundTrip(func(r *http.Request) (*http.Response, error) {
			body := `{"origin":"http://patchlog:8080","spec":"0.93","auth":"grants","jwks_uri":"http://keys.example/jwks"}`
			return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: readCloser(body), Request: r}, nil
		})
	})
	f, err := client.New("http://patchlog:8080", foreign, client.WithInsecureCredentialTransport())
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
