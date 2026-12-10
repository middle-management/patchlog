package server

import (
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/middle-management/patchlog/internal/servertiming"
)

// The engine's database transactions and writes are reported in
// Server-Timing when the handler is wrapped (serve --server-timing), and
// not otherwise.
func TestServerTiming(t *testing.T) {
	e := newEnv(t)
	e.mkNS("acme", map[string]any{})
	r := e.write("PATCH", "acme", "doc", "", addRoot(map[string]any{"a": 1.0}))
	expect(t, r, 201)
	if h := r.H.Get("Server-Timing"); h != "" {
		t.Fatalf("off, but Server-Timing: %q", h)
	}

	// The same engine behind a server with the header on.
	e.srv = httptest.NewServer(servertiming.Handler(New(e.e)))
	t.Cleanup(e.srv.Close)
	r = e.write("PATCH", "acme", "doc", etagOf(r), ops(op("replace", "/a", 2.0)))
	expect(t, r, 201)
	h := r.H.Get("Server-Timing")
	for _, m := range []string{"write;dur=", "db;dur=", "total;dur="} {
		if !strings.Contains(h, m) {
			t.Errorf("write: Server-Timing %q has no %s", h, m)
		}
	}
	r = e.get("/r/acme/doc/rev/" + etagOf(r))
	expect(t, r, 200)
	if h := r.H.Get("Server-Timing"); !strings.Contains(h, "total;dur=") || strings.Contains(h, "write") {
		t.Errorf("read: Server-Timing %q", h)
	}
	t.Logf("read: %s", r.H.Get("Server-Timing"))
}
