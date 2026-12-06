package clienttest

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"testing"
)

// Mirror is a mirror or CDN in front of a test server (TOOLS §G.2): a
// proxy that passes every request through, except that it answers 410
// purged for a namespace it is told is purged (Purge), as a stale or wrong
// cache would, and 503 to everything while it is down (SetDown). A second
// Mirror with nothing purged stands for a way to the origin that can be
// taken down.
type Mirror struct {
	URL string
	srv *httptest.Server

	mu       sync.Mutex
	purged   map[string]mirrored // ns → what its 410 names
	down     bool
	requests map[string]int // path → requests seen
}

// Mirror starts a mirror of the server; it stops with the test.
func (s *Server) Mirror(t testing.TB) *Mirror {
	t.Helper()
	u, err := url.Parse(s.URL)
	if err != nil {
		t.Fatal(err)
	}
	rp := httputil.NewSingleHostReverseProxy(u)
	// The server's own pool, as AuthProxy's.
	rp.Transport = s.HTTP.Client().Transport
	rp.FlushInterval = -1 // stream events as they come
	m := &Mirror{purged: map[string]mirrored{}, requests: map[string]int{}}
	p := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		m.requests[r.URL.Path]++
		down := m.down
		mr, purged := m.purged[nsOf(r.URL.Path)]
		m.mu.Unlock()
		switch {
		case down:
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(http.StatusServiceUnavailable)
			w.Write([]byte(`{"code":"unavailable","message":"the mirror is down"}`))
		case purged:
			body := map[string]any{"code": "purged", "message": "the namespace is purged (as the mirror has it)"}
			if mr.head != "" {
				body["head"] = mr.head
			}
			if mr.ns != "" {
				body["ns"] = mr.ns
			}
			b, _ := json.Marshal(body)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusGone)
			w.Write(b)
		default:
			rp.ServeHTTP(w, r)
		}
	}))
	t.Cleanup(func() {
		p.CloseClientConnections()
		p.Close()
	})
	m.URL, m.srv = p.URL, p
	return m
}

// Purge makes the mirror answer every request to ns 410 purged, naming
// head ("" for none) as its purge-ns entry.
func (m *Mirror) Purge(ns, head string) { m.PurgeNaming(ns, head, "") }

// PurgeNaming is Purge with a 410 whose body names another namespace,
// named, as a batch's refusal for its source does (§7.5, §12.1): what a
// lying mirror could answer to have ns dropped on named's purge.
func (m *Mirror) PurgeNaming(ns, head, named string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.purged[ns] = mirrored{head, named}
}

// mirrored is what a mirror's 410 purged names: a purge-ns entry, and the
// namespace where it names one.
type mirrored struct{ head, ns string }

// Disconnect closes the connections open to the mirror, such as event
// streams, which their clients then open again.
func (m *Mirror) Disconnect() { m.srv.CloseClientConnections() }

// Unpurge passes ns's requests through again.
func (m *Mirror) Unpurge(ns string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.purged, ns)
}

// SetDown makes the mirror answer 503 to everything, or passes requests
// through again.
func (m *Mirror) SetDown(down bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.down = down
}

// Requests is how many requests for path the mirror has seen.
func (m *Mirror) Requests(path string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.requests[path]
}

// nsOf is the namespace a core URL path names: /ns/{ns}… or /r/{ns}/….
func nsOf(p string) string {
	for _, pre := range []string{"/ns/", "/r/"} {
		if rest, ok := strings.CutPrefix(p, pre); ok {
			ns, _, _ := strings.Cut(rest, "/")
			return ns
		}
	}
	return ""
}
