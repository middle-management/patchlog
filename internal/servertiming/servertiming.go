// Package servertiming adds a Server-Timing header (W3C Server Timing) to
// responses: how long the request took until its headers were written
// (total), and the time spent in the phases code under the handler
// measured with Start (database transactions, schema validation, …).
//
// It is opt-in (serve --server-timing and the other servers' flag of that
// name): the header tells anyone who can make a request how its time was
// spent, which is for debugging, not for a public deployment. Shared
// caches keep the header of the response they stored.
package servertiming

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Timings collects the phases of one request.
type Timings struct {
	start time.Time
	mu    sync.Mutex
	names []string // in the order first measured
	m     map[string]*metric
}

type metric struct {
	dur   time.Duration
	count int
}

type key struct{}

// From returns the Timings of ctx's request, nil if it has none (the
// header is off). Its methods do nothing on nil.
func From(ctx context.Context) *Timings {
	t, _ := ctx.Value(key{}).(*Timings)
	return t
}

// Start starts measuring a phase named name of ctx's request; the
// function it returns ends it. Phases of the same name add up (their
// count is the metric's desc), and may overlap one another.
func Start(ctx context.Context, name string) func() {
	t := From(ctx)
	if t == nil {
		return func() {}
	}
	start := time.Now()
	return func() { t.Add(name, time.Since(start)) }
}

// Add adds d to the phase named name.
func (t *Timings) Add(name string, d time.Duration) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	m := t.m[name]
	if m == nil {
		m = &metric{}
		t.m[name] = m
		t.names = append(t.names, name)
	}
	m.dur += d
	m.count++
}

// header is the Server-Timing value as of now: the phases measured so far,
// then total, the time since the request began.
func (t *Timings) header() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	var b strings.Builder
	for _, n := range t.names {
		m := t.m[n]
		fmt.Fprintf(&b, "%s;dur=%s", n, ms(m.dur))
		if m.count > 1 {
			fmt.Fprintf(&b, `;desc="%d"`, m.count)
		}
		b.WriteString(", ")
	}
	fmt.Fprintf(&b, "total;dur=%s", ms(time.Since(t.start)))
	return b.String()
}

// ms is d in milliseconds, to the microsecond.
func ms(d time.Duration) string { return fmt.Sprintf("%.3f", float64(d.Microseconds())/1000) }

// Handler adds the header to h's responses, written with their headers:
// a streamed response (an event stream) reports the time until it began.
func Handler(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t := &Timings{start: time.Now(), m: map[string]*metric{}}
		tw := &writer{ResponseWriter: w, t: t}
		h.ServeHTTP(tw, r.WithContext(context.WithValue(r.Context(), key{}, t)))
	})
}

// writer sets the header before the response's headers go out.
type writer struct {
	http.ResponseWriter
	t    *Timings
	done bool
}

func (w *writer) set() {
	if !w.done {
		w.done = true
		w.Header().Set("Server-Timing", w.t.header())
	}
}

func (w *writer) WriteHeader(code int) {
	if code >= 100 && code < 200 && code != http.StatusSwitchingProtocols {
		w.ResponseWriter.WriteHeader(code) // informational: the final headers follow
		return
	}
	w.set()
	w.ResponseWriter.WriteHeader(code)
}

func (w *writer) Write(p []byte) (int, error) {
	w.set()
	return w.ResponseWriter.Write(p)
}

func (w *writer) Flush() {
	w.set()
	http.NewResponseController(w.ResponseWriter).Flush()
}

func (w *writer) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return http.NewResponseController(w.ResponseWriter).Hijack()
}

// Unwrap is for http.ResponseController.
func (w *writer) Unwrap() http.ResponseWriter { return w.ResponseWriter }
