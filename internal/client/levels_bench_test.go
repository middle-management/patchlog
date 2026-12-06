package client_test

import (
	"context"
	"fmt"
	"io"
	"log"
	mrand "math/rand"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/middle-management/patchlog/internal/client"
	"github.com/middle-management/patchlog/internal/client/clienttest"
	"github.com/middle-management/patchlog/internal/core"
	"github.com/middle-management/patchlog/internal/keystore"
	"github.com/middle-management/patchlog/internal/pgtest"
	"github.com/middle-management/patchlog/internal/seal"
)

// BenchmarkLevels compares the encryption levels (Addendum E) end to end:
// the Go client against an in-process server (clienttest), over HTTP, one
// namespace per level, the same documents in each. Names are key=value so
// benchstat can put the levels side by side:
//
//	go test ./internal/client -run '^$' -bench Levels -count 6 > levels.txt
//	benchstat -col /level levels.txt
//
// The database is SQLite in memory, or with PATCHLOG_TEST_PG set
// (internal/pgtest) a Postgres database of the run's own, opened with the
// core's default pool rather than the smaller one pgtest gives tests.
//
// Operations:
//
//   - create: a new resource holding a document of the given size.
//   - append: a small patch set on a resource of depth 1. At e2e the
//     client folds the parent first, to validate the result (§E.3.2), so
//     its cost tracks history-* below.
//   - read-warm: the same revision read again and again (the server's
//     document cache holds it; at e2e there is none and the client folds).
//   - read-cold: a revision read before, the engine's document caches
//     flushed before each read (data and epoch keys stay cached; a sealed
//     namespace's stored JWEs stay stored).
//   - read-first: a revision never read before, caches flushed: at sealed
//     the first read seals and stores the JWE (§E.2.2).
//   - history-N-warm/cold: the head of a resource of N revisions, a small
//     patch each. The server folds from its snapshots; at e2e the client
//     folds the whole log (until a key holder prunes).
//
// wire-B/op is the bytes of the answers the server wrote in the timed
// part (after any HTTP compression the server applies), req/op the
// requests, server-µs/op their time in the server's handler. Store
// compression is off, as clienttest's default: BenchmarkReadUncached in
// internal/core measures it for plaintext namespaces, the only ones that
// compress.
func BenchmarkLevels(b *testing.B) {
	quietLog(b)
	sizes := []struct {
		name string
		n    int
	}{{"1K", 1 << 10}, {"64K", 64 << 10}}
	type op struct {
		name string
		size bool // run once per size
		run  func(b *testing.B, lb *levelBench, ns string, doc map[string]any)
	}
	opsList := []op{
		{"create", true, benchCreate},
		{"append", true, benchAppend},
		{"read-warm", true, benchReadWarm},
		{"read-cold", true, benchReadCold},
		{"read-first", true, benchReadFirst},
		{"history-16-warm", false, benchHistory(16, false)},
		{"history-16-cold", false, benchHistory(16, true)},
		{"history-128-warm", false, benchHistory(128, false)},
		{"history-128-cold", false, benchHistory(128, true)},
	}
	for _, o := range opsList {
		ss := sizes
		if !o.size {
			ss = sizes[:1]
		}
		for _, sz := range ss {
			doc := benchDoc(sz.n)
			for _, lv := range benchLevelList {
				b.Run(fmt.Sprintf("op=%s/size=%s/level=%s", o.name, sz.name, lv.name), func(b *testing.B) {
					lb := newLevelBench(b)
					o.run(b, lb, lv.ns, doc)
				})
			}
		}
	}
}

// quietLog discards the log for the benchmark: each fixture opens a
// database, whose migrations log, and lines between a benchmark's name and
// its result would break benchstat.
func quietLog(b *testing.B) {
	w := log.Writer()
	log.SetOutput(io.Discard)
	b.Cleanup(func() { log.SetOutput(w) })
}

var benchLevelList = []struct {
	name, ns string
	enc      map[string]any
}{
	{"none", "n", nil},
	{"at-rest", "a", map[string]any{"level": "at-rest"}},
	{"sealed", "s", map[string]any{"level": "sealed"}},
	{"e2e", "e", map[string]any{"level": "e2e"}},
}

// levelBench is a server with a namespace per level, a client that reads
// and writes the non-e2e ones (opening sealed answers with keys from
// /keys) and an e2e view holding the e2e namespace's epoch key.
type levelBench struct {
	s     *clienttest.Server
	c     *client.Client
	x     *client.E2E
	bytes atomic.Int64 // bytes of answers while timed
	srv   atomic.Int64 // nanoseconds in the server's handler while timed
	reqs  atomic.Int64 // requests while timed
	on    atomic.Bool
}

// newLevelBench starts the server; opts configure the clients.
func newLevelBench(b *testing.B, opts ...client.Option) *levelBench {
	return newLevelBenchAt(b, "", opts...)
}

// newLevelBenchAt is newLevelBench on the SQLite database file path ("":
// in memory, see clienttest.Options.Path). With PATCHLOG_TEST_PG set it is
// on Postgres whatever path says, its engine's pool sized as by default
// (pgtest.DSN drops the bounds pgtest.NewDB sets for test runs).
func newLevelBenchAt(b *testing.B, path string, opts ...client.Option) *levelBench {
	b.Helper()
	if pgtest.Enabled() {
		path = pgtest.DSN(pgtest.NewDB(b))
	}
	ks, err := keystore.New(keystore.Generate())
	if err != nil {
		b.Fatal(err)
	}
	lim := core.DefaultLimits()
	fast := core.Rate{Rate: 1e9, Burst: 1e9}
	lim.RatePerResource, lim.RatePerPrincipal, lim.RatePerNamespace = fast, fast, fast
	lb := &levelBench{}
	lb.s = clienttest.New(b, clienttest.Options{KeyStore: ks, Limits: lim, Path: path, Wrap: lb.wrap})
	plain := lb.s.Client(b, append([]client.Option{client.WithAuthor("bench")}, opts...)...)
	lb.c = plain.With(client.WithKeys(client.NewKeys(nil)))
	lb.x = plain.E2EKeys(map[string][]byte{"e#1": seal.NewKey()})
	ctx := context.Background()
	for _, lv := range benchLevelList {
		doc := map[string]any{"read": "public"}
		if lv.enc != nil {
			doc["encryption"] = lv.enc
		}
		if _, err := lb.c.CreateNamespace(ctx, lv.ns, doc); err != nil {
			b.Fatal(err)
		}
	}
	return lb
}

// wrap counts the requests, the bytes of answers written and the time
// spent in the server's handler while the timer runs.
func (lb *levelBench) wrap(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !lb.on.Load() {
			h.ServeHTTP(w, r)
			return
		}
		cw := &countingWriter{ResponseWriter: w}
		t0 := time.Now()
		h.ServeHTTP(cw, r)
		lb.srv.Add(int64(time.Since(t0)))
		lb.reqs.Add(1)
		lb.bytes.Add(cw.n)
	})
}

type countingWriter struct {
	http.ResponseWriter
	n int64
}

func (w *countingWriter) Write(p []byte) (int, error) {
	n, err := w.ResponseWriter.Write(p)
	w.n += int64(n)
	return n, err
}

func (w *countingWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (lb *levelBench) start(b *testing.B) {
	lb.bytes.Store(0)
	lb.srv.Store(0)
	lb.reqs.Store(0)
	lb.on.Store(true)
	b.ResetTimer()
}

func (lb *levelBench) pause(b *testing.B) {
	b.StopTimer()
	lb.on.Store(false)
}

func (lb *levelBench) resume(b *testing.B) {
	lb.on.Store(true)
	b.StartTimer()
}

func (lb *levelBench) stop(b *testing.B) {
	lb.pause(b)
	b.ReportMetric(float64(lb.bytes.Load())/float64(b.N), "wire-B/op")
	b.ReportMetric(float64(lb.srv.Load())/float64(b.N)/1e3, "server-µs/op")
	b.ReportMetric(float64(lb.reqs.Load())/float64(b.N), "req/op")
}

func (lb *levelBench) create(b *testing.B, ns, name string, doc map[string]any) string {
	id, err := lb.createE(ns, name, doc)
	if err != nil {
		b.Fatal(err)
	}
	return id
}

func (lb *levelBench) createE(ns, name string, doc map[string]any) (string, error) {
	ctx := context.Background()
	var w *client.WriteResult
	var err error
	if ns == "e" {
		w, err = lb.x.CreateDocSealed(ctx, ns, name, doc)
	} else {
		// A sealed namespace holds every patch set to a fresh $nonce
		// (§E.2.5); the others get one too, so the bytes match.
		w, err = lb.c.Create(ctx, ns, name, nonced(client.GenesisPatches(doc)))
	}
	if err != nil {
		return "", err
	}
	return w.ID, nil
}

func (lb *levelBench) append(b *testing.B, ns, name, parent string, patches []any) string {
	ctx := context.Background()
	var w *client.WriteResult
	var err error
	if ns == "e" {
		w, err = lb.x.AppendSealed(ctx, ns, name, parent, patches)
	} else {
		w, err = lb.c.Append(ctx, ns, name, parent, nonced(patches))
	}
	if err != nil {
		b.Fatal(err)
	}
	return w.ID
}

func (lb *levelBench) read(b *testing.B, ns, name, id string) {
	if err := lb.readE(ns, name, id); err != nil {
		b.Fatal(err)
	}
}

func (lb *levelBench) readE(ns, name, id string) error {
	ctx := context.Background()
	if ns == "e" {
		d, err := lb.x.DocE2E(ctx, ns, name, id)
		if err == nil && len(d.Flagged) != 0 {
			err = fmt.Errorf("flagged %+v", d.Flagged)
		}
		return err
	}
	_, err := lb.c.Doc(ctx, ns, name, id)
	return err
}

// benchDoc is a document of about n bytes of random words, which
// compresses about as well as prose.
func benchDoc(n int) map[string]any {
	words := strings.Fields("lorem ipsum dolor sit amet consectetur adipiscing elit sed do eiusmod tempor incididunt ut labore et dolore magna aliqua enim ad minim veniam quis nostrud exercitation ullamco laboris nisi aliquip ex ea commodo consequat")
	r := mrand.New(mrand.NewSource(1))
	var notes []any
	for have := 0; have < n; {
		var sb strings.Builder
		fmt.Fprintf(&sb, "%08x ", r.Uint32())
		for sb.Len() < 200 {
			sb.WriteString(words[r.Intn(len(words))])
			sb.WriteByte(' ')
		}
		notes = append(notes, sb.String())
		have += sb.Len() + 3
	}
	return map[string]any{"title": "t", "notes": notes}
}

func smallPatch(i int) []any {
	return ops(op("add", fmt.Sprintf("/x%d", i), fmt.Sprintf("edit %d", i)))
}

func benchCreate(b *testing.B, lb *levelBench, ns string, doc map[string]any) {
	lb.start(b)
	for i := 0; i < b.N; i++ {
		lb.create(b, ns, fmt.Sprint("c", i), doc)
	}
	lb.stop(b)
}

func benchAppend(b *testing.B, lb *levelBench, ns string, doc map[string]any) {
	lb.start(b)
	for i := 0; i < b.N; i++ {
		lb.pause(b)
		name := fmt.Sprint("a", i)
		id := lb.create(b, ns, name, doc)
		lb.resume(b)
		lb.append(b, ns, name, id, smallPatch(0))
	}
	lb.stop(b)
}

func benchReadWarm(b *testing.B, lb *levelBench, ns string, doc map[string]any) {
	id := lb.create(b, ns, "d", doc)
	lb.read(b, ns, "d", id)
	lb.start(b)
	for i := 0; i < b.N; i++ {
		lb.read(b, ns, "d", id)
	}
	lb.stop(b)
}

func benchReadCold(b *testing.B, lb *levelBench, ns string, doc map[string]any) {
	const n = 20
	var ids []string
	for i := 0; i < n; i++ {
		ids = append(ids, lb.create(b, ns, fmt.Sprint("d", i), doc))
		lb.read(b, ns, fmt.Sprint("d", i), ids[i])
	}
	lb.start(b)
	for i := 0; i < b.N; i++ {
		lb.pause(b)
		lb.s.Engine.FlushCaches()
		lb.resume(b)
		lb.read(b, ns, fmt.Sprint("d", i%n), ids[i%n])
	}
	lb.stop(b)
}

func benchReadFirst(b *testing.B, lb *levelBench, ns string, doc map[string]any) {
	lb.start(b)
	for i := 0; i < b.N; i++ {
		lb.pause(b)
		name := fmt.Sprint("f", i)
		id := lb.create(b, ns, name, doc)
		lb.s.Engine.FlushCaches()
		lb.resume(b)
		lb.read(b, ns, name, id)
	}
	lb.stop(b)
}

func benchHistory(depth int, cold bool) func(*testing.B, *levelBench, string, map[string]any) {
	return func(b *testing.B, lb *levelBench, ns string, doc map[string]any) {
		id := lb.create(b, ns, "h", doc)
		for i := 1; i < depth; i++ {
			id = lb.append(b, ns, "h", id, smallPatch(i))
		}
		lb.read(b, ns, "h", id)
		lb.start(b)
		for i := 0; i < b.N; i++ {
			if cold {
				lb.pause(b)
				lb.s.Engine.FlushCaches()
				lb.resume(b)
			}
			lb.read(b, ns, "h", id)
		}
		lb.stop(b)
	}
}
