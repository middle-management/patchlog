package client_test

import (
	"context"
	"fmt"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/middle-management/patchlog/internal/client"
)

// BenchmarkLevelsScale is BenchmarkLevels along three axes, for each
// encryption level:
//
//   - axis=depth: the head of a resource of 1 to 1024 revisions (a 1 KiB
//     document, then a small patch set each), warm and with the engine's
//     document caches flushed. The server folds from its snapshots; at
//     e2e the client folds the log from genesis (no prune).
//   - axis=size: creates, warm reads and first reads of documents of
//     1 KiB to 512 KiB.
//   - axis=clients: 1 to 64 clients at once, each sending one request
//     after another: warm reads of 64 documents of 1 KiB, and creates of
//     1 KiB documents, on a SQLite database file (WAL), or on Postgres
//     with PATCHLOG_TEST_PG set. ops/s is the
//     throughput; server-µs/op the time each answer spent in the
//     server's handler, queueing included.
//
// Clients and server share the host's CPUs, so at e2e, where the clients
// do most of the work, the clients axis measures the host more than the
// server: server-µs/op tells the two apart.
//
//	go test ./internal/client -run '^$' -bench LevelsScale -count 5 > scale.txt
//	benchstat -col /level scale.txt
func BenchmarkLevelsScale(b *testing.B) {
	quietLog(b)
	b.Run("axis=depth", benchScaleDepth)
	b.Run("axis=size", benchScaleSize)
	b.Run("axis=clients", benchScaleClients)
}

// chain creates ns/name with a 1 KiB document and depth-1 small patch sets
// on it, and returns its head. At e2e it seals each patch set without
// folding the parent first (AppendSealed would, to validate), so a long
// history takes linear time to write.
func (lb *levelBench) chain(b *testing.B, ns, name string, depth int) string {
	ctx := context.Background()
	id := lb.create(b, ns, name, benchDoc(1<<10))
	for i := 1; i < depth; i++ {
		if ns != "e" {
			id = lb.append(b, ns, name, id, smallPatch(i))
			continue
		}
		body, err := lb.x.SealPatches(ctx, ns, name, id, smallPatch(i))
		if err != nil {
			b.Fatal(err)
		}
		w, err := lb.c.Append(ctx, ns, name, id, body)
		if err != nil {
			b.Fatal(err)
		}
		id = w.ID
	}
	return id
}

func benchScaleDepth(b *testing.B) {
	lb := newLevelBench(b)
	depths := []int{1, 8, 64, 256, 1024}
	heads := map[string]string{}
	for _, lv := range benchLevelList {
		for _, d := range depths {
			heads[fmt.Sprint(lv.ns, d)] = lb.chain(b, lv.ns, fmt.Sprint("h", d), d)
		}
	}
	for _, cold := range []bool{false, true} {
		op := "read-warm"
		if cold {
			op = "read-cold"
		}
		for _, d := range depths {
			for _, lv := range benchLevelList {
				name, id := fmt.Sprint("h", d), heads[fmt.Sprint(lv.ns, d)]
				b.Run(fmt.Sprintf("op=%s/depth=%d/level=%s", op, d, lv.name), func(b *testing.B) {
					lb.read(b, lv.ns, name, id)
					lb.start(b)
					for i := 0; i < b.N; i++ {
						if cold {
							lb.pause(b)
							lb.s.Engine.FlushCaches()
							lb.resume(b)
						}
						lb.read(b, lv.ns, name, id)
					}
					lb.stop(b)
				})
			}
		}
	}
}

// Each run has a server of its own: one database for every size and level
// keeps every document of every run, which runs out of memory.
func benchScaleSize(b *testing.B) {
	var seq atomic.Int64
	fresh := func() string { return fmt.Sprint("z", seq.Add(1)) }
	for _, sz := range []struct {
		name string
		n    int
	}{{"1K", 1 << 10}, {"16K", 16 << 10}, {"128K", 128 << 10}, {"512K", 512 << 10}} {
		doc := benchDoc(sz.n)
		for _, lv := range benchLevelList {
			b.Run(fmt.Sprintf("op=create/size=%s/level=%s", sz.name, lv.name), func(b *testing.B) {
				lb := newLevelBench(b)
				lb.start(b)
				for i := 0; i < b.N; i++ {
					lb.create(b, lv.ns, fresh(), doc)
				}
				lb.stop(b)
			})
		}
		for _, lv := range benchLevelList {
			b.Run(fmt.Sprintf("op=read-warm/size=%s/level=%s", sz.name, lv.name), func(b *testing.B) {
				lb := newLevelBench(b)
				name := fresh()
				id := lb.create(b, lv.ns, name, doc)
				lb.read(b, lv.ns, name, id)
				lb.start(b)
				for i := 0; i < b.N; i++ {
					lb.read(b, lv.ns, name, id)
				}
				lb.stop(b)
			})
		}
		for _, lv := range benchLevelList {
			b.Run(fmt.Sprintf("op=read-first/size=%s/level=%s", sz.name, lv.name), func(b *testing.B) {
				lb := newLevelBench(b)
				lb.start(b)
				for i := 0; i < b.N; i++ {
					lb.pause(b)
					name := fresh()
					id := lb.create(b, lv.ns, name, doc)
					lb.s.Engine.FlushCaches()
					lb.resume(b)
					lb.read(b, lv.ns, name, id)
				}
				lb.stop(b)
			})
		}
	}
}

func benchScaleClients(b *testing.B) {
	const docs = 64
	// A database file, as deployed: an in-memory one has one connection,
	// on which every read that reaches the database would queue.
	lb := newLevelBenchAt(b, filepath.Join(b.TempDir(), "bench.db"), client.WithIdleConns(64))
	doc := benchDoc(1 << 10)
	ids := map[string][]string{}
	for _, lv := range benchLevelList {
		for i := 0; i < docs; i++ {
			id := lb.create(b, lv.ns, fmt.Sprint("r", i), doc)
			lb.read(b, lv.ns, fmt.Sprint("r", i), id)
			ids[lv.ns] = append(ids[lv.ns], id)
		}
	}
	var seq atomic.Int64
	for _, op := range []string{"read", "create"} {
		for _, n := range []int{1, 4, 16, 64} {
			for _, lv := range benchLevelList {
				b.Run(fmt.Sprintf("op=%s/clients=%d/level=%s", op, n, lv.name), func(b *testing.B) {
					run := func(i int) error {
						if op == "read" {
							return lb.readE(lv.ns, fmt.Sprint("r", i%docs), ids[lv.ns][i%docs])
						}
						_, err := lb.createE(lv.ns, fmt.Sprint("w", seq.Add(1)), doc)
						return err
					}
					var next atomic.Int64
					var failed atomic.Value
					var wg sync.WaitGroup
					lb.start(b)
					for w := 0; w < n; w++ {
						wg.Add(1)
						go func() {
							defer wg.Done()
							for {
								i := next.Add(1) - 1
								if i >= int64(b.N) {
									return
								}
								if err := run(int(i)); err != nil {
									failed.CompareAndSwap(nil, err)
									return
								}
							}
						}()
					}
					wg.Wait()
					lb.stop(b)
					if err, _ := failed.Load().(error); err != nil {
						b.Fatal(err)
					}
					b.ReportMetric(float64(b.N)/b.Elapsed().Seconds(), "ops/s")
				})
			}
		}
	}
}
