// Command capacity seeds a patchlog deployment to a given size and measures
// what a deployment of that size answers: writes, reads, log and /heads
// pages, full scans (what a consumer's catch-up or bootstrap costs), and
// appends to large documents. It talks to a running core over HTTP, so
// the numbers include the HTTP stack and are taken on the hardware it runs
// on: run it there (docs/CAPACITY.md).
//
//	patchlog serve -dev -addr :8080 -db /data/cap.db -origin http://localhost:8080 &
//	go run ./cmd/capacity -url http://localhost:8080 -docs 1000000 -revs 5000000
//
// The core must run with -dev: the loader names itself with X-Author and
// gives itself an allowance (§6.6) in the namespaces it creates, so seeding
// isn't held to the default rates (50 items/s a principal, 500 a
// namespace). Seeding is skipped for a namespace that already exists, so a
// second run measures the same data again.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"math/rand/v2"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	arg "github.com/alexflint/go-arg"

	"github.com/middle-management/patchlog/internal/client"
	"github.com/middle-management/patchlog/internal/grant"
)

// author names the loader in -dev (X-Author); it is also the loader's
// principal in the grants profile, so a namespace seeded in either is
// measured with the loader's allowance in the other.
const author = "user:capacity"

type config struct {
	url                                                                string
	big                                                                string
	docs, revs                                                         int
	docSize                                                            int
	small                                                              int
	smallDocs                                                          int
	workers                                                            int
	samples                                                            int
	fetch                                                              int
	large                                                              string
	out                                                                string
	liveURL                                                            string
	waiters                                                            string
	pid                                                                string
	only                                                               string
	appendBatch                                                        int
	operator                                                           string
	readers                                                            int
	singleSecs                                                         int
	singleRate                                                         float64
	backoffMax                                                         time.Duration
	branchCount, branchFrozen, branchChildren, branchDocs, branchDepth int
	purgeRuns                                                          int
	purgeListen                                                        string
	resWaiters                                                         string
	resWriters                                                         int
	resSecs                                                            int
	storageDB                                                          string
	storageWrites, storageResources                                    int
	storageWait                                                        time.Duration
	cliffDB, cliffStep, cliffDisk, cliffCgroup, cliffLabel             string
	cliffWrites, cliffResources, cliffSeconds                          int
	cliffRate                                                          float64
}

// args are the harness's flags (go-arg), copied into config.
type args struct {
	URL            string        `arg:"--url" default:"http://localhost:8080" help:"the core; several instances of one deployment comma-separated: a namespace's writes go to one of them by a hash of its name (README: one writer per namespace), reads and followers to each in turn"`
	Big            string        `arg:"--ns" default:"cap-big" help:"the large namespace"`
	Docs           int           `arg:"--docs" default:"1000000" help:"documents in the large namespace"`
	Revs           int           `arg:"--revs" default:"5000000" help:"revisions in the large namespace (at least --docs)"`
	DocSize        int           `arg:"--doc-size" default:"512" help:"approximate bytes per seeded document"`
	Small          int           `arg:"--namespaces" default:"1000" help:"small namespaces (cap-0001, …) besides the large one"`
	SmallDocs      int           `arg:"--namespace-docs" default:"10" help:"documents per small namespace"`
	Workers        int           `arg:"--seed-workers" default:"16" help:"concurrent seeding requests"`
	AppendBatch    int           `arg:"--append-batch" default:"1" help:"appends per seeding request: 1 writes each on its own, as most clients do, so the namespace log holds an entry per append; more makes batch entries (§7.5) of that many"`
	Samples        int           `arg:"--samples" default:"2000" help:"requests per latency measurement"`
	Fetch          int           `arg:"--fetch" default:"20000" help:"documents fetched in the bootstrap measurement"`
	Large          string        `arg:"--large-sizes" default:"16384,262144,1048576,3670016" help:"document sizes for the large-document appends ('' to skip)"`
	Out            string        `arg:"--json" help:"also write the results to this file"`
	LiveURL        string        `arg:"--live-url" help:"where long-poll followers connect: a CDN in front of --url (default --url itself)"`
	Waiters        string        `arg:"--waiters" default:"100,1000,5000" help:"long-poll followers of one namespace to measure ('' to skip)"`
	Pid            string        `arg:"--pid" help:"the core's process ids, comma-separated, to report the CPU time they spend per measurement and their memory (Linux)"`
	Operator       string        `arg:"--operator-seed" help:"grants profile: the private seed of the core's --operator-key (patchlog keygen); namespaces are then read: grant, and every request carries a signed grant (§C)"`
	Readers        int           `arg:"--readers" default:"5000" help:"grants profile: distinct reader grants the reads draw from (past the core's 1,024 cached bearers, most reads verify their grant)"`
	SingleSecs     int           `arg:"--single-seconds" default:"15" help:"seconds each single-document write measurement runs"`
	SingleRate     float64       `arg:"--single-rate" help:"single-document measurements: writes a second (and burst) the namespace allows per resource, per principal and in all, in place of the defaults (10, 50 and 500 a second); the core needs --max-rate-per-resource, --max-rate-per-principal and --max-rate-per-namespace raised to it"`
	BackoffMax     time.Duration `arg:"--single-backoff-max" help:"single-document measurements: the longest wait of the client's backoff after lost races (default: the client's, 16ms)"`
	Only           string        `arg:"--only" help:"run only these phases, comma-separated: seed, scans, reads, writes, bootstrap, large, single, live, resource-live; branches, storage and cliff run only when named"`
	BranchCount    int           `arg:"--branch-count" default:"100" help:"branches phase: live branches of the base"`
	BranchFrozen   int           `arg:"--branch-frozen" help:"branches phase: frozen branches of the base besides the live ones"`
	BranchChildren int           `arg:"--branch-children" help:"branches phase: branches under each live branch"`
	BranchDocs     int           `arg:"--branch-docs" default:"20" help:"branches phase: documents in the base"`
	BranchDepth    int           `arg:"--branch-depth" default:"-1" help:"branches phase: measure a chain of this many branches of branches instead of one base's branches (0: a plain namespace)"`
	PurgeRuns      int           `arg:"--purge-runs" default:"5" help:"branches phase: purges per purge measurement"`
	PurgeListen    string        `arg:"--purge-listen" help:"branches phase: listen here as the core's --purge-url and count the purge tags it sends"`
	ResWaiters     string        `arg:"--resource-waiters" default:"256,1024" help:"resource-live: long-poll followers, each of a resource of its own in one namespace, to measure ('' to skip)"`
	ResWriters     int           `arg:"--resource-writers" default:"16" help:"resource-live: concurrent writers, each appending to a resource of its own in the followers' namespace"`
	ResSecs        int           `arg:"--resource-seconds" default:"20" help:"resource-live: seconds the writers write for each follower count"`
	StorageDB      string        `arg:"--storage-db" help:"storage phase: the core's --db (a SQLite path or a Postgres URL), read by the harness to measure each table and index"`
	StorageWrites  int           `arg:"--storage-writes" default:"1000000" help:"storage phase: single-resource writes, pruned to the heads before measuring"`
	StorageRes     int           `arg:"--storage-resources" default:"1000" help:"storage phase: resources the writes are spread over"`
	StorageWait    time.Duration `arg:"--storage-wait" default:"5m10s" help:"storage phase: how long to wait after the last write before pruning (a prune keeps what the namespace's retryWindow, at least 5 minutes, protects)"`
	CliffDB        string        `arg:"--cliff-db" help:"cliff phase: the core's --db (a SQLite path or a Postgres URL), loaded and read by the harness"`
	CliffStep      string        `arg:"--cliff-step" help:"cliff phase: setup (through the API: the namespace and its resources), preload (the core stopped: --cliff-writes pruned writes straight into the database) or paced (through the API: the paced load, measured)"`
	CliffWrites    int           `arg:"--cliff-writes" default:"1000000" help:"cliff phase, preload: writes to load"`
	CliffRes       int           `arg:"--cliff-resources" default:"1000" help:"cliff phase, setup: resources the writes are spread over"`
	CliffRate      float64       `arg:"--cliff-rate" default:"100" help:"cliff phase, paced: appends a second"`
	CliffSeconds   int           `arg:"--cliff-seconds" default:"150" help:"cliff phase, paced: seconds the load runs"`
	CliffDisk      string        `arg:"--cliff-disk" default:"vda" help:"cliff phase, paced: the block device (/proc/diskstats) whose reads to report"`
	CliffCgroup    string        `arg:"--cliff-cgroup" help:"cliff phase, paced: the database container's memory cgroup directory, to report its page cache and RSS"`
	CliffLabel     string        `arg:"--cliff-label" help:"cliff phase, paced: a label recorded with the results (the memory setup, the schema)"`
}

func (args) Description() string {
	return "capacity seeds a patchlog deployment and measures it (docs/CAPACITY.md)."
}

func main() {
	var a args
	arg.MustParse(&a)
	c := config{
		url:         a.URL,
		big:         a.Big,
		docs:        a.Docs,
		revs:        a.Revs,
		docSize:     a.DocSize,
		small:       a.Small,
		smallDocs:   a.SmallDocs,
		workers:     a.Workers,
		appendBatch: a.AppendBatch,
		samples:     a.Samples,
		fetch:       a.Fetch,
		large:       a.Large,
		out:         a.Out,
		liveURL:     a.LiveURL,
		waiters:     a.Waiters,
		pid:         a.Pid,
		operator:    a.Operator,
		readers:     a.Readers,
		singleSecs:  a.SingleSecs,
		singleRate:  a.SingleRate,
		backoffMax:  a.BackoffMax,
		resWaiters:  a.ResWaiters,
		resWriters:  a.ResWriters,
		resSecs:     a.ResSecs,
		storageDB:   a.StorageDB, storageWrites: a.StorageWrites, storageResources: a.StorageRes, storageWait: a.StorageWait,
		cliffDB: a.CliffDB, cliffStep: a.CliffStep, cliffWrites: a.CliffWrites, cliffResources: a.CliffRes, cliffRate: a.CliffRate,
		cliffSeconds: a.CliffSeconds, cliffDisk: a.CliffDisk, cliffCgroup: a.CliffCgroup, cliffLabel: a.CliffLabel,
		only:        a.Only,
		branchCount: a.BranchCount, branchFrozen: a.BranchFrozen, branchChildren: a.BranchChildren,
		branchDocs: a.BranchDocs, branchDepth: a.BranchDepth, purgeListen: a.PurgeListen, purgeRuns: a.PurgeRuns,
	}
	if c.revs < c.docs {
		fail(errors.New("--revs must be at least --docs"))
	}
	r := &runner{c: c, ctx: context.Background(), res: map[string]any{}, hc: sharedHTTP(512)}
	r.urls = strings.Split(c.url, ",")
	r.pubs = map[string]*client.Client{}
	for _, u := range r.urls {
		r.pubs[u] = r.newClient(u, "")
	}
	r.cl = r.pubs[r.urls[0]]
	if c.operator != "" {
		op, err := grant.ParsePrivateKey(c.operator)
		if err != nil {
			fail(fmt.Errorf("--operator-seed: %w", err))
		}
		r.op = op
		// The namespaces' key follows from the operator's, so a later run
		// with the same seed measures namespaces an earlier one created.
		seed := sha256.Sum256([]byte("capacity namespace key\x00" + c.operator))
		r.key = ed25519.NewKeyFromSeed(seed[:])
		r.keyPub = base64.RawURLEncoding.EncodeToString(r.key.Public().(ed25519.PublicKey))
		r.writers = map[string]*client.Client{}
		r.readerPools = map[string][]*client.Client{}
		r.res["profile"] = "grants"
	} else {
		r.res["profile"] = "public"
	}
	r.run()
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "capacity:", err)
	os.Exit(1)
}

type runner struct {
	c    config
	cl   *client.Client
	urls []string
	pubs map[string]*client.Client // without a grant, by instance
	hc   *http.Client
	// the grants profile: the operator key, the namespaces' key, and
	// clients by namespace
	op          ed25519.PrivateKey
	key         ed25519.PrivateKey
	keyPub      string
	mu          sync.Mutex
	writers     map[string]*client.Client
	readerPools map[string][]*client.Client
	ctx         context.Context
	res         map[string]any
	// what the scans found in the large namespace
	heads   []client.HeadItem
	entries []string // namespace entry ids, in log order
}

func (r *runner) logf(format string, a ...any) {
	fmt.Printf("%s  %s\n", time.Now().Format("15:04:05"), fmt.Sprintf(format, a...))
}

func (r *runner) record(name string, v any) {
	r.res[name] = v
	b, _ := json.Marshal(v)
	r.logf("%-28s %s", name, b)
}

// sharedHTTP is the HTTP client every harness client shares, so clients
// of many grants share connections.
func sharedHTTP(conns int) *http.Client {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.MaxIdleConns, t.MaxIdleConnsPerHost = conns, conns
	return &http.Client{Transport: t}
}

// newClient is a client of url with the shared connections, carrying
// token if given.
func (r *runner) newClient(url, token string) *client.Client {
	opts := []client.Option{client.WithHTTPClient(r.hc), client.WithAuthor(author)}
	if token != "" {
		opts = append(opts, client.WithBearer(token))
	}
	return must(client.New(url, opts...))
}

// The loader's principal in the grants profile, and its key's kid.
const loaderSub, keyKid = author, "cap"

// nsDoc is the document of the namespaces the harness creates: public, or
// in the grants profile read: grant with the harness's key. Either way an
// allowance frees the loader from the default rates.
func (r *runner) nsDoc() map[string]any {
	bucket := map[string]any{"rate": 1e9, "burst": 1e9}
	if r.op == nil {
		return map[string]any{"read": "public", "allowances": []any{map[string]any{"sub": author, "kid": keyKid, "bucket": bucket}}}
	}
	return map[string]any{"read": "grant",
		"keys":       []any{map[string]any{"kid": keyKid, "alg": "ed25519", "pub": r.keyPub, "can": []any{"read", "create", "append"}}},
		"allowances": []any{map[string]any{"sub": loaderSub, "kid": keyKid, "bucket": bucket}}}
}

func (r *runner) mint(signer ed25519.PrivateKey, root map[string]any) string {
	root["exp"] = time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339)
	// For the deployment under test, as its GET / names it (§C.1).
	root["aud"] = must(r.pubs[r.urls[0]].Origin(r.ctx))
	g, err := grant.Mint(root, signer)
	if err != nil {
		fail(err)
	}
	return g.Encode()
}

// createNS creates ns: in the grants profile with an operator grant.
// limits, if given, are the namespace's (§6.6).
func (r *runner) createNS(ns string, limits ...map[string]any) {
	c := r.pubs[r.home(ns)]
	if r.op != nil {
		c = r.newClient(r.home(ns), r.mint(r.op, map[string]any{"kid": "operator", "sub": "op:capacity", "ns": []any{ns}, "can": []any{"config"}}))
	}
	doc := r.nsDoc()
	if len(limits) > 0 {
		doc["limits"] = limits[0]
	}
	must(c.CreateNamespace(r.ctx, ns, doc))
}

// home is the instance a namespace's writes go to.
func (r *runner) home(ns string) string {
	h := fnv.New32a()
	h.Write([]byte(ns))
	return r.urls[h.Sum32()%uint32(len(r.urls))]
}

// w is the loader's client for ns: its grant may read, create and append
// there.
func (r *runner) w(ns string) *client.Client {
	if r.op == nil {
		return r.pubs[r.home(ns)]
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	c := r.writers[ns]
	if c == nil {
		c = r.newClient(r.home(ns), r.mint(r.key, map[string]any{"kid": keyKid, "sub": loaderSub, "ns": []any{ns}, "can": []any{"read", "create", "append"}}))
		r.writers[ns] = c
	}
	return c
}

// rd is a reader's client for ns, one of -readers readers each with a
// grant of its own (read, unrestricted), as a fleet of devices has.
func (r *runner) rd(ns string) *client.Client {
	return r.readerOf(ns, r.c.readers)
}

func (r *runner) readerOf(ns string, n int) *client.Client {
	if r.op == nil {
		return r.pubs[r.urls[rand.IntN(len(r.urls))]]
	}
	k := fmt.Sprintf("%s/%d", ns, n)
	r.mu.Lock()
	defer r.mu.Unlock()
	pool := r.readerPools[k]
	if len(pool) < n {
		c := r.newClient(r.urls[len(pool)%len(r.urls)], r.mint(r.key, map[string]any{"kid": keyKid, "sub": fmt.Sprintf("user:reader-%d", len(pool)), "ns": []any{ns}, "can": []any{"read"}}))
		r.readerPools[k] = append(pool, c)
		return c
	}
	return pool[rand.IntN(n)]
}

func (r *runner) run() {
	start := time.Now()
	on := func(p string) bool { return r.c.only == "" || strings.Contains(","+r.c.only+",", ","+p+",") }
	if on("seed") {
		r.seedBig()
		r.seedSmall()
	}
	if on("scans") || on("reads") || on("writes") || on("bootstrap") {
		r.scans()
	}
	if on("reads") {
		r.reads()
	}
	if on("writes") {
		r.writes()
	}
	if on("bootstrap") {
		r.bootstrap()
	}
	if on("large") {
		r.largeDocs()
	}
	if on("single") {
		r.singleDoc()
	}
	if on("live") {
		r.live()
	}
	if on("resource-live") {
		r.resourceLive()
	}
	if r.c.only != "" && on("branches") {
		r.branches()
	}
	if r.c.only != "" && on("storage") {
		r.storage()
	}
	if r.c.only != "" && on("cliff") {
		r.cliff()
	}
	for k, pid := range r.pids() {
		b, err := os.ReadFile("/proc/" + pid + "/status")
		if err != nil {
			continue
		}
		for _, l := range strings.Split(string(b), "\n") {
			if f := strings.Fields(l); len(f) >= 2 && (f[0] == "VmHWM:" || f[0] == "VmRSS:") {
				var kb float64
				fmt.Sscan(f[1], &kb)
				name := "origin"
				if k > 0 {
					name += fmt.Sprint(k + 1)
				}
				r.record(name+"_"+strings.ToLower(strings.TrimSuffix(f[0], ":"))+"_mb", kb/1024)
			}
		}
	}
	r.record("total_seconds", time.Since(start).Seconds())
	if r.c.out != "" {
		b, _ := json.MarshalIndent(r.res, "", "  ")
		if err := os.WriteFile(r.c.out, b, 0o644); err != nil {
			fail(err)
		}
	}
}

// exists reports whether ns exists already.
func (r *runner) exists(ns string) bool {
	_, err := r.w(ns).NSHead(r.ctx, ns)
	return err == nil
}

func (r *runner) body(i, n int) map[string]any {
	pad := r.c.docSize - 60
	if pad < 0 {
		pad = 0
	}
	return map[string]any{"title": fmt.Sprintf("document %d", i), "n": n, "body": strings.Repeat("x", pad)}
}

func docName(i int) string { return fmt.Sprintf("d%07d", i) }

// seedBig creates the large namespace: -docs documents in batches of
// 1,000, then appends to them, a batch writing 1,000 distinct documents,
// until it holds -revs revisions.
func (r *runner) seedBig() {
	ns := r.c.big
	if r.exists(ns) {
		r.logf("%s exists; not seeding it", ns)
		return
	}
	r.createNS(ns)
	heads := make([]string, r.c.docs)
	t0 := time.Now()
	var done atomic.Int64
	batches := func(total, per int, item func(i int) client.BatchItem, after func(i int, res client.BatchItemResult)) {
		jobs := make(chan int)
		var wg sync.WaitGroup
		for w := 0; w < r.c.workers; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for from := range jobs {
					to := min(from+per, total)
					items := make([]client.BatchItem, 0, to-from)
					for i := from; i < to; i++ {
						items = append(items, item(i))
					}
					if len(items) == 1 && items[0].IfMatch != "" {
						// One append on its own: a single write, not a batch.
						it := items[0]
						w, err := retry(func() (*client.WriteResult, error) {
							return r.w(ns).Append(r.ctx, ns, it.Resource, it.IfMatch, it.Steps[0].Patches)
						})
						if err != nil {
							fail(fmt.Errorf("seeding %s: %w", ns, err))
						}
						after(from, client.BatchItemResult{Resource: it.Resource, IDs: []string{w.ID}})
					} else {
						res, err := retry(func() (*client.BatchResult, error) {
							return r.w(ns).Batch(r.ctx, ns, client.BatchRequest{Items: items}, false)
						})
						if err != nil {
							fail(fmt.Errorf("seeding %s: %w", ns, err))
						}
						for k, it := range res.Items {
							after(from+k, it)
						}
					}
					if n := done.Add(int64(to - from)); n/100_000 != (n-int64(to-from))/100_000 {
						r.logf("seeded %d revisions (%.0f/s)", n, float64(n)/time.Since(t0).Seconds())
					}
				}
			}()
		}
		for from := 0; from < total; from += per {
			jobs <- from
		}
		close(jobs)
		wg.Wait()
	}
	batches(r.c.docs, 1000, func(i int) client.BatchItem {
		return client.BatchItem{Resource: docName(i), IfNoneMatch: true,
			Steps: []client.Step{client.PatchStep(client.GenesisPatches(r.body(i, 0)))}}
	}, func(i int, res client.BatchItemResult) { heads[i] = last(res.IDs) })
	created := time.Since(t0)
	// Appends: in passes over the documents, each writing every document
	// at most once, so concurrent batches never write the same document;
	// a pass ends before the next starts.
	appends := r.c.revs - r.c.docs
	var mu sync.Mutex
	pass := func(from, n int) {
		batches(n, r.c.appendBatch, func(k int) client.BatchItem {
			i := (from + k) % r.c.docs
			mu.Lock()
			h := heads[i]
			mu.Unlock()
			return client.BatchItem{Resource: docName(i), IfMatch: h,
				Steps: []client.Step{client.PatchStep([]any{map[string]any{"op": "replace", "path": "/n", "value": from + k}})}}
		}, func(k int, res client.BatchItemResult) {
			mu.Lock()
			heads[(from+k)%r.c.docs] = last(res.IDs)
			mu.Unlock()
		})
	}
	for off := 0; off < appends; off += r.c.docs {
		pass(off, min(r.c.docs, appends-off))
	}
	total := time.Since(t0)
	r.record("seed_big", map[string]any{"docs": r.c.docs, "revisions": r.c.revs, "doc_bytes": r.c.docSize,
		"create_seconds": created.Seconds(), "total_seconds": total.Seconds(),
		"revisions_per_second": float64(r.c.revs) / total.Seconds()})
}

// seedSmall creates the small namespaces, each with a batch of documents.
func (r *runner) seedSmall() {
	t0 := time.Now()
	made := 0
	for i := 1; i <= r.c.small; i++ {
		ns := fmt.Sprintf("cap-%04d", i)
		if r.exists(ns) {
			continue
		}
		r.createNS(ns)
		var items []client.BatchItem
		for j := 0; j < r.c.smallDocs; j++ {
			items = append(items, client.BatchItem{Resource: docName(j), IfNoneMatch: true,
				Steps: []client.Step{client.PatchStep(client.GenesisPatches(r.body(j, 0)))}})
		}
		if len(items) > 0 {
			must(r.w(ns).Batch(r.ctx, ns, client.BatchRequest{Items: items}, false))
		}
		made++
	}
	if made > 0 {
		r.record("seed_small", map[string]any{"namespaces": made, "seconds": time.Since(t0).Seconds()})
	}
}

// scans reads the large namespace's whole /heads listing and its whole
// log, a page at a time: what a consumer's bootstrap and catch-up read
// before fetching any document.
func (r *runner) scans() {
	ns := r.c.big
	head := must(r.w(ns).NSHead(r.ctx, ns)).ID
	t0 := time.Now()
	pages, after := 0, ""
	r.heads = r.heads[:0]
	for {
		items, next, _, err := r.w(ns).HeadsPage(r.ctx, ns, head, after)
		if err != nil {
			fail(err)
		}
		r.heads = append(r.heads, items...)
		pages++
		if next == "" {
			break
		}
		after = next
	}
	d := time.Since(t0)
	r.record("scan_heads", map[string]any{"resources": len(r.heads), "pages": pages, "seconds": d.Seconds(),
		"resources_per_second": float64(len(r.heads)) / d.Seconds()})

	t0 = time.Now()
	pages, since := 0, ""
	r.entries = r.entries[:0]
	units := 0
	for {
		es, _, _, err := r.w(ns).NSLogPage(r.ctx, ns, head, since)
		if err != nil {
			fail(err)
		}
		for _, e := range es {
			r.entries = append(r.entries, e.ID)
			units += max(1, len(e.Entries))
		}
		pages++
		if len(es) == 0 || es[len(es)-1].ID == head {
			break
		}
		since = es[len(es)-1].ID
	}
	d = time.Since(t0)
	r.record("scan_log", map[string]any{"entries": len(r.entries), "resource_entries": units, "pages": pages,
		"seconds": d.Seconds(), "entries_per_second": float64(len(r.entries)) / d.Seconds()})
}

// reads measures single requests at random positions of the large
// namespace.
func (r *runner) reads() {
	ns := r.c.big
	head := must(r.w(ns).NSHead(r.ctx, ns)).ID
	pick := func() client.HeadItem { return r.heads[rand.IntN(len(r.heads))] }
	r.record("read_head_doc", r.measure(8, func() error {
		h := pick()
		_, err := r.rd(ns).Doc(r.ctx, ns, h.Resource, h.Target)
		return err
	}))
	if r.op != nil {
		// A fleet in its steady state: every one of the -readers readers
		// has made a request before, then reads come from any of them.
		// Whether their grants are still verified depends on the core's
		// bearer cache holding the whole fleet.
		jobs := make(chan struct{})
		var wg sync.WaitGroup
		for w := 0; w < 8; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for range jobs {
					r.readerOf(ns, r.c.readers).Head(r.ctx, ns, pick().Resource)
				}
			}()
		}
		for i := 0; i < r.c.readers; i++ {
			jobs <- struct{}{}
		}
		close(jobs)
		wg.Wait()
		r.record("read_head_doc_fleet_warm", r.measure(8, func() error {
			h := pick()
			_, err := r.rd(ns).Doc(r.ctx, ns, h.Resource, h.Target)
			return err
		}))
		// The same reads from 16 readers, whose grants stay in the core's
		// bearer cache.
		r.record("read_head_doc_cached_grants", r.measure(8, func() error {
			h := pick()
			_, err := r.readerOf(ns, 16).Doc(r.ctx, ns, h.Resource, h.Target)
			return err
		}))
	}
	r.record("read_head_pointer", r.measure(8, func() error {
		_, err := r.rd(ns).Head(r.ctx, ns, pick().Resource)
		return err
	}))
	r.record("read_old_revision", r.measure(8, func() error {
		h := pick()
		// The resource's log, then its first revision: a fold from the
		// genesis (or the nearest snapshot), uncached.
		lg, _, err := r.rd(ns).LogPage(r.ctx, ns, h.Resource, h.Target, "")
		if err != nil || len(lg) == 0 {
			return err
		}
		_, err = r.rd(ns).Doc(r.ctx, ns, h.Resource, lg[0].ID)
		return err
	}))
	r.record("ns_log_page_random", r.measure(8, func() error {
		_, _, _, err := r.w(ns).NSLogPage(r.ctx, ns, head, r.entries[rand.IntN(len(r.entries))])
		return err
	}))
	r.record("heads_page_random", r.measure(8, func() error {
		_, _, _, err := r.w(ns).HeadsPage(r.ctx, ns, head, pick().Resource)
		return err
	}))
	if r.c.small > 0 {
		r.record("read_small_ns_doc", r.measure(8, func() error {
			ns := fmt.Sprintf("cap-%04d", 1+rand.IntN(r.c.small))
			name := docName(rand.IntN(max(1, r.c.smallDocs)))
			h, err := r.rd(ns).Head(r.ctx, ns, name)
			if err != nil || h.ID == "" {
				return err
			}
			_, err = r.rd(ns).Doc(r.ctx, ns, name, h.ID)
			return err
		}))
	}
}

// writes measures single appends from concurrent writers to distinct
// documents, in the large namespace and spread over the small ones, and
// batches of 1,000 appends.
func (r *runner) writes() {
	ns := r.c.big
	var mu sync.Mutex
	next := 0
	// Each write takes a document no other write of the run takes (per
	// resource rate: 10/s).
	take := func() int {
		mu.Lock()
		defer mu.Unlock()
		next++
		return (next * 7919) % len(r.heads)
	}
	// moved records a write's new head, should a later one take the
	// document again (a namespace smaller than the samples).
	moved := func(i int, id string) {
		mu.Lock()
		r.heads[i].Target = id
		mu.Unlock()
	}
	headOf := func(i int) client.HeadItem {
		mu.Lock()
		defer mu.Unlock()
		return r.heads[i]
	}
	for _, c := range []int{1, 8, 32} {
		r.record(fmt.Sprintf("append_big_c%d", c), r.measure(c, func() error {
			i := take()
			h := headOf(i)
			w, err := r.w(ns).Append(r.ctx, ns, h.Resource, h.Target, []any{map[string]any{"op": "replace", "path": "/n", "value": -1}})
			if err == nil {
				moved(i, w.ID)
			}
			return err
		}))
	}
	if r.c.small > 0 && r.c.smallDocs > 0 {
		r.record("append_small_ns_c32", r.measure(32, func() error {
			ns := fmt.Sprintf("cap-%04d", 1+rand.IntN(r.c.small))
			name := docName(rand.IntN(r.c.smallDocs))
			h, err := r.w(ns).Head(r.ctx, ns, name)
			if err != nil {
				return err
			}
			_, err = r.w(ns).Append(r.ctx, ns, name, h.ID, []any{map[string]any{"op": "replace", "path": "/n", "value": -1}})
			if ae, ok := client.AsAPIError(err); ok && (ae.Status == 412 || ae.Status == 429) {
				return nil // two writers met on one document, or its rate
			}
			return err
		}))
	}
	old := r.c.samples
	r.c.samples = 20
	r.record("batch_1000_appends", r.measure(1, func() error {
		items := make([]client.BatchItem, 0, 1000)
		var took []int
		for len(items) < 1000 {
			i := take()
			h := headOf(i)
			took = append(took, i)
			items = append(items, client.BatchItem{Resource: h.Resource, IfMatch: h.Target,
				Steps: []client.Step{client.PatchStep([]any{map[string]any{"op": "replace", "path": "/n", "value": -2}})}})
		}
		res, err := r.w(ns).Batch(r.ctx, ns, client.BatchRequest{Items: items}, false)
		if err == nil {
			for k, it := range res.Items {
				moved(took[k], last(it.IDs))
			}
		}
		return err
	}))
	r.c.samples = old
}

// bootstrap measures what an index-like consumer's bootstrap costs past
// the /heads scan: fetching documents, 8 at a time, as the index does.
func (r *runner) bootstrap() {
	n := min(r.c.fetch, len(r.heads))
	if n == 0 {
		return
	}
	idx := rand.Perm(len(r.heads))[:n]
	jobs := make(chan int)
	var wg sync.WaitGroup
	t0 := time.Now()
	for w := 0; w < 8; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				h := r.heads[i]
				if _, err := r.rd(r.c.big).Doc(r.ctx, r.c.big, h.Resource, h.Target); err != nil {
					fail(err)
				}
			}
		}()
	}
	for _, i := range idx {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	d := time.Since(t0)
	rate := float64(n) / d.Seconds()
	r.record("bootstrap_doc_fetch_c8", map[string]any{"documents": n, "seconds": d.Seconds(), "documents_per_second": rate,
		"projected_seconds_for_namespace": float64(len(r.heads)) / rate})
}

// largeDocs measures appends of a small patch to documents of growing
// size: every append re-reads, re-serialises and checks the whole
// document. Three shapes per size:
//
//   - append_large_doc: a few thousand 1,000-character strings, no
//     $schema (cheap to canonicalise);
//   - append_large_structured: many small objects (about 110 bytes
//     each), no $schema;
//   - append_large_schema: the same structured document pinned to a
//     schema revision that types every member, so each append validates
//     the whole result (§6.2 step 5).
//
// The difference between the last two is what validation costs.
func (r *runner) largeDocs() {
	if r.c.large == "" {
		return
	}
	ns := r.c.big + "-large"
	if !r.exists(ns) {
		r.createNS(ns, map[string]any{"documentSize": 4 << 20}) // the deployment maximum by default; 1 MiB is the default
	}
	stamp := time.Now().UnixNano()
	sw, err := r.w(ns).CreateDoc(r.ctx, ns, fmt.Sprintf("schema-%d", stamp), structuredSchema())
	if err != nil {
		fail(fmt.Errorf("creating the schema: %w", err))
	}
	schemaRef := fmt.Sprintf("/r/%s/schema-%d/rev/%s", ns, stamp, sw.ID)
	strs, structured, typed, pushed := map[string]any{}, map[string]any{}, map[string]any{}, map[string]any{}
	for _, s := range strings.Split(r.c.large, ",") {
		var size int
		if _, err := fmt.Sscan(s, &size); err != nil {
			fail(fmt.Errorf("-large-sizes: %w", err))
		}
		// Many small values, as a large structured document has, each
		// under valueSize.
		doc := map[string]any{"n": 0}
		items := []any{}
		for b := 0; b < size; b += 1024 {
			items = append(items, strings.Repeat("y", 1000))
		}
		doc["items"] = items
		strs[fmt.Sprint(size)] = r.appendsTo(ns, fmt.Sprintf("large-%d-%d", size, stamp), doc)
		structured[fmt.Sprint(size)] = r.appendsTo(ns, fmt.Sprintf("structured-%d-%d", size, stamp), structuredDoc(size, ""))
		typed[fmt.Sprint(size)] = r.appendsTo(ns, fmt.Sprintf("typed-%d-%d", size, stamp), structuredDoc(size, schemaRef))
		// A patch that changes the items array itself (an item added and
		// one removed, so the size holds): the array is validated again
		// in full, where a patch to /n or to one item is validated only
		// there.
		pushed[fmt.Sprint(size)] = r.patchesTo(ns, fmt.Sprintf("typed-push-%d-%d", size, stamp), structuredDoc(size, schemaRef), func(i int) []any {
			item := map[string]any{"id": i, "name": fmt.Sprintf("item-%06d", i), "score": 1, "tags": []any{"a"}, "at": "2026-10-15T12:00:00Z", "ok": true}
			return []any{map[string]any{"op": "add", "path": "/items/-", "value": item}, map[string]any{"op": "remove", "path": "/items/0"}}
		})
	}
	r.record("append_large_doc", strs)
	r.record("append_large_structured", structured)
	r.record("append_large_schema", typed)
	r.record("append_large_schema_array", pushed)
}

// structuredItemBytes is about what one item of structuredDoc takes as
// canonical JSON.
const structuredItemBytes = 110

// structuredDoc is a document of about size bytes made of small typed
// objects, pinned to schemaRef if given.
func structuredDoc(size int, schemaRef string) map[string]any {
	items := make([]any, 0, size/structuredItemBytes)
	for i := 0; i < size/structuredItemBytes; i++ {
		items = append(items, map[string]any{
			"id": i, "name": fmt.Sprintf("item-%06d", i%1_000_000), "score": float64(i%1000) / 10,
			"tags": []any{"a", "bb"}, "at": "2026-10-15T12:00:00Z", "ok": i%2 == 0,
		})
	}
	doc := map[string]any{"n": 0, "items": items}
	if schemaRef != "" {
		doc["$schema"] = schemaRef
	}
	return doc
}

// structuredSchema types every member of structuredDoc: types, required
// members, a pattern, bounds, a format and closed item objects.
func structuredSchema() map[string]any {
	return map[string]any{
		"$schema": "https://json-schema.org/draft/2020-12/schema",
		"type":    "object", "required": []any{"n", "items"},
		"properties": map[string]any{
			"n": map[string]any{"type": "integer"},
			"items": map[string]any{"type": "array", "items": map[string]any{
				"type": "object", "additionalProperties": false,
				"required": []any{"id", "name", "score", "tags", "at", "ok"},
				"properties": map[string]any{
					"id":    map[string]any{"type": "integer", "minimum": 0},
					"name":  map[string]any{"type": "string", "pattern": "^item-[0-9]{6}$"},
					"score": map[string]any{"type": "number", "minimum": 0, "maximum": 100},
					"tags":  map[string]any{"type": "array", "maxItems": 4, "items": map[string]any{"type": "string", "maxLength": 16}},
					"at":    map[string]any{"type": "string", "format": "date-time"},
					"ok":    map[string]any{"type": "boolean"},
				},
			}},
		},
	}
}

// appendsTo creates ns/name as doc and times 60 appends of a small patch
// to it, one after another.
func (r *runner) appendsTo(ns, name string, doc map[string]any) map[string]any {
	return r.patchesTo(ns, name, doc, func(i int) []any {
		return []any{map[string]any{"op": "replace", "path": "/n", "value": i}}
	})
}

// patchesTo creates ns/name as doc and times 60 appends of patch(i) to
// it, one after another.
func (r *runner) patchesTo(ns, name string, doc map[string]any, patch func(i int) []any) map[string]any {
	t := time.Now()
	w, err := r.w(ns).CreateDoc(r.ctx, ns, name, doc)
	if err != nil {
		fail(fmt.Errorf("creating %s: %w", name, err))
	}
	create := time.Since(t)
	id := w.ID
	var lat []time.Duration
	for i := 1; i <= 60; i++ {
		t := time.Now()
		w, err := r.w(ns).Append(r.ctx, ns, name, id, patch(i))
		if ae, ok := client.AsAPIError(err); ok && ae.Status == 429 {
			time.Sleep(200 * time.Millisecond) // the resource's rate (10/s)
			i--
			continue
		}
		if err != nil {
			fail(err)
		}
		lat = append(lat, time.Since(t))
		id = w.ID
	}
	out := summary(lat, 0)
	out["create_ms"] = float64(create.Microseconds()) / 1000
	return out
}

// principal is a client of ns for writer k, a principal of its own: the
// per-resource rate (§6.6) is per principal.
func (r *runner) principal(ns string, k int) *client.Client {
	sub := fmt.Sprintf("user:writer-%d", k)
	if r.op == nil {
		return r.pubs[r.home(ns)].With(client.WithAuthor(sub))
	}
	return r.newClient(r.home(ns), r.mint(r.key, map[string]any{"kid": keyKid, "sub": sub, "ns": []any{ns}, "can": []any{"read", "create", "append"}}))
}

// singleDoc measures writes that all go to one document.
//
//   - single_doc_writers_N: N principals append to the same small
//     document as fast as they can for -single-seconds, each with
//     If-Match on the head it last saw, re-reading the head after a 412
//     and backing off after a 429. Reports the appends that succeeded per
//     second, how many attempts were stale (412) or rate limited (429),
//     and the time one logical write took, retries included.
//   - single_doc_writers_N_backoff: the same with the client's
//     AppendLatest: the head from the 412's body and a jittered wait
//     that grows with each loss in a row.
//   - single_ns_items_writers_N: N principals each create resources of
//     their own in the namespace (If-None-Match: *), one per write: the
//     shape a shared document can take instead.
//   - single_doc_batch_steps_S: one batch whose single item has S steps
//     for the document (§7.5).
//   - single_doc_history_R: once the document has R revisions, the time
//     of a single append, a head read and a read of its first revision.
func (r *runner) singleDoc() {
	ns := r.c.big + "-single"
	if r.c.singleRate > 0 {
		ns = fmt.Sprintf("%s-single-r%d", r.c.big, int(r.c.singleRate))
	}
	if !r.exists(ns) {
		if r.c.singleRate > 0 {
			b := map[string]any{"rate": r.c.singleRate, "burst": r.c.singleRate}
			r.createNS(ns, map[string]any{"ratePerResource": b, "ratePerPrincipal": b, "ratePerNamespace": b})
		} else {
			r.createNS(ns)
		}
	}
	r.record("single_doc_rate", map[string]any{"per_resource_and_principal": map[bool]any{true: r.c.singleRate, false: "default"}[r.c.singleRate > 0]})
	stamp := time.Now().UnixNano()
	patch := func(v int) []any { return []any{map[string]any{"op": "replace", "path": "/n", "value": v}} }
	for _, strategy := range []string{"", "_backoff"} {
		for _, n := range []int{1, 8, 32} {
			if strategy != "" && n == 1 {
				continue // one writer never loses a race
			}
			name := fmt.Sprintf("hot%s-%d-%d", strategy, n, stamp)
			w, err := r.w(ns).CreateDoc(r.ctx, ns, name, r.body(0, 0))
			if err != nil {
				fail(err)
			}
			var mu sync.Mutex
			first := w.ID
			var lat []time.Duration
			var ok, stale, limited, failed atomic.Int64
			per := make([]atomic.Int64, n)
			deadline := time.Now().Add(time.Duration(r.c.singleSecs) * time.Second)
			var wg sync.WaitGroup
			t0 := time.Now()
			for k := 0; k < n; k++ {
				wg.Add(1)
				go func(k int) {
					defer wg.Done()
					c := r.principal(ns, k)
					mine := first // the head this writer last saw: writers share nothing
					for v := 0; time.Now().Before(deadline); v++ {
						t := time.Now()
						if strategy == "_backoff" {
							// The client's helper: the 412's head, and a
							// jittered wait that grows with each loss.
							dctx, cancel := context.WithDeadline(r.ctx, deadline)
							w, err := c.AppendLatest(dctx, ns, name, mine, client.Backoff{MaxAttempts: 1 << 30, Max: r.c.backoffMax, OnRetry: func(err error) {
								if ae, ok := client.AsAPIError(err); ok && ae.Status == 429 {
									limited.Add(1)
								} else {
									stale.Add(1)
								}
							}}, func(string) (any, error) { return patch(v), nil })
							cancel()
							if err == nil {
								mine = w.ID
								mu.Lock()
								lat = append(lat, time.Since(t))
								mu.Unlock()
								ok.Add(1)
								per[k].Add(1)
							} else if !errors.Is(err, context.DeadlineExceeded) && !errors.Is(err, context.Canceled) {
								if failed.Add(1) == 1 {
									r.logf("error: %v", err)
								}
							}
							continue
						}
						for time.Now().Before(deadline) {
							w, err := c.Append(r.ctx, ns, name, mine, patch(v))
							if err == nil {
								mine = w.ID
								mu.Lock()
								lat = append(lat, time.Since(t))
								mu.Unlock()
								ok.Add(1)
								per[k].Add(1)
								break
							}
							ae, isAPI := client.AsAPIError(err)
							switch {
							case isAPI && ae.Status == 412:
								stale.Add(1)
								if h, err := c.Head(r.ctx, ns, name); err == nil {
									mine = h.ID
								}
							case isAPI && ae.Status == 429:
								limited.Add(1)
								time.Sleep(100 * time.Millisecond)
							default:
								if failed.Add(1) == 1 {
									r.logf("error: %v", err)
								}
								time.Sleep(50 * time.Millisecond)
							}
						}
					}
				}(k)
			}
			wg.Wait()
			wall := time.Since(t0)
			out := map[string]any{"writers": n, "seconds": wall.Seconds(), "appends": ok.Load(), "stale_412": stale.Load(), "rate_limited_429": limited.Load(), "errors": failed.Load()}
			lo, hi := per[0].Load(), per[0].Load()
			for i := range per {
				lo, hi = min(lo, per[i].Load()), max(hi, per[i].Load())
			}
			out["appends_fewest_by_one_writer"], out["appends_most_by_one_writer"] = lo, hi
			if len(lat) > 0 {
				for k, v := range summary(lat, wall) {
					out[k] = v
				}
			}
			r.record(fmt.Sprintf("single_doc_writers_%d%s", n, strategy), out)
		}
	}

	// The same number of writers, each creating resources of its own: what
	// a shared document could be instead (one resource per item).
	for _, n := range []int{1, 8, 32} {
		var mu sync.Mutex
		var lat []time.Duration
		var ok, limited, failed atomic.Int64
		per := make([]atomic.Int64, n)
		deadline := time.Now().Add(time.Duration(r.c.singleSecs) * time.Second)
		var wg sync.WaitGroup
		t0 := time.Now()
		for k := 0; k < n; k++ {
			wg.Add(1)
			go func(k int) {
				defer wg.Done()
				c := r.principal(ns, k)
				for v := 0; time.Now().Before(deadline); v++ {
					t := time.Now()
					name := fmt.Sprintf("item-%d-%d-%d-%d", stamp, n, k, v)
					for time.Now().Before(deadline) {
						_, err := c.CreateDoc(r.ctx, ns, name, map[string]any{"by": k, "n": v, "pad": strings.Repeat("x", 400)})
						if err == nil {
							mu.Lock()
							lat = append(lat, time.Since(t))
							mu.Unlock()
							ok.Add(1)
							per[k].Add(1)
							break
						}
						if ae, isAPI := client.AsAPIError(err); isAPI && ae.Status == 429 {
							limited.Add(1)
							time.Sleep(100 * time.Millisecond)
							continue
						}
						if failed.Add(1) == 1 {
							r.logf("error: %v", err)
						}
						time.Sleep(50 * time.Millisecond)
					}
				}
			}(k)
		}
		wg.Wait()
		wall := time.Since(t0)
		out := map[string]any{"writers": n, "seconds": wall.Seconds(), "creates": ok.Load(), "rate_limited_429": limited.Load(), "errors": failed.Load()}
		lo, hi := per[0].Load(), per[0].Load()
		for i := range per {
			lo, hi = min(lo, per[i].Load()), max(hi, per[i].Load())
		}
		out["creates_fewest_by_one_writer"], out["creates_most_by_one_writer"] = lo, hi
		if len(lat) > 0 {
			for k, v := range summary(lat, wall) {
				out[k] = v
			}
		}
		r.record(fmt.Sprintf("single_ns_items_writers_%d", n), out)
	}

	// One batch item with many steps for one document.
	steps := func(n, from int) []client.Step {
		out := make([]client.Step, n)
		for i := range out {
			out[i] = client.PatchStep(patch(from + i))
		}
		return out
	}
	for _, n := range []int{100, 1000} {
		name := fmt.Sprintf("steps-%d-%d", n, stamp)
		w, err := r.w(ns).CreateDoc(r.ctx, ns, name, r.body(0, 0))
		if err != nil {
			fail(err)
		}
		t := time.Now()
		_, err = r.w(ns).Batch(r.ctx, ns, client.BatchRequest{Items: []client.BatchItem{{Resource: name, IfMatch: w.ID, Steps: steps(n, 1)}}}, false)
		out := map[string]any{"steps": n, "ms": float64(time.Since(t).Microseconds()) / 1000}
		if err != nil {
			out["error"] = err.Error()
		} else {
			out["steps_per_second"] = float64(n) / time.Since(t).Seconds()
		}
		r.record(fmt.Sprintf("single_doc_batch_steps_%d", n), out)
	}

	// A document with a long history: grown by batches of steps, measured
	// at each milestone.
	name := fmt.Sprintf("long-%d", stamp)
	w, err := r.w(ns).CreateDoc(r.ctx, ns, name, r.body(0, 0))
	if err != nil {
		fail(err)
	}
	first, id, revs := w.ID, w.ID, 1
	c := r.w(ns)
	timed := func(fn func() error) map[string]any {
		var lat []time.Duration
		for i := 0; i < 20; i++ {
			t := time.Now()
			err := fn()
			if ae, ok := client.AsAPIError(err); ok && ae.Status == 429 {
				time.Sleep(200 * time.Millisecond)
				i--
				continue
			}
			if err != nil {
				fail(err)
			}
			lat = append(lat, time.Since(t))
		}
		return summary(lat, 0)
	}
	for _, target := range []int{1_000, 10_000, 100_000} {
		for revs < target {
			n := min(500, target-revs)
			res, err := retry(func() (*client.BatchResult, error) {
				return c.Batch(r.ctx, ns, client.BatchRequest{Items: []client.BatchItem{{Resource: name, IfMatch: id, Steps: steps(n, revs)}}}, false)
			})
			if ae, ok := client.AsAPIError(err); ok && ae.Status == 429 {
				time.Sleep(200 * time.Millisecond)
				continue
			}
			if err != nil {
				fail(fmt.Errorf("growing %s to %d revisions: %w", name, target, err))
			}
			id = last(res.Items[0].IDs)
			revs += n
		}
		out := map[string]any{"revisions": revs}
		out["append"] = timed(func() error {
			w, err := c.Append(r.ctx, ns, name, id, patch(-revs))
			if err == nil {
				id = w.ID
				revs++
			}
			return err
		})
		out["head"] = timed(func() error { _, err := c.Head(r.ctx, ns, name); return err })
		out["doc_at_head"] = timed(func() error { _, err := c.Doc(r.ctx, ns, name, id); return err })
		out["doc_at_first_revision"] = timed(func() error { _, err := c.Doc(r.ctx, ns, name, first); return err })
		r.record(fmt.Sprintf("single_doc_history_%d", target), out)
	}
}

// live measures long-poll followers (§7.7) of one namespace: w followers
// wait on the same URL (the namespace's head as since; the first request,
// without a cursor, is answered at once, and each then waits with the
// cursor it returned), one write lands, and each follower's wait ends
// with it. Through a CDN that
// collapses identical misses (-live-url), the origin answers one request
// for all of them; directly, every follower is a request of its own that
// the write wakes and that reads the log again.
func (r *runner) live() {
	if r.c.waiters == "" {
		return
	}
	ns := r.c.big + "-live"
	if !r.exists(ns) {
		r.createNS(ns)
		must(r.w(ns).CreateDoc(r.ctx, ns, "doc", map[string]any{"n": 0}))
	}
	via := func(i int) string {
		if r.c.liveURL != "" {
			return r.c.liveURL
		}
		return r.urls[i%len(r.urls)]
	}
	out := map[string]any{"via": r.c.liveURL}
	if r.c.liveURL == "" {
		out["via"] = r.c.url
	}
	for _, s := range strings.Split(r.c.waiters, ",") {
		var w int
		if _, err := fmt.Sscan(s, &w); err != nil {
			fail(fmt.Errorf("-waiters: %w", err))
		}
		hc := sharedHTTP(w + 16)
		lcs := make([]*client.Client, w)
		for i := range lcs {
			opts := []client.Option{client.WithHTTPClient(hc)}
			if r.op != nil {
				opts = append(opts, client.WithBearer(r.mint(r.key, map[string]any{"kid": keyKid, "sub": fmt.Sprintf("user:device-%d", i), "ns": []any{ns}, "can": []any{"read"}})))
			}
			lcs[i] = must(client.New(via(i), opts...))
		}
		head := must(r.w(ns).NSHead(r.ctx, ns)).ID
		ctx, cancel := context.WithTimeout(r.ctx, 2*time.Minute)
		var parked atomic.Int64
		got := make([]time.Time, w)
		var errs atomic.Int64
		var wg sync.WaitGroup
		for i := 0; i < w; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				parked.Add(1)
				if waitEntries(ctx, lcs[i], ns, head, &errs, r.logf) {
					got[i] = time.Now()
				}
			}()
		}
		for parked.Load() < int64(w) {
			time.Sleep(10 * time.Millisecond)
		}
		time.Sleep(2 * time.Second) // their requests reach the origin, or the CDN's waiting list
		// Then until the core has admitted them all (with grants, each
		// first request verifies its grant): its CPU time settles, so
		// what follows is what the write costs.
		r.settle()
		cpu0 := r.cpu()
		t0 := time.Now()
		h := must(r.w(ns).Head(r.ctx, ns, "doc"))
		must(r.w(ns).Append(r.ctx, ns, "doc", h.ID, []any{map[string]any{"op": "replace", "path": "/n", "value": t0.UnixMilli()}}))
		wg.Wait()
		cancel()
		cpu := r.cpu() - cpu0
		var lat []time.Duration
		for _, t := range got {
			if !t.IsZero() {
				lat = append(lat, t.Sub(t0))
			}
		}
		res := map[string]any{"delivered": len(lat), "errors": errs.Load()}
		if len(lat) > 0 {
			res["latency"] = summary(lat, 0)
			sort.Slice(lat, func(i, j int) bool { return lat[i] < lat[j] })
			res["all_delivered_ms"] = float64(lat[len(lat)-1].Microseconds()) / 1000
		}
		if r.c.pid != "" {
			res["origin_cpu_seconds"] = cpu
		}
		out[fmt.Sprint(w)] = res
	}
	r.record("long_poll_fanout", out)
}

// resourceLive measures writes to a namespace while followers long-poll
// resources of their own in it (§7.7), as a workflow runner's clients each
// follow their run's document while a coordinator writes the namespace's
// other resources. Each follower should cost nothing while its resource is
// quiet: the writes' throughput, latency and core CPU are recorded, and the
// long-poll answers the followers got meanwhile (a 204 at each interval
// boundary, one per follower, is expected; more means unrelated writes
// woke them). Then a write to one follower's resource is timed to it.
//
// The namespace allows the writers 1e9 writes a second: the core needs
// --max-rate-per-resource, --max-rate-per-principal and
// --max-rate-per-namespace raised to it (1e9,1e9).
func (r *runner) resourceLive() {
	if r.c.resWaiters == "" {
		return
	}
	var counts []int
	most := 0
	for _, s := range strings.Split(r.c.resWaiters, ",") {
		var n int
		if _, err := fmt.Sscan(s, &n); err != nil {
			fail(fmt.Errorf("--resource-waiters: %w", err))
		}
		counts = append(counts, n)
		most = max(most, n)
	}
	ns := fmt.Sprintf("%s-rlive-%d", r.c.big, time.Now().Unix())
	b := map[string]any{"rate": 1e9, "burst": 1e9}
	r.createNS(ns, map[string]any{"ratePerResource": b, "ratePerPrincipal": b, "ratePerNamespace": b})
	w := r.w(ns)
	// The followers' resources, and the writers'.
	heads := make([]string, most)
	var next atomic.Int64
	var wg sync.WaitGroup
	for k := 0; k < 32; k++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := int(next.Add(1)) - 1; i < most; i = int(next.Add(1)) - 1 {
				heads[i] = must(retry(func() (*client.WriteResult, error) {
					return w.CreateDoc(r.ctx, ns, fmt.Sprintf("run%05d", i), map[string]any{"state": "queued"})
				})).ID
			}
		}()
	}
	wg.Wait()
	writers := make([]string, r.c.resWriters)
	for k := range writers {
		writers[k] = must(w.CreateDoc(r.ctx, ns, fmt.Sprintf("coord%03d", k), map[string]any{"n": 0})).ID
	}
	out := map[string]any{"writers": r.c.resWriters, "seconds": r.c.resSecs}
	for _, n := range counts {
		hc := sharedHTTP(n + 16)
		lcs := make([]*client.Client, n)
		for i := range lcs {
			opts := []client.Option{client.WithHTTPClient(hc)}
			if r.op != nil {
				opts = append(opts, client.WithBearer(r.mint(r.key, map[string]any{"kid": keyKid, "sub": fmt.Sprintf("user:runner-%d", i), "ns": []any{ns}, "can": []any{"read"}})))
			}
			lcs[i] = must(client.New(r.urls[i%len(r.urls)], opts...))
		}
		ctx, cancel := context.WithCancel(r.ctx)
		var parked, answers, errs atomic.Int64
		got := make(chan time.Time, n)
		var lw sync.WaitGroup
		for i := 0; i < n; i++ {
			lw.Add(1)
			go func() {
				defer lw.Done()
				since, cursor := heads[i], ""
				parked.Add(1)
				for ctx.Err() == nil {
					res, err := lcs[i].ResourceLongPoll(ctx, ns, fmt.Sprintf("run%05d", i), since, cursor)
					if ctx.Err() != nil {
						return
					}
					if err != nil && cursor != "" && client.IsBadInput(err) {
						cursor = ""
						continue
					}
					if err != nil {
						if errs.Add(1) == 1 {
							r.logf("resource long-poll: %v", err)
						}
						time.Sleep(100 * time.Millisecond)
						continue
					}
					answers.Add(1)
					if len(res.Entries) > 0 {
						got <- time.Now()
					}
					since, cursor = res.Since, res.Cursor
				}
			}()
		}
		for parked.Load() < int64(n) {
			time.Sleep(10 * time.Millisecond)
		}
		time.Sleep(2 * time.Second) // their first requests reach the core
		r.settle()
		answers.Store(0)
		cpu0 := r.cpu()
		t0 := time.Now()
		deadline := t0.Add(time.Duration(r.c.resSecs) * time.Second)
		var mu sync.Mutex
		var lat []time.Duration
		var failed atomic.Int64
		var ww sync.WaitGroup
		for k := range writers {
			ww.Add(1)
			go func() {
				defer ww.Done()
				name := fmt.Sprintf("coord%03d", k)
				for v := 0; time.Now().Before(deadline); v++ {
					t := time.Now()
					res, err := w.Append(r.ctx, ns, name, writers[k], []any{map[string]any{"op": "replace", "path": "/n", "value": v}})
					if err != nil {
						if failed.Add(1) == 1 {
							r.logf("write: %v", err)
						}
						if h, herr := w.Head(r.ctx, ns, name); herr == nil {
							writers[k] = h.ID
						}
						continue
					}
					writers[k] = res.ID
					mu.Lock()
					lat = append(lat, time.Since(t))
					mu.Unlock()
				}
			}()
		}
		ww.Wait()
		wall := time.Since(t0)
		cpu := r.cpu() - cpu0
		woken := answers.Load()
		res := map[string]any{"long_poll_answers": woken, "long_poll_errors": errs.Load(), "write_errors": failed.Load()}
		if len(lat) > 0 {
			res["writes"] = summary(lat, wall)
		}
		if r.c.pid != "" {
			res["origin_cpu_seconds"] = cpu
			res["origin_cores"] = cpu / wall.Seconds()
		}
		// One follower's own write reaches it (with none: the writers'
		// baseline).
		if n > 0 {
			for len(got) > 0 {
				<-got
			}
			t1 := time.Now()
			h0 := must(w.Append(r.ctx, ns, "run00000", heads[0], []any{map[string]any{"op": "replace", "path": "/state", "value": "done"}}))
			select {
			case at := <-got:
				res["own_write_delivered_ms"] = float64(at.Sub(t1).Microseconds()) / 1000
			case <-time.After(30 * time.Second):
				res["own_write_delivered_ms"] = "not within 30s"
			}
			heads[0] = h0.ID
		}
		cancel()
		lw.Wait()
		// Their connections, so the next count's don't add to them.
		hc.CloseIdleConnections()
		out[fmt.Sprint(n)] = res
	}
	r.record("resource_long_poll_writes", out)
}

// waitEntries long-polls ns from since (§7.7), echoing each answer's
// cursor and since, until entries arrive (true) or ctx ends (false). A
// failed poll counts in errs, the first one logged, and is tried again
// after a pause; a cursor too far behind the server's is 400 bad_input,
// after which it polls again at once without it (§7.7).
func waitEntries(ctx context.Context, c *client.Client, ns, since string, errs *atomic.Int64, logf func(string, ...any)) bool {
	cursor := ""
	for ctx.Err() == nil {
		res, err := c.LongPoll(ctx, ns, since, cursor)
		if err != nil && cursor != "" && client.IsBadInput(err) {
			cursor = ""
			continue
		}
		if err != nil {
			if errs.Add(1) == 1 {
				logf("long-poll: %v", err)
			}
			time.Sleep(100 * time.Millisecond)
			continue
		}
		if len(res.Entries) > 0 {
			return true
		}
		since, cursor = res.Since, res.Cursor
	}
	return false
}

// settle waits until the core's CPU time grows by less than 20 ms in
// half a second (at most a minute), when -pid is given.
func (r *runner) settle() {
	if r.c.pid == "" {
		return
	}
	for deadline := time.Now().Add(time.Minute); time.Now().Before(deadline); {
		c := r.cpu()
		time.Sleep(500 * time.Millisecond)
		if r.cpu()-c < 0.02 {
			return
		}
	}
}

// cpu is the core's user and system CPU time so far, in seconds (0
// without -pid).
func (r *runner) cpu() float64 {
	var total float64
	for _, pid := range r.pids() {
		b, err := os.ReadFile("/proc/" + pid + "/stat")
		if err != nil {
			continue
		}
		// The fields after the command name (which may hold spaces):
		// utime and stime are the 12th and 13th, in clock ticks (100 a
		// second).
		f := strings.Fields(string(b[strings.LastIndexByte(string(b), ')')+1:]))
		var u, s float64
		fmt.Sscan(f[11], &u)
		fmt.Sscan(f[12], &s)
		total += (u + s) / 100
	}
	return total
}

func (r *runner) pids() []string {
	if r.c.pid == "" {
		return nil
	}
	return strings.Split(r.c.pid, ",")
}

// measure runs fn -samples times from c concurrent callers.
func (r *runner) measure(c int, fn func() error) map[string]any {
	n := r.c.samples
	lat := make([]time.Duration, n)
	var i atomic.Int64
	var errs atomic.Int64
	var wg sync.WaitGroup
	t0 := time.Now()
	for w := 0; w < c; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				k := int(i.Add(1)) - 1
				if k >= n {
					return
				}
				t := time.Now()
				if err := fn(); err != nil {
					if errs.Add(1) == 1 {
						r.logf("error: %v", err)
					}
				}
				lat[k] = time.Since(t)
			}
		}()
	}
	wg.Wait()
	s := summary(lat, time.Since(t0))
	s["concurrency"] = c
	s["errors"] = errs.Load()
	return s
}

func summary(lat []time.Duration, wall time.Duration) map[string]any {
	s := append([]time.Duration(nil), lat...)
	sort.Slice(s, func(i, j int) bool { return s[i] < s[j] })
	q := func(p float64) float64 { return float64(s[int(p*float64(len(s)-1))].Microseconds()) / 1000 }
	out := map[string]any{"n": len(s), "p50_ms": q(0.5), "p95_ms": q(0.95), "p99_ms": q(0.99), "max_ms": q(1)}
	if wall > 0 {
		out["per_second"] = float64(len(s)) / wall.Seconds()
	}
	return out
}

func retry[T any](f func() (T, error)) (T, error) {
	var v T
	var err error
	for i := 0; i < 5; i++ {
		if v, err = f(); err == nil || !client.Retryable(err) {
			return v, err
		}
		time.Sleep(time.Duration(i+1) * time.Second)
	}
	return v, err
}

func must[T any](v T, err error) T {
	if err != nil {
		fail(err)
	}
	return v
}

func last(ids []string) string {
	if len(ids) == 0 {
		return ""
	}
	return ids[len(ids)-1]
}
