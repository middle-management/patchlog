package core

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/middle-management/patchlog/internal/grant"
	"github.com/middle-management/patchlog/internal/ids"
	"github.com/middle-management/patchlog/internal/jsonv"
	"github.com/middle-management/patchlog/internal/pgtest"
)

// A namespace purge removes the authors and stored grants its rows referred
// to and no other namespace's do (§5, §8.5 Shared storage, DEL-12;
// collectShared).

// collectFix is a deployment with namespaces keep and gone under one key,
// and grants of three principals: admin and shared write in both, unique
// only in gone.
type collectFix struct {
	t                     *testing.T
	path                  string
	blobs                 BlobStore
	ops                   []grant.Key
	op, admin, shared     string
	unique, uniqueID      string
	keyPub                string
	xKeep, xGone, xUnique string
}

func newCollectFix(t *testing.T, path string) *collectFix {
	t.Helper()
	opPub, opPriv := grant.GenerateKey()
	ops, err := grant.ParseKeys(jsonv.FromGo([]any{map[string]any{"kid": "operator", "alg": "ed25519", "pub": opPub, "can": []any{"*"}}}))
	if err != nil {
		t.Fatal(err)
	}
	f := &collectFix{t: t, path: path, blobs: fileBlobs(t), ops: ops}
	exp := time.Now().Add(time.Hour).Format(time.RFC3339)
	mint := func(priv ed25519.PrivateKey, root map[string]any) (string, string) {
		root["aud"] = "https://cms.example"
		g, err := grant.Mint(root, priv)
		if err != nil {
			t.Fatal(err)
		}
		return g.Encode(), g.ID().String()
	}
	both := []any{"keep", "gone"}
	f.op, _ = mint(opPriv, map[string]any{"kid": "operator", "sub": "op:root", "ns": both, "can": []any{"config"}, "exp": exp})
	pub, priv := grant.GenerateKey()
	f.keyPub = pub
	all := []any{}
	for _, v := range grant.Verbs {
		all = append(all, v)
	}
	f.admin, _ = mint(priv, map[string]any{"kid": "k", "sub": "svc:admin", "ns": both, "can": all, "exp": exp})
	f.shared, _ = mint(priv, map[string]any{"kid": "k", "sub": "svc:shared", "ns": both, "can": all, "exp": exp})
	f.unique, f.uniqueID = mint(priv, map[string]any{"kid": "k", "sub": "svc:unique", "ns": both, "can": all, "exp": exp})
	return f
}

func (f *collectFix) opts() Options {
	lim := DefaultLimits()
	fast := Rate{1e9, 1e9}
	lim.RatePerResource, lim.RatePerPrincipal, lim.RatePerNamespace = fast, fast, fast
	return Options{Path: f.path, Origin: "https://cms.example", BlobStore: f.blobs, OperatorKeys: f.ops, RetentionInterval: -1, BlobSweepInterval: -1, RepurgeInterval: -1,
		Limits: lim, Purger: discardPurger{}, TailInterval: time.Hour}
}

func (f *collectFix) open(o Options) *Engine {
	f.t.Helper()
	e, err := Open(o)
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { e.Close() })
	return e
}

// write writes {"n": n} to ns/name as bearer b, creating it if prev is
// empty, and returns the revision's id.
func (f *collectFix) write(e *Engine, b, ns, name, prev string, n int) string {
	f.t.Helper()
	id, err := f.tryWrite(e, b, ns, name, prev, n)
	if err != nil {
		f.t.Fatalf("write %s/%s: %v", ns, name, err)
	}
	return id
}

func (f *collectFix) tryWrite(e *Engine, b, ns, name, prev string, n int) (string, error) {
	it := Item{Resource: name, IfMatch: prev, IfNoneMatch: prev == ""}
	op := "replace"
	if prev == "" {
		op = "add"
	}
	it.Steps = []Step{{Patches: []any{map[string]any{"op": op, "path": "", "value": map[string]any{"n": float64(n)}}}}}
	r, err := e.WriteResource(context.Background(), Request{NS: ns, Cred: Credentials{Bearer: b}}, it)
	if err != nil {
		return "", err
	}
	return r.Items[0].IDs[0], nil
}

// setUp creates keep and gone, written by admin and shared in both and by
// unique, last, in gone alone, and freezes gone.
func (f *collectFix) setUp(e *Engine) {
	f.t.Helper()
	ctx := context.Background()
	for _, ns := range []string{"keep", "gone"} {
		doc := map[string]any{"read": "public", "keys": []any{map[string]any{"kid": "k", "alg": "ed25519", "pub": f.keyPub, "can": []any{"*"}}}}
		if _, err := e.WriteConfig(ctx, Request{NS: ns, Cred: Credentials{Bearer: f.op}}, ConfigChange{IfNoneMatch: true, Patches: []any{map[string]any{"op": "add", "path": "", "value": doc}}}); err != nil {
			f.t.Fatal(err)
		}
	}
	f.xKeep = f.write(e, f.admin, "keep", "x", "", 1)
	f.xKeep = f.write(e, f.shared, "keep", "x", f.xKeep, 2)
	f.xGone = f.write(e, f.admin, "gone", "x", "", 1)
	f.xGone = f.write(e, f.shared, "gone", "x", f.xGone, 2)
	f.xGone = f.write(e, f.unique, "gone", "x", f.xGone, 3)
}

// freeze freezes gone and returns its head, the purge's precondition.
func (f *collectFix) freeze(e *Engine) string {
	f.t.Helper()
	ctx := context.Background()
	h, err := e.NamespaceHead(ctx, "gone", Credentials{Bearer: f.admin})
	if err != nil {
		f.t.Fatal(err)
	}
	r, err := e.WriteConfig(ctx, Request{NS: "gone", Cred: Credentials{Bearer: f.admin}}, ConfigChange{IfMatch: h.Config, Patches: []any{map[string]any{"op": "add", "path": "/frozen", "value": true}}})
	if err != nil {
		f.t.Fatal(err)
	}
	return r.NSID
}

func (f *collectFix) purge(e *Engine, head string) error {
	_, err := e.PurgeNamespace(context.Background(), Request{NS: "gone", Cred: Credentials{Bearer: f.admin}}, head, false)
	return err
}

// shared is what the database holds of a principal: its author's number
// (0 for none) and its grant's (0 for none, by the grant's id).
type sharedRows struct{ author, grant int64 }

func (f *collectFix) rows(e *Engine, sub, gid string) sharedRows {
	f.t.Helper()
	var r sharedRows
	id, err := ids.Parse(gid)
	if err != nil && gid != "" {
		f.t.Fatal(err)
	}
	if err := e.read(context.Background(), func(t *tx) error {
		// A name SQLite blanked is a BLOB, which the TEXT argument never
		// equals.
		if err := t.QueryRow(`SELECT author FROM authors WHERE name = ?`, sub).Scan(&r.author); err != nil && err != sql.ErrNoRows {
			t.must(err)
		}
		if gid != "" {
			if err := t.QueryRow(`SELECT ref FROM grants WHERE id = ?`, id[:]).Scan(&r.grant); err != nil && err != sql.ErrNoRows {
				t.must(err)
			}
		}
		return nil
	}); err != nil {
		f.t.Fatal(err)
	}
	return r
}

// countRows runs a COUNT(*) query.
func countRows(t *testing.T, e *Engine, q string, args ...any) int {
	t.Helper()
	var n int
	if err := e.read(context.Background(), func(t *tx) error {
		t.must(t.QueryRow(q, args...).Scan(&n))
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return n
}

// lastEntryBy checks that ns's last entry names principal sub as its
// author and records sub's grant, by rows that exist, and returns them.
func lastEntryBy(t *testing.T, e *Engine, ns, sub string) sharedRows {
	t.Helper()
	var r sharedRows
	var name, root sql.NullString
	if err := e.read(context.Background(), func(tx *tx) error {
		tx.must(tx.QueryRow(`SELECT l.author, l.grant_ref, a.name, g.root_sub FROM ns_log l
			LEFT JOIN authors a ON a.author = l.author LEFT JOIN grants g ON g.ref = l.grant_ref
			WHERE l.ns = ? ORDER BY l.seq DESC LIMIT 1`, tx.nsByName(ns).id).Scan(&r.author, &r.grant, &name, &root))
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if name.String != sub || root.String != sub {
		t.Fatalf("%s's last entry: author %d named %v, grant %d of %v; want both %s's", ns, r.author, name, r.grant, root, sub)
	}
	return r
}

// The purge removes what only the purged namespace referred to, keeps what
// another one does, and gives no number again; a write after it, by the
// removed principal, records rows of its own, also from a cache of the
// author's id kept from before the purge.
func TestPurgeCollectsAuthorsAndGrants(t *testing.T) {
	f := newCollectFix(t, pgtest.DB(t))
	e := f.open(f.opts())
	if !e.collects {
		t.Fatal("the schema records no namespace's authors")
	}
	f.setUp(e)
	head := f.freeze(e)
	before := map[string]sharedRows{}
	_, adminID := mustGrantID(t, f.admin)
	_, sharedID := mustGrantID(t, f.shared)
	for sub, gid := range map[string]string{"svc:admin": adminID, "svc:shared": sharedID, "svc:unique": f.uniqueID, "op:root": ""} {
		before[sub] = f.rows(e, sub, gid)
		if before[sub].author == 0 || gid != "" && before[sub].grant == 0 {
			t.Fatalf("%s before the purge: %+v", sub, before[sub])
		}
	}
	// unique is the last author and grant stored: the largest numbers, the
	// ones SQLite would give again.
	maxAuthor := countRows(t, e, `SELECT MAX(author) FROM authors`)
	maxGrant := countRows(t, e, `SELECT MAX(ref) FROM grants`)
	if int64(maxAuthor) != before["svc:unique"].author || int64(maxGrant) != before["svc:unique"].grant {
		t.Fatalf("unique's rows %+v aren't the last (%d, %d)", before["svc:unique"], maxAuthor, maxGrant)
	}
	var goneNS int64
	if err := e.read(context.Background(), func(t *tx) error { goneNS = t.nsByName("gone").id; return nil }); err != nil {
		t.Fatal(err)
	}

	if err := f.purge(e, head); err != nil {
		t.Fatal(err)
	}
	// Shared rows stay, unique's go: its name and its stored grant, with
	// its root sub.
	for sub, gid := range map[string]string{"svc:admin": adminID, "svc:shared": sharedID, "op:root": ""} {
		if now := f.rows(e, sub, gid); now != before[sub] {
			t.Errorf("%s after the purge: %+v, want %+v", sub, now, before[sub])
		}
	}
	if now := f.rows(e, "svc:unique", f.uniqueID); now != (sharedRows{}) {
		t.Errorf("svc:unique after the purge: %+v, want no rows", now)
	}
	if n := countRows(t, e, `SELECT COUNT(*) FROM grants WHERE root_sub = ?`, "svc:unique"); n != 0 {
		t.Errorf("%d grants of svc:unique stored after the purge", n)
	}
	if n := countRows(t, e, `SELECT COUNT(*) FROM ns_authors WHERE ns = ?`, goneNS) + countRows(t, e, `SELECT COUNT(*) FROM ns_grants WHERE ns = ?`, goneNS); n != 0 {
		t.Errorf("%d records of the purged namespace's authors and grants", n)
	}
	if !pgtest.Enabled() {
		// SQLite keeps the number, its name blanked.
		if n := countRows(t, e, `SELECT COUNT(*) FROM authors WHERE author = ? AND typeof(name) = 'blob'`, before["svc:unique"].author); n != 1 {
			t.Errorf("SQLite: unique's author row isn't blanked in place (%d)", n)
		}
	} else if n := countRows(t, e, `SELECT COUNT(*) FROM authors WHERE author = ?`, before["svc:unique"].author); n != 0 {
		t.Errorf("Postgres: unique's author row is still there")
	}

	// A cache of unique's id from before the purge, as another instance
	// or process may still hold: the write names the removed author, is
	// refused by the database, and runs again with its own row.
	e.ids.authors.Store("svc:unique", before["svc:unique"].author)
	e.ids.authorNames.Store(before["svc:unique"].author, "svc:unique")
	gen := e.ids.gen.Load()
	f.write(e, f.unique, "keep", "y", "", 1)
	if e.ids.gen.Load() == gen {
		t.Error("the write from a stale cache wasn't refused (the cache wasn't forgotten)")
	}
	got := lastEntryBy(t, e, "keep", "svc:unique")
	if got.author <= before["svc:unique"].author || got.grant <= before["svc:unique"].grant {
		t.Errorf("unique writes again as %+v; want numbers above the removed %+v", got, before["svc:unique"])
	}
	// keep's log serves it as unique's, under its grant.
	lg, err := e.NamespaceLog(context.Background(), "keep", "", "", 0, Credentials{})
	if err != nil {
		t.Fatal(err)
	}
	last := lg.Entries[len(lg.Entries)-1]
	if g, _ := last["grant"].(map[string]any); g == nil || g["id"] != f.uniqueID || g["sub"] != "svc:unique" {
		t.Errorf("keep's last entry serves grant %v, want %s of svc:unique", last["grant"], f.uniqueID)
	}
}

func mustGrantID(t *testing.T, bearer string) (*grant.Grant, string) {
	t.Helper()
	g, err := grant.Decode(bearer, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	return g, g.ID().String()
}

// The migration records the authors of the namespaces there are, and
// removes the authors and grants of namespaces purged before it.
func TestPurgeCollectMigration(t *testing.T) {
	path := pgtest.FreshDB(t)
	before := 39 // Postgres: 039_drop_revisions_rules
	if !pgtest.Enabled() {
		path = filepath.Join(t.TempDir(), "old.db")
		before = 37 // SQLite: 037_…
	}
	f := newCollectFix(t, path)
	o := f.opts()
	o.migrations = migrationsUpTo(t, before)
	old, err := Open(o)
	if err != nil {
		t.Fatal(err)
	}
	if old.collects {
		t.Fatal("the old schema records namespaces' authors")
	}
	f.setUp(old)
	_, sharedID := mustGrantID(t, f.shared)
	// Purged before the migration: unique's rows stay behind.
	if err := f.purge(old, f.freeze(old)); err != nil {
		t.Fatal(err)
	}
	if r := f.rows(old, "svc:unique", f.uniqueID); r.author == 0 || r.grant == 0 {
		t.Fatalf("the old purge removed unique's rows: %+v", r)
	}
	shared := f.rows(old, "svc:shared", sharedID)
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}

	e := f.open(f.opts())
	if !e.collects {
		t.Fatal("the migrated schema records no namespace's authors")
	}
	if r := f.rows(e, "svc:unique", f.uniqueID); r != (sharedRows{}) {
		t.Errorf("unique's rows after the migration: %+v, want none", r)
	}
	if r := f.rows(e, "svc:shared", sharedID); r != shared {
		t.Errorf("shared's rows after the migration: %+v, want %+v", r, shared)
	}
	// keep's authors are recorded: op:root (its config), admin and shared.
	if n := countRows(t, e, `SELECT COUNT(*) FROM ns_authors n JOIN namespaces s ON s.ns = n.ns WHERE s.name = 'keep'`); n != 3 {
		t.Errorf("keep records %d authors, want 3", n)
	}
	// A new grant is numbered above every one there was.
	f.write(e, f.unique, "keep", "y", "", 1)
	if got := lastEntryBy(t, e, "keep", "svc:unique"); got.grant <= shared.grant {
		t.Errorf("unique's new grant is numbered %d", got.grant)
	}
}

// Two instances on one Postgres database (D.8), whose author caches the
// tailer doesn't refresh during the test (TailInterval).
func collectInstances(t *testing.T) (*collectFix, *Engine, *Engine) {
	t.Helper()
	if !pgtest.Enabled() {
		t.Skip("Postgres only (PATCHLOG_TEST_PG)")
	}
	f := newCollectFix(t, pgtest.NewDB(t))
	a := f.open(f.opts())
	b := f.open(f.opts())
	f.setUp(a)
	// b has unique's author cached.
	f.xUnique = f.write(b, f.unique, "gone", "u", "", 1)
	return f, a, b
}

// holdCommit makes e's next transaction to commit wait before it does,
// until release is closed; inside is closed once it waits.
func holdCommit(e *Engine) (inside, release chan struct{}) {
	var hold atomic.Bool
	inside, release = make(chan struct{}), make(chan struct{})
	e.opt.BeforeCommit = func(context.Context) {
		if hold.CompareAndSwap(true, false) {
			close(inside)
			<-release
		}
	}
	hold.Store(true)
	return inside, release
}

// A write of another namespace reuses unique's author and grant while the
// purge that removes them waits to commit: it waits for the purge, finds
// the rows gone, and is written again with rows of its own.
func TestPGPurgeCollectWriteAfter(t *testing.T) {
	f, a, b := collectInstances(t)
	head := f.freeze(a)
	old := f.rows(a, "svc:unique", f.uniqueID)
	inside, release := holdCommit(a)
	purged := make(chan error, 1)
	go func() { purged <- f.purge(a, head) }()
	<-inside
	wrote := make(chan error, 1)
	go func() {
		_, err := f.tryWrite(b, f.unique, "keep", "y", "", 1)
		wrote <- err
	}()
	if !waitFor(5*time.Second, func() bool { return waiting(b) > 0 }) {
		t.Fatal("the write doesn't wait for the purge")
	}
	close(release)
	if err := <-purged; err != nil {
		t.Fatal(err)
	}
	if err := <-wrote; err != nil {
		t.Fatal(err)
	}
	got := lastEntryBy(t, b, "keep", "svc:unique")
	if got.author <= old.author || got.grant <= old.grant {
		t.Errorf("the write records %+v, want new rows above the removed %+v", got, old)
	}
	if n := countRows(t, b, `SELECT COUNT(*) FROM authors WHERE author = ?`, old.author) + countRows(t, b, `SELECT COUNT(*) FROM grants WHERE ref = ?`, old.grant); n != 0 {
		t.Errorf("the removed rows are back (%d)", n)
	}
}

// The write reuses unique's author and grant first and commits after the
// purge has begun: the purge waits for it and keeps the rows, which keep
// now refers to.
func TestPGPurgeCollectWriteBefore(t *testing.T) {
	f, a, b := collectInstances(t)
	head := f.freeze(a)
	old := f.rows(a, "svc:unique", f.uniqueID)
	inside, release := holdCommit(b)
	wrote := make(chan error, 1)
	go func() {
		_, err := f.tryWrite(b, f.unique, "keep", "y", "", 1)
		wrote <- err
	}()
	<-inside
	purged := make(chan error, 1)
	go func() { purged <- f.purge(a, head) }()
	if !waitFor(5*time.Second, func() bool { return waiting(a) > 0 }) {
		t.Fatal("the purge doesn't wait for the write")
	}
	close(release)
	if err := <-wrote; err != nil {
		t.Fatal(err)
	}
	if err := <-purged; err != nil {
		t.Fatal(err)
	}
	if got := lastEntryBy(t, a, "keep", "svc:unique"); got != old {
		t.Errorf("the write records %+v, want unique's rows %+v kept", got, old)
	}
	if now := f.rows(a, "svc:unique", f.uniqueID); now != old {
		t.Errorf("unique's rows after the purge: %+v, want %+v", now, old)
	}
}

// Another instance keeps unique's author id cached after the purge
// committed (its tailer hasn't run): its write names the removed row, is
// refused, and is written again with a row of its own.
func TestPGPurgeCollectStaleInstanceCache(t *testing.T) {
	f, a, b := collectInstances(t)
	old := f.rows(a, "svc:unique", f.uniqueID)
	if v, ok := b.ids.authors.Load("svc:unique"); !ok || v.(int64) != old.author {
		t.Fatalf("b caches unique as %v, want %d", v, old.author)
	}
	if err := f.purge(a, f.freeze(a)); err != nil {
		t.Fatal(err)
	}
	if v, ok := b.ids.authors.Load("svc:unique"); !ok || v.(int64) != old.author {
		t.Fatalf("b forgot unique's id before writing (%v): the test needs it cached", v)
	}
	f.write(b, f.unique, "keep", "y", "", 1)
	got := lastEntryBy(t, b, "keep", "svc:unique")
	if got.author <= old.author || got.grant <= old.grant {
		t.Errorf("b's write records %+v, want new rows above the removed %+v", got, old)
	}
	if v, _ := b.ids.authors.Load("svc:unique"); v != nil && v.(int64) == old.author {
		t.Errorf("b still caches the removed author %d", old.author)
	}
}
