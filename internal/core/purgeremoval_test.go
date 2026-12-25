package core

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/middle-management/patchlog/internal/ids"
	"github.com/middle-management/patchlog/internal/keystore"
	"github.com/middle-management/patchlog/internal/pgtest"
	"github.com/middle-management/patchlog/internal/seal"
)

// contentRows counts the rows of every table that holds namespaces'
// content or what derives from it.
func contentRows(t *testing.T, e *Engine) map[string]int {
	t.Helper()
	list := `SELECT name FROM sqlite_master WHERE type = 'table'`
	if e.pg {
		list = `SELECT table_name FROM information_schema.tables WHERE table_schema = current_schema()`
	}
	rows, err := e.db.Query(list)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var tables []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		switch {
		case strings.Contains(s, "migrat"), strings.HasPrefix(s, "sqlite_"):
		case s == "namespaces", s == "cdn_repurge", s == "ref_floors", s == "cache_gen", s == "rate_buckets", s == "read_judged":
			// Kept, or not a namespace's.
		default:
			tables = append(tables, s)
		}
	}
	out := map[string]int{}
	for _, s := range tables {
		q := `SELECT COUNT(*) FROM ` + s
		if s == "authors" && !e.pg {
			q += ` WHERE typeof(name) = 'text'` // others are removed (collectShared)
		}
		var n int
		if err := e.db.QueryRow(q).Scan(&n); err != nil {
			t.Fatal(err)
		}
		out[s] = n
	}
	return out
}

// §8.5: a namespace and its base, purged and queued together, are removed
// a step at a time, across a restart, and leave every table and the blob
// files as they were before the two were made. Shared bytes another
// namespace names stay.
func TestPurgeRemovedInSteps(t *testing.T) {
	t.Parallel()
	for _, level := range []string{"none", "at-rest", "sealed"} {
		t.Run(level, func(t *testing.T) {
			t.Parallel()
			url, dir := pgtest.DB(t), t.TempDir()
			if !pgtest.Enabled() {
				url = t.TempDir() + "/p.db"
			}
			ks, err := keystore.New(keystore.Generate())
			if err != nil {
				t.Fatal(err)
			}
			step := func(o *Options) { removeByHand(o); o.KeyStore = ks; o.BlobSweepInterval = -1 }
			e := openInstance(t, url, dir, step)
			ctx := context.Background()
			mkNS(t, e, "keep", map[string]any{"read": "public"})
			shared := []byte("bytes both name")
			uploadAndAttach(t, e, "keep", "s", shared)
			before, files := contentRows(t, e), countFiles(t, blobRoot(e))

			doc := map[string]any{}
			if level != "none" {
				doc["encryption"] = map[string]any{"level": level}
			}
			mkNS(t, e, "base", doc)
			r := Request{NS: "base", Cred: Credentials{Author: "only-here"}}
			// Sealed namespaces take a fresh nonce in every document.
			item := func(name string, doc map[string]any) Item {
				it := createItem(name, doc)
				if level == "sealed" {
					st := &it.Steps[0]
					st.Patches = append(st.Patches.([]any), map[string]any{"op": "add", "path": "/$nonce", "value": seal.NewNonce()})
				}
				return it
			}
			write := func(ns string, items ...Item) *WriteResult {
				t.Helper()
				r := r
				if r.NS = ns; items[0].Resource == "s" || items[0].Resource == "own" {
					r.Cred = who.Cred // who uploaded their blobs
				}
				res, err := e.Batch(ctx, r, items, nil, nil, false)
				if err != nil {
					t.Fatal(err)
				}
				return res
			}
			for i := range 9 {
				var items []Item
				for j := range 50 {
					items = append(items, item(fmt.Sprintf("r%d", 50*i+j), map[string]any{"n": 1.0}))
				}
				write("base", items...)
			}
			for name, data := range map[string][]byte{"s": shared, "own": []byte("bytes of base alone")} {
				blob := map[string]any{"$blob": uploadBlob(t, e, "base", name, data), "type": "text/plain", "size": float64(len(data))}
				write("base", item(name, map[string]any{"b": blob}))
			}
			uploadBlob(t, e, "base", "pending", []byte("never attached"))
			rev := write("base", item("x", map[string]any{"n": 1.0})).Items[0].IDs[0]
			if _, err := e.CreateBranch(ctx, r, BranchRequest{Name: "branch", IfNoneMatch: true}); err != nil {
				t.Fatal(err)
			}
			// The branch's rows point at the base's revision.
			if _, err := e.Purge(ctx, r, "x", rev, false); err != nil {
				t.Fatal(err)
			}
			write("branch", item("y", map[string]any{"n": 1.0}))
			if level == "sealed" {
				// Its sealed forms are stored as they are read.
				if b, err := e.OpenSealedBlob(ctx, "base", "s", ids.Blob("text/plain", "", shared).String(), "1", Credentials{}); err != nil {
					t.Fatal(err)
				} else if n := contentRows(t, e)["blob_epochs"]; b.Status != 200 || n == 0 {
					t.Fatalf("status %d, %d sealed blobs", b.Status, n)
				}
				for _, name := range []string{"r1", "s", "own"} {
					if _, err := e.ResourceRev(ctx, "base", name, headOf(t, e, "base", name), Credentials{}); err != nil {
						t.Fatal(err)
					}
				}
			}
			if n := v091Rows(t, e, "base")["sealed"]; (n > 0) != (level == "sealed") {
				t.Fatalf("%d sealed rows", n)
			}
			v091PurgeNS(t, e, "branch")
			head := v091PurgeNS(t, e, "base")
			if v091Rows(t, e, "base")["revisions"] < 450 {
				t.Fatal("the purge removed the rows itself")
			}

			// A step per transaction; the job stops after five.
			e.removalTurn = 1
			stop, cancel := context.WithCancel(ctx)
			defer cancel()
			commits := 0
			e.opt.BeforeCommit = func(context.Context) {
				if commits++; commits > 5 {
					cancel()
				}
			}
			if _, err := e.RemovePurged(stop); !errors.Is(err, context.Canceled) {
				t.Fatalf("stopped: %v", err)
			}
			_, err = e.ResourceHead(ctx, "base", "r1", Credentials{})
			v091Gone(t, "half removed", err, head)
			if err := e.Close(); err != nil {
				t.Fatal(err)
			}

			e = openInstance(t, url, dir, step)
			e.removalTurn = 1
			removePurged(t, e, 1) // the branch, newer, was done
			removePurged(t, e, 0)
			after := contentRows(t, e)
			for table, n := range before {
				if after[table] != n {
					t.Errorf("%s: %d rows, %d before", table, after[table], n)
				}
			}
			if n := countFiles(t, blobRoot(e)); n != files {
				t.Errorf("%d blob files, %d before", n, files)
			}
			_, err = e.ResourceHead(ctx, "base", "r1", Credentials{})
			v091Gone(t, "removed", err, head)
		})
	}
}

// Writes of another namespace take their turn during a removal. (On
// Postgres they never wait for it: it locks its own namespace alone.)
func TestWritesDuringRemoval(t *testing.T) {
	t.Parallel()
	if pgtest.Enabled() {
		t.Skip("SQLite only")
	}
	e := openInstance(t, pgtest.DB(t), t.TempDir(), removeByHand)
	mkNS(t, e, "big", map[string]any{})
	mkNS(t, e, "other", map[string]any{})
	r := who
	r.NS = "big"
	for i := range 20 {
		var items []Item
		for j := range 50 {
			items = append(items, createItem(fmt.Sprintf("r%d-%d", i, j), map[string]any{"n": 1.0}))
		}
		if _, err := e.Batch(context.Background(), r, items, nil, nil, false); err != nil {
			t.Fatal(err)
		}
	}
	v091PurgeNS(t, e, "big")
	e.removalTurn = 1
	done := make(chan error, 1)
	go func() {
		_, err := e.RemovePurged(context.Background())
		done <- err
	}()
	// The removal takes some 15 transactions, a write between each two.
	for n := 0; ; n++ {
		if _, err := put(e, "other", fmt.Sprintf("w%d", n), "", 1); err != nil {
			t.Fatal(err)
		}
		select {
		case err := <-done:
			if err != nil || n < 5 {
				t.Fatalf("%d writes during the removal: %v", n, err)
			}
			return
		default:
		}
	}
}

// The loop removes a purged namespace without being asked, one left by an
// earlier run too.
func TestRemovalLoop(t *testing.T) {
	t.Parallel()
	url, dir := pgtest.DB(t), t.TempDir()
	if !pgtest.Enabled() {
		url = t.TempDir() + "/l.db"
	}
	e := openInstance(t, url, dir, removeByHand)
	mkNS(t, e, "one", map[string]any{})
	mkNS(t, e, "two", map[string]any{})
	for _, ns := range []string{"one", "two"} {
		if _, err := put(e, ns, "x", "", 1); err != nil {
			t.Fatal(err)
		}
	}
	v091PurgeNS(t, e, "one")
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	e = openInstance(t, url, dir, func(o *Options) { o.RemovalInterval = time.Hour })
	left := func() int { return countRows(t, e, `SELECT COUNT(*) FROM purge_removals`) }
	if !waitFor(10*time.Second, func() bool { return left() == 0 }) {
		t.Fatal("one isn't removed at the start")
	}
	v091PurgeNS(t, e, "two")
	if !waitFor(10*time.Second, func() bool { return left() == 0 }) {
		t.Fatal("two isn't removed after its purge")
	}
	if n := countRows(t, e, `SELECT COUNT(*) FROM revisions`); n != 0 {
		t.Fatalf("%d revisions left", n)
	}
}

// What looks across namespaces leaves out one being removed: a forced
// purge of the last copy of a referenced schema revision breaks the
// reference at once, the deployment's first entry is another's, and the
// sweep of pending uploads passes over its own.
func TestRemovingNamespaceNotRead(t *testing.T) {
	t.Parallel()
	s := newSchemaEnv(t, removeByHand)
	ctx := context.Background()
	s.mkNS("schemas")
	lib := s.put("schemas", "lib", "", map[string]any{"$schema": "https://json-schema.org/draft/2020-12/schema", "type": "object"})
	uploadBlob(t, s.e, "schemas", "pending", []byte("never attached"))
	s.now.Add(int64(48 * time.Hour / time.Millisecond))
	s.mkNS("docs")
	first := s.now.Load()
	ref := "/r/schemas/lib/rev/" + lib
	s.put("docs", "a", "", map[string]any{"$schema": ref})
	v091Freeze(t, s.e, "schemas")
	h, err := s.e.NamespaceHead(ctx, "schemas", Credentials{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.e.PurgeNamespace(ctx, s.req("schemas"), h.Head, false); status(err) != 409 {
		t.Fatalf("purging the last copy: %v, want 409", err)
	}
	if _, err := s.e.PurgeNamespace(ctx, s.req("schemas"), h.Head, true); err != nil {
		t.Fatal(err)
	}
	check := func(when string) {
		t.Helper()
		if err := s.e.read(ctx, func(t *tx) error {
			for _, q := range t.possiblyReferenced() {
				if q == ref && len(t.copyRows(mustID(lib), "lib")) != 0 {
					return errors.New("the purged copy is still found")
				}
			}
			var ms int64
			t.must(t.QueryRow(firstEntrySQL).Scan(&ms))
			if ms != first {
				return fmt.Errorf("first entry at %d, want %d", ms, first)
			}
			return nil
		}); err != nil {
			t.Errorf("%s: %v", when, err)
		}
		if n, err := s.e.SweepBlobs(ctx); n != 0 || err != nil {
			t.Errorf("%s: swept %d pending uploads: %v", when, n, err)
		}
	}
	check("before the removal")
	removePurged(t, s.e, 1)
	check("after it")
}
