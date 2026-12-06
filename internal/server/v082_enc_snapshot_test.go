package server

import (
	"context"
	"testing"
	"time"

	"github.com/middle-management/patchlog/internal/archive"
	"github.com/middle-management/patchlog/internal/ids"
	"github.com/middle-management/patchlog/internal/seal"
)

// v82encSnap seals the snapshot of ns/d at id under k (kid ns#1).
func v82encSnap(t *testing.T, k []byte, ns, id string, n float64) string {
	t.Helper()
	s, err := seal.SealSnapshot(k, ns+"#1", ns, "d", id, map[string]any{"n": n})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// v82encIDBytes is id as revisions.id stores it.
func v82encIDBytes(t *testing.T, id string) []byte {
	t.Helper()
	x, err := ids.Parse(id)
	if err != nil {
		t.Fatal(err)
	}
	return x[:]
}

// v82encRestore restores every archive of e.
func v82encRestore(t *testing.T, e *tenv) {
	t.Helper()
	reps, err := archive.Restore(context.Background(), e.e, archive.RestoreOptions{})
	if err != nil || len(reps) == 0 || !reps[0].Cleared {
		t.Fatalf("restore %+v %v", reps, err)
	}
	e.e.FlushCaches()
}

// v82encNotOffered expects 404 not_offered naming horizon (and last, ""
// for none) at ns/d's /rev/{id}, never a snapshot.
func v82encNotOffered(t *testing.T, e *tenv, what, ns, id, horizon, last string) {
	t.Helper()
	r := e.get("/r/" + ns + "/d/rev/" + id)
	expectCode(t, r, 404, "not_offered")
	if l, _ := r.Obj()["last"].(string); r.Str("horizon") != horizon || l != last || isJOSE(r) {
		t.Fatalf("%s: %s, want horizon %s last %q", what, r.Body, horizon, last)
	}
}

// E2E-5 (§7.1 End-to-end namespaces, HTTP-68; scenario 71): a stored
// snapshot is served at its revision, also after an archive restore, and
// no longer once a later prune moves the horizon, to a revision below it
// too: /rev/{H1} is then 404 not_offered naming the new horizon, never
// the old snapshot.
func TestV082SnapshotEndsAtLowerPrune(t *testing.T) {
	t.Parallel()
	e, path := newE3Env(t)
	e.mkNS("e", e2eDoc(map[string]any{"read": "public"}))
	k := seal.NewKey()
	d1 := e.e3Write(k, "e", "d", "", addRoot(map[string]any{"n": 1.0}))
	d2 := e.e3Write(k, "e", "d", d1, ops(op("replace", "/n", 2.0)))
	d3 := e.e3Write(k, "e", "d", d2, ops(op("replace", "/n", 3.0)))
	d4 := e.e3Write(k, "e", "d", d3, ops(op("replace", "/n", 4.0)))
	e.clock.Advance(10 * time.Minute)
	s3 := v82encSnap(t, k, "e", d3, 3)
	expect(t, e.prune("e", "d", map[string]any{"horizon": d3, "snapshot": s3}, "admin"), 200)
	served := func(what, id, snap string) {
		t.Helper()
		if r := e.get("/r/e/d/rev/" + id); r.Code != 200 || string(r.Body) != snap || !isJOSE(r) {
			t.Fatalf("%s: %d %s", what, r.Code, r.Body)
		}
	}
	served("/rev/{H1}", d3, s3)
	// A restore keeps it: the log is whole again, the snapshot stays.
	v82encRestore(t, e)
	served("/rev/{H1} after the restore", d3, s3)
	v82encNotOffered(t, e, "/rev/{d2} after the restore", "e", d2, "", "")
	// A prune at a lower revision moves the horizon: the older snapshot
	// ends.
	e.clock.Advance(10 * time.Minute)
	s2 := v82encSnap(t, k, "e", d2, 2)
	expect(t, e.prune("e", "d", map[string]any{"horizon": d2, "snapshot": s2}, "admin"), 200)
	served("/rev/{h2}", d2, s2)
	v82encNotOffered(t, e, "/rev/{H1} after the lower prune", "e", d3, d2, "")
	v82encNotOffered(t, e, "/rev/{d4}", "e", d4, d2, "")
	expectCode(t, e.get("/r/e/d/rev/"+d1), 410, "pruned")
	db, pg := v0261DB(t, path)
	if n := v0261Count(t, db, pg, `SELECT COUNT(*) FROM e2e_snapshots`); n != 1 {
		t.Fatalf("%d snapshots stored", n)
	}
	// A purge ends every snapshot.
	expect(t, e.purge("e", "d", d4, "admin"), 204)
	if r := e.get("/r/e/d/rev/" + d2); r.Code != 410 || r.Str("code") != "gone" || isJOSE(r) {
		t.Fatalf("/rev/{h2} after the purge: %d %s", r.Code, r.Body)
	}
	if n := v0261Count(t, db, pg, `SELECT COUNT(*) FROM e2e_snapshots`); n != 0 {
		t.Fatalf("%d snapshots after the purge", n)
	}
}

// E2E-5 at a tombstone horizon (§E.3.1): the snapshot stored at T is
// served at its parent P until a later prune moves the horizon, below T
// too; then /rev/{P} is not_offered, and /rev/{T} stays T's 410.
func TestV082TombstoneSnapshotEndsAtLowerPrune(t *testing.T) {
	t.Parallel()
	e, _ := newE3Env(t)
	e.mkNS("e", e2eDoc(map[string]any{"read": "public"}))
	k := seal.NewKey()
	g := e.e3Write(k, "e", "d", "", addRoot(map[string]any{"n": 0.0}))
	p0 := e.e3Write(k, "e", "d", g, ops(op("replace", "/n", 1.0)))
	p := e.e3Write(k, "e", "d", p0, ops(op("replace", "/n", 2.0)))
	tomb := e.del("e", "d", p)
	l := etagOf(e.writeAs("e", "d", tomb, "[]", "alice")) // a restore
	e.clock.Advance(10 * time.Minute)
	sp := v82encSnap(t, k, "e", p, 2)
	expect(t, e.prune("e", "d", map[string]any{"horizon": tomb, "snapshot": sp}, "admin"), 200)
	if r := e.get("/r/e/d/rev/" + p); r.Code != 200 || string(r.Body) != sp {
		t.Fatalf("/rev/{P}: %d %s", r.Code, r.Body)
	}
	v82encRestore(t, e)
	if r := e.get("/r/e/d/rev/" + p); r.Code != 200 || string(r.Body) != sp {
		t.Fatalf("/rev/{P} after the restore: %d %s", r.Code, r.Body)
	}
	e.clock.Advance(10 * time.Minute)
	s0 := v82encSnap(t, k, "e", p0, 1)
	expect(t, e.prune("e", "d", map[string]any{"horizon": p0, "snapshot": s0}, "admin"), 200)
	v82encNotOffered(t, e, "/rev/{P} after the lower prune", "e", p, p0, "")
	v82encNotOffered(t, e, "/rev/{l}", "e", l, p0, "")
	v82encTombstone(t, e, "the tombstone", "e", "d", tomb, p)
	if r := e.get("/r/e/d/rev/" + p0); r.Code != 200 || string(r.Body) != s0 {
		t.Fatalf("/rev/{h2}: %d %s", r.Code, r.Body)
	}
}

// E2E-14, E2E-5 (§7.1, §7.6): a branch serves a base's stored snapshot at
// the revision it stands for whatever the branch wrote since; a prune in
// the branch touches no row of the base; and the base's later prune ends
// the snapshot through the branch too.
func TestV082BranchReadsBaseSnapshot(t *testing.T) {
	t.Parallel()
	e, path := newE3Env(t)
	e.mkNS("e", e2eDoc(map[string]any{"read": "public"}))
	k := seal.NewKey()
	d1 := e.e3Write(k, "e", "d", "", addRoot(map[string]any{"n": 1.0}))
	d2 := e.e3Write(k, "e", "d", d1, ops(op("replace", "/n", 2.0)))
	d3 := e.e3Write(k, "e", "d", d2, ops(op("replace", "/n", 3.0)))
	e.clock.Advance(10 * time.Minute)
	s2 := v82encSnap(t, k, "e", d2, 2)
	expect(t, e.prune("e", "d", map[string]any{"horizon": d2, "snapshot": s2}, "admin"), 200)
	expect(t, e.branch("e", map[string]any{"name": "eb"}, "alice"), 201)
	kb := seal.NewKey()
	b1 := etagOf(e.writeAs("eb", "d", d3, sealed(t, kb, "eb#1", "eb", "d", d3, ops(op("replace", "/n", 4.0))), "alice"))
	b2 := etagOf(e.writeAs("eb", "d", b1, sealed(t, kb, "eb#1", "eb", "d", b1, ops(op("replace", "/n", 5.0))), "alice"))
	b3 := etagOf(e.writeAs("eb", "d", b2, sealed(t, kb, "eb#1", "eb", "d", b2, ops(op("replace", "/n", 6.0))), "alice"))
	through := func(what string) {
		t.Helper()
		if r := e.get("/r/eb/d/rev/" + d2); r.Code != 200 || string(r.Body) != s2 || !isJOSE(r) {
			t.Fatalf("%s: the base's snapshot through the branch: %d %s", what, r.Code, r.Body)
		}
	}
	through("after the branch wrote past it")
	// A prune in the branch checks its snapshot and moves nothing (§8.6):
	// the base's row stays, and the branch stores none.
	e.clock.Advance(10 * time.Minute)
	pr := e.prune("eb", "d", map[string]any{"horizon": b2, "snapshot": v82encSnap(t, kb, "eb", b2, 5)}, "admin")
	expect(t, pr, 200)
	if pr.Str("horizon") != d2 {
		t.Fatalf("the branch's prune: %s, want the base's horizon %s", pr.Body, d2)
	}
	through("after the branch's prune")
	if r := e.get("/r/e/d/rev/" + d2); r.Code != 200 || string(r.Body) != s2 {
		t.Fatalf("the base's own /rev/{H}: %d %s", r.Code, r.Body)
	}
	v82encNotOffered(t, e, "the branch's own revision", "eb", b3, d2, "")
	db, pg := v0261DB(t, path)
	if n := v0261Count(t, db, pg, `SELECT COUNT(*) FROM e2e_snapshots`); n != 1 {
		t.Fatalf("%d snapshots stored", n)
	}
	// The base's later prune moves its horizon: its snapshot at d2 ends,
	// through the branch as well.
	d4 := e.e3Write(k, "e", "d", d3, ops(op("replace", "/n", 7.0)))
	e.clock.Advance(10 * time.Minute)
	s3 := v82encSnap(t, k, "e", d3, 3)
	expect(t, e.prune("e", "d", map[string]any{"horizon": d3, "snapshot": s3}, "admin"), 200)
	for _, ns := range []string{"e", "eb"} {
		if r := e.get("/r/" + ns + "/d/rev/" + d2); r.Code != 410 || r.Str("code") != "pruned" || isJOSE(r) {
			t.Fatalf("%s: /rev/{d2} after the base's later prune: %d %s", ns, r.Code, r.Body)
		}
		if r := e.get("/r/" + ns + "/d/rev/" + d3); r.Code != 200 || string(r.Body) != s3 {
			t.Fatalf("%s: /rev/{d3}: %d %s", ns, r.Code, r.Body)
		}
	}
	v82encNotOffered(t, e, "the base's head", "e", d4, d3, "")
}
