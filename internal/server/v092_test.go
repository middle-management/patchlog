package server

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/middle-management/patchlog/internal/core"
)

// nsAt is GET /ns/{ns}/rev/{nsID}/r/{name}.
func (e *tenv) nsAt(ns, nsID, name string, q ...req) *resp {
	e.t.Helper()
	r := req{method: "GET", path: "/ns/" + ns + "/rev/" + nsID + "/r/" + name}
	if len(q) > 0 {
		r.bearer, r.hdr = q[0].bearer, q[0].hdr
	}
	return e.do(r)
}

func cacheTags(r *resp) []string { return strings.Split(r.H.Get("Cache-Tag"), ",") }

// Spec v0.92 §7.4 (HTTP-84): GET /ns/{ns}/rev/{ns_id}/r/{name} answers as
// that revision's /heads row: a 302 to the head's /rev/{id} with its ETag,
// immutable; a tombstone's 410 as at its /rev/{id}; a purge's 410, long,
// never 302, also for a name purged before ns_id; a 404, short, for a name
// without a row or an ns_id not in the namespace's own chain. Tagged
// r:{ns}/{name} and heads:{ns}, which a resource purge sends; a pruned
// target keeps its 302 (scenario 118).
func TestV092ResourceAtRevision(t *testing.T) {
	t.Parallel()
	rec := &recPurger{}
	e := newEnv(t, func(o *core.Options) { o.Purger = rec })
	e.mkNS("pub", map[string]any{"read": "public"})
	d1 := e.create("pub", "derby", map[string]any{"n": 1})
	gone := e.create("pub", "gone", map[string]any{"n": 1})
	tomb := e.create("pub", "tomb", map[string]any{"n": 1})
	n1 := e.nsHead("pub")
	d2 := e.appendRev("pub", "derby", d1, ops(op("replace", "/n", 2)))
	tid := e.del("pub", "tomb", tomb)
	expect(t, e.purge("pub", "gone", gone, "alice"), 204)
	n2 := e.nsHead("pub")

	r := e.nsAt("pub", n1, "derby")
	expect(t, r, 302)
	if r.H.Get("Location") != "/r/pub/derby/rev/"+d1 || etagOf(r) != d1 || r.H.Get("Cache-Control") != ccImmutable {
		t.Fatalf("as of n1: %v", r.H)
	}
	if tags := cacheTags(r); !slices.Contains(tags, "r:pub/derby") || !slices.Contains(tags, "heads:pub") || !slices.Contains(tags, "ns:pub") {
		t.Fatalf("tags %v", tags)
	}
	if r := e.nsAt("pub", n2, "derby"); r.Code != 302 || r.H.Get("Location") != "/r/pub/derby/rev/"+d2 {
		t.Fatalf("as of n2: %d %v", r.Code, r.H)
	}
	// A tombstone: as at its /rev/{id}.
	r = e.nsAt("pub", n2, "tomb")
	want := e.get("/r/pub/tomb/rev/" + tid)
	if r.Code != 410 || string(r.Body) != string(want.Body) || etagOf(r) != tid || r.H.Get("Cache-Control") != want.H.Get("Cache-Control") {
		t.Fatalf("tombstone: %d %s %v, want %d %s %v", r.Code, r.Body, r.H, want.Code, want.Body, want.H)
	}
	if r := e.nsAt("pub", n1, "tomb"); r.Code != 302 {
		t.Fatalf("tomb before its delete: %d", r.Code)
	}
	// Purged: 410 at every ns_id it had a row at, long; never 302.
	for _, at := range []string{n1, n2} {
		r := e.nsAt("pub", at, "gone")
		expectCode(t, r, 410, "gone")
		if r.H.Get("Cache-Control") != ccLong {
			t.Fatalf("purged: Cache-Control %q", r.H.Get("Cache-Control"))
		}
	}
	// No row, or an ns_id not in the chain: 404, short.
	for _, path := range [][2]string{{n1, "never"}, {d1, "derby"}} {
		r := e.nsAt("pub", path[0], path[1])
		expectCode(t, r, 404, "not_found")
		if r.H.Get("Cache-Control") != ccShort {
			t.Fatalf("404: Cache-Control %q", r.H.Get("Cache-Control"))
		}
	}
	expect(t, e.nsAt("pub", "not-an-id", "derby"), 400)

	// Pruned past the head as of n1: still 302, the target 410 pruned.
	e.clock.Advance(time.Hour) // past the retry window, which a prune keeps
	d3 := e.appendRev("pub", "derby", d2, ops(op("replace", "/n", 3)))
	expect(t, e.prune("pub", "derby", map[string]any{"horizon": d3}, "alice"), 200)
	if r := e.nsAt("pub", n1, "derby"); r.Code != 302 || r.H.Get("Location") != "/r/pub/derby/rev/"+d1 {
		t.Fatalf("pruned: %d %v", r.Code, r.H)
	}
	expect(t, e.get("/r/pub/derby/rev/"+d1), 410)

	// A purge of derby sends both tags, and the URL is 410 at once.
	rec.take()
	expect(t, e.purge("pub", "derby", d3, "alice"), 204)
	if calls := rec.take(); !purged(calls, "r:pub/derby") || !purged(calls, "heads:pub") {
		t.Fatalf("purge tags %v", calls)
	}
	expectCode(t, e.nsAt("pub", n1, "derby"), 410, "gone")
}

// Scenario 119 (§7.4, §7.6): in a branch, a name read through answers
// under the branch, with the base's head as of the branch's at; an ns_id
// of the base's chain asked of the branch is 404.
func TestV092ResourceAtBranch(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.mkNS("matches", map[string]any{})
	d1 := e.create("matches", "derby", map[string]any{"n": 1})
	baseAt := e.nsHead("matches")
	expect(t, e.branch("matches", map[string]any{"name": "matches-r7"}, "alice"), 201)
	e.appendRev("matches", "derby", d1, ops(op("replace", "/n", 2)))
	bAt := e.nsHead("matches-r7")
	r := e.nsAt("matches-r7", bAt, "derby")
	if r.Code != 302 || r.H.Get("Location") != "/r/matches-r7/derby/rev/"+d1 {
		t.Fatalf("read through: %d %s %v", r.Code, r.Body, r.H)
	}
	expect(t, e.get(r.H.Get("Location")), 200)
	expectCode(t, e.nsAt("matches-r7", baseAt, "derby"), 404, "not_found")
}

// Scenarios 102 and 117 (§7.4, §7.9 Answers, §6.4.1, §C.5, §9): one of
// the resource's URLs. A partial reader is answered in place: its visible
// head a 302 under /r/, a hidden one exactly as that head's /rev/{id}
// (404), as a name without a row; a grant fixed to derby reads derby
// there, other names 404, /heads 403. Neither a view cookie nor a
// /r/{ns}/{name} cookie covers the URL; a grant in Authorization is
// no-store at the CDN.
func TestV092ResourceAtReaders(t *testing.T) {
	t.Parallel()
	w := newV75s(t, v75sOpts{})
	w.seed(nil, nil, []string{"derby", "secret"})
	n := w.nsHead("matches", w.admin)
	li := w.li()
	secret := w.head("matches", "secret", w.admin)
	r := w.nsAt("matches", n, "secret", req{bearer: li})
	want := w.get("/r/matches/secret/rev/"+secret, li)
	if r.Code != 404 || want.Code != 404 || string(r.Body) != string(want.Body) || r.H.Get("Cache-Control") != want.H.Get("Cache-Control") {
		t.Fatalf("hidden: %d %s %v, want %d %s %v", r.Code, r.Body, r.H, want.Code, want.Body, want.H)
	}
	if nr := w.nsAt("matches", n, "never", req{bearer: li}); nr.Code != 404 || string(nr.Body) != string(r.Body) {
		t.Fatalf("no row: %d %s", nr.Code, nr.Body)
	}
	derby := w.head("matches", "derby", w.admin)
	r = w.nsAt("matches", n, "derby", req{bearer: li})
	if r.Code != 302 || r.H.Get("Location") != "/r/matches/derby/rev/"+derby {
		t.Fatalf("visible: %d %s %v", r.Code, r.Body, r.H)
	}
	if cdn := r.H.Get("CDN-Cache-Control"); cdn != "no-store" {
		t.Fatalf("CDN-Cache-Control %q with a grant in Authorization", cdn)
	}
	c, _ := w.cookie(li)
	expect(t, w.nsAt("matches", n, "derby", req{hdr: cookieHdr(c)}), 401)

	fixed := w.grant(w.k, "user:f", []string{"matches"}, []string{"read"}, map[string]any{"rules": []any{map[string]any{"op": "test", "path": "/resource", "value": "derby"}}})
	expect(t, w.nsAt("matches", n, "derby", req{bearer: fixed}), 302)
	expectCode(t, w.nsAt("matches", n, "secret", req{bearer: fixed}), 404, "not_found")
	expect(t, w.get("/ns/matches/rev/"+n+"/heads", fixed), 403)
	ex := w.do(req{method: "POST", path: "/edge-grants", bearer: fixed})
	expect(t, ex, 200)
	fc := edgeCookies(t, ex)["/r/matches/derby"]
	if fc == nil {
		t.Fatalf("no /r/matches/derby cookie: %s", ex.Body)
	}
	expect(t, w.nsAt("matches", n, "derby", req{hdr: cookieHdr(fc)}), 401)
	expect(t, w.get("/r/matches/derby", "") /* no credentials */, 401)
}

// A reader judged per revision (rules on /doc) is judged on the revision
// the row names: the same name passes at one ns_id and is hidden at
// another (§6.4.1, §C.2 item 5).
func TestV092ResourceAtJudgedOnTheRow(t *testing.T) {
	t.Parallel()
	w := newV75s(t, v75sOpts{})
	g := w.grant(w.k, "user:t", []string{"matches"}, []string{"read"}, map[string]any{"rules": []any{v87TeamA}})
	w.v87Doc("matches", "doc", map[string]any{"team": "a"})
	n1 := w.nsHead("matches", w.admin)
	w.v87Doc("matches", "doc", map[string]any{"team": "b"})
	n2 := w.nsHead("matches", w.admin)
	expect(t, w.nsAt("matches", n1, "doc", req{bearer: g}), 302)
	expectCode(t, w.nsAt("matches", n2, "doc", req{bearer: g}), 404, "not_found")
}

// Spec v0.92 §7.2 (HTTP-7, scenario 114): the retry lookup reaches back at
// least over the retry window and may stop there; a retry beyond its
// reach is never applied twice. This one reaches the resource's whole log
// in the namespace written: an old retry, the head moved on since, is
// still 200 with the entry as first recorded, never 201.
func TestV092RetryLookupReach(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.mkNS("matches", map[string]any{})
	p := e.create("matches", "derby", map[string]any{"items": []any{}}, "alice")
	add := ops(op("add", "/items/-", "x"))
	first := e.write("PATCH", "matches", "derby", p, add, "alice")
	expect(t, first, 201)
	id := etagOf(first)
	e.appendRev("matches", "derby", id, ops(op("add", "/items/-", "y")), "alice")
	e.clock.Advance(24 * time.Hour) // far past the retry window
	r := e.write("PATCH", "matches", "derby", p, add, "alice")
	if r.Code != 200 || etagOf(r) != id {
		t.Fatalf("old retry: %d %s, want 200 with %s", r.Code, r.Body, id)
	}
	if doc := e.doc("matches", "derby"); len(doc["items"].([]any)) != 2 {
		t.Fatalf("doc %v: applied twice", doc)
	}
	// Another principal's identical set is a new write: 412.
	expect(t, e.write("PATCH", "matches", "derby", p, add, "bob"), 412)
}

// Scenario 113 (§8.5 Answers afterwards, §C.2 item 1, §C.8): public old,
// purged → a bearer that can't be parsed is 401, one over rulesPerGrant
// 413, the request-shape error first; no credentials, an expired grant
// or one naming another namespace get the 410. Before the purge, the
// public namespace ignored the unusable grant (§7).
func TestV092PurgedGrantShapeFirst(t *testing.T) {
	t.Parallel()
	e := newAuthEnv(t)
	star := newKey("star")
	e.mkNS("old", map[string]any{"read": "public", "keys": []any{star.entry("*")}})
	all := []string{"read", "create", "config", "purge-ns"}
	admin := e.grant(star, "user:admin", []string{"old"}, all)
	expect(t, e.do(req{method: "PATCH", path: "/r/old/x", ifNoneMatch: "*", body: ops(op("add", "", map[string]any{})), bearer: admin, ct: jsonPatchType}), 201)
	expect(t, e.get("/r/old/x", "not a grant"), 302)
	head := e.purgeNSAs("old", admin)
	var many []any
	for i := 0; i < 40; i++ {
		many = append(many, map[string]any{"op": "test", "path": "/resource", "schema": map[string]any{"type": "string"}})
	}
	expectCode(t, e.get("/r/old/x", "not a grant"), 401, "unauthenticated")
	expectCode(t, e.get("/r/old/x", e.grant(star, "user:a", []string{"old"}, all, map[string]any{"rules": many})), 413, "limit")
	for who, bearer := range map[string]string{
		"none":     "",
		"expired":  e.grant(star, "user:a", []string{"old"}, all, map[string]any{"exp": e.clock.Now().Add(-time.Minute).Format(time.RFC3339)}),
		"other ns": e.grant(star, "user:a", []string{"matches"}, all),
	} {
		r := e.get("/r/old/x", bearer)
		if r.Code != 410 || r.Str("code") != "purged" || r.Str("head") != head {
			t.Errorf("%s: %d %s, want 410 purged", who, r.Code, r.Body)
		}
	}
}
