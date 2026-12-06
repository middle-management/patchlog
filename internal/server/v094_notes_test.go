package server

import (
	"testing"
)

// Spec v0.94 §6.2, §7, §8.5 (Grant scope scenario 131): a read that
// ignores the grant gets none of its shape errors, a 413 included: at a
// live public namespace a bearer for another deployment, one that doesn't
// decode and one over rulesPerGrant read as without credentials. Once the
// namespace is purged, they are 401 and 413 before its 410.
func TestV094IgnoredGrantShape(t *testing.T) {
	t.Parallel()
	e := newAuthEnv(t)
	star := newKey("star")
	e.mkNS("matches", map[string]any{"read": "public", "keys": []any{star.entry("*")}})
	all := []string{"read", "create", "config", "purge-ns"}
	admin := e.grant(star, "user:admin", []string{"matches"}, all)
	e.create("matches", "derby", map[string]any{"score": "0-0"}, admin)
	var many []any
	for i := 0; i < 40; i++ {
		many = append(many, map[string]any{"op": "test", "path": "/resource", "schema": map[string]any{"type": "string"}})
	}
	other := e.grant(star, "user:a", []string{"matches"}, all, map[string]any{"aud": "https://other.example"})
	over := e.grant(star, "user:a", []string{"matches"}, all, map[string]any{"rules": many})
	for name, bearer := range map[string]string{"another deployment": other, "over rulesPerGrant": over, "not a grant": "not a grant"} {
		if r := e.get("/r/matches/derby", bearer); r.Code != 302 {
			t.Errorf("live, %s: %d %s, want 302 as without credentials", name, r.Code, r.Body)
		}
	}
	e.purgeNSAs("matches", admin)
	expectCode(t, e.get("/r/matches/derby", other), 401, "unauthenticated")
	expectCode(t, e.get("/r/matches/derby", over), 413, "limit")
}

// Spec v0.94 §7.4, HTTP-84 (Grant scope scenario 132): at
// /ns/{ns}/rev/{ns_id}/r/{name} the reader's check comes before ns_id and
// the row are looked up: without credentials in a private namespace, 401
// for an ns_id of its own chain and of another's alike; a grant fixed to
// one name gets the same 404 for another name, whichever chain ns_id is
// of.
func TestV094ResourceAtReaderFirst(t *testing.T) {
	t.Parallel()
	e := newAuthEnv(t)
	k := newKey("k")
	e.mkNS("matches", map[string]any{"read": "grant", "keys": []any{k.entry("*")}})
	e.mkNS("cups", map[string]any{"read": "grant", "keys": []any{k.entry("*")}})
	admin := e.grant(k, "user:admin", []string{"matches", "cups"}, allVerbs)
	e.create("matches", "derby", map[string]any{"score": "0-0"}, admin)
	e.create("matches", "other", map[string]any{"score": "0-0"}, admin)
	e.create("cups", "final", map[string]any{"score": "0-0"}, admin)
	own, foreign := e.nsHead("matches", admin), e.nsHead("cups", admin)
	for _, n := range []string{own, foreign} {
		expectCode(t, e.get("/ns/matches/rev/"+n+"/r/derby"), 401, "unauthenticated")
	}
	li := e.grant(k, "user:li", []string{"matches"}, []string{"read"}, map[string]any{"rules": []any{
		map[string]any{"op": "test", "path": "/resource", "value": "derby"},
	}})
	expect(t, e.get("/ns/matches/rev/"+own+"/r/derby", li), 302)
	a, b := e.get("/ns/matches/rev/"+own+"/r/other", li), e.get("/ns/matches/rev/"+foreign+"/r/other", li)
	if a.Code != 404 || b.Code != 404 || string(a.Body) != string(b.Body) {
		t.Errorf("a name li may not read: %d %s / %d %s, want the same 404", a.Code, a.Body, b.Code, b.Body)
	}
}
