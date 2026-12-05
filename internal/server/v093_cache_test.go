package server

import (
	"crypto/ed25519"
	"testing"
	"time"

	"github.com/middle-management/patchlog/internal/edge"
)

// Spec v0.93 §9 Private namespaces, §C.5.4 (CONFORMANCE scenarios
// 123–125): a private namespace's plaintext is Cache-Control: private,
// no-cache downstream, and a conditional read is 304 only where the
// request's own grant or cookie still gets the answer: without a
// credential 401, with a grant that can't read the resource 404, with an
// expired one 401, never 304 or the stored copy. Withdrawing edge grants
// answers Clear-Site-Data: "cache".
func TestV093PrivateRevalidated(t *testing.T) {
	t.Parallel()
	var priv ed25519.PrivateKey
	e := newEnvWith(t, []Option{WithEdgeGrants(edge.NewCookies("", nil))}, withAuth(&priv))
	e.opPriv = priv
	k := newKey("k")
	e.mkNS("sec", map[string]any{"read": "grant", "keys": []any{k.entry("*")}})
	e.create("sec", "derby", map[string]any{"v": 1.0}, e.grant(k, "user:root", []string{"sec"}, allVerbs))
	alice := e.grant(k, "user:alice", []string{"sec"}, []string{"read"})
	id := e.head("sec", "derby", alice)
	path := "/r/sec/derby/rev/" + id

	r := e.get(path, alice)
	expect(t, r, 200)
	tag := r.H.Get("ETag")
	if cc := r.H.Get("Cache-Control"); cc != "private, no-cache" || tag != `"`+id+`"` {
		t.Fatalf("Cache-Control %q, ETag %q", cc, tag)
	}
	cond := func(bearer string, hdr map[string]string) *resp {
		h := map[string]string{"If-None-Match": tag}
		for k, v := range hdr {
			h[k] = v
		}
		return e.do(req{method: "GET", path: path, bearer: bearer, hdr: h})
	}
	expect(t, cond(alice, nil), 304)
	// Signed out, the cache not cleared: revalidated without credentials.
	expectCode(t, cond("", nil), 401, "unauthenticated")
	// Another reader on the same browser profile, who may not read derby.
	bob := e.grant(k, "user:bob", []string{"sec"}, []string{"read"},
		map[string]any{"rules": []any{map[string]any{"op": "test", "path": "/resource", "value": "other"}}})
	expect(t, cond(bob, nil), 404)
	// One who may: 304.
	expect(t, cond(e.grant(k, "user:carol", []string{"sec"}, []string{"read"}), nil), 304)

	// With a cookie for the resource, likewise.
	ex := e.do(req{method: "POST", path: "/edge-grants", bearer: alice})
	expect(t, ex, 200)
	cookies := edgeCookies(t, ex)
	ck := cookies["/r/sec"]
	if ck == nil {
		t.Fatalf("cookies %v", cookies)
	}
	expect(t, cond("", cookieHdr(ck)), 304)
	// Sign-out: the withdrawal clears the browser's cache of the origin.
	w := e.do(req{method: "DELETE", path: "/edge-grants?prefix=/r/sec&prefix=/ns/sec"})
	expect(t, w, 204)
	if w.H.Get("Clear-Site-Data") != `"cache"` {
		t.Fatalf("Clear-Site-Data %q", w.H.Get("Clear-Site-Data"))
	}

	// A grant past its exp after its holder stored the revision.
	e.clock.Advance(2 * time.Hour)
	expectCode(t, cond(alice, nil), 401, "unauthenticated")
}

// Spec v0.93 §9 (CONFORMANCE scenarios 103, 126): in a sealed (E2) private
// namespace a revision's JWE, alike for every reader, keeps a private
// lifetime, as does the unfiltered namespace log range's one JWE; a
// resource's log range, which §7.9 filters in place, never does: an
// unrestricted reader's and a partial reader's (one JWE under its view's
// key) are both private, no-cache, and neither carries a validator.
func TestV093SealedLifetimes(t *testing.T) {
	t.Parallel()
	e := newSealedAuthEnv(t)
	k := newKey("k")
	e.mkNS("s", sealedDoc(map[string]any{"read": "grant", "keys": []any{k.entry("*")}}))
	w := e.grant(k, "user:w", []string{"s"}, []string{"create", "append", "read"})
	id := e.wr("s", "a", "", withNonce(addRoot(map[string]any{"v": 1.0})), w)
	e.wr("s", "b", "", withNonce(addRoot(map[string]any{"v": 2.0})), w)
	partial := e.grant(k, "user:p", []string{"s"}, []string{"read"},
		map[string]any{"rules": []any{map[string]any{"op": "test", "path": "/resource", "value": "a"}}})

	r := e.get("/r/s/a/rev/"+id, w)
	expect(t, r, 200)
	if !isJOSE(r) || r.H.Get("Cache-Control") != "private, max-age=300" {
		t.Fatalf("sealed revision: %v", r.H)
	}
	r = e.get("/ns/s/rev/"+e.nsHead("s", w)+"/log?since=", w)
	expect(t, r, 200)
	if !isJOSE(r) || r.H.Get("Cache-Control") != "private, max-age=300" {
		t.Fatalf("sealed namespace range: %v", r.H)
	}
	for who, g := range map[string]string{"unrestricted": w, "partial": partial} {
		r := e.get("/r/s/a/rev/"+id+"/log?since=", g)
		expect(t, r, 200)
		if r.H.Get("Cache-Control") != "private, no-cache" || r.H.Get("ETag") != "" || r.H.Get("Last-Modified") != "" {
			t.Errorf("%s: the resource's log range: %v", who, r.H)
		}
	}
}
