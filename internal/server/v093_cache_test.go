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
