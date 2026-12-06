package server

import (
	"crypto/ed25519"
	"encoding/json"
	"testing"
	"time"

	"github.com/middle-management/patchlog/internal/edge"
	"github.com/middle-management/patchlog/internal/grant"
)

// Spec v0.93 §C.1, §C.2 item 1 (CONFORMANCE Grant scope 120, 121): a root
// block carries aud, the deployment's canonical origin as GET / gives it.
// A grant for another deployment, or without aud as minted before v0.93,
// is 401 on every request that doesn't ignore the grant, before the ns
// check (so a grant naming another namespace is 401, not 403), existing
// resource or not, and at POST /edge-grants. A narrowing block carrying
// aud is 401 too. GET / names the origin and the spec version.
func TestV093Aud(t *testing.T) {
	t.Parallel()
	var priv ed25519.PrivateKey
	e := newEnvWith(t, []Option{WithEdgeGrants(edge.NewCookies("", nil))}, withAuth(&priv))
	e.opPriv = priv
	k := newKey("k")
	e.mkNS("sec", map[string]any{"read": "grant", "keys": []any{k.entry("*")}})
	e.create("sec", "derby", map[string]any{"v": 1.0}, e.grant(k, "user:root", []string{"sec"}, allVerbs))

	root := e.get("/")
	expect(t, root, 200)
	var m map[string]any
	if err := json.Unmarshal(root.Body, &m); err != nil || m["origin"] != "https://cms.example" || m["spec"] != "0.95" {
		t.Fatalf("GET / %s", root.Body)
	}

	own := e.grant(k, "user:bob", []string{"sec"}, []string{"read"})
	expect(t, e.get("/r/sec/derby", own), 302)

	other := func(ns string) string {
		return e.grant(k, "user:bob", []string{ns}, []string{"read"}, map[string]any{"aud": "https://other.example"})
	}
	g, err := grant.MintUnvalidated(map[string]any{"kid": k.kid, "sub": "user:bob", "ns": []any{"sec"}, "can": []any{"read"},
		"exp": e.clock.Now().Add(time.Hour).Format(time.RFC3339)}, k.priv)
	if err != nil {
		t.Fatal(err)
	}
	noAud := g.Encode()
	og, err := grant.Decode(own, 0)
	if err != nil {
		t.Fatal(err)
	}
	narrowedAud, err := og.NarrowUnvalidated(map[string]any{"aud": "https://cms.example"})
	if err != nil {
		t.Fatal(err)
	}
	for name, tok := range map[string]string{
		"another deployment":                      other("sec"),
		"another deployment, naming another ns":   other("elsewhere"),
		"no aud (v0.92)":                          noAud,
		"aud in a narrowing block":                narrowedAud.Encode(),
		"the deployment's origin, another scheme": e.grant(k, "user:bob", []string{"sec"}, []string{"read"}, map[string]any{"aud": "http://cms.example"}),
	} {
		t.Run(name, func(t *testing.T) {
			for _, path := range []string{"/r/sec/derby", "/r/sec/nothing", "/ns/sec"} {
				expectCode(t, e.get(path, tok), 401, "unauthenticated")
			}
			expectCode(t, e.do(req{method: "POST", path: "/edge-grants", bearer: tok}), 401, "unauthenticated")
			expectCode(t, e.do(req{method: "PATCH", path: "/r/sec/derby", bearer: tok, ifMatch: "1l2gi2hhm3vt72ls2oufqpkqpsh6uvmll", body: []any{}}), 401, "unauthenticated")
		})
	}
	// Own deployment, another namespace: the ns check's 403, as before.
	expect(t, e.get("/r/sec/derby", e.grant(k, "user:bob", []string{"elsewhere"}, []string{"read"})), 403)
}
