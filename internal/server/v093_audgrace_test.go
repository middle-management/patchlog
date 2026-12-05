package server

import (
	"bytes"
	"crypto/ed25519"
	"log"
	"strings"
	"testing"
	"time"

	"github.com/middle-management/patchlog/internal/core"
	"github.com/middle-management/patchlog/internal/edge"
	"github.com/middle-management/patchlog/internal/grant"
)

// core.Options.AcceptGrantsWithoutAudUntil (serve
// --accept-grants-without-aud-until), a deviation from §C.1 for an
// operator's transition: until the deadline, by the engine's clock, a
// grant without aud (as minted before v0.93) is accepted, and logged; a
// grant whose aud names another deployment, an empty aud, or aud in a
// narrowing block is 401 all the same. After the deadline a grant without
// aud is 401 again, one used (and cached) before it included.
func TestAudGrace(t *testing.T) {
	var buf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(prev) })
	var priv ed25519.PrivateKey
	deadline := t0.Add(30 * time.Minute)
	e := newEnvWith(t, []Option{WithEdgeGrants(edge.NewCookies("", nil))}, withAuth(&priv),
		func(o *core.Options) { o.AcceptGrantsWithoutAudUntil = deadline })
	e.opPriv = priv
	k := newKey("k")
	e.mkNS("sec", map[string]any{"read": "grant", "keys": []any{k.entry("*")}})
	exp := map[string]any{"exp": e.clock.Now().Add(48 * time.Hour).Format(time.RFC3339)}
	e.create("sec", "derby", map[string]any{"v": 1.0}, e.grant(k, "user:root", []string{"sec"}, allVerbs, exp))

	noAud := func(sub string, extra map[string]any) string {
		root := map[string]any{"kid": k.kid, "sub": sub, "ns": []any{"sec"}, "can": []any{"read"}, "exp": exp["exp"]}
		for k, v := range extra {
			root[k] = v
		}
		g, err := grant.MintUnvalidated(root, k.priv)
		if err != nil {
			t.Fatal(err)
		}
		return g.Encode()
	}
	old, old2 := noAud("user:bob", nil), noAud("user:ann", nil)
	own := e.grant(k, "user:bob", []string{"sec"}, []string{"read"}, exp)
	other := e.grant(k, "user:bob", []string{"sec"}, []string{"read"}, exp, map[string]any{"aud": "https://other.example"})
	og, err := grant.Decode(own, 0)
	if err != nil {
		t.Fatal(err)
	}
	narrowedAud, err := og.NarrowUnvalidated(map[string]any{"aud": "https://cms.example"})
	if err != nil {
		t.Fatal(err)
	}
	refused := map[string]string{
		"another deployment":       other,
		"an empty aud":             noAud("user:bob", map[string]any{"aud": ""}),
		"aud in a narrowing block": narrowedAud.Encode(),
	}

	// Before the deadline.
	for range 2 { // the second from the grant cache
		expect(t, e.get("/r/sec/derby", old), 302)
	}
	expect(t, e.get("/r/sec/derby", old2), 302)
	expect(t, e.get("/r/sec/derby", own), 302)
	if r := e.do(req{method: "POST", path: "/edge-grants", bearer: old}); r.Code == 401 {
		t.Errorf("POST /edge-grants without aud before the deadline: %d %s", r.Code, r.Body)
	}
	for name, tok := range refused {
		expectCode(t, e.get("/r/sec/derby", tok), 401, "unauthenticated")
		if t.Failed() {
			t.Fatalf("%s accepted before the deadline", name)
		}
	}
	if n := strings.Count(buf.String(), "accepted a grant without aud"); n != 1 {
		t.Errorf("logged %d times, want once a minute:\n%s", n, buf.String())
	}
	if !strings.Contains(buf.String(), "sub user:bob") || strings.Contains(buf.String(), old) {
		t.Errorf("log line:\n%s", buf.String())
	}

	// After it: the same grant (cached) and a fresh one are 401.
	e.clock.Advance(time.Hour)
	for _, tok := range []string{old, old2, noAud("user:cy", nil)} {
		expectCode(t, e.get("/r/sec/derby", tok), 401, "unauthenticated")
		expectCode(t, e.do(req{method: "POST", path: "/edge-grants", bearer: tok}), 401, "unauthenticated")
	}
	for _, tok := range refused {
		expectCode(t, e.get("/r/sec/derby", tok), 401, "unauthenticated")
	}
	expect(t, e.get("/r/sec/derby", own), 302)
}

// Without the option a grant without aud is 401 from the start (TestV093Aud).
