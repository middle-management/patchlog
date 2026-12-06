package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"log"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/middle-management/patchlog/internal/core"
	"github.com/middle-management/patchlog/internal/edge"
	"github.com/middle-management/patchlog/internal/grant"
)

// logBuf captures the log for a test (not parallel).
type logBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logBuf) Write(p []byte) (int, error) { l.mu.Lock(); defer l.mu.Unlock(); return l.b.Write(p) }
func (l *logBuf) String() string              { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

func captureLog(t *testing.T) *logBuf {
	var buf logBuf
	prev := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(prev) })
	return &buf
}

// Spec v0.94 §C.1 Grants from before aud (Grant scope scenario 133): a
// deployment upgraded at T, its transition configured, key k then in
// force with maxTtl P1D: a root block without aud signed by k, its exp no
// later than T + P1D, is accepted before the end, and each acceptance is
// logged; one whose exp is later, one signed by a key without a maxTtl,
// or by a key added after T, is 401. The configured end is clamped to T
// plus the longest maxTtl; an edge grant exchanged for such a grant
// expires by the end. A deployment that held nothing from an earlier
// draft accepts none. Another deployment's aud, an empty aud and aud in a
// narrowing block are 401 throughout.
func TestAudTransition(t *testing.T) {
	buf := captureLog(t)
	var priv ed25519.PrivateKey
	e := newEnvWith(t, []Option{WithEdgeGrants(edge.NewCookies("", nil))}, withAuth(&priv),
		func(o *core.Options) { o.AcceptGrantsWithoutAudUntil = t0.Add(72 * time.Hour) })
	e.opPriv = priv
	if !strings.Contains(buf.String(), "no effect: this deployment held no data from an earlier draft") {
		t.Errorf("a fresh database: %s", buf.String())
	}
	k, k2, late := newKey("k"), newKey("k2"), newKey("late")
	kEntry := k.entry("*")
	kEntry["maxTtl"] = "P1D"
	e.mkNS("sec", map[string]any{"read": "grant", "keys": []any{kEntry, k2.entry("*")}})
	exp := map[string]any{"exp": e.clock.Now().Add(20 * time.Hour).Format(time.RFC3339)}
	e.create("sec", "derby", map[string]any{"v": 1.0}, e.grant(k, "user:root", []string{"sec"}, allVerbs, exp))
	upgrade := e.clock.Now()
	ctx := context.Background()

	noAud := func(k keyPair, ns, sub string, exp time.Time, extra map[string]any) string {
		root := map[string]any{"kid": k.kid, "sub": sub, "ns": []any{ns}, "can": []any{"read"}, "exp": exp.Format(time.RFC3339)}
		for n, v := range extra {
			root[n] = v
		}
		g, err := grant.MintUnvalidated(root, k.priv)
		if err != nil {
			t.Fatal(err)
		}
		return g.Encode()
	}
	old := noAud(k, "sec", "user:bob", upgrade.Add(20*time.Hour), nil)

	// Installed at this version: nothing from an earlier draft.
	expectCode(t, e.get("/r/sec/derby", old), 401, "unauthenticated")

	// Upgraded at T, holding data from an earlier draft.
	if err := e.e.RecordUpgrade(ctx, upgrade, true); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "clamped to "+upgrade.Add(24*time.Hour).UTC().Format(time.RFC3339)) {
		t.Errorf("the end isn't clamped to T + P1D:\n%s", buf.String())
	}
	// A key added after T, in a namespace created after it.
	e.clock.Advance(time.Minute)
	lateEntry := late.entry("*")
	lateEntry["maxTtl"] = "P1D"
	e.mkNS("later", map[string]any{"read": "grant", "keys": []any{lateEntry}})
	e.create("later", "derby", map[string]any{"v": 1.0}, e.grant(late, "user:root", []string{"later"}, allVerbs, exp))

	e.clock.Advance(time.Hour)
	before := strings.Count(buf.String(), "accepted a root block without aud")
	for range 2 { // the second from the grant cache: logged too
		expect(t, e.get("/r/sec/derby", old), 302)
	}
	if n := strings.Count(buf.String(), "accepted a root block without aud") - before; n != 2 {
		t.Errorf("logged %d times, want each:\n%s", n, buf.String())
	}
	if strings.Contains(buf.String(), old) {
		t.Error("the token logged")
	}
	// exp after T + P1D (within maxTtl from now): 401.
	expectCode(t, e.get("/r/sec/derby", noAud(k, "sec", "user:bob", upgrade.Add(24*time.Hour+30*time.Minute), nil)), 401, "unauthenticated")
	// A key without maxTtl, a key added after T: 401.
	expectCode(t, e.get("/r/sec/derby", noAud(k2, "sec", "user:bob", upgrade.Add(2*time.Hour), nil)), 401, "unauthenticated")
	expectCode(t, e.get("/r/later/derby", noAud(late, "later", "user:bob", upgrade.Add(2*time.Hour), nil)), 401, "unauthenticated")
	// Present auds that aren't the deployment's.
	own := e.grant(k, "user:bob", []string{"sec"}, []string{"read"}, exp)
	og, err := grant.Decode(own, 0)
	if err != nil {
		t.Fatal(err)
	}
	narrowedAud, err := og.NarrowUnvalidated(map[string]any{"aud": "https://cms.example"})
	if err != nil {
		t.Fatal(err)
	}
	for name, tok := range map[string]string{
		"another deployment":       noAud(k, "sec", "user:bob", upgrade.Add(2*time.Hour), map[string]any{"aud": "https://other.example"}),
		"an empty aud":             noAud(k, "sec", "user:bob", upgrade.Add(2*time.Hour), map[string]any{"aud": ""}),
		"a non-origin aud":         noAud(k, "sec", "user:bob", upgrade.Add(2*time.Hour), map[string]any{"aud": "cms"}),
		"aud in a narrowing block": narrowedAud.Encode(),
	} {
		if r := e.get("/r/sec/derby", tok); r.Code != 401 {
			t.Errorf("%s: %d %s", name, r.Code, r.Body)
		}
	}
	expect(t, e.get("/r/sec/derby", own), 302)

	// After the end: 401, the cached grant included.
	e.clock.Advance(24 * time.Hour)
	expectCode(t, e.get("/r/sec/derby", old), 401, "unauthenticated")
}

// An edge grant exchanged for a grant without aud expires by the end of
// the transition (§C.1), here configured at T + 10m, before the grant's
// exp.
func TestAudTransitionEdgeGrant(t *testing.T) {
	buf := captureLog(t)
	defer func() {
		if t.Failed() {
			t.Log(buf.String())
		}
	}()
	var priv ed25519.PrivateKey
	e := newEnvWith(t, []Option{WithEdgeGrants(edge.NewCookies("", nil))}, withAuth(&priv),
		func(o *core.Options) { o.AcceptGrantsWithoutAudUntil = t0.Add(10 * time.Minute) })
	e.opPriv = priv
	k := newKey("k")
	entry := k.entry("*")
	entry["maxTtl"] = "P1D"
	e.mkNS("sec", map[string]any{"read": "grant", "keys": []any{entry}})
	if err := e.e.RecordUpgrade(context.Background(), e.clock.Now(), true); err != nil {
		t.Fatal(err)
	}
	g, err := grant.MintUnvalidated(map[string]any{"kid": "k", "sub": "user:bob", "ns": []any{"sec"}, "can": []any{"read"},
		"exp": e.clock.Now().Add(20 * time.Hour).Format(time.RFC3339)}, k.priv)
	if err != nil {
		t.Fatal(err)
	}
	r := e.do(req{method: "POST", path: "/edge-grants", bearer: g.Encode()})
	if r.Code != 200 {
		t.Fatalf("POST /edge-grants: %d %s", r.Code, r.Body)
	}
	cookies := (&http.Response{Header: r.H}).Cookies()
	if len(cookies) == 0 {
		t.Fatal("no cookie")
	}
	for _, c := range cookies {
		if c.MaxAge <= 0 || c.MaxAge > int((10*time.Minute).Seconds()) {
			t.Errorf("cookie %s lives %ds, want by the end (10m)", c.Name, c.MaxAge)
		}
	}
}
