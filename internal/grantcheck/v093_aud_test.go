package grantcheck_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/middle-management/patchlog/internal/client"
	"github.com/middle-management/patchlog/internal/client/clienttest"
	"github.com/middle-management/patchlog/internal/grant"
	"github.com/middle-management/patchlog/internal/grantcheck"
)

// Spec v0.93 (§C.1, §C.2 item 1, §C.6; CONFORMANCE Grant scope 120–122):
// a service verifies a grant's aud against the canonical origin of the
// deployment it serves, which it reads from GET / of the API its client
// talks to, before the ns check: a grant for another deployment, one with
// the service's own origin included, or without aud, is 401 even where it
// doesn't name the namespace; the origin itself agrees.
func TestV093AudChecked(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	if o, err := f.ch.Origin(ctx); err != nil || o != clienttest.Origin {
		t.Fatalf("Origin = %q, %v; want the API's GET / origin %s", o, err, clienttest.Origin)
	}
	own := f.grant(f.issuer, "user:bob", []string{"sec"}, []string{"read"})
	if _, err := f.ch.Verify(ctx, "sec", own); err != nil {
		t.Fatalf("own deployment: %v", err)
	}
	for name, extra := range map[string]map[string]any{
		"another deployment":       {"aud": "https://other.example"},
		"the service's own origin": {"aud": "https://search.example"},
	} {
		for _, ns := range []string{"sec", "nowhere"} {
			tok := f.grant(f.issuer, "user:bob", []string{ns}, []string{"read"}, extra)
			if _, err := f.ch.Verify(ctx, "sec", tok); authStatus(err) != 401 {
				t.Errorf("%s naming %s: %v, want 401 before the ns check", name, ns, err)
			}
			if _, err := f.ch.CheckRead(ctx, "sec", tok, "a"); authStatus(err) != 401 {
				t.Errorf("%s naming %s, read: %v", name, ns, err)
			}
			if f.serverReads(t, "sec", "", tok) {
				t.Errorf("%s: the origin accepts it", name)
			}
		}
	}
	// Minted as before v0.93, without aud: 401 here and at the origin.
	g, err := grant.MintUnvalidated(map[string]any{"kid": f.issuer.Kid, "sub": "user:bob", "ns": []any{"sec"}, "can": []any{"read"},
		"exp": f.s.Now().Add(time.Hour).Format(time.RFC3339)}, f.issuer.Priv)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.ch.Verify(ctx, "sec", g.Encode()); authStatus(err) != 401 {
		t.Errorf("no aud: %v", err)
	}
	if f.serverReads(t, "sec", "", g.Encode()) {
		t.Error("no aud: the origin accepts it")
	}

	// WithOrigin overrides GET /: the same grant is then for another
	// deployment.
	other := grantcheck.New(f.s.Client(t), grantcheck.WithOrigin("https://other.example"), grantcheck.WithClock(f.s.Now))
	if _, err := other.Verify(ctx, "sec", own); authStatus(err) != 401 {
		t.Errorf("WithOrigin another: %v", err)
	}
}

// The origin is read from the API's GET / once; a GET / that fails is a
// fetch failure, never a grant's 401 or 403.
func TestV093AudOriginFetchedOnce(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	var roots atomic.Int32
	var failing atomic.Bool
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			roots.Add(1)
			if failing.Load() {
				http.Error(w, "down", 503)
				return
			}
		}
		f.s.HTTP.Config.Handler.ServeHTTP(w, r)
	})
	p := httptest.NewServer(h)
	t.Cleanup(p.Close)
	svc, err := client.New(p.URL, client.WithBearer(f.grant(f.admin, "svc:indexer", []string{"sec"}, []string{"read"})))
	if err != nil {
		t.Fatal(err)
	}
	ch := grantcheck.New(svc, grantcheck.WithClock(f.s.Now), grantcheck.WithTTL(0))
	tok := f.grant(f.issuer, "user:bob", []string{"sec"}, []string{"read"})
	for range 3 {
		if _, err := ch.Verify(ctx, "sec", tok); err != nil {
			t.Fatal(err)
		}
	}
	if n := roots.Load(); n != 1 {
		t.Fatalf("GET / read %d times, want once", n)
	}

	failing.Store(true)
	down, err := client.New(p.URL)
	if err != nil {
		t.Fatal(err)
	}
	ch2 := grantcheck.New(down, grantcheck.WithClock(f.s.Now))
	if _, err := ch2.Verify(ctx, "sec", tok); err == nil || authStatus(err) != 0 {
		t.Fatalf("GET / failing: %v, want a fetch failure", err)
	}
}

// WithAudTransition (index --follow-aud-transition, §C.1 Grants from
// before aud, scenario 133): a grant without aud verifies exactly while
// the deployment accepts it, the checker asking it each time; one for
// another deployment never does. Without the option such a grant is 401
// at decoding, as it is once the deployment's end has passed.
func TestAudTransitionFollowed(t *testing.T) {
	ctx := context.Background()
	start := time.Date(2026, 10, 4, 12, 0, 0, 0, time.UTC)
	s := clienttest.New(t, clienttest.Options{Auth: true, Start: start, AudTransitionEnd: start.Add(2 * time.Hour)})
	k := clienttest.NewKey("k")
	entry := k.Entry("*")
	entry["maxTtl"] = "P1D"
	op := s.Client(t, client.WithBearer(s.OperatorGrant(t, "sec")))
	if _, err := op.CreateNamespace(ctx, "sec", map[string]any{"read": "grant", "keys": []any{entry}}); err != nil {
		t.Fatal(err)
	}
	if err := s.Engine.RecordUpgrade(ctx, s.Now(), true); err != nil {
		t.Fatal(err)
	}
	svc := s.Client(t, client.WithBearer(k.Grant(t, s.Now(), "svc:indexer", []string{"sec"}, []string{"read"})))
	ch := grantcheck.New(svc, grantcheck.WithClock(s.Now), grantcheck.WithTTL(0), grantcheck.WithAudTransition())
	mintNoAud := func() string {
		g, err := grant.MintUnvalidated(map[string]any{"kid": "k", "sub": "user:bob", "ns": []any{"sec"}, "can": []any{"read"},
			"exp": s.Now().Add(time.Hour).Format(time.RFC3339)}, k.Priv)
		if err != nil {
			t.Fatal(err)
		}
		return g.Encode()
	}
	noAud := mintNoAud()
	other := k.Grant(t, s.Now(), "user:bob", []string{"sec"}, []string{"read"}, map[string]any{"aud": "https://other.example"})
	if _, err := ch.Verify(ctx, "sec", noAud); err != nil {
		t.Errorf("no aud during the deployment's transition: %v", err)
	}
	if _, err := ch.Verify(ctx, "sec", other); authStatus(err) != 401 {
		t.Errorf("another deployment: %v", err)
	}
	if _, err := grantcheck.New(svc, grantcheck.WithClock(s.Now)).Verify(ctx, "sec", noAud); authStatus(err) != 401 {
		t.Errorf("no aud without the option: %v", err)
	}
	s.Clock.Advance(3 * time.Hour)
	noAud = mintNoAud()
	if _, err := ch.Verify(ctx, "sec", noAud); authStatus(err) != 401 {
		t.Errorf("no aud after the deployment's end: %v", err)
	}
}
