package index_test

import (
	"context"
	"errors"
	"net/http"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/middle-management/patchlog/internal/client"
	"github.com/middle-management/patchlog/internal/client/clienttest"
	"github.com/middle-management/patchlog/internal/grant"
)

// failPrincipal fails the index's asks (GET /ns/{ns}/principal) while on:
// the deployment gives no answer.
type failPrincipal struct {
	on   atomic.Bool
	next http.RoundTripper
}

func (f *failPrincipal) RoundTrip(r *http.Request) (*http.Response, error) {
	if f.on.Load() && strings.HasSuffix(r.URL.Path, "/principal") {
		return nil, errors.New("no answer")
	}
	return f.next.RoundTrip(r)
}

// Spec v0.95 §C.1 Grants from before aud, scenario 135: an index that
// follows the deployment's transition asks it, with the grant, for every
// namespace its answer draws on, before any other answer that depends on
// the grant, and answers 401 wherever the deployment refuses, never 403
// or 410; no answer is 503; it exchanges no edge grant for one. An index
// that doesn't follow the transition answers 401.
func TestAudTransitionAskedFirst(t *testing.T) {
	ctx := context.Background()
	start := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	s := clienttest.New(t, clienttest.Options{Auth: true, Start: start, AudTransitionEnd: start.Add(48 * time.Hour)})
	ops, k7, svcKey := clienttest.NewKey("ops-2026"), clienttest.NewKey("k7"), clienttest.NewKey("svc")
	opsEntry := ops.Entry("*")
	opsEntry["maxTtl"] = "P1D"
	k7Entry := k7.Entry("*")
	k7Entry["maxTtl"] = "P30D"
	op := s.Client(t, client.WithBearer(s.OperatorGrant(t, "*")))
	must(op.CreateNamespace(ctx, "matches", map[string]any{"read": "grant", "keys": []any{opsEntry, svcKey.Entry("read")}}))
	must(op.CreateNamespace(ctx, "logs", map[string]any{"read": "grant", "keys": []any{k7Entry, svcKey.Entry("read")}}))
	must(op.CreateNamespace(ctx, "old", map[string]any{"read": "grant", "keys": []any{opsEntry, svcKey.Entry("read")}}))
	w := s.Client(t, client.WithBearer(ops.Grant(t, s.Now(), "user:root", []string{"matches", "old"}, []string{"read", "create", "append"})))
	wl := s.Client(t, client.WithBearer(k7.Grant(t, s.Now(), "user:root", []string{"logs"}, []string{"read", "create", "append", "config"})))
	must(w.CreateDoc(ctx, "matches", "m1", map[string]any{"title": "final"}))
	must(w.CreateDoc(ctx, "old", "o1", map[string]any{"title": "final"}))
	must(wl.CreateDoc(ctx, "logs", "l1", map[string]any{"title": "final"}))
	if err := s.Engine.RecordUpgrade(ctx, s.Now(), true); err != nil {
		t.Fatal(err)
	}
	// logs lists ops-2026 only since after the upgrade.
	s.Clock.Advance(time.Minute)
	must(wl.PatchConfig(ctx, "logs", must(wl.NSHead(ctx, "logs")).Config, []any{map[string]any{"op": "add", "path": "/keys/-", "value": opsEntry}}))
	ow := s.Client(t, client.WithBearer(ops.Grant(t, s.Now(), "user:root", []string{"old"}, []string{"read", "config", "purge-ns"})))
	must(ow.PatchConfig(ctx, "old", must(ow.NSHead(ctx, "old")).Config, []any{map[string]any{"op": "add", "path": "/frozen", "value": true}}))
	must(ow.PurgeNamespace(ctx, "old", must(ow.NSHead(ctx, "old")).ID))

	indexer := s.Client(t, client.WithBearer(svcKey.Grant(t, s.Now(), "svc:indexer", []string{"matches", "logs", "old"}, []string{"read"})))
	fp := &failPrincipal{next: http.DefaultTransport}
	follow := func(o *indexOpts) { o.FollowAudTransition = true }
	x := startSvcWith(t, indexer, svcOpts{db: filepath.Join(t.TempDir(), "i.db"), ns: []string{"matches", "logs", "old"}, untyped: true, now: s.Now,
		hc: &http.Client{Transport: fp}}, follow)
	plain := startSvc(t, indexer, svcOpts{db: filepath.Join(t.TempDir(), "p.db"), ns: []string{"matches"}, untyped: true, now: s.Now})
	for _, ns := range []string{"matches", "logs", "old"} {
		x.caughtUp(ns)
	}
	plain.caughtUp("matches")

	noAud := func(ns ...string) string {
		nss := make([]any, len(ns))
		for i, n := range ns {
			nss[i] = n
		}
		g, err := grant.MintUnvalidated(map[string]any{"kid": "ops-2026", "sub": "user:bob", "ns": nss, "can": []any{"read"},
			"exp": s.Now().Add(12 * time.Hour).Format(time.RFC3339)}, ops.Priv)
		if err != nil {
			t.Fatal(err)
		}
		return g.Encode()
	}
	unauth := func(what string, r resp) {
		t.Helper()
		if r.status != 401 || r.body["code"] != "unauthenticated" {
			t.Errorf("%s: %d %v, want 401", what, r.status, r.body)
		}
	}

	// Accepted where the deployment accepts it.
	if r := x.raw("/matches?q=final", noAud("matches")); r.status != 302 {
		t.Errorf("accepted grant: %d %v", r.status, r.body)
	}
	// Refused by the deployment: 401, never 403 or 410.
	unauth("a grant not naming matches", x.raw("/matches?q=final", noAud("logs")))
	unauth("a purged namespace", x.raw("/old?q=final", noAud("old")))
	// An answer drawing on logs too, whose ops-2026 came after the
	// upgrade: the deployment refuses it there, so 401.
	unauth("/_refs over matches and logs", x.raw("/_refs?to=%2Fr%2Fmatches%2Fm1", noAud("matches", "logs")))
	if r := x.raw("/_refs?to=%2Fr%2Fmatches%2Fm1", noAud("matches")); r.status != 302 {
		t.Errorf("/_refs over matches alone: %d %v", r.status, r.body)
	}
	// No edge grant for one.
	req := must(http.NewRequest("POST", x.http.URL+"/edge-grants", nil))
	req.Header.Set("Authorization", "Bearer "+noAud("matches"))
	if r := must(noFollow.Do(req)); r.StatusCode != 401 && r.StatusCode != 404 {
		t.Errorf("POST /edge-grants: %d", r.StatusCode)
	} else {
		r.Body.Close()
	}
	// An index that doesn't follow the transition: 401.
	unauth("an index that doesn't ask", plain.raw("/matches?q=final", noAud("matches")))
	// No answer: 503, never as the grant allows.
	fp.on.Store(true)
	if r := x.raw("/matches?q=final", noAud("matches")); r.status != 503 {
		t.Errorf("no answer: %d %v", r.status, r.body)
	}
	fp.on.Store(false)
	// Past the deployment's end.
	s.Clock.Advance(49 * time.Hour)
	unauth("past the end", x.raw("/matches?q=final", noAud("matches")))
}
