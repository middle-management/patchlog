package index_test

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/middle-management/patchlog/internal/client"
	"github.com/middle-management/patchlog/internal/client/clienttest"
	"github.com/middle-management/patchlog/internal/seal"
)

// TestSealedPurged (§8.5, §10): a sealed namespace's log, long-polls and
// documents are 410 purged once it is purged, with head its purge-ns
// entry. An indexer following it takes that as the purge, at that head,
// and so does one started after the purge; both then answer the purge's
// 410 as for any purged namespace, at /_refs too for a grant naming it
// alone (v0.77).
func TestSealedPurged(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := clienttest.New(t, clienttest.Options{Auth: true, KeyStore: keyStore(t), LongPoll: 150 * time.Millisecond})
	k := clienttest.NewKey("k")
	must(s.Client(t, client.WithBearer(s.OperatorGrant(t, "sec"))).CreateNamespace(ctx, "sec",
		map[string]any{"read": "grant", "keys": []any{k.Entry("*")}, "encryption": map[string]any{"level": "sealed"}}))
	w := s.Client(t, client.WithBearer(k.Grant(t, s.Now(), "user:w", []string{"sec"}, []string{"read", "create", "config", "purge-ns"})),
		client.WithKeys(client.NewKeys(nil)))
	must(createNonced(w, "sec", "a", map[string]any{"title": "secret"}))
	jwk, priv, err := seal.GenerateRecipient()
	if err != nil {
		t.Fatal(err)
	}
	ic := s.Client(t, client.WithBearer(k.Grant(t, s.Now(), "svc:indexer", []string{"sec"}, []string{"read"}, map[string]any{"enc": jwk})),
		client.WithKeys(client.NewKeys(priv)))
	withKey := func(o *indexOpts) { o.Recipient = priv }
	start := func() *svc {
		return startSvcWith(t, ic, svcOpts{db: filepath.Join(t.TempDir(), "i.db"), ns: []string{"sec"}, untyped: true, now: s.Now}, withKey)
	}
	x := start()
	x.caughtUp("sec")

	must(w.PatchConfig(ctx, "sec", must(w.NSHead(ctx, "sec")).Config, []any{map[string]any{"op": "add", "path": "/frozen", "value": true}}))
	purged := must(w.PurgeNamespace(ctx, "sec", must(w.NSHead(ctx, "sec")).ID))
	if _, _, err := ic.NSLog(ctx, "sec", purged, ""); !client.IsPurged(err) {
		t.Fatalf("the sealed log after the purge: %v", err)
	}
	// The index can't read the configuration any more, nor need it: a
	// purged namespace answers 410 whatever the grant (§8.5, v0.91).
	reader := k.Grant(t, s.Now(), "user:r", []string{"sec"}, []string{"read"})
	writer := k.Grant(t, s.Now(), "user:n", []string{"sec"}, []string{"create"})
	// A grant that reads one resource passes the index's read check too,
	// as for a namespace purged at rest.
	fixed := k.Grant(t, s.Now(), "user:f", []string{"sec"}, []string{"read"},
		map[string]any{"rules": []any{map[string]any{"op": "test", "path": "/resource", "value": "a"}}})
	for name, x := range map[string]*svc{"following": x, "started after": start()} {
		waitFor(t, name+": the purge", func() bool { return x.ix.Checkpoint("sec") == purged })
		for _, tok := range []string{reader, fixed} {
			if r := x.raw("/sec?q=secret", tok); r.status != 410 || r.body["code"] != "purged" || r.body["head"] != purged {
				t.Errorf("%s: %d %v", name, r.status, r.body)
			}
		}
		// But a grant's own request-shape errors come first, as at the
		// origin (§C.2 item 1, SERVICES §A.4, v0.93): malformed or for
		// another deployment 401, over rulesPerGrant 413.
		var many []any
		for range 33 {
			many = append(many, map[string]any{"op": "test", "path": "/resource", "value": "a"})
		}
		otherAud := k.Grant(t, s.Now(), "user:r", []string{"sec"}, []string{"read"}, map[string]any{"aud": "https://other.example"})
		tooMany := k.Grant(t, s.Now(), "user:r", []string{"sec"}, []string{"read"}, map[string]any{"rules": many})
		for tok, want := range map[string]int{"": 410, writer: 410, "not-a-grant": 401, otherAud: 401, tooMany: 413} {
			if r := x.raw("/sec?q=secret", tok); r.status != want {
				t.Errorf("%s: token %.10q: %d %v, want %d", name, tok, r.status, r.body, want)
			}
		}
		// Left out of /_refs, as any purged namespace; a grant naming it
		// alone is 410 there (v0.77, §A.4 Coverage).
		if r := x.raw("/_refs?to=%2Fr%2Fsec%2Fa", reader); r.status != 410 || r.body["ns"] != "sec" || r.body["head"] != purged {
			t.Errorf("%s: /_refs: %d %v", name, r.status, r.body)
		}
	}
}
