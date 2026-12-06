package client_test

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"github.com/middle-management/patchlog/internal/client"
	"github.com/middle-management/patchlog/internal/client/clienttest"
)

// TestOriginConfirmsPurge: a 410 purged read through a mirror counts only
// once the origin answers GET /ns/{ns} 410 purged too, naming the same
// purge-ns entry (TOOLS §G.2 Verification). One the origin disputes, or
// can't confirm for now, is a typed error that is no purge, and is
// retryable; without an origin, the mirror's word is taken as before.
func TestOriginConfirmsPurge(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := clienttest.New(t, clienttest.Options{})
	admin := s.Client(t, client.WithAuthor("admin"))
	must(admin.CreateNamespace(ctx, "main", map[string]any{"read": "public"}))
	must(admin.CreateDoc(ctx, "main", "a", map[string]any{"n": 1}))
	live := must(admin.NSHead(ctx, "main")).ID

	mirror := s.Mirror(t)
	way := s.Mirror(t) // the way to the origin, which can be taken down
	const fake = "1aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	mirror.Purge("main", fake)

	// No origin: the mirror's 410 stands, and nothing else is asked.
	plain := must(client.New(mirror.URL))
	if _, err := plain.NSHead(ctx, "main"); !client.IsPurged(err) {
		t.Fatalf("without an origin: %v, want the mirror's 410 purged", err)
	}
	if n := way.Requests("/ns/main"); n != 0 {
		t.Fatalf("%d requests to the origin without one configured", n)
	}
	// The base itself as origin: nothing to confirm.
	if c := must(client.New(mirror.URL, client.WithOrigin(mirror.URL+"/"))); c.OriginURL() != "" {
		t.Fatalf("origin %q, want none for the base itself", c.OriginURL())
	}

	// The origin serves the namespace: disputed, not purged.
	c := must(client.New(mirror.URL, client.WithOrigin(way.URL)))
	_, err := c.NSHead(ctx, "main")
	var pd *client.PurgeDisputedError
	if !client.IsPurgeDisputed(err) || client.IsPurged(err) || client.IsGone(err) || !client.Retryable(err) {
		t.Fatalf("origin serves it: %v", err)
	}
	if pd, _ = err.(*client.PurgeDisputedError); pd.Head != fake || pd.OriginStatus != 302 || pd.OriginHead != live {
		t.Fatalf("disputed %+v", pd)
	}
	// So is every URL of it, a resource's and the log included, and
	// through copies of the client.
	if _, err := c.Unfiltered().Head(ctx, "main", "a"); !client.IsPurgeDisputed(err) {
		t.Fatalf("document: %v", err)
	}
	if _, _, err := c.Unfiltered().NSLog(ctx, "main", live, ""); !client.IsPurgeDisputed(err) {
		t.Fatalf("log: %v", err)
	}
	if err := c.ConfirmPurge(ctx, "main", fake); !client.IsPurgeDisputed(err) {
		t.Fatalf("ConfirmPurge: %v", err)
	}

	// The origin can't be reached: unconfirmed, not purged, retryable.
	way.SetDown(true)
	_, err = c.NSHead(ctx, "main")
	if !client.IsPurgeUnconfirmed(err) || client.IsPurged(err) || client.IsPurgeDisputed(err) || !client.Retryable(err) {
		t.Fatalf("origin down: %v", err)
	}
	gone := must(client.New(mirror.URL, client.WithOrigin("http://127.0.0.1:1")))
	if _, err := gone.NSHead(ctx, "main"); !client.IsPurgeUnconfirmed(err) || client.IsPurged(err) {
		t.Fatalf("origin unreachable: %v", err)
	}
	way.SetDown(false)

	// Purged at the origin too: confirmed, with the origin's head.
	must(admin.PatchConfig(ctx, "main", must(admin.NSHead(ctx, "main")).Config, ops(op("add", "/frozen", true))))
	pid := must(admin.PurgeNamespace(ctx, "main", must(admin.NSHead(ctx, "main")).ID))
	// A mirror naming another purge-ns entry is disputed.
	if _, err := c.NSHead(ctx, "main"); !client.IsPurgeDisputed(err) {
		t.Fatalf("another purge-ns entry: %v", err)
	}
	// A mirror naming the purged namespace in its 410 for a live one: the
	// live one is the one confirmed, and disputed.
	must(admin.CreateNamespace(ctx, "other", map[string]any{"read": "public"}))
	mirror.PurgeNaming("other", pid, "main")
	if _, err := c.NSHead(ctx, "other"); !client.IsPurgeDisputed(err) || client.IsPurged(err) {
		t.Fatalf("410 for other naming main: %v", err)
	}
	if _, _, err := c.Unfiltered().NSLog(ctx, "other", live, ""); !client.IsPurgeDisputed(err) {
		t.Fatalf("log of other naming main: %v", err)
	}
	for _, head := range []string{pid, ""} {
		mirror.Purge("main", head)
		_, err = c.NSHead(ctx, "main")
		ae, ok := client.AsAPIError(err)
		if !client.IsPurged(err) || !ok || ae.Head() != pid {
			t.Fatalf("mirror head %q: %v, want 410 purged at %s", head, err, pid)
		}
	}
	// And so is the purged namespace's real 410, passed through.
	mirror.Unpurge("main")
	if _, _, err := c.Unfiltered().Heads(ctx, "main", pid); !client.IsPurged(err) {
		t.Fatalf("passed through: %v", err)
	}
	if err := c.ConfirmPurge(ctx, "main", pid); err != nil {
		t.Fatalf("ConfirmPurge: %v", err)
	}
}

// TestOriginConfirmPlainHTTP: the confirmation carries the grant, so it
// obeys the client's transport rules (§7 Transport, TOOLS §11): over
// plain http only to loopback or to an origin of WithPlainHTTPOrigin at
// an address in its ranges. An origin the grant may not go to can't
// confirm anything: the purge is unconfirmed, never confirmed, and nothing
// is sent there.
func TestOriginConfirmPlainHTTP(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := clienttest.New(t, clienttest.Options{Auth: true})
	key := clienttest.NewKey("admin")
	op := s.Client(t, client.WithBearer(s.OperatorGrant(t, "main")))
	must(op.CreateNamespace(ctx, "main", map[string]any{"read": "grant", "keys": []any{key.Entry("*")}}))
	tok := key.Grant(t, s.Now(), "user:root", []string{"main"}, []string{"read", "create"})
	admin := s.Client(t, client.WithBearer(tok))
	must(admin.CreateDoc(ctx, "main", "a", map[string]any{"n": 1}))
	live := must(admin.NSHead(ctx, "main")).ID

	mirror := s.Mirror(t)
	way := s.Mirror(t)
	mirror.Purge("main", "")

	// Plain http to a host that isn't loopback, not configured: refused
	// before anything is sent, so unconfirmed.
	c := must(client.New(mirror.URL, client.WithBearer(tok), client.WithOrigin("http://patchlog.invalid:8080")))
	_, err := c.NSHead(ctx, "main")
	if !client.IsPurgeUnconfirmed(err) || !errors.Is(err, client.ErrPlainHTTP) || client.IsPurged(err) || !client.Retryable(err) {
		t.Fatalf("unconfigured plain-http origin: %v", err)
	}

	// A configured plain-http origin reached at an address outside its
	// declared network's ranges: nothing sent, unconfirmed.
	ten := netip.MustParsePrefix("10.0.0.0/8")
	c = must(client.New(mirror.URL, client.WithBearer(tok), client.WithOrigin(way.URL), client.WithPlainHTTPOrigin(way.URL, ten)))
	_, err = c.NSHead(ctx, "main")
	if !client.IsPurgeUnconfirmed(err) || !errors.Is(err, client.ErrPlainHTTP) || client.IsPurged(err) {
		t.Fatalf("plain-http origin outside its ranges: %v", err)
	}
	if n := way.Requests("/ns/main"); n != 0 {
		t.Fatalf("%d requests to an origin outside its ranges", n)
	}

	// Inside them: asked, with the grant, and it serves the namespace.
	loop := netip.MustParsePrefix("127.0.0.0/8")
	c = must(client.New(mirror.URL, client.WithBearer(tok), client.WithOrigin(way.URL), client.WithPlainHTTPOrigin(way.URL, loop)))
	_, err = c.NSHead(ctx, "main")
	var pd *client.PurgeDisputedError
	if !errors.As(err, &pd) || pd.OriginStatus != 302 || pd.OriginHead != live {
		t.Fatalf("plain-http origin in its ranges: %v", err)
	}
	if n := way.Requests("/ns/main"); n != 1 {
		t.Fatalf("%d requests to the origin, want 1", n)
	}
}
