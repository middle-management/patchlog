package follow_test

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/middle-management/patchlog/internal/client"
	"github.com/middle-management/patchlog/internal/client/clienttest"
	"github.com/middle-management/patchlog/internal/follow"
)

// TestOriginConfirmsPurge: a follower reading through a mirror applies a
// purge-ns unit only once the origin confirms the mirror's 410 purged
// (WithOrigin, TOOLS §G.2). A purge the origin disputes, or can't confirm
// while it is down, delivers nothing and reports no purge: it is reported
// through WithOnError and tried again, and the purge confirmed later ends
// the follower as before.
func TestOriginConfirmsPurge(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"long-poll", "sse"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			testOriginConfirmsPurge(t, mode)
		})
	}
}

func testOriginConfirmsPurge(t *testing.T, mode string) {
	ctx := context.Background()
	s := clienttest.New(t, clienttest.Options{LongPoll: 100 * time.Millisecond})
	admin := s.Client(t, client.WithAuthor("admin"))
	must(admin.CreateNamespace(ctx, "main", map[string]any{"read": "public"}))
	must(admin.CreateDoc(ctx, "main", "a", map[string]any{"n": 0}))
	mirror, way := s.Mirror(t), s.Mirror(t)

	cp := &follow.MemoryCheckpoints{}
	rec := &recorder{cp: cp}
	var (
		mu       sync.Mutex
		disputed int
		unconf   int
		purged   bool
	)
	opts := []follow.Option{follow.WithOrigin(way.URL), follow.WithBackoff(time.Millisecond, 20*time.Millisecond),
		follow.WithOnError(func(_ string, err error) {
			mu.Lock()
			defer mu.Unlock()
			switch {
			case client.IsPurgeDisputed(err):
				disputed++
			case client.IsPurgeUnconfirmed(err):
				unconf++
			}
		}),
		follow.WithOnState(func(st follow.State) {
			mu.Lock()
			defer mu.Unlock()
			purged = purged || st.Purged
		})}
	if mode == "sse" {
		opts = append(opts, follow.WithSSE())
	}
	r := start(follow.New(must(client.New(mirror.URL)), "main", cp, rec, opts...))
	defer r.cancel()
	waitFor(t, "the catch-up", checkpointIs(t, cp, admin, "main"))
	kept := fmt.Sprint(rec.kinds("main"))
	count := func(n *int) func() bool {
		return func() bool { mu.Lock(); defer mu.Unlock(); return *n >= 2 }
	}
	noPurge := func(when string) {
		t.Helper()
		mu.Lock()
		defer mu.Unlock()
		if k := fmt.Sprint(rec.kinds("main")); k != kept || purged {
			t.Fatalf("%s: kinds %s (were %s), purged %v: dropped on an unconfirmed purge", when, k, kept, purged)
		}
		select {
		case err := <-r.done:
			t.Fatalf("%s: Run ended: %v", when, err)
		default:
		}
	}

	// The mirror says purged; the origin serves the namespace.
	mirror.Purge("main", "1aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	mirror.Disconnect() // an event stream open meanwhile reconnects
	waitFor(t, "the disagreement reported", count(&disputed))
	noPurge("disputed")

	// Purged at the origin while it is down: still unconfirmed.
	way.SetDown(true)
	must(admin.PatchConfig(ctx, "main", must(admin.NSHead(ctx, "main")).Config, []any{map[string]any{"op": "add", "path": "/frozen", "value": true}}))
	pid := must(admin.PurgeNamespace(ctx, "main", must(admin.NSHead(ctx, "main")).ID))
	mirror.Purge("main", pid)
	waitFor(t, "the origin's failure reported", count(&unconf))
	noPurge("origin down")

	// The origin back: the purge is confirmed and applied.
	way.SetDown(false)
	select {
	case err := <-r.done:
		if !errors.Is(err, follow.ErrPurged) {
			t.Fatalf("Run: %v, want ErrPurged", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the confirmed purge didn't end the follower")
	}
	if k := rec.kinds("main"); k[len(k)-1] != "purge-ns" {
		t.Fatalf("kinds %v, want the purge-ns unit last", k)
	}
	if got := must(cp.Load(ctx, clienttest.Origin, "main")); got != pid {
		t.Fatalf("checkpoint %s, want the purge-ns entry %s", got, pid)
	}
}
