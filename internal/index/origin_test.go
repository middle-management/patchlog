package index_test

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/middle-management/patchlog/internal/client"
)

// TestPurgeThroughMirror: an index reading the core through a mirror drops
// a namespace's rows only once the origin (Options.Origin) confirms the
// mirror's 410 purged (TOOLS §G.2). While the origin serves the namespace,
// or can't be reached, the rows and the checkpoint are kept and the
// disagreement is logged; the purge confirmed later retires them as
// before.
func TestPurgeThroughMirror(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	w := setup(t)
	w.seed(t)
	mirror, way := w.s.Mirror(t), w.s.Mirror(t)
	var (
		mu   sync.Mutex
		logs []string
	)
	logged := func(sub string) func() bool {
		return func() bool {
			mu.Lock()
			defer mu.Unlock()
			for _, l := range logs {
				if strings.Contains(l, sub) {
					return true
				}
			}
			return false
		}
	}
	core := must(client.New(mirror.URL, client.WithAuthor("admin")))
	s := startSvcWith(t, core, svcOpts{db: filepath.Join(t.TempDir(), "i.db"), ns: []string{"matches"}, untyped: true}, func(o *indexOpts) {
		o.Origin = way.URL
		o.Logf = func(f string, a ...any) {
			mu.Lock()
			logs = append(logs, fmt.Sprintf(f, a...))
			mu.Unlock()
			t.Logf(f, a...)
		}
	})
	at := s.caughtUp("matches")
	rows := s.ix.CountRows("matches")
	if rows == 0 {
		t.Fatal("nothing indexed")
	}
	kept := func(when string) {
		t.Helper()
		if got, cp := s.ix.CountRows("matches"), s.ix.Checkpoint("matches"); got != rows || cp != at {
			t.Fatalf("%s: %d rows at %s, want %d at %s: dropped on an unconfirmed purge", when, got, cp, rows, at)
		}
	}

	// The mirror says purged; the origin serves the namespace.
	mirror.Purge("matches", "1aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	mirror.Disconnect()
	waitFor(t, "the disagreement logged", logged("but the origin "+way.URL+" answers 302"))
	kept("disputed")

	// Purged at the origin while it can't be reached.
	way.SetDown(true)
	must(w.c.PatchConfig(ctx, "matches", must(w.c.NSHead(ctx, "matches")).Config, []any{map[string]any{"op": "add", "path": "/frozen", "value": true}}))
	pid := must(w.c.PurgeNamespace(ctx, "matches", must(w.c.NSHead(ctx, "matches")).ID))
	mirror.Purge("matches", pid)
	waitFor(t, "the origin's failure logged", logged("can't be confirmed at the origin"))
	kept("origin down")

	// Confirmed: retired as before.
	way.SetDown(false)
	waitFor(t, "the confirmed purge-ns", func() bool { return s.ix.Checkpoint("matches") == pid })
	if got := s.ix.CountRows("matches"); got != 0 {
		t.Fatalf("%d rows left after the confirmed purge", got)
	}
}
