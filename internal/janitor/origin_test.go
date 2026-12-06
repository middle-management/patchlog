package janitor_test

import (
	"testing"
	"time"

	"github.com/middle-management/patchlog/internal/client"
	"github.com/middle-management/patchlog/internal/janitor"
	"github.com/middle-management/patchlog/internal/merge"
)

// A janitor reading through a mirror counts a purged successor from what
// it read of it while it was live (§F.6) only once the origin
// (Options.Origin) confirms the mirror's 410 purged (TOOLS §G.2): while
// the origin serves the successor, or can't be reached, the check fails,
// the branch is kept, and a later sweep tries again; the purge confirmed
// later lets the branch go as before. Without an origin, the mirror's word
// alone would have it purged.
func TestSupersededPurgeConfirmedAtOrigin(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.branch("matches", "r7", map[string]any{"superseded": "P1D"})
	e.edit("r7", "derby", "1-0")
	must(merge.Rebase(ctx, e.c, merge.RebaseOptions{Branch: "r7", New: "r7-b", Switch: true}))
	e.s.Clock.Advance(time.Minute)

	mirror, way := e.s.Mirror(t), e.s.Mirror(t)
	mc := must(client.New(mirror.URL, client.WithAuthor("alice")))
	j := janitor.New(mc, janitor.Options{Now: e.s.Now, Origin: way.URL})
	trusting := janitor.New(mc, janitor.Options{Now: e.s.Now, DryRun: true})
	for _, j := range []*janitor.Janitor{j, trusting} {
		// Read live, within the cleanup period.
		if d := must(j.Check(ctx, "matches", "r7")); d.Action != janitor.ActionKeep || d.Claim != "superseded" {
			t.Fatalf("r7 within its cleanup period: %+v", d)
		}
	}
	e.s.Clock.Advance(2 * day)

	// The mirror says r7-b is purged; the origin serves it.
	mirror.Purge("r7-b", "1aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	if d := must(trusting.Check(ctx, "matches", "r7")); d.Action != janitor.ActionWouldPurge {
		t.Fatalf("without an origin: %+v, want the mirror's word taken (would-purge)", d)
	}
	if _, err := j.Check(ctx, "matches", "r7"); !client.IsPurgeDisputed(err) {
		t.Fatalf("disputed: %v", err)
	}
	if e.purged("r7") {
		t.Fatal("r7 purged on a disputed purge of its successor")
	}

	// Purged at the origin while it can't be reached.
	way.SetDown(true)
	e.config("r7-b", op("add", "/frozen", true))
	pid := must(e.c.PurgeNamespace(ctx, "r7-b", must(e.c.NSHead(ctx, "r7-b")).ID))
	mirror.Purge("r7-b", pid)
	if _, err := j.Check(ctx, "matches", "r7"); !client.IsPurgeUnconfirmed(err) {
		t.Fatalf("origin down: %v", err)
	}
	if e.purged("r7") {
		t.Fatal("r7 purged on an unconfirmed purge of its successor")
	}

	// Confirmed: r7 goes as superseded.
	way.SetDown(false)
	if d := must(j.Check(ctx, "matches", "r7")); d.Action != janitor.ActionPurged || d.Claim != "superseded" {
		t.Fatalf("confirmed: %+v", d)
	}
	if !e.purged("r7") {
		t.Fatal("r7 not purged")
	}
}
