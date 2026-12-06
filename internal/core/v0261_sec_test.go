package core

import (
	"context"
	"testing"
)

// Security review of v0.26.0, as v0.91 answers it: a covered purged
// namespace's filtered /heads (FilteredCurrent, FilteredHeads) answers
// 410 purged to every request, whatever the grant or cookie and whatever
// the live namespace would answer, before any read check: a purge, unlike
// existence, is no secret, and no key is left to verify a grant with
// (§8.5, §7.9 Purged namespaces, §E.4). Until v0.91 a reader owed 401/403
// got that answer, never the 410.
func TestV0261FilteredPurgedHeadsDifferential(t *testing.T) {
	ctx := context.Background()
	type world struct {
		w       *v75World
		vid, at string
		bo      string // another partial reader's vid
		creds   map[string]Credentials
	}
	mk := func(purge bool) *world {
		w := newV75World(t, v75Opts{})
		w.seed()
		li := w.li()
		bo := w.bo()
		x := &world{w: w}
		x.vid = v075ViewID(t, w, li)
		x.bo = v075ViewID(t, w, bo)
		red, st := v76fRedirect(t, w, "matches", x.vid, li)
		if red == nil {
			t.Fatalf("redirect: %d", st)
		}
		x.at = red.At
		x.creds = map[string]Credentials{
			"none":         {},
			"garbage":      {Bearer: "not-a-grant"},
			"other-ns":     w.cred(w.kPriv, map[string]any{"kid": "k", "sub": "user:x", "ns": []any{"cat-season"}, "can": []any{"read"}}),
			"no-read":      w.cred(w.kPriv, map[string]any{"kid": "k", "sub": "user:x", "ns": []any{"matches"}, "can": []any{"create"}}),
			"li-wrong-vid": li,
			"bo":           bo,
		}
		if purge {
			v077Purge(t, w, "matches")
		}
		return x
	}
	live, purged := mk(false), mk(true)
	type call func(x *world, c Credentials, vid, at string) error
	calls := map[string]call{
		"current": func(x *world, c Credentials, vid, _ string) error {
			return x.w.e.FilteredCurrent(ctx, "matches", vid, "/heads", c)
		},
		"at": func(x *world, c Credentials, vid, at string) error {
			_, _, err := x.w.e.FilteredHeads(ctx, "matches", vid, at, "", "", c)
			return err
		},
		"bogus-at": func(x *world, c Credentials, vid, _ string) error {
			_, _, err := x.w.e.FilteredHeads(ctx, "matches", vid, "zzzz", "", "", c)
			return err
		},
	}
	for cn, call := range calls {
		for who := range live.creds {
			for _, viewKind := range []string{"li", "bo"} {
				if who == "bo" && viewKind == "bo" || who == "li-wrong-vid" && viewKind == "li" {
					continue // the reader's own vid: admitted, 410 is owed
				}
				g := func(x *world) string {
					if viewKind == "bo" {
						return x.bo
					}
					return x.vid
				}
				el := call(live, live.creds[who], g(live), live.at)
				ep := call(purged, purged.creds[who], g(purged), purged.at)
				sl, sp := v75Status(el), v75Status(ep)
				t.Logf("%-8s %-11s vid=%s: live %d, purged %d", cn, who, viewKind, sl, sp)
				if sp != 410 || v75Code(ep) != "purged" {
					t.Errorf("%s %s with %s's vid: purged answers %d (%v), want 410 purged; the live namespace %d (%v)", cn, who, viewKind, sp, ep, sl, el)
				}
			}
		}
	}
}
