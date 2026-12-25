package core

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"time"

	"github.com/middle-management/patchlog/internal/grant"
)

// Grants from before aud (§C.1, v0.94). A deployment that accepted grants
// under an earlier draft MAY, after upgrading to v0.93, accept a root
// block without aud as its own, logging each, until a configured end no
// later than its upgrade time plus the longest maxTtl its keys then in
// force had; only for a grant whose key was then in force with a maxTtl,
// its exp no later than the upgrade time plus that maxTtl. An edge grant
// exchanged for one expires by the end (grantExp).
//
// The upgrade time is the upgrades row a migration writes once, when it
// first runs, with whether the database then held a namespace (so had
// accepted grants under an earlier draft); a database created at this
// version accepts none. The keys then in force are those of the namespace
// documents in force at that time (ns_config rows created by it); operator
// keys carry no maxTtl (§C.4), so an operator grant never qualifies.

// audTransition is the transition in force: at, the upgrade time; end,
// the configured end clamped; cfgAt, the namespace document in force at
// at, by namespace (ns → ns_config seq).
type audTransition struct {
	at, end time.Time
	cfgAt   map[int64]int64
}

// errNoAud is the 401 of a root block without aud outside the transition
// or its conditions.
func errNoAud(why string) *Error {
	return apiErr(401, "unauthenticated", "message", "a root block without aud (§C.1): "+why)
}

// audTransitionOn reports whether a root block without aud may be
// accepted now, its other conditions still to check
// (audTransitionAccepts).
func (e *Engine) audTransitionOn() bool {
	tr := e.audT.Load()
	return tr != nil && e.now().Before(tr.end)
}

// loadAudTransition sets up the transition for the configured end
// (Options.AcceptGrantsWithoutAudUntil), logging what it is, or why there
// is none.
func (e *Engine) loadAudTransition(ctx context.Context) error {
	e.audT.Store(nil)
	end := e.opt.AcceptGrantsWithoutAudUntil
	if end.IsZero() || e.opt.AuthDisabled {
		return nil
	}
	var atMs int64
	var earlier bool
	err := e.read(ctx, func(t *tx) error {
		return t.QueryRow(`SELECT at, earlier FROM upgrades WHERE spec = '0.93'`).Scan(&atMs, &earlier)
	})
	if errors.Is(err, sql.ErrNoRows) || err == nil && !earlier {
		log.Printf("--accept-grants-without-aud-until: no effect: this deployment held no data from an earlier draft when it upgraded, so accepted no grant without aud (§C.1)")
		return nil
	}
	if err != nil {
		return fmt.Errorf("reading the upgrade time (§C.1 Grants from before aud): %w", err)
	}
	at := time.UnixMilli(atMs).UTC()
	tr := &audTransition{at: at, cfgAt: map[int64]int64{}}
	var longest time.Duration
	err = e.read(ctx, func(t *tx) error {
		rows, err := t.Query(`SELECT ns, MAX(seq) FROM ns_config WHERE created <= ? AND `+notRemoving("ns")+` GROUP BY ns`, atMs)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var ns, seq int64
			if err := rows.Scan(&ns, &seq); err != nil {
				return err
			}
			tr.cfgAt[ns] = seq
		}
		if err := rows.Err(); err != nil {
			return err
		}
		for _, seq := range tr.cfgAt {
			for _, k := range t.config(seq).Keys {
				if k.MaxTTL != nil && *k.MaxTTL > longest {
					longest = *k.MaxTTL
				}
			}
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("reading the keys in force at the upgrade (§C.1 Grants from before aud): %w", err)
	}
	bound := at.Add(longest)
	if end.After(bound) {
		log.Printf("--accept-grants-without-aud-until %s: clamped to %s, the upgrade time %s plus the longest maxTtl of the keys then in force (%s) (§C.1)",
			end.UTC().Format(time.RFC3339), bound.Format(time.RFC3339), at.Format(time.RFC3339), longest)
		end = bound
	}
	if !e.now().Before(end) {
		log.Printf("--accept-grants-without-aud-until: no effect: its end %s is past; grants without aud are refused (§C.1)", end.UTC().Format(time.RFC3339))
		return nil
	}
	tr.end = end
	e.audT.Store(tr)
	log.Printf("--accept-grants-without-aud-until: until %s a root block without aud is accepted, each logged, if its key was in force at the upgrade (%s) with a maxTtl and its exp is no later than the upgrade plus that maxTtl (§C.1)",
		end.UTC().Format(time.RFC3339), at.Format(time.RFC3339))
	return nil
}

// RecordUpgrade replaces the recorded upgrade time and whether the
// deployment then held data from an earlier draft (§C.1 Grants from
// before aud), and sets up the transition again: for tests, and for an
// operator correcting a record (never to extend a transition).
func (e *Engine) RecordUpgrade(ctx context.Context, at time.Time, earlier bool) error {
	err := e.update(ctx, func(t *tx) error {
		e := 0
		if earlier {
			e = 1
		}
		_, err := t.Exec(`INSERT INTO upgrades (spec, at, earlier) VALUES ('0.93', ?, (? = 1))
			ON CONFLICT (spec) DO UPDATE SET at = excluded.at, earlier = excluded.earlier`, at.UnixMilli(), e)
		return err
	})
	if err != nil {
		return err
	}
	return e.loadAudTransition(ctx)
}

// audTransitionAccepts decides a verified grant g whose root block has no
// aud, at namespace n (nil for an operator grant's request), and logs one
// it accepts (§C.1): its key in force at the upgrade with a maxTtl, in n
// or a base, with the same pub; its exp no later than the upgrade plus
// that maxTtl; the transition not ended.
func (t *tx) audTransitionAccepts(g *grant.Grant, v *grant.Verified, nsName string, n *nsRow, operator bool) *Error {
	tr := t.e.audT.Load()
	if tr == nil || !t.now.Before(tr.end) {
		return errNoAud("required (§C.1)")
	}
	if operator || n == nil {
		return errNoAud("an operator key has no maxTtl, so its grants have no transition")
	}
	var ttl *time.Duration
	for m := n; m != nil && ttl == nil; {
		if seq, ok := tr.cfgAt[m.id]; ok {
			for _, k := range t.config(seq).Keys {
				if k.Kid == v.Key.Kid && bytes.Equal(k.Pub, v.Key.Pub) {
					if k.MaxTTL == nil {
						return errNoAud(fmt.Sprintf("key %s had no maxTtl at the upgrade", k.Kid))
					}
					ttl = k.MaxTTL
				}
			}
		}
		if ttl == nil && m.isBranch() {
			m = t.base(m)
		} else {
			break
		}
	}
	if ttl == nil {
		return errNoAud(fmt.Sprintf("key %s wasn't in force at the upgrade (%s)", v.Key.Kid, tr.at.Format(time.RFC3339)))
	}
	root := g.Blocks[0]
	if root.Exp == nil || root.Exp.After(tr.at.Add(*ttl)) {
		return errNoAud(fmt.Sprintf("its exp is later than the upgrade plus key %s's maxTtl (%s)", v.Key.Kid, tr.at.Add(*ttl).Format(time.RFC3339)))
	}
	log.Printf("accepted a root block without aud (ns %s, kid %s, sub %s, exp %s) under the transition until %s (§C.1); mint it again with aud",
		nsName, root.Kid, root.Sub, root.Exp.UTC().Format(time.RFC3339), tr.end.Format(time.RFC3339))
	return nil
}
