package server

import (
	"context"
	"crypto/ed25519"
	"testing"
	"time"

	"github.com/middle-management/patchlog/internal/core"
	"github.com/middle-management/patchlog/internal/grant"
)

// Spec v0.95 §C.1 Grants from before aud, scenario 134: a key counts only
// if it was in force at the upgrade, with the same kid and pub, in the
// namespace checked, a branch's bases' keys counting as its own, its exp
// no later than the upgrade plus its maxTtl as it was then. A namespace
// created after the upgrade (not a branch) listing the key, a key rebound
// to another pub, a maxTtl raised since, and an operator grant: 401.
func TestAudTransitionKeysThen(t *testing.T) {
	var priv ed25519.PrivateKey
	e := newEnvWith(t, nil, withAuth(&priv), func(o *core.Options) { o.AcceptGrantsWithoutAudUntil = t0.Add(30 * 24 * time.Hour) })
	e.opPriv = priv
	ops, k7, other := newKey("ops-2026"), newKey("k7"), newKey("ops-2026")
	opsEntry := ops.entry("*")
	opsEntry["maxTtl"] = "P1D"
	k7Entry := k7.entry("*")
	k7Entry["maxTtl"] = "P30D"
	e.mkNS("matches", map[string]any{"read": "grant", "keys": []any{opsEntry}})
	e.mkNS("logs", map[string]any{"read": "grant", "keys": []any{k7Entry}})
	exp := map[string]any{"exp": e.clock.Now().Add(20 * time.Hour).Format(time.RFC3339)}
	admin := e.grant(ops, "user:root", []string{"matches", "matches-r7"}, allVerbs, exp)
	e.create("matches", "m1", map[string]any{"v": 1.0}, admin)
	upgrade := e.clock.Now()
	if err := e.e.RecordUpgrade(context.Background(), upgrade, true); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(2 * time.Hour) // so that late is within P1D of now
	expect(t, e.branch("matches", map[string]any{"name": "matches-r7"}, admin), 201)
	fresh := ops.entry("*")
	fresh["maxTtl"] = "P1D"
	e.mkNS("fresh", map[string]any{"read": "grant", "keys": []any{fresh}})
	e.create("fresh", "f1", map[string]any{"v": 1.0}, e.grant(ops, "user:root", []string{"fresh"}, allVerbs, exp))

	noAud := func(k keyPair, ns string, exp time.Time) string {
		g, err := grant.MintUnvalidated(map[string]any{"kid": k.kid, "sub": "user:bob", "ns": []any{ns}, "can": []any{"read"}, "exp": exp.Format(time.RFC3339)}, k.priv)
		if err != nil {
			t.Fatal(err)
		}
		return g.Encode()
	}
	soon, late := upgrade.Add(20*time.Hour), upgrade.Add(25*time.Hour)
	// At a branch created after T, its base's key counts: accepted.
	expect(t, e.get("/r/matches-r7/m1", noAud(ops, "matches-r7", soon)), 302)
	expect(t, e.get("/r/matches/m1", noAud(ops, "matches", soon)), 302)
	// exp after T + P1D, though the end is later: 401.
	expectCode(t, e.get("/r/matches-r7/m1", noAud(ops, "matches-r7", late)), 401, "unauthenticated")
	// A namespace created after T, not a branch: 401.
	expectCode(t, e.get("/r/fresh/f1", noAud(ops, "fresh", soon)), 401, "unauthenticated")

	// matches raises ops-2026's maxTtl to P30D: its maxTtl as it was then
	// still bounds exp.
	raised := ops.entry("*")
	raised["maxTtl"] = "P30D"
	expect(t, e.patchNS("matches", []any{map[string]any{"op": "replace", "path": "/keys/0", "value": raised}}, admin), 201)
	expectCode(t, e.get("/r/matches/m1", noAud(ops, "matches", late)), 401, "unauthenticated")
	expect(t, e.get("/r/matches/m1", noAud(ops, "matches", soon)), 302)
	// Rebound to another pub: a grant under it is 401.
	rebound := other.entry("*")
	rebound["maxTtl"] = "P1D"
	expect(t, e.patchNS("matches", []any{map[string]any{"op": "replace", "path": "/keys/0", "value": rebound}},
		e.grant(ops, "user:root", []string{"matches"}, allVerbs, exp)), 201)
	expectCode(t, e.get("/r/matches/m1", noAud(other, "matches", soon)), 401, "unauthenticated")
	// An operator grant without aud: 401.
	op, err := grant.MintUnvalidated(map[string]any{"kid": "operator", "sub": "op:root", "ns": []any{"matches"}, "exp": soon.Format(time.RFC3339)}, e.opPriv)
	if err != nil {
		t.Fatal(err)
	}
	expectCode(t, e.get("/ns/matches/principal", op.Encode()), 401, "unauthenticated")
}
