package core

import (
	"context"
	"crypto/ed25519"
	"testing"
	"time"

	"github.com/middle-management/patchlog/internal/grant"
	"github.com/middle-management/patchlog/internal/jsonv"
	"github.com/middle-management/patchlog/internal/keystore"
	"github.com/middle-management/patchlog/internal/pgtest"
	"github.com/middle-management/patchlog/internal/seal"
)

// P25 GATE-RULE-ORDER: step 6 of §6.2 runs the *-key guard, a config
// write's in_use refusals, grant, key and role rules (403), then namespace
// rules (422), each for every item of a batch before the next; at E3 a
// rule fails as a whole only when its outcome depends on what the server
// can't see.

// p25NSRule is a namespace rule that refuses a create, append, config,
// branch, purge or prune whose doc has no /ok (422 rule).
var p25NSRule = map[string]any{
	"if":   []any{map[string]any{"op": "test", "path": "/action", "schema": map[string]any{"enum": []any{"create", "append", "config", "branch", "purge", "prune"}}}},
	"then": []any{map[string]any{"op": "test", "path": "/doc/ok", "exists": true}},
}

// p25GrantRule is a block rule that refuses a write whose doc has no
// /granted: it refers to /doc, so step 6 decides it (403).
var p25GrantRule = map[string]any{"op": "test", "path": "/doc/granted", "exists": true}

func p25Root(v any) []any { return []any{map[string]any{"op": "add", "path": "", "value": v}} }

// p25Refused checks err is a refusal with status and code.
func p25Refused(t *testing.T, what string, err error, status int, code string) *Error {
	t.Helper()
	e, ok := err.(*Error)
	if !ok || e.Status != status || e.Body["code"] != code {
		t.Fatalf("%s: got %v, want %d %s", what, err, status, code)
	}
	return e
}

// p25Rule checks err is a namespace rule's 422 naming rule i at path.
func p25Rule(t *testing.T, what string, err error, i int, path string) {
	t.Helper()
	e := p25Refused(t, what, err, 422, "rule")
	if e.Body["rule"] != i || e.Body["path"] != path {
		t.Fatalf("%s: rule %v at %v, want %d at %s", what, e.Body["rule"], e.Body["path"], i, path)
	}
}

// GB-1 (GR-25): a write that fails both a grant rule and a namespace rule
// is 403, not 422, whatever writes it: a resource create or append, a
// config write, a branch's creation, a purge or a prune (§6.2 step 6,
// §6.4.3, §C.2 item 4).
func TestV073P25GrantRulesBeforeNamespaceRules(t *testing.T) {
	e := v073Engine(t, p17Fast(), p17Fast(), map[string]any{"read": "grant"})
	ctx := context.Background()
	var ks p17Keys
	ks.add("admin", map[string]any{"can": []any{"*"}})
	verbs := []any{"read", "create", "append", "purge", "config", "branch"}
	ks.add("w", map[string]any{"can": verbs})
	e.create("p", map[string]any{"read": "grant", "keys": ks.entries, "rules": []any{p25NSRule}})
	admin := ks.mint(t, map[string]any{"kid": "admin", "sub": "user:admin", "ns": []any{"p"}, "can": []any{"read", "create", "prune"}})
	both := ks.mint(t, map[string]any{"kid": "w", "sub": "user:w", "ns": []any{"p"}, "can": verbs, "rules": []any{p25GrantRule}})
	nsOnly := ks.mint(t, map[string]any{"kid": "w", "sub": "user:n", "ns": []any{"p"}, "can": verbs})
	// A prune without an archive needs a * key (§8.6), and isn't a config
	// write, so namespace rules judge it.
	adminBoth := ks.mint(t, map[string]any{"kid": "admin", "sub": "user:admin", "ns": []any{"p"}, "can": []any{"read", "prune"}, "rules": []any{p25GrantRule}})

	ok, err := e.WriteResource(ctx, Request{NS: "p", Cred: admin}, Item{Resource: "a", IfNoneMatch: true, Steps: []Step{{Patches: p25Root(map[string]any{"ok": true})}}})
	if err != nil {
		t.Fatal(err)
	}
	head := ok.Items[0].IDs[0]
	h, err := e.NamespaceHead(ctx, "p", admin)
	if err != nil {
		t.Fatal(err)
	}
	cfgID := h.Config
	type write = func(cred Credentials) error
	writes := map[string]write{
		"create": func(cred Credentials) error {
			_, err := e.WriteResource(ctx, Request{NS: "p", Cred: cred}, Item{Resource: "c", IfNoneMatch: true, Steps: []Step{{Patches: p25Root(map[string]any{})}}})
			return err
		},
		"append": func(cred Credentials) error {
			_, err := e.WriteResource(ctx, Request{NS: "p", Cred: cred}, Item{Resource: "a", IfMatch: head, Steps: []Step{{Patches: []any{map[string]any{"op": "remove", "path": "/ok"}}}}})
			return err
		},
		"config": func(cred Credentials) error {
			_, err := e.WriteConfig(ctx, Request{NS: "p", Cred: cred}, ConfigChange{IfMatch: cfgID, Patches: []any{map[string]any{"op": "add", "path": "/x-note", "value": 1.0}}})
			return err
		},
		"branch": func(cred Credentials) error {
			_, err := e.CreateBranch(ctx, Request{NS: "p", Cred: cred}, BranchRequest{Name: "pb", IfNoneMatch: true})
			return err
		},
		"purge": func(cred Credentials) error {
			_, err := e.Purge(ctx, Request{NS: "p", Cred: cred}, "a", head, false)
			return err
		},
	}
	for what, w := range writes {
		p25Refused(t, what+" failing both kinds of rule", w(both), 403, "forbidden")
		p25Rule(t, what+" failing a namespace rule only", w(nsOnly), 0, "/rules/0/then/0")
	}
	var prune write = func(cred Credentials) error {
		_, err := e.Prune(ctx, Request{NS: "p", Cred: cred}, "a", PruneRequest{Horizon: head})
		return err
	}
	p25Refused(t, "prune failing both kinds of rule", prune(adminBoth), 403, "forbidden")
	p25Rule(t, "prune failing a namespace rule only", prune(admin), 0, "/rules/0/then/0")
	// A write passing both is written.
	if _, err := e.WriteResource(ctx, Request{NS: "p", Cred: both}, Item{Resource: "d", IfNoneMatch: true,
		Steps: []Step{{Patches: p25Root(map[string]any{"ok": true, "granted": true})}}}); err != nil {
		t.Fatal(err)
	}
}

// GB-2 (GR-25): in a batch, the grant, key and role rules run for every
// item before the namespace rules run for any. The batch fails with the
// status of the earliest failing sub-step, reporting only the items that
// failed it; a dry run drops those and runs the next sub-step for the rest
// (§6.2 step 6, §7.5 Failure and Dry run).
func TestV073P25BatchRuleSubSteps(t *testing.T) {
	e := v073Engine(t, p17Fast(), p17Fast(), map[string]any{"read": "grant"})
	ctx := context.Background()
	var ks p17Keys
	ks.add("w", map[string]any{"can": []any{"read", "create", "append"}})
	e.create("p", map[string]any{"read": "grant", "keys": ks.entries, "rules": []any{p25NSRule}})
	// A block rule for documents of kind g only.
	kindG := map[string]any{"if": []any{map[string]any{"op": "test", "path": "/doc/kind", "value": "g"}}, "then": []any{p25GrantRule}}
	cred := ks.mint(t, map[string]any{"kid": "w", "sub": "user:w", "ns": []any{"p"}, "can": []any{"read", "create", "append"}, "rules": []any{kindG}})
	create := func(name string, steps ...[]any) Item {
		it := Item{Resource: name, IfNoneMatch: true}
		for _, s := range steps {
			it.Steps = append(it.Steps, Step{Patches: s})
		}
		return it
	}
	items := []Item{
		// A namespace rule refuses item 0, the grant rule item 1.
		create("n", p25Root(map[string]any{})),
		create("g", p25Root(map[string]any{"ok": true, "kind": "g"})),
		// Item 2's first step fails only the namespace rule, its second
		// only the grant rule: the grant rules run for both steps first.
		create("s", p25Root(map[string]any{}), []any{map[string]any{"op": "replace", "path": "", "value": map[string]any{"ok": true, "kind": "g"}}}),
	}
	_, err := e.Batch(ctx, Request{NS: "p", Cred: cred}, items, nil, nil, false)
	b := p25Refused(t, "batch", err, 403, "batch")
	got := b.Body["items"].([]any)
	if len(got) != 2 {
		t.Fatalf("batch reports %v, want items 1 and 2", got)
	}
	for k, want := range []int{1, 2} {
		m := got[k].(map[string]any)
		if m["index"] != want || m["status"] != 403 || m["code"] != "forbidden" {
			t.Fatalf("batch item %d: %v, want index %d at 403 forbidden", k, m, want)
		}
	}
	// Without the items the grant rule refuses, the namespace rule's 422.
	_, err = e.Batch(ctx, Request{NS: "p", Cred: cred}, items[:1], nil, nil, false)
	b = p25Refused(t, "batch of item 0", err, 422, "batch")
	if got := b.Body["items"].([]any); len(got) != 1 || got[0].(map[string]any)["index"] != 0 || got[0].(map[string]any)["path"] != "/rules/0/then/0" {
		t.Fatalf("batch of item 0 reports %v", got)
	}

	// A dry run reports each item at the sub-step it failed.
	res, err := e.Batch(ctx, Request{NS: "p", Cred: cred}, append(items, create("fine", p25Root(map[string]any{"ok": true}))), nil, nil, true)
	if err != nil || res.Status != 200 || len(res.Items) != 4 {
		t.Fatalf("dry run: %v %+v", err, res)
	}
	for i, want := range []struct {
		status int
		code   string
	}{{422, "rule"}, {403, "forbidden"}, {403, "forbidden"}, {201, ""}} {
		r := res.Items[i]
		if r.Status != want.status || (want.code != "" && r.Err["code"] != want.code) {
			t.Errorf("dry run item %d: %d %v, want %d %s", i, r.Status, r.Err, want.status, want.code)
		}
	}
}

// p25E2E is an engine with authentication on and a key store, in which
// create makes an e2e namespace listing ks's keys, and sealed seals a
// patch set for it under epoch 1's key k.
type p25E2E struct {
	*Engine
	ks     *p17Keys
	k      []byte
	create func(ns string, doc map[string]any)
}

func p25E2EEngine(t *testing.T, ks *p17Keys) *p25E2E {
	t.Helper()
	opPub, opPriv := grant.GenerateKey()
	ops, err := grant.ParseKeys(jsonv.FromGo([]any{map[string]any{"kid": "operator", "alg": "ed25519", "pub": opPub, "can": []any{"*"}}}))
	if err != nil {
		t.Fatal(err)
	}
	store, err := keystore.New(keystore.Generate())
	if err != nil {
		t.Fatal(err)
	}
	e, err := Open(Options{Path: pgtest.DB(t), BlobStore: fileBlobs(t), Origin: "https://cms.example", OperatorKeys: ops, KeyStore: store, RetentionInterval: -1,
		Limits: p17Fast(), Maximums: p17Fast(), TailInterval: authTailEvery, Purger: discardPurger{}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.Close() })
	op := func(ns string) Credentials {
		g, err := grant.Mint(map[string]any{"aud": "https://cms.example", "kid": "operator", "sub": "op:root", "ns": []any{ns}, "can": []any{"config"},
			"exp": time.Now().Add(time.Hour).UTC().Format(time.RFC3339)}, ed25519.PrivateKey(opPriv))
		if err != nil {
			t.Fatal(err)
		}
		return Credentials{Bearer: g.Encode()}
	}
	env := &p25E2E{Engine: e, ks: ks, k: seal.NewKey()}
	env.create = func(ns string, doc map[string]any) {
		t.Helper()
		d := map[string]any{"read": "grant", "encryption": map[string]any{"level": "e2e"}, "keys": ks.entries}
		for k, v := range doc {
			d[k] = v
		}
		if _, err := e.WriteConfig(context.Background(), Request{NS: ns, Cred: op(ns)}, ConfigChange{IfNoneMatch: true, Patches: p25Root(d)}); err != nil {
			t.Fatal(err)
		}
	}
	return env
}

// sealedCreate writes a sealed create of name in ns under cred.
func (e *p25E2E) sealedCreate(t *testing.T, ns, name string, cred Credentials) (*WriteResult, error) {
	t.Helper()
	ps, err := seal.SealPatchSet(e.k, seal.Kid(ns, 1), ns, name, "", jsonv.FromGo(p25Root(map[string]any{"x": 1.0})))
	if err != nil {
		t.Fatal(err)
	}
	return e.WriteResource(context.Background(), Request{NS: ns, Cred: cred}, Item{Resource: name, IfNoneMatch: true, Steps: []Step{{Patches: jsonv.MustParse(ps)}}})
}

func p25Test(path string, v any) map[string]any {
	return map[string]any{"op": "test", "path": path, "value": v}
}

// p25IfDelete is the brief's rule: {if: [action == delete], then: [test
// /doc/x]}.
var p25IfDelete = map[string]any{"if": []any{p25Test("/action", "delete")}, "then": []any{map[string]any{"op": "test", "path": "/doc/x", "exists": true}}}

// GB-15 (GR-26), GB-9: for a sealed create, append or restore at E3, a
// namespace rule fails as a whole, 422 rule at /rules/{i}, only when its
// outcome depends on a writes predicate or a /writes or /doc path; one
// that passes, or fails, whatever those give is decided as usual (§6.2
// End-to-end namespaces, §6.4.3).
func TestV073P25E3NamespaceRuleOutcome(t *testing.T) {
	var ks p17Keys
	ks.add("admin", map[string]any{"can": []any{"*"}})
	ks.add("w", map[string]any{"can": []any{"read", "create", "append", "delete", "restore"}})
	e := p25E2EEngine(t, &ks)
	writes := map[string]any{"op": "writes", "within": []any{"/a"}}
	for i, c := range []struct {
		name  string
		rules []any
		rule  int
		path  string // "" for a create that passes
	}{
		{"a rule on /doc for deletes only", []any{p25IfDelete}, 0, ""},
		{"any with a branch that passes", []any{map[string]any{"any": []any{p25Test("/action", "create"), writes}}}, 0, ""},
		{"a rule on /doc", []any{p25IfDelete, map[string]any{"op": "test", "path": "/doc/x", "exists": true}}, 1, "/rules/1"},
		{"a writes predicate", []any{map[string]any{"all": []any{p25Test("/action", "create"), writes}}}, 0, "/rules/0"},
		{"the whole envelope", []any{map[string]any{"op": "test", "path": "", "schema": map[string]any{"type": "object"}}}, 0, "/rules/0"},
		{"decided without them", []any{map[string]any{"all": []any{p25Test("/action", "create"), p25Test("/principal/id", "user:z")}}}, 0, "/rules/0/all/1"},
		{"decided false whatever writes give", []any{map[string]any{"all": []any{p25Test("/action", "append"), writes}}}, 0, "/rules/0/all/0"},
	} {
		ns := "e" + string(rune('a'+i))
		e.create(ns, map[string]any{"rules": c.rules})
		cred := ks.mint(t, map[string]any{"kid": "w", "sub": "user:w", "ns": []any{ns}, "can": []any{"read", "create"}})
		_, err := e.sealedCreate(t, ns, "d", cred)
		if c.path == "" {
			if err != nil {
				t.Errorf("%s: sealed create refused: %v", c.name, err)
			}
			continue
		}
		p25Rule(t, c.name, err, c.rule, c.path)
	}
}

// GB-15 (GR-26): a grant, key or role rule fails a sealed write at E3 as a
// whole (403; a role with one doesn't allow) only when its outcome depends
// on what the server can't see (§6.2, §C.2 item 4).
func TestV073P25E3GrantRuleOutcome(t *testing.T) {
	var ks p17Keys
	writes := map[string]any{"op": "writes", "within": []any{"/a"}}
	passes := map[string]any{"any": []any{p25Test("/action", "create"), writes}}
	blind := map[string]any{"all": []any{p25Test("/action", "create"), writes}}
	verbs := []any{"read", "create"}
	ks.add("w", map[string]any{"can": verbs})
	ks.add("kp", map[string]any{"can": verbs, "rules": []any{p25IfDelete}})
	ks.add("kb", map[string]any{"can": verbs, "rules": []any{blind}})
	e := p25E2EEngine(t, &ks)
	e.create("e", map[string]any{"roles": map[string]any{
		"blind":   map[string]any{"can": []any{"create"}, "rules": []any{blind}},
		"creator": map[string]any{"can": []any{"create"}, "rules": []any{p25IfDelete}},
	}})
	n := 0
	for _, c := range []struct {
		name string
		root map[string]any
		want int
	}{
		{"block rule decided by its first branch", map[string]any{"kid": "w", "rules": []any{passes}}, 0},
		{"block rule depending on writes", map[string]any{"kid": "w", "rules": []any{blind}}, 403},
		{"block rule on /doc for deletes only", map[string]any{"kid": "w", "rules": []any{p25IfDelete}}, 0},
		{"key rule on /doc for deletes only", map[string]any{"kid": "kp"}, 0},
		{"key rule depending on writes", map[string]any{"kid": "kb"}, 403},
		{"a role depending on writes", map[string]any{"kid": "w", "roles": []any{"blind"}}, 403},
		{"a role decided without them", map[string]any{"kid": "w", "roles": []any{"creator"}}, 0},
		{"one role of two allows", map[string]any{"kid": "w", "roles": []any{"blind", "creator"}}, 0},
	} {
		c.root["sub"], c.root["ns"], c.root["can"] = "user:w", []any{"e"}, verbs
		n++
		_, err := e.sealedCreate(t, "e", "d"+string(rune('a'+n)), ks.mint(t, c.root))
		if got := v073Status(err); got != c.want {
			t.Errorf("%s: got %d (%v), want %d", c.name, got, err, c.want)
		}
	}
}

// §6.2 End-to-end namespaces: a delete at E3 is checked as usual, except
// that its doc is null, so a rule whose outcome depends on a /doc path
// fails as a whole for it too; its writes, [], are known.
func TestV073P25E3DeleteDocUnknown(t *testing.T) {
	var ks p17Keys
	ks.add("w", map[string]any{"can": []any{"read", "create", "delete"}})
	e := p25E2EEngine(t, &ks)
	unlocked := map[string]any{"if": []any{p25Test("/action", "delete")}, "then": []any{map[string]any{"not": p25Test("/doc/locked", true)}}}
	within := map[string]any{"if": []any{p25Test("/action", "delete")}, "then": []any{map[string]any{"op": "writes", "within": []any{"/a"}}}}
	for _, c := range []struct {
		ns   string
		rule any
		path string // "" for a delete that passes
	}{
		{"locked", unlocked, "/rules/0"},
		{"within", within, ""},
	} {
		e.create(c.ns, map[string]any{"rules": []any{c.rule}})
		cred := ks.mint(t, map[string]any{"kid": "w", "sub": "user:w", "ns": []any{c.ns}, "can": []any{"read", "create", "delete"}})
		w, err := e.sealedCreate(t, c.ns, "d", cred)
		if err != nil {
			t.Fatal(err)
		}
		_, err = e.WriteResource(context.Background(), Request{NS: c.ns, Cred: cred}, Item{Resource: "d", IfMatch: w.Items[0].IDs[0], Steps: []Step{{Delete: true}}})
		if c.path == "" {
			if err != nil {
				t.Errorf("%s: delete refused: %v", c.ns, err)
			}
			continue
		}
		p25Rule(t, c.ns, err, 0, c.path)
	}
}

// GB-1 (GR-25): a namespace's creation under the operator grant that
// creates it skips only the namespace rules (§6.4.3, RUL-4). Step 6 still
// runs that grant's key-scope and block rules, all of them, against the
// config envelope of the genesis (§6.2 step 6, §C.2 item 4, HTTP-32): a
// rule reading /doc or /writes that refuses is 403, and nothing is
// created. The genesis is validated first (step 4), so a creation failing
// both is 422.
func TestV073P25OperatorCreationGrantRules(t *testing.T) {
	ctx := context.Background()
	opPub, opPriv := grant.GenerateKey()
	scPub, scPriv := grant.GenerateKey()
	// A deployment operator key whose scope adds a rule: every namespace
	// it creates names an owner.
	owned := map[string]any{"op": "test", "path": "/doc/x-owner", "exists": true}
	ops, err := grant.ParseKeys(jsonv.FromGo([]any{
		map[string]any{"kid": "operator", "alg": "ed25519", "pub": opPub, "can": []any{"*"}},
		map[string]any{"kid": "scoped", "alg": "ed25519", "pub": scPub, "can": []any{"*"}, "rules": []any{owned}},
	}))
	if err != nil {
		t.Fatal(err)
	}
	e, err := Open(Options{Path: pgtest.DB(t), BlobStore: fileBlobs(t), Origin: "https://cms.example", OperatorKeys: ops, RetentionInterval: -1,
		Limits: p17Fast(), Maximums: p17Fast(), TailInterval: authTailEvery, Purger: discardPurger{}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.Close() })
	mint := func(priv []byte, kid, ns string, rules ...any) Credentials {
		root := map[string]any{"kid": kid, "sub": "op:root", "ns": []any{ns}, "can": []any{"config"},
			"exp": time.Now().Add(time.Hour).UTC().Format(time.RFC3339)}
		if len(rules) > 0 {
			root["rules"] = rules
		}
		root["aud"] = "https://cms.example"
		g, err := grant.Mint(root, ed25519.PrivateKey(priv))
		if err != nil {
			t.Fatal(err)
		}
		return Credentials{Bearer: g.Encode()}
	}
	create := func(ns string, cred Credentials, patches []any) error {
		_, err := e.WriteConfig(ctx, Request{NS: ns, Cred: cred}, ConfigChange{IfNoneMatch: true, Patches: patches})
		return err
	}
	// A namespace rule refusing every config write whose doc lacks
	// /x-never: it doesn't judge the creation of its own namespace.
	nsRule := map[string]any{"if": []any{p25Test("/action", "config")}, "then": []any{map[string]any{"op": "test", "path": "/doc/x-never", "exists": true}}}

	// A block rule reading /doc: an operator grant narrowed to namespaces
	// that aren't public.
	notPublic := p25Test("/doc/read", "grant")
	err = create("np", mint(opPriv, "operator", "np", notPublic), p25Root(map[string]any{"read": "public"}))
	p25Refused(t, "a public namespace under a grant whose rule needs read: grant", err, 403, "forbidden")
	if err := create("np", mint(opPriv, "operator", "np", notPublic), p25Root(map[string]any{"read": "grant", "rules": []any{nsRule}})); err != nil {
		t.Fatalf("the name stays free, and the rule allows a private one, whatever its namespace rules say: %v", err)
	}

	// A block rule reading /writes, computed from the genesis patches.
	oneWrite := p25Test("/writes", []any{""})
	twoOps := []any{map[string]any{"op": "add", "path": "", "value": map[string]any{"read": "grant"}}, map[string]any{"op": "add", "path": "/x-tag", "value": "a"}}
	p25Refused(t, "a genesis writing /x-tag too", create("nw", mint(opPriv, "operator", "nw", oneWrite), twoOps), 403, "forbidden")
	if err := create("nw", mint(opPriv, "operator", "nw", oneWrite), p25Root(map[string]any{"read": "grant", "x-tag": "a"})); err != nil {
		t.Fatalf("a genesis writing only the root: %v", err)
	}

	// The operator key's own scope rule.
	p25Refused(t, "a namespace without an owner under the scoped key", create("nk", mint(scPriv, "scoped", "nk"), p25Root(map[string]any{"read": "grant"})), 403, "forbidden")
	if err := create("nk", mint(scPriv, "scoped", "nk"), p25Root(map[string]any{"read": "grant", "x-owner": "ops"})); err != nil {
		t.Fatalf("a namespace with an owner under the scoped key: %v", err)
	}

	// Step 4 before step 6: a genesis that is invalid and that the rule
	// refuses is 422.
	err = create("ns2", mint(opPriv, "operator", "ns2", notPublic), p25Root(map[string]any{"read": "public", "successor": "np"}))
	p25Refused(t, "an invalid genesis the rule refuses too", err, 422, "invalid")
}
