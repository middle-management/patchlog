package core

import (
	"strings"
	"testing"

	"github.com/middle-management/patchlog/internal/ids"
	"github.com/middle-management/patchlog/internal/jsonv"
)

// §7.4: the members the spec defines are validated strictly, in their
// shapes, and any other member must start with "x-".
func TestCheckMembers(t *testing.T) {
	t.Parallel()
	id := ids.Revision(nil, []byte("x")).String()
	ok := []string{
		`{}`,
		`{"read":"public","x-title":"Docs","x-":1,"x-nested":{"anything":[1,"two"]}}`,
		`{"merged":{"at":"` + id + `"}}`,
		`{"cleanup":{"merged":"P7D","superseded":"P30D","abandoned":"PT12H"}}`,
		`{"cleanup":{}}`,
		`{"abandoned":true}`,
		`{"abandoned":false}`,
		`{"revoked":["` + id + `"]}`,
		`{"merge":{"authors":[]},"frozen":true,"successor":"next"}`,
		// v0.38: the addenda's objects may carry x- members.
		`{"merged":{"at":"` + id + `","x-by":"release-bot"}}`,
		`{"cleanup":{"merged":"P7D","x-why":"short-lived"}}`,
		`{"merge":{"authors":[],"x-note":"bots only"}}`,
	}
	bad := map[string]string{
		`{"title":"Docs"}`:   `/title is not a namespace-document member`,
		`{"X-title":"Docs"}`: `/X-title is not`,
		`{"xtitle":1}`:       `e.g. /x-xtitle`,
		`{"a/b":1}`:          `/a~1b is not`,
		// v0.87: catalogs and the members that served them are gone.
		`{"catalog":{}}`:                          `/catalog is not a namespace-document member`,
		`{"catalogs":{}}`:                         `/catalogs is not a namespace-document member`,
		`{"maxLag":"PT60S"}`:                      `/maxLag is not a namespace-document member`,
		`{"merged":true}`:                         `/merged must be`,
		`{"merged":{"at":"nope"}}`:                `/merged must be`,
		`{"cleanup":"P7D"}`:                       `/cleanup must be`,
		`{"cleanup":{"merged":"7 days"}}`:         `/cleanup/merged must be an ISO 8601 duration`,
		`{"cleanup":{"merged":7}}`:                `/cleanup/merged must be an ISO 8601 duration`,
		`{"cleanup":{"purged":"P7D"}}`:            `/cleanup/purged is not a known field`,
		`{"abandoned":"yes"}`:                     `/abandoned must be a boolean`,
		`{"revoked":["1aaaa"]}`:                   `/revoked/0 must be a revocation id`,
		`{"revoked":["` + id + `","not an id"]}`:  `/revoked/1 must be a revocation id`,
		`{"keys":[{"kid":"a","x-note":"ops"}]}`:   `/keys/0/x-note is not a key field`,
		`{"merged":{"at":"` + id + `","by":"x"}}`: `/merged/by is not a known field`,
		`{"cleanup":{"x-why":"a","why":"b"}}`:     `/cleanup/why is not a known field`,
	}
	for _, s := range ok {
		if err := checkMembers(jsonv.MustParse([]byte(s)).(map[string]any)); err != nil {
			t.Errorf("%s: %v", s, err)
		}
	}
	for s, want := range bad {
		err := checkMembers(jsonv.MustParse([]byte(s)).(map[string]any))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", s, err, want)
		}
	}
	// The 422 is code invalid with errors [{ pointer, message }], as for
	// schema validation (§7.4 v0.38); the message says what other members
	// must look like.
	ae := configErr(checkMembers(map[string]any{"title": "x"}))
	if p, msg := errPointer(t, ae); ae.Status != 422 || ae.Body["code"] != "invalid" || p != "/title" || !strings.Contains(msg, `must start with "x-"`) {
		t.Fatalf("unknown member error %v", ae)
	}
	ae = configErr(checkMembers(jsonv.MustParse([]byte(`{"cleanup":{"merged":"7 days"}}`)).(map[string]any)))
	if p, _ := errPointer(t, ae); p != "/cleanup/merged" {
		t.Fatalf("nested error %v", ae)
	}
	// merge is read by parseConfig: x- members are data there too, others
	// are refused with a pointer; so are the core's members.
	e := &Engine{opt: Options{Limits: DefaultLimits(), Maximums: DefaultLimits()}}
	if _, ae := e.newConfig(jsonv.MustParse([]byte(`{"merge":{"authors":[],"x-note":1}}`)), nil, nil); ae != nil {
		t.Fatalf("merge with an x- member: %v", ae)
	}
	for doc, want := range map[string]string{
		`{"merge":{"authors":[],"note":1}}`: "/merge/note",
		`{"read":"everyone"}`:               "/read",
		`{"keys":{}}`:                       "/keys",
		`[]`:                                "",
	} {
		_, ae := e.newConfig(jsonv.MustParse([]byte(doc)), nil, nil)
		if ae == nil {
			t.Fatalf("%s accepted", doc)
		}
		if p, _ := errPointer(t, ae); ae.Status != 422 || ae.Body["code"] != "invalid" || p != want {
			t.Errorf("%s: %v, want pointer %q", doc, ae.Body, want)
		}
	}
}

// errPointer is the pointer and message of a 422 invalid's only error.
func errPointer(t *testing.T, ae *Error) (string, string) {
	t.Helper()
	errs, _ := ae.Body["errors"].([]any)
	if len(errs) != 1 {
		t.Fatalf("errors %v", ae.Body)
	}
	m := errs[0].(map[string]any)
	return m["pointer"].(string), m["message"].(string)
}

// Revocations and key entries are checked whatever the namespace held
// before: what an earlier draft stored is refused as any value (§7.4).
func TestCheckMembersEntries(t *testing.T) {
	t.Parallel()
	id := ids.Revision(nil, []byte("x")).String()
	other := map[string]any{"kid": "ops-2", "alg": "Ed25519", "pub": "q"}
	if err := checkMembers(map[string]any{"revoked": []any{id}, "keys": []any{other}}); err != nil {
		t.Fatalf("well-formed entries refused: %v", err)
	}
	err := checkMembers(map[string]any{"revoked": []any{id, "2bbbb"}})
	if err == nil || !strings.Contains(err.Error(), "/revoked/1 must be a revocation id") {
		t.Fatalf("malformed revocation: %v", err)
	}
	key := map[string]any{"kid": "ops", "alg": "Ed25519", "pub": "p", "x-note": "old"}
	err = checkMembers(map[string]any{"keys": []any{other, key}})
	if err == nil || !strings.Contains(err.Error(), "/keys/1/x-note is not a key field") {
		t.Fatalf("key entry with an x- field: %v", err)
	}
}

// A branch is a new namespace: of its base's document as stored it keeps
// only the members this version defines, so a member an older version
// stored is refused with a message saying how to rename it (§7.4).
func TestDefinedMembers(t *testing.T) {
	t.Parallel()
	base := map[string]any{"read": "public", "title": "Old", "cleanup": map[string]any{"merged": "P7D"}, "x-a": 1.0}
	got := definedMembers(base)
	if len(got) != 2 || got["read"] != "public" || got["cleanup"] == nil {
		t.Fatalf("defined members %v", got)
	}
	e := &Engine{opt: Options{Limits: DefaultLimits(), Maximums: DefaultLimits()}}
	_, ae := e.newConfig(base, got, base)
	if p, msg := errPointer(t, ae); ae.Status != 422 || p != "/title" ||
		!strings.Contains(msg, `{"op":"move","from":"/title","path":"/x-title"}`) {
		t.Fatalf("inherited member: %v", ae)
	}
}

// §6.6, §7.4: a document's own rulesPerNamespace bounds its rules on
// writes that change them or it. A document stored over it, as releases
// that checked only the deployment's maximum let it be, still takes
// writes that change neither, such as a freeze.
func TestOwnRulesPerNamespace(t *testing.T) {
	t.Parallel()
	e := &Engine{opt: Options{Limits: DefaultLimits(), Maximums: DefaultLimits()}}
	rule := map[string]any{"op": "test", "path": "/action", "value": "create"}
	stored := map[string]any{"rules": []any{rule, rule, rule}, "limits": map[string]any{"rulesPerNamespace": 2.0}}
	with := func(k string, v any) map[string]any {
		d := jsonv.Clone(stored).(map[string]any)
		d[k] = v
		return d
	}
	if _, ae := e.newConfig(with("frozen", true), stored, nil); ae != nil {
		t.Fatalf("a freeze of a document over its own rulesPerNamespace: %v", ae.Body)
	}
	for name, doc := range map[string]map[string]any{
		"another rule":      with("rules", []any{rule, rule, rule, rule}),
		"down to the bound": with("rules", []any{rule, rule}),
		"a lower bound":     with("limits", map[string]any{"rulesPerNamespace": 1.0}),
	} {
		_, ae := e.newConfig(doc, stored, nil)
		if name == "down to the bound" {
			if ae != nil {
				t.Errorf("%s: %v", name, ae.Body)
			}
			continue
		}
		if ae == nil || ae.Body["limit"] != "rulesPerNamespace" {
			t.Errorf("%s: %v", name, ae)
		}
	}
	// A new namespace is held to it.
	if _, ae := e.newConfig(stored, nil, nil); ae == nil || ae.Body["limit"] != "rulesPerNamespace" {
		t.Fatalf("a new namespace over its own rulesPerNamespace: %v", ae)
	}
}
