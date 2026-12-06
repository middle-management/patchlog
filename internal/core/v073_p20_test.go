package core

import (
	"errors"
	"strings"
	"testing"

	"github.com/middle-management/patchlog/internal/grant"
	"github.com/middle-management/patchlog/internal/rules"
)

// CIS-21 (§6.4.2, F-S3 default): rules written in a namespace document, in
// rules, roles and key scopes, hold their schema fragments to the fragment
// rules (422 invalid); a stored document compiles them as stored, and a
// write that keeps such a rule unchanged, such as a freeze, isn't refused
// for it.
func TestV073P20NamespaceRuleFragments(t *testing.T) {
	t.Parallel()
	pub, _ := grant.GenerateKey()
	frag := `{"op": "test", "path": "/doc/v", "schema": {"format": "semver"}}`
	docs := map[string]string{
		"rules": `{"rules": [{"if": [{"op": "test", "path": "/action", "value": "create"}], "then": [` + frag + `]}]}`,
		"roles": `{"roles": {"ed": {"can": ["read"], "rules": [` + frag + `]}}}`,
		"keys":  `{"keys": [{"kid": "k", "alg": "Ed25519", "pub": "` + pub + `", "can": ["read"], "rules": [` + frag + `]}]}`,
	}
	for name, s := range docs {
		doc := v073Doc(s)
		_, err := parseConfigIn(doc, DefaultLimits(), DefaultMaximums(), configMode{})
		if err == nil || !strings.HasPrefix(err.Error(), "/"+name) || !strings.Contains(err.Error(), "semver") {
			t.Errorf("%s: a written fragment with format semver: %v", name, err)
		} else if e := configErr(err); e.Status != 422 || e.Body["code"] != "invalid" {
			t.Errorf("%s: %d %v", name, e.Status, e.Body)
		}
		if _, err := parseConfigIn(doc, DefaultLimits(), DefaultMaximums(), configMode{stored: true}); err != nil {
			t.Errorf("%s: stored: %v", name, err)
		}
		// A write keeping it: here a freeze.
		frozen := v073Doc(s)
		frozen["frozen"] = true
		if _, err := parseConfigIn(frozen, DefaultLimits(), DefaultMaximums(), configMode{prev: doc}); err != nil {
			t.Errorf("%s: a freeze keeping the rule: %v", name, err)
		}
	}
	// A kept rule moved between rules, roles and key scopes is still one
	// the document held; a changed rule is written now.
	moved := v073Doc(`{"roles": {"ed": {"can": ["read"], "rules": [` + frag + `]}}}`)
	if _, err := parseConfigIn(moved, DefaultLimits(), DefaultMaximums(), configMode{prev: v073Doc(`{"rules": [` + frag + `]}`)}); err != nil {
		t.Errorf("a kept rule moved into a role: %v", err)
	}
	changed := v073Doc(`{"rules": [{"op": "test", "path": "/doc/w", "schema": {"format": "semver"}}]}`)
	if _, err := parseConfigIn(changed, DefaultLimits(), DefaultMaximums(), configMode{prev: v073Doc(`{"rules": [` + frag + `]}`)}); err == nil {
		t.Error("a changed rule was compiled as stored")
	}
	// Each refused form of §6.4.2, and accepted ones.
	for _, s := range []string{`{"$id": "x"}`, `{"$schema": "https://json-schema.org/draft/2020-12/schema"}`,
		`{"foo": 1}`, `{"format": "nope"}`, `{"$ref": "/r/s/t/rev/1aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}`, `{"pattern": "\\ud800"}`} {
		doc := v073Doc(`{"rules": [{"op": "test", "path": "/doc", "schema": ` + s + `}]}`)
		if _, err := parseConfigIn(doc, DefaultLimits(), DefaultMaximums(), configMode{}); err == nil {
			t.Errorf("%s accepted", s)
		}
	}
	for _, s := range []string{`{"pattern": "^\\u00e9"}`, `{"definitions": {"a": {}}, "$ref": "#/definitions/a"}`, `{"format": "idn-hostname"}`} {
		doc := v073Doc(`{"rules": [{"op": "test", "path": "/doc", "schema": ` + s + `}]}`)
		if _, err := parseConfigIn(doc, DefaultLimits(), DefaultMaximums(), configMode{}); err != nil {
			t.Errorf("%s: %v", s, err)
		}
	}
}

// CIS-16, CIS-21 (§C.4, §6.6): a key entry a write sets holds its sub to
// RE2 as §6.6 reads it and its attrs to the fragment rules (422 invalid
// at the field).
func TestV073P20KeyEntryFields(t *testing.T) {
	t.Parallel()
	pub, _ := grant.GenerateKey()
	entry := func(field string) string {
		return `{"keys": [{"kid": "k", "alg": "Ed25519", "pub": "` + pub + `", "can": ["read"], ` + field + `}]}`
	}
	// A lone \u surrogate RE2 never took: invalid wherever it is.
	lone := v073Doc(entry(`"sub": "user:\\ud800"`))
	if _, err := parseConfigIn(lone, DefaultLimits(), DefaultMaximums(), configMode{stored: true}); err == nil || !strings.Contains(err.Error(), "sub") {
		t.Errorf("a sub with \\ud800: %v", err)
	}
	// RE2 took these subs as written: they don't parse, stored or not.
	for _, f := range []string{`"sub": "user:\\x{D800}"`, `"sub": "[\\x{DC00}-\\x{DFFF}]"`} {
		if _, err := parseConfigIn(v073Doc(entry(f)), DefaultLimits(), DefaultMaximums(), configMode{stored: true}); err == nil || !strings.Contains(err.Error(), "sub") {
			t.Errorf("%s: %v", f, err)
		}
	}
	// A write that sets these attrs is refused at the field.
	for _, x := range []struct{ field, ptr string }{
		{`"attrs": {"$id": "x"}`, "/keys/0/attrs"},
		{`"attrs": {"properties": {"r": {"format": "semver"}}}`, "/keys/0/attrs"},
	} {
		doc := v073Doc(entry(x.field))
		if _, err := parseConfigIn(doc, DefaultLimits(), DefaultMaximums(), configMode{}); err != nil {
			t.Errorf("%s: keys parse: %v", x.field, err)
			continue
		}
		err := checkMembers(doc)
		var me *memberError
		if !errors.As(err, &me) || me.pointer != x.ptr {
			t.Errorf("%s: %v, want an error at %s", x.field, err, x.ptr)
		}
	}
	doc := v073Doc(entry(`"sub": "user:\\u00e9.*", "attrs": {"properties": {"r": {"pattern": "^\\u00e9"}}}`))
	if err := checkMembers(doc); err != nil {
		t.Fatal(err)
	}
	c, err := parseConfigIn(doc, DefaultLimits(), DefaultMaximums(), configMode{})
	if err != nil {
		t.Fatal(err)
	}
	if re := c.Keys[0].SubPattern; !re.MatchString("user:éva") || re.MatchString("user:eva") {
		t.Errorf("sub %s", re)
	}
}

// CIS-15 (§6.4.2): the configuration in force is the stored document's
// parse, which compiles its rules as stored; they still assert draft
// 2020-12's formats, idn-email and idn-hostname included, as the parse
// of the write that set them does. So does a key scope's attrs schema
// when a grant's attrs are checked against it (§C.4).
func TestV073P20StoredRuleFormats(t *testing.T) {
	t.Parallel()
	doc := v073Doc(`{"rules": [{"if": [{"op": "test", "path": "/action", "value": "create"}],
		"then": [{"op": "test", "path": "/doc/email", "schema": {"type": "string", "format": "idn-email"}},
			{"op": "test", "path": "/doc/host", "schema": {"type": "string", "format": "idn-hostname"}}]}]}`)
	for name, md := range map[string]configMode{"write": {}, "stored": {stored: true}, "kept": {prev: doc}} {
		c, err := parseConfigIn(doc, DefaultLimits(), DefaultMaximums(), md)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		env := func(email, host string) map[string]any {
			return map[string]any{"action": "create", "doc": map[string]any{"email": email, "host": host}}
		}
		if _, _, ok := rules.EvalList(c.Rules, env("jörg@exämple.se", "exämple.se")); !ok {
			t.Errorf("%s: a valid document failed", name)
		}
		if i, path, ok := rules.EvalList(c.Rules, env("not an email", "exämple.se")); ok || i != 0 || path != "/rules/0/then/0" {
			t.Errorf("%s: idn-email: %d %q %v", name, i, path, ok)
		}
		if i, path, ok := rules.EvalList(c.Rules, env("jörg@exämple.se", "-bad-.se")); ok || i != 0 || path != "/rules/0/then/1" {
			t.Errorf("%s: idn-hostname: %d %q %v", name, i, path, ok)
		}
	}
	attrs := map[string]any{"properties": map[string]any{"mail": map[string]any{"type": "string", "format": "idn-email"}}}
	if err := validateAttrs(attrs, map[string]any{"mail": "eva@exämple.se"}, rules.Budget(0)); err != nil {
		t.Errorf("attrs inside the scope: %v", err)
	}
	if err := validateAttrs(attrs, map[string]any{"mail": "nope"}, rules.Budget(0)); err == nil {
		t.Error("attrs outside the scope were accepted")
	}
}
