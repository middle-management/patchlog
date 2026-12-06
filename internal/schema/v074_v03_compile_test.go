package schema

import (
	"errors"
	"testing"
)

// CORE-3 (§6.1, §6.2 step 5, §6.6): every schema compiles under this
// version. A revision stored before, named directly or reached through a
// $ref, asserts idn-hostname; one with a pattern only raw RE2 took
// (\x{D800}), or naming semver, is an invalid schema.
func TestV074V03EveryRevisionCompilesCurrent(t *testing.T) {
	t.Parallel()
	st := newStore()
	host := "/r/schemas/host/rev/" + rev('h')
	root := "/r/schemas/root/rev/" + rev('r')
	pat := "/r/schemas/pat/rev/" + rev('p')
	ver := "/r/schemas/ver/rev/" + rev('v')
	st.docs[host] = j(`{` + d073 + `,"type":"object","properties":{"h":{"format":"idn-hostname"}}}`)
	st.docs[root] = j(`{` + d073 + `,"type":"object","properties":{"in":{"$ref":"` + host + `"}}}`)
	st.docs[pat] = j(`{` + d073 + `,"type":"object","properties":{"a":{"pattern":"[\\x{D800}]"}}}`)
	st.docs[ver] = j(`{` + d073 + `,"type":"object","properties":{"v":{"format":"semver"}}}`)
	v := NewValidator()

	var ve *ValidationError
	err := v.Validate(map[string]any{"$schema": host, "h": "-bad-"}, st.load)
	if !errors.As(err, &ve) || ve.Errors[0].Pointer != "/h" {
		t.Errorf("a Legacy revision: %v, want a refusal at /h", err)
	}
	err = v.Validate(map[string]any{"$schema": root, "in": map[string]any{"h": "-bad-"}}, st.load)
	if !errors.As(err, &ve) || ve.Errors[0].Pointer != "/in/h" {
		t.Errorf("a Legacy revision through a $ref: %v, want a refusal at /in/h", err)
	}
	if err := v.Validate(map[string]any{"$schema": host, "h": "example.com"}, st.load); err != nil {
		t.Errorf("a valid host: %v", err)
	}
	for _, p := range []string{pat, ver} {
		var se *SchemaError
		if err := v.Validate(map[string]any{"$schema": p}, st.load); !errors.As(err, &se) {
			t.Errorf("%s: %v, want SchemaError", p, err)
		}
	}
	// A schema document stored before, written again (a copy), is held to
	// today's rules too.
	if err := v.Validate(st.docs[ver], st.load); !isInvalid(err) {
		t.Errorf("a copy of a Legacy schema naming semver: %v, want invalid", err)
	}
}

// What v0.55 accepted in a stored schema, CheckSchemaDocument refuses,
// as every schema is held to this version's rules (§6.1).
func TestV074V03StoredSchemaRefused(t *testing.T) {
	t.Parallel()
	const self = "/r/s/legacy/rev/1aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	for name, d := range map[string]map[string]any{
		"semver":         {"format": "semver"},
		"own $id":        {"$id": self},
		"nested $schema": {"properties": map[string]any{"a": map[string]any{"$schema": Dialect2020}}},
		"raw RE2":        {"patternProperties": map[string]any{`[\x{D800}]`: true}},
	} {
		d["$schema"] = Dialect2020
		if err := CheckSchemaDocument(d); err == nil {
			t.Errorf("%s: CheckSchemaDocument accepted it", name)
		}
	}
}
