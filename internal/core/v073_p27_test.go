package core

import (
	"context"
	"errors"
	"testing"

	"github.com/middle-management/patchlog/internal/ids"
	"github.com/middle-management/patchlog/internal/jsonv"
	"github.com/middle-management/patchlog/internal/schema"
)

// Spec v0.73, package P27, as v0.74 has it: every schema compiles under
// this version, whenever it was stored (§6.1).

// idnSchema is a schema written now whose documents' e must be an
// idn-email, asserted (§6.2 step 5).
func idnSchema() map[string]any {
	return map[string]any{"$schema": schema.Dialect2020, "type": "object",
		"properties": map[string]any{"e": map[string]any{"type": "string", "format": "idn-email"}}}
}

// legacySchema is a schema only the rules before v0.73 accept: a format
// draft 2020-12 doesn't define, which write mode refuses (§6.2 step 5).
func legacySchema() map[string]any {
	return map[string]any{"$schema": schema.Dialect2020, "type": "object",
		"properties": map[string]any{"c": map[string]any{"type": "string", "format": "color"}}}
}

func genesisCanon(doc any) []byte {
	return jsonv.Canonical([]any{map[string]any{"op": "add", "path": "", "value": doc}})
}

// legacyRow makes ns/name a resource whose head is a schema revision
// stored before the upgrade with doc, which today's write rules refuse: a
// placeholder is written, then its row is given doc's genesis patch set
// and id. It returns the id.
func (s *schemaEnv) legacyRow(ns, name string, doc any) string {
	s.t.Helper()
	placeholder := s.put(ns, name, "", map[string]any{"$schema": schema.Dialect2020, "title": "placeholder " + name})
	pid, _ := ids.Parse(placeholder)
	canon := genesisCanon(doc)
	id := ids.Revision(nil, canon)
	err := s.e.update(context.Background(), func(t *tx) error {
		res := t.resource(t.nsByName(ns).id, name)
		// The entry naming the placeholder keeps its body, as hashed: a
		// derived one (entrybody.go) would be rebuilt with the new id.
		if _, err := t.Exec(`UPDATE ns_log SET body = ?, created = (SELECT created FROM revisions WHERE res = ? AND id = ?)
			WHERE res = ? AND target_seq = (SELECT seq FROM revisions WHERE res = ? AND id = ?) AND (body IS NULL OR body = '')`,
			string(entryBody(nsKindCode("head"), name, pid)), res.id, pid[:], res.id, res.id, pid[:]); err != nil {
			return err
		}
		if _, err := t.Exec(`UPDATE revisions SET id = ?, patches = ?, size = NULL, digest = NULL WHERE res = ? AND id = ?`,
			id[:], t.putPatches(res.id, id, canon, nil), res.id, pid[:]); err != nil {
			return err
		}
		_, err := t.Exec(`DELETE FROM heads WHERE res = ?`, res.id)
		return err
	})
	if err != nil {
		s.t.Fatal(err)
	}
	s.e.FlushCaches()
	return id.String()
}

func expectAPI(t *testing.T, err error, status int, code string) {
	t.Helper()
	var ae *Error
	if !errors.As(err, &ae) || ae.Status != status || ae.Body["code"] != code {
		t.Fatalf("want %d %s, got %v", status, code, err)
	}
}

// CIS-17 and the carry-over of P03, as v0.74 has it: every schema compiles
// under this version (§6.1), so a content-addressed copy of a schema
// revision stored under the earlier rules (a fast-forward merge, a
// same-deployment import, a branch's replay) that today's rules refuse is
// refused as new content is, and documents typed by the stored revision
// are refused as typed by an invalid schema.
func TestV073CopyOfStoredSchemaRefused(t *testing.T) {
	t.Parallel()
	s := newSchemaEnv(t)
	for _, ns := range []string{"old", "other", "third"} {
		s.mkNS(ns)
	}
	x := s.legacyRow("old", "s", legacySchema())
	// Today's rules refuse that content as new.
	_, err := s.e.WriteResource(context.Background(), s.req("third"), createItem("fresh", map[string]any{
		"$schema": schema.Dialect2020, "title": "new content", "properties": map[string]any{"c": map[string]any{"format": "color"}}}))
	expectAPI(t, err, 422, "invalid")
	_, err = s.e.WriteResource(context.Background(), s.req("third"), createItem("s", legacySchema()))
	expectAPI(t, err, 422, "invalid")

	// A branch of old replaying it: the same id, refused all the same.
	if _, err := s.e.CreateBranch(context.Background(), s.req("old"), BranchRequest{Name: "old-b", IfNoneMatch: true}); err != nil {
		t.Fatal(err)
	}
	_, err = s.e.WriteResource(context.Background(), s.req("old-b"), createItem("t", legacySchema()))
	expectAPI(t, err, 422, "invalid")

	// A batch whose local source is old, as a merge or a same-deployment
	// import sends it.
	at := s.nsHeadID("old")
	_, err = s.e.Batch(context.Background(), s.req("other"), []Item{createItem("s", legacySchema())}, nil,
		map[string]any{"ns": "old", "at": at}, false)
	if got := itemFails(t, err); got[0] != "invalid" || len(got) != 1 {
		t.Fatalf("batch with old as source: failures %v, want item 0 invalid", got)
	}
	// Documents typed by the stored revision: an invalid schema.
	path := "/r/old/s/rev/" + x
	_, err = s.e.WriteResource(context.Background(), s.req("old"), createItem("d", map[string]any{"$schema": path, "c": "not a colour"}))
	expectAPI(t, err, 422, "invalid")
}

// nsHeadID is the id of ns's last namespace log entry.
func (s *schemaEnv) nsHeadID(ns string) string {
	s.t.Helper()
	var id string
	err := s.e.read(context.Background(), func(t *tx) error {
		n := t.nsByName(ns)
		id = t.nsLogID(n.headSeq.Int64).String()
		return nil
	})
	if err != nil {
		s.t.Fatal(err)
	}
	return id
}

// CIS-17 (P27 review) as v0.74 has it, §6.1 "every schema compiles under
// this version": a revision stored before the upgrade, named
// directly or reached through the $ref of a schema written now, compiles
// under today's rules: idn-email asserted. One naming semver, which only
// the earlier rules accepted, is an invalid schema wherever it is
// reached from: a document typed by it, and a schema written now that
// $refs it, are 422 invalid.
func TestV073LegacyRevisionInV073Closure(t *testing.T) {
	t.Parallel()
	s := newSchemaEnv(t)
	s.mkNS("n")
	ctx := context.Background()
	l := s.legacyRow("n", "l", idnSchema())
	lpath := "/r/n/l/rev/" + l
	// Named directly.
	_, err := s.e.WriteResource(ctx, s.req("n"), createItem("d1", map[string]any{"$schema": lpath, "e": "not an email"}))
	expectAPI(t, err, 422, "invalid")
	s.put("n", "d2", "", map[string]any{"$schema": lpath, "e": "user@example.com"})

	// Through the $ref of a schema written now: the same.
	sid := s.put("n", "s", "", map[string]any{"$schema": schema.Dialect2020, "type": "object",
		"properties": map[string]any{"old": map[string]any{"$ref": lpath}}})
	spath := "/r/n/s/rev/" + sid
	_, err = s.e.WriteResource(ctx, s.req("n"), createItem("d3", map[string]any{"$schema": spath, "old": map[string]any{"e": "not an email"}}))
	expectAPI(t, err, 422, "invalid")
	s.put("n", "d4", "", map[string]any{"$schema": spath, "old": map[string]any{"e": "user@example.com"}})

	// A stored revision naming semver.
	v := s.legacyRow("n", "v", map[string]any{"$schema": schema.Dialect2020, "type": "object",
		"properties": map[string]any{"v": map[string]any{"type": "string", "format": "semver"}}})
	vpath := "/r/n/v/rev/" + v
	_, err = s.e.WriteResource(ctx, s.req("n"), createItem("d5", map[string]any{"$schema": vpath, "v": "1.2.3"}))
	expectAPI(t, err, 422, "invalid")
	_, err = s.e.WriteResource(ctx, s.req("n"), createItem("s2", map[string]any{"$schema": schema.Dialect2020, "$ref": vpath}))
	expectAPI(t, err, 422, "invalid")
	// And in one batch with a pending root that $refs it.
	rdoc := map[string]any{"$schema": schema.Dialect2020, "title": "r", "$ref": vpath}
	rpath := "/r/n/r/rev/" + ids.Revision(nil, genesisCanon(rdoc)).String()
	_, err = s.batch("n", []Item{createItem("r", rdoc),
		createItem("d6", map[string]any{"$schema": rpath, "v": "1.2.3"})}, false)
	if got := itemFails(t, err); got[0] != "invalid" {
		t.Errorf("a pending root that $refs the stored semver revision: %v, want item 0 invalid", got)
	}
}

// CIS-17 regression (P27 review) as v0.74 has it: a revision stored before
// the upgrade whose pattern RE2 took as written though §6.6's translation
// refuses it (a lone surrogate written \x{D800}) compiles under this
// version too (§6.1), so it is an invalid schema: a document typed by it,
// and a schema written now that $refs it, are 422 invalid.
func TestV073StoredPatternInV073Closure(t *testing.T) {
	t.Parallel()
	s := newSchemaEnv(t)
	s.mkNS("n")
	ctx := context.Background()
	l := s.legacyRow("n", "oldpat", map[string]any{"$schema": schema.Dialect2020, "type": "object",
		"properties": map[string]any{"a": map[string]any{"type": "string", "pattern": "^a\\x{D800}?$"}}})
	lpath := "/r/n/oldpat/rev/" + l
	_, err := s.e.WriteResource(ctx, s.req("n"), createItem("d1", map[string]any{"$schema": lpath, "a": "a"}))
	expectAPI(t, err, 422, "invalid")
	_, err = s.e.WriteResource(ctx, s.req("n"), createItem("s", map[string]any{"$schema": schema.Dialect2020, "$ref": lpath}))
	expectAPI(t, err, 422, "invalid")
}
