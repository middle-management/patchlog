package core

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/middle-management/patchlog/internal/ids"
	"github.com/middle-management/patchlog/internal/pgtest"
)

var errIDKeyDone = errors.New("done")

// decoy is id with its first 8 bytes kept and the rest changed: a
// different id with the same key (idKeySQL).
func decoy(id ids.ID) []byte {
	b := append([]byte(nil), id[:]...)
	for i := 8; i < len(b); i++ {
		b[i] ^= 0xa5
	}
	return b
}

// TestIDKeyCollision: ids are found by their first 8 bytes and then
// compared whole (idKeySQL). A revision and a namespace entry whose ids
// share their first 8 bytes with rows already in the resource and the
// namespace are written, found and replayed as themselves; an id already
// in the resource or the namespace is still refused, as the unique
// constraints refused it, and the refusal is a lost race (isConflict).
// Across resources (copyRows, docRules), decoys of the same name in other
// namespaces and in the resource itself are not taken for the revision.
func TestIDKeyCollision(t *testing.T) {
	t.Parallel()
	e := openInstance(t, pgtest.DB(t), t.TempDir())
	ctx := context.Background()
	mkNS(t, e, "a", map[string]any{"read": "public"})
	mkNS(t, e, "b", map[string]any{"read": "public"})
	mkNS(t, e, "c", map[string]any{"read": "public"})
	if _, err := put(e, "c", "x", "", 3); err != nil {
		t.Fatal(err)
	}
	ga, err := put(e, "a", "x", "", 1)
	if err != nil {
		t.Fatal(err)
	}
	gb, err := put(e, "b", "x", "", 1)
	if err != nil || gb != ga {
		t.Fatalf("twin genesis %s %v, want %s", gb, err, ga)
	}
	// The revision a's append will make: b's twin made it first.
	want, err := put(e, "b", "x", gb, 2)
	if err != nil {
		t.Fatal(err)
	}
	rev, _ := ids.Parse(want)
	info, err := e.NamespaceHead(ctx, "a", Credentials{})
	if err != nil {
		t.Fatal(err)
	}
	prev, _ := ids.Parse(info.Head)
	entry := ids.Hash(&prev, entryBody(nsKindCode("head"), "x", rev))

	// Decoys: a revision of a's x and an entry of a, each sharing the
	// first 8 bytes of the id a's append will make.
	var nsA, resX int64
	if err := e.update(ctx, func(t *tx) error {
		n := t.nsByName("a")
		nsA = n.id
		t.must(t.QueryRow(`SELECT res FROM resources WHERE ns = ? AND name = 'x'`, n.id).Scan(&resX))
		_, err := t.Exec(`INSERT INTO revisions (res, id, first, kind, author, created)
			SELECT res, ?, 0, kind, author, created FROM revisions WHERE res = ? AND first = 1`, decoy(rev), resX)
		t.must(err)
		_, err = t.Exec(`INSERT INTO ns_log (ns, id, prev_seq, kind, body, config_seq, author, created)
			SELECT ns, ?, -1, kind, '{}', config_seq, author, 0 FROM ns_log WHERE ns = ? AND prev_seq IS NULL`, decoy(entry), n.id)
		t.must(err)
		// And a live revision of c's x, a resource of the same name in
		// another namespace, rules NULL (Legacy, rowRules).
		_, err = t.Exec(`INSERT INTO revisions (res, id, first, kind, author, created)
			SELECT r.res, ?, 0, 0, r.author, r.created FROM revisions r JOIN resources s ON s.res = r.res
			WHERE s.ns = ? AND s.name = 'x' AND r.first = 1`, decoy(rev), t.nsByName("c").id)
		t.must(err)
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	r := who
	r.NS = "a"
	it := Item{Resource: "x", IfMatch: ga, Steps: []Step{{Patches: []any{map[string]any{"op": "replace", "path": "", "value": map[string]any{"n": float64(2)}}}}}}
	res, err := e.WriteResource(ctx, r, it)
	if err != nil {
		t.Fatalf("the write whose ids share their keys with the decoys: %v", err)
	}
	if res.Items[0].IDs[0] != want || res.NSID != entry.String() || res.Replayed {
		t.Fatalf("wrote %s, entry %s, replayed %v; want %s, %s", res.Items[0].IDs[0], res.NSID, res.Replayed, want, entry)
	}
	// The retry finds the write (§7.2), not the decoys.
	again, err := e.WriteResource(ctx, r, it)
	if err != nil || !again.Replayed || again.Items[0].IDs[0] != want || again.NSID != entry.String() {
		t.Fatalf("retry: %+v %v", again, err)
	}
	doc, err := e.ResourceRev(ctx, "a", "x", want, Credentials{})
	if err != nil || doc.Status != 200 || !strings.Contains(string(doc.Doc), `"n":2`) {
		t.Fatalf("read at %s: %+v %v", want, doc, err)
	}

	if err := e.read(ctx, func(t *tx) error {
		for _, c := range []struct {
			id   []byte
			want string
		}{{rev[:], want}, {decoy(rev), ids.FromBytes(decoy(rev)).String()}} {
			got := t.revByID(resX, ids.FromBytes(c.id))
			if got == nil || got.id.String() != c.want {
				return errors.New("revByID " + c.want + ": " + func() string {
					if got == nil {
						return "none"
					}
					return got.id.String()
				}())
			}
		}
		for _, id := range [][]byte{entry[:], decoy(entry)} {
			seq, ok := t.nsLogSeq(nsA, ids.FromBytes(id))
			if !ok || !t.nsLogIDIs(seq, id) {
				return errors.New("nsLogSeq " + ids.FromBytes(id).String())
			}
		}
		if _, ok := t.nsLogSeq(nsA, ids.FromBytes(decoy(prev))); ok {
			return errors.New("nsLogSeq found an id that isn't there by its key")
		}
		// Across resources: a's and b's x hold rev; the decoys in a's and
		// c's x share its key and are live revisions of an x.
		nsB, nsC := t.nsByName("b").id, t.nsByName("c").id
		cr := t.copyRows(rev, "x")
		if len(cr) != 2 || cr[0].ns != nsA || cr[1].ns != nsB {
			return fmt.Errorf("copyRows %s: %+v, want a's and b's x", want, cr)
		}
		for _, c := range cr {
			if got := t.revID(c.seq); got != rev {
				return fmt.Errorf("copyRows %s: row %d is %s", want, c.seq, got)
			}
		}
		if cr := t.copyRows(ids.FromBytes(decoy(rev)), "x"); len(cr) != 2 || cr[0].ns != nsA || cr[1].ns != nsC {
			return fmt.Errorf("copyRows of the decoy: %+v, want a's and c's x", cr)
		}
		var n int
		var least, rules sql.NullInt64
		k, b := t.e.idArgs(rev[:])
		t.must(t.QueryRow(docRulesSQL(t.e), k, b, t.e.arrayArg([]int64{nsA, nsC})).Scan(&n, &least))
		t.must(t.QueryRow(`SELECT rules FROM revisions WHERE seq = ?`, cr[0].seq).Scan(&rules))
		if n != 1 || least.Int64 != rules.Int64 {
			return fmt.Errorf("docRules' rows of %s in a and c: %d, least rules %v; want 1, %v (the decoys are Legacy)", want, n, least, rules)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// The same id again, in the same resource or namespace: refused.
	for _, c := range []struct{ what, q string }{
		{"revision", `INSERT INTO revisions (res, id, first, kind, author, created)
			SELECT res, ?, 0, kind, author, created FROM revisions WHERE res = ? AND first = 1`},
		{"entry", `INSERT INTO ns_log (ns, id, prev_seq, kind, body, config_seq, author, created)
			SELECT ns, ?, -2, kind, '{}', config_seq, author, 0 FROM ns_log WHERE ns = ? AND prev_seq IS NULL`},
	} {
		id, in := rev[:], resX
		if c.what == "entry" {
			id, in = entry[:], nsA
		}
		var dup error
		e.update(ctx, func(t *tx) error {
			q := c.q
			if t.e.pg {
				q = rebind(q)
			}
			_, dup = t.Tx.Exec(q, id, in)
			return errIDKeyDone
		})
		if dup == nil || !isConflict(dup) {
			t.Errorf("a second %s with one id: %v, want a unique violation (isConflict)", c.what, dup)
		}
	}
	// On Postgres, an entry inserted as appendNS inserts it, in a
	// data-modifying WITH, with an id the namespace holds: refused.
	if e.pg {
		var viaWith error
		e.update(ctx, func(t *tx) error {
			var seq int64
			viaWith = t.Tx.QueryRow(rebind(`WITH l AS (INSERT INTO ns_log (ns, id, prev_seq, kind, body, config_seq, author, created)
				SELECT ns, ?, -3, kind, '{}', config_seq, author, 0 FROM ns_log WHERE ns = ? AND prev_seq IS NULL RETURNING seq) SELECT seq FROM l`), entry[:], nsA).Scan(&seq)
			return errIDKeyDone
		})
		if viaWith == nil || !isConflict(viaWith) {
			t.Errorf("an entry with an id the namespace holds, inserted in a WITH: %v, want a unique violation", viaWith)
		}
	}
	// One insert of two rows with one new id: refused too (on Postgres the
	// check runs once per statement, over the rows it inserted).
	fresh := append([]byte(nil), rev[:]...)
	fresh[0] ^= 0xff
	var twice error
	e.update(ctx, func(t *tx) error {
		q := `INSERT INTO revisions (res, id, first, kind, author, created)
			SELECT res, ?, 0, kind, author, created FROM revisions WHERE res = ? ORDER BY seq LIMIT 2`
		if t.e.pg {
			q = rebind(q)
		}
		_, twice = t.Tx.Exec(q, fresh, resX)
		return errIDKeyDone
	})
	if twice == nil || !isConflict(twice) {
		t.Errorf("two new revisions with one id in one statement: %v, want a unique violation", twice)
	}
	// Another resource or namespace may hold the same id (§3.3).
	if err := e.update(ctx, func(t *tx) error {
		var other int64
		t.must(t.QueryRow(`SELECT r.res FROM resources r JOIN namespaces n ON n.ns = r.ns WHERE n.name = 'b' AND r.name = 'x'`).Scan(&other))
		_, err := t.Exec(`INSERT INTO revisions (res, id, first, kind, author, created)
			SELECT res, ?, 0, kind, author, created FROM revisions WHERE res = ? AND first = 1`, decoy(rev), other)
		return err
	}); err != nil {
		t.Fatalf("a decoy id in another resource: %v", err)
	}
}

// nsLogIDIs reports whether ns_log row seq has id.
func (t *tx) nsLogIDIs(seq int64, id []byte) bool {
	return t.nsLogID(seq) == ids.FromBytes(id)
}

// TestIDKeyPlans: every lookup of a revision of a resource or an entry of
// a namespace by id, and the triggers' probes, use the key indexes
// (revisions_res_id8, ns_log_ns_id8) on a resource of many revisions and a
// namespace of many entries, with and without statistics.
func TestIDKeyPlans(t *testing.T) {
	t.Parallel()
	e := openInstance(t, pgtest.DB(t), t.TempDir())
	ctx := context.Background()
	mkNS(t, e, "n", map[string]any{"read": "public"})
	head := ""
	for i := 0; i < 50; i++ {
		id, err := put(e, "n", "x", head, i)
		if err != nil {
			t.Fatal(err)
		}
		head = id
	}
	h, _ := ids.Parse(head)
	pg := e.pg
	key := func(col string) string { return idKeySQL(pg, col) }
	param, idCol := "?", "+id" // as the triggers write them (migrations)
	if pg {
		param, idCol = "?::bytea", "id"
	}
	if err := e.update(ctx, func(tx *tx) error {
		n := tx.nsByName("n")
		var res int64
		tx.must(tx.QueryRow(`SELECT res FROM resources WHERE ns = ? AND name = 'x'`, n.id).Scan(&res))
		// 20,000 more revisions of x and entries of n, their ids random
		// (hashes); the chains' columns are the API's.
		fill := []string{
			`INSERT INTO revisions (res, id, parent_seq, first, kind, author, created)
				SELECT r.res, substr(sha256(int8send(g)), 1, 20), 1000000 + g, 0, 0, r.author, r.created FROM revisions r, generate_series(1, 20000) g WHERE r.seq = (SELECT MAX(seq) FROM revisions)`,
			`INSERT INTO ns_log (ns, id, prev_seq, kind, body, config_seq, author, created)
				SELECT l.ns, substr(sha256(int8send(g) || '\x01'::bytea), 1, 20), 1000000 + g, 0, '{}', l.config_seq, l.author, 0 FROM ns_log l, generate_series(1, 20000) g WHERE l.seq = (SELECT MAX(seq) FROM ns_log)`,
		}
		// 2,000 resources named x, one live revision each, in namespaces
		// of their own: copyRows and docRules must not go from the
		// resources of a name or of namespaces into (res, key), one probe
		// each.
		fill = append(fill,
			`INSERT INTO namespaces (name) SELECT 'other-' || g FROM generate_series(1, 2000) g`,
			`INSERT INTO resources (ns, name) SELECT ns, 'x' FROM namespaces WHERE name LIKE 'other-%'`,
			`INSERT INTO revisions (res, id, first, kind, author, created)
				SELECT s.res, substr(sha256(int8send(s.res) || '\x02'::bytea), 1, 20), 1, 0, r.author, r.created
				FROM resources s JOIN namespaces n ON n.ns = s.ns, revisions r WHERE n.name LIKE 'other-%' AND r.seq = (SELECT MAX(seq) FROM revisions)`)
		if !pg {
			fill = []string{
				`WITH RECURSIVE g(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM g WHERE i < 20000)
				INSERT INTO revisions (res, id, parent_seq, first, kind, author, created)
				SELECT r.res, randomblob(20), 1000000 + i, 0, 0, r.author, r.created FROM revisions r, g WHERE r.seq = (SELECT MAX(seq) FROM revisions)`,
				`WITH RECURSIVE g(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM g WHERE i < 20000)
				INSERT INTO ns_log (ns, id, prev_seq, kind, body, config_seq, author, created)
				SELECT l.ns, randomblob(20), 1000000 + i, 0, '{}', l.config_seq, l.author, 0 FROM ns_log l, g WHERE l.seq = (SELECT MAX(seq) FROM ns_log)`,
				`WITH RECURSIVE g(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM g WHERE i < 2000)
				INSERT INTO namespaces (name) SELECT 'other-' || i FROM g`,
				`INSERT INTO resources (ns, name) SELECT ns, 'x' FROM namespaces WHERE name LIKE 'other-%'`,
				`INSERT INTO revisions (res, id, first, kind, author, created)
				SELECT s.res, randomblob(20), 1, 0, r.author, r.created
				FROM resources s JOIN namespaces n ON n.ns = s.ns, revisions r WHERE n.name LIKE 'other-%' AND r.seq = (SELECT MAX(seq) FROM revisions)`,
			}
		}
		// The statistics autovacuum would have taken by now: without them
		// the Postgres triggers' plan, cached while the tables were nearly
		// empty, may filter a whole (res) index (the migration). SQLite
		// has none until ANALYZE, as a deployment's (nothing runs it).
		if pg {
			if _, err := tx.Tx.Exec(`ANALYZE`); err != nil {
				t.Fatal(err)
			}
		}
		for _, q := range fill {
			if _, err := tx.Tx.Exec(q); err != nil {
				t.Fatalf("%s: %v", q, err)
			}
		}
		kr, ir := idKeyArg(pg, h[:]), h[:]
		nss := []int64{n.id}
		// A revision of one resource by id: the planner may take
		// revisions_res_id8 (res, key) or revisions_id8 (key), as selective,
		// depending on the statistics; the write inserts into both, so
		// either page is one it reads anyway. SQLite compares +id
		// (idIsSQL), so never an index on the whole id.
		resRev := "revisions_res_id8|revisions_id8"
		type plan struct {
			what, q, want string
			args          []any
			res           bool // and each revision's resource by its primary key
		}
		plans := []plan{
			{"nsLogSeq", `SELECT seq FROM ns_log WHERE ns = ? AND ` + idIsSQL(pg, "id"), "ns_log_ns_id8", []any{n.id, kr, ir}, false},
			{"revByID", `SELECT ` + tx.revCols() + ` FROM revisions WHERE res = ? AND ` + idIsSQL(pg, "id"), resRev, []any{res, kr, ir}, false},
			{"locate", `SELECT ` + tx.revCols() + ` FROM revisions WHERE res = ? AND ` + idIsSQL(pg, "id") + ` AND seq <= ?`, resRev, []any{res, kr, ir, int64(1 << 40)}, false},
			// Or by the gesture's own indexes, as selective.
			{"gestures", `SELECT seq FROM revisions WHERE res = ? AND ` + idIsSQL(pg, "id") + ` AND (gesture = ? OR undoes = ?)`, "revisions_res_id8|revisions_id8|revisions_by_gesture", []any{res, kr, ir, "g", "g"}, false},
			{"lookupResource (seq)", lookupSQL[b2i(e.refs)][0][b2i(pg)], resRev, []any{kr, ir, "x", "n"}, false},
			{"lookupResource (row)", lookupSQL[b2i(e.refs)][1][b2i(pg)], resRev, []any{"x", kr, ir, "n"}, false},
			// Across resources, by the key (drafts.go copyRows,
			// schemaload.go docRules): revisions_id8 only, never from the
			// resources of a name or namespace into (res, key).
			{"copyRows", copyRowsSQL[b2i(pg)], "revisions_id8", []any{kr, ir, "x"}, true},
			{"docRules", docRulesSQL(tx.e), "revisions_id8", []any{kr, ir, tx.e.arrayArg(nss)}, true},
			// The SQLite triggers' probes, and the Postgres update triggers'
			// (the Postgres insert triggers join the inserted rows to the
			// table by the same condition, with nothing but the index left
			// to the planner).
			{"ns_log_id_unique", `SELECT 1 FROM ns_log WHERE ns = ? AND ` + key("id") + ` = ` + key(param) + ` AND ` + idCol + ` = ?`, "ns_log_ns_id8", []any{n.id, ir, ir}, false},
			{"revisions_id_unique", `SELECT 1 FROM revisions WHERE res = ? AND ` + key("id") + ` = ` + key(param) + ` AND ` + idCol + ` = ?`, resRev, []any{res, ir, ir}, false},
		}
		for _, analyzed := range []bool{false, true} {
			if analyzed {
				if _, err := tx.Tx.Exec(`ANALYZE`); err != nil {
					t.Fatal(err)
				}
			}
			for _, p := range plans {
				q, explain := p.q, `EXPLAIN QUERY PLAN `
				args := p.args
				if pg {
					q, explain, args = rebind(q), `EXPLAIN (COSTS OFF) `, pgArgs(args)
				}
				rows, err := tx.Tx.Query(explain+q, args...)
				if err != nil {
					t.Fatalf("%s: %v", p.what, err)
				}
				var lines []string
				cols, _ := rows.Columns()
				for rows.Next() {
					v := make([]any, len(cols))
					ptr := make([]any, len(cols))
					for i := range v {
						ptr[i] = &v[i]
					}
					tx.must(rows.Scan(ptr...))
					lines = append(lines, strings.TrimSpace(func() string {
						var b strings.Builder
						for _, x := range v {
							switch s := x.(type) {
							case string:
								b.WriteString(s + " ")
							case []byte:
								b.WriteString(string(s) + " ")
							}
						}
						return b.String()
					}()))
				}
				rows.Close()
				got := strings.Join(lines, "\n")
				found := false
				for _, w := range strings.Split(p.want, "|") {
					found = found || strings.Contains(got, w)
				}
				if p.res && !strings.Contains(got, "Index Scan using resources_pkey on resources") && !strings.Contains(got, "SEARCH s USING INTEGER PRIMARY KEY") {
					t.Errorf("%s (analyzed %v):\n%s\nwant each resource by its primary key", p.what, analyzed, got)
				}
				if !found || strings.Contains(got, "Seq Scan on revisions") || strings.Contains(got, "Seq Scan on ns_log") || strings.Contains(got, "SCAN revisions") || strings.Contains(got, "SCAN ns_log") {
					t.Errorf("%s (analyzed %v):\n%s\nwant %s, no scan", p.what, analyzed, got, p.want)
				}
			}
		}
		return errIDKeyDone
	}); err != nil && !errors.Is(err, errIDKeyDone) {
		t.Fatal(err)
	}
}

// TestIDKeyUpgrade: a database written before the key indexes (migration
// 033 in SQLite, 035 on Postgres) or before revisions_id8 (034, 036),
// migrated: its rows are all there, its foreign keys hold, its schema of
// ns_log and revisions is a fresh database's, and it is written and read
// as before: an old write replays, old revisions and entries are found by
// id, within their resource and across resources (copyRows), and new
// writes chain on.
func TestIDKeyUpgrade(t *testing.T) {
	befores := []int{35, 36} // Postgres: 035_purged_namespaces_keep_name_and_purge_id, 036_ids_found_by_their_first_8_bytes
	if !pgtest.Enabled() {
		befores = []int{33, 34} // SQLite: 033_…, 034_…
	}
	for _, before := range befores {
		t.Run(fmt.Sprint(before), func(t *testing.T) { testIDKeyUpgrade(t, before) })
	}
}

func testIDKeyUpgrade(t *testing.T, before int) {
	path, fresh := pgtest.FreshDB(t), pgtest.FreshDB(t)
	if !pgtest.Enabled() {
		path, fresh = filepath.Join(t.TempDir(), "old.db"), filepath.Join(t.TempDir(), "fresh.db")
	}
	ctx := context.Background()
	opts := func(p string) Options {
		lim := DefaultLimits()
		fast := Rate{1e9, 1e9}
		lim.RatePerResource, lim.RatePerPrincipal, lim.RatePerNamespace = fast, fast, fast
		return Options{Path: p, BlobStore: fileBlobs(t), AuthDisabled: true, RetentionInterval: -1, BlobSweepInterval: -1, Limits: lim, Purger: discardPurger{}}
	}
	o := opts(path)
	o.migrations = migrationsUpTo(t, before)
	old, err := Open(o)
	if err != nil {
		t.Fatal(err)
	}
	mkNS(t, old, "a", map[string]any{"read": "public"})
	var revs []string
	head := ""
	for i := 0; i < 5; i++ {
		head, err = put(old, "a", "x", head, i)
		if err != nil {
			t.Fatal(err)
		}
		revs = append(revs, head)
	}
	r := who
	r.NS = "a"
	y, err := old.WriteResource(ctx, r, Item{Resource: "y", IfNoneMatch: true, Steps: []Step{{Patches: []any{map[string]any{"op": "add", "path": "", "value": map[string]any{}}}}}})
	if err != nil {
		t.Fatal(err)
	}
	last := Item{Resource: "y", IfMatch: y.Items[0].IDs[0], Steps: []Step{{Delete: true}}}
	del, err := old.WriteResource(ctx, r, last)
	if err != nil {
		t.Fatal(err)
	}
	count := func(e *Engine) (n [3]int64) {
		t.Helper()
		if err := e.read(ctx, func(t *tx) error {
			t.must(t.QueryRow(`SELECT (SELECT COUNT(*) FROM revisions), (SELECT COUNT(*) FROM ns_log), (SELECT COUNT(*) FROM head_history)`).Scan(&n[0], &n[1], &n[2]))
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		return n
	}
	was := count(old)
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}

	e, err := Open(opts(path))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.Close() })
	if now := count(e); now != was {
		t.Fatalf("rows after the migration %v, want %v", now, was)
	}
	f, err := Open(opts(fresh))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	if a, b := idKeySchema(t, e), idKeySchema(t, f); a != b {
		t.Errorf("migrated schema\n%s\nwant a fresh database's\n%s", a, b)
	}
	if !e.pg {
		for _, q := range []string{`PRAGMA foreign_key_check`, `PRAGMA integrity_check`} {
			rows, err := e.db.Query(q)
			if err != nil {
				t.Fatal(err)
			}
			var out []string
			cols, _ := rows.Columns()
			for rows.Next() {
				v := make([]any, len(cols))
				p := make([]any, len(cols))
				for i := range v {
					p[i] = &v[i]
				}
				if err := rows.Scan(p...); err != nil {
					t.Fatal(err)
				}
				out = append(out, fmt.Sprint(v...))
			}
			rows.Close()
			if got := strings.Join(out, "; "); got != "" && got != "ok" {
				t.Errorf("%s: %s", q, got)
			}
		}
	}
	// An old write again: replayed, with the entry it wrote.
	again, err := e.WriteResource(ctx, r, last)
	if err != nil || !again.Replayed || again.NSID != del.NSID {
		t.Fatalf("retry of the delete: %+v %v, want a replay of %s", again, err, del.NSID)
	}
	for _, id := range revs {
		if rv, err := e.ResourceRev(ctx, "a", "x", id, Credentials{}); err != nil || rv.Status != 200 {
			t.Errorf("old revision %s: %+v %v", id, rv, err)
		}
	}
	if err := e.read(ctx, func(t *tx) error {
		for _, id := range revs {
			rid, _ := ids.Parse(id)
			if cr := t.copyRows(rid, "x"); len(cr) != 1 || t.revID(cr[0].seq) != rid {
				return fmt.Errorf("copyRows %s: %+v", id, cr)
			}
		}
		return nil
	}); err != nil {
		t.Error(err)
	}
	lg, err := e.NamespaceLog(ctx, "a", "", y.NSID, 0, Credentials{})
	if err != nil || lg.Status != 200 || len(lg.Entries) != 1 {
		t.Errorf("the log after an old entry: %v %+v", err, lg)
	}
	if _, err := put(e, "a", "x", head, 9); err != nil {
		t.Fatalf("a new write on the old head: %v", err)
	}
	if _, err := put(e, "a", "x", head, 10); status(err) != 412 {
		t.Fatalf("a second write on the old head: %v, want 412", err)
	}
}

// idKeySchema is ns_log's and revisions' indexes, constraints and
// triggers.
func idKeySchema(t *testing.T, e *Engine) string {
	t.Helper()
	q := `SELECT type || ' ' || name || ': ' || COALESCE(sql, '') FROM sqlite_master WHERE tbl_name IN ('ns_log', 'revisions') ORDER BY type, name`
	if e.pg {
		q = `SELECT 'index ' || indexname || ': ' || indexdef FROM pg_indexes WHERE tablename IN ('ns_log', 'revisions')
			UNION ALL SELECT 'constraint ' || conname || ': ' || pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid IN ('ns_log'::regclass, 'revisions'::regclass)
			UNION ALL SELECT 'trigger ' || tgname || ': ' || pg_get_triggerdef(oid) FROM pg_trigger WHERE tgrelid IN ('ns_log'::regclass, 'revisions'::regclass) AND NOT tgisinternal
			UNION ALL SELECT 'column ' || table_name || '.' || column_name || ': ' || data_type || ' ' || is_nullable FROM information_schema.columns WHERE table_name IN ('ns_log', 'revisions') AND table_schema = current_schema()
			ORDER BY 1`
	}
	rows, err := e.db.Query(q)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		out = append(out, s)
	}
	return strings.Join(out, "\n")
}
