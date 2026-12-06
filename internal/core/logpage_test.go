package core

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/middle-management/patchlog/internal/ids"
	"github.com/middle-management/patchlog/internal/pgtest"
)

// A page of a resource log range costs its own rows, whatever the range's
// length (§7.1 Paging): the rows of the range past the page are made
// unreadable, and the pages that don't reach them still answer, while the
// whole range (and the page that reaches them) fails. Reading the range
// from its id back to since for every page made reading a long range in
// pages quadratic.
func TestLogPageReadsItsRows(t *testing.T) {
	t.Parallel()
	lim := DefaultLimits()
	fast := Rate{1e9, 1e9}
	lim.RatePerResource, lim.RatePerPrincipal, lim.RatePerNamespace = fast, fast, fast
	e, err := Open(Options{Path: pgtest.FreshDB(t), BlobStore: fileBlobs(t), AuthDisabled: true, RetentionInterval: -1,
		Limits: lim, Purger: discardPurger{}})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	mkNS(t, e, "n", map[string]any{"read": "public"})
	ctx := context.Background()
	var revs []string
	head := ""
	for i := 0; i < 40; i++ {
		if head, err = put(e, "n", "a", head, i); err != nil {
			t.Fatal(err)
		}
		revs = append(revs, head)
	}
	// Every row after revs[5] but the head (which the read resolves) can't
	// be scanned any more: created isn't a number.
	if err := e.update(ctx, func(t *tx) error {
		var lo int64
		id := mustID(revs[5])
		if err := t.QueryRow(`SELECT r.seq FROM revisions r JOIN resources o ON o.res = r.res WHERE o.name = 'a' AND r.id = ?`, id[:]).Scan(&lo); err != nil {
			return err
		}
		set := `created = 'unreadable'`
		if t.e.pg {
			if _, err := t.Exec(`ALTER TABLE revisions ALTER COLUMN created DROP NOT NULL`); err != nil {
				return err
			}
			set = `created = NULL`
		}
		_, err := t.Exec(`UPDATE revisions SET `+set+` WHERE seq > ? AND res = (SELECT res FROM revisions WHERE seq = ?) AND seq < (SELECT head_seq FROM resources WHERE name = 'a')`, lo, lo)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	page := func(since string, limit int) (*Log, error) {
		return e.ResourceLog(ctx, "n", "a", head, since, limit, Credentials{})
	}
	for _, c := range []struct {
		since string
		want  []string
	}{
		{"", revs[0:3]},
		{revs[0], revs[1:4]},
		{revs[2], revs[3:6]},
	} {
		lg, err := page(c.since, 3)
		if err != nil {
			t.Fatalf("page after %q: %v", c.since, err)
		}
		if lg.Status != 200 || !lg.More || len(lg.Entries) != 3 || lg.Last != c.want[2] {
			t.Fatalf("page after %q: %d, more %v, %d entries, last %s", c.since, lg.Status, lg.More, len(lg.Entries), lg.Last)
		}
		prev := ""
		if c.since != "" {
			prev = c.since
		}
		for i, m := range lg.Entries {
			if m["id"] != c.want[i] || (prev != "" && m["parent"] != prev) {
				t.Fatalf("page after %q: entry %d is %v", c.since, i, m)
			}
			prev = c.want[i]
		}
	}
	// The rows are really unreadable: a page reaching them fails, and so
	// does the whole range.
	if _, err := page(revs[3], 3); err == nil {
		t.Fatal("a page over unreadable rows answered")
	}
	if _, err := page("", 0); err == nil {
		t.Fatal("the whole range answered over unreadable rows")
	}
	// The empty range at the head reads no other row.
	if lg, err := page(head, 3); err != nil || lg.Status != 200 || len(lg.Entries) != 0 || lg.More {
		t.Fatalf("empty range: %v %+v", err, lg)
	}
}

// A page reads a resource's rows in seq order, which is its chain only
// while every row's parent is the row before it. The schema allows one
// first row and one child per parent in a resource, but not that a later
// row's parent is in the same resource, so a broken chain is an error, not
// a range answering rows that aren't ancestors of its id.
func TestLogPageBrokenChain(t *testing.T) {
	t.Parallel()
	e, err := Open(Options{Path: pgtest.DB(t), BlobStore: fileBlobs(t), AuthDisabled: true, RetentionInterval: -1,
		Purger: discardPurger{}})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	mkNS(t, e, "n", map[string]any{"read": "public"})
	ctx := context.Background()
	var revs []string
	head := ""
	for i := 0; i < 4; i++ {
		if head, err = put(e, "n", "a", head, i); err != nil {
			t.Fatal(err)
		}
		revs = append(revs, head)
	}
	other, err := put(e, "n", "b", "", 99)
	if err != nil {
		t.Fatal(err)
	}
	for _, since := range []string{"", revs[0]} {
		if lg, err := e.ResourceLog(ctx, "n", "a", head, since, 2, Credentials{}); err != nil || lg.Status != 200 {
			t.Fatalf("before, after %q: %v %+v", since, err, lg)
		}
	}
	// revs[2]'s parent is now b's revision: revs[0] and revs[1] are no
	// ancestors of the head by the parent links, though still before it
	// in a's seq order.
	seqOf := func(t *tx, id string) (seq int64) {
		b := mustID(id)
		t.must(t.QueryRow(`SELECT seq FROM revisions WHERE id = ?`, b[:]).Scan(&seq))
		return seq
	}
	if err := e.update(ctx, func(t *tx) error {
		_, err := t.Exec(`UPDATE revisions SET parent_seq = ? WHERE seq = ?`, seqOf(t, other), seqOf(t, revs[2]))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		since string
		limit int
	}{{"", 0}, {"", 3}, {revs[0], 2}, {revs[1], 1}} {
		if lg, err := e.ResourceLog(ctx, "n", "a", head, c.since, c.limit, Credentials{}); err == nil {
			t.Errorf("broken chain after %q, limit %d: answered %d entries", c.since, c.limit, len(lg.Entries))
		}
	}
	// A page that doesn't reach the break still answers.
	if lg, err := e.ResourceLog(ctx, "n", "a", head, "", 2, Credentials{}); err != nil || lg.Status != 200 || len(lg.Entries) != 2 {
		t.Fatalf("page before the break: %v %+v", err, lg)
	}
}

// A namespace log page reads ns_log through its own index, not the whole
// namespace or table (ns_log_ns_seq), and the config-retry and grant
// lookups read the rows written once in place of indexes of ns_log
// (ns_config.first_seq, ns_grants; entrybody.go) by their keys. Planned on
// SQLite, whose planner doesn't depend on statistics; on Postgres the
// index exists and the ones replaced don't, the plan depends on the data
// (TestPGFirstsPlans).
func TestNSLogQueriesUseIndexes(t *testing.T) {
	t.Parallel()
	e, err := Open(Options{Path: pgtest.FreshDB(t), BlobStore: fileBlobs(t), AuthDisabled: true, RetentionInterval: -1,
		Purger: discardPurger{}})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	if e.pg {
		var n int
		if err := e.db.QueryRow(`SELECT count(*) FROM pg_indexes WHERE tablename = 'ns_log' AND indexname IN ('ns_log_ns_seq', 'ns_log_ns_config', 'ns_log_by_grant', 'ns_log_by_grant_ref')`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 1 {
			t.Fatalf("ns_log indexes: %d, want ns_log_ns_seq alone", n)
		}
		return
	}
	for _, c := range []struct{ q, index string }{
		{`SELECT seq, id, prev_seq, body FROM ns_log WHERE ns = 1 AND seq > 0 AND seq <= 100 ORDER BY seq LIMIT 10`, "ns_log_ns_seq"},
		{`SELECT ` + nsLogColsBy[1] + ` FROM ` + nsLogFrom + ` WHERE l.ns = 1 AND l.seq > 0 AND l.seq <= 100 ORDER BY l.seq LIMIT 10`, "ns_log_ns_seq"},
		{`SELECT first_seq FROM ns_config WHERE seq = 1 AND ns = 1`, "INTEGER PRIMARY KEY"},
		{`SELECT f.first_seq FROM ns_grants f WHERE f.grant_ref = (SELECT ref FROM grants WHERE id = x'00') AND f.ns = 1`, "PRIMARY KEY (grant_ref=? AND ns=?)"},
	} {
		rows, err := e.db.Query(`EXPLAIN QUERY PLAN ` + c.q)
		if err != nil {
			t.Fatal(err)
		}
		var plan []string
		for rows.Next() {
			var id, parent, notused int
			var detail string
			if err := rows.Scan(&id, &parent, &notused, &detail); err != nil {
				t.Fatal(err)
			}
			plan = append(plan, detail)
		}
		rows.Close()
		if p := strings.Join(plan, "; "); !strings.Contains(p, c.index) || strings.Contains(p, "TEMP B-TREE") {
			t.Errorf("%s: plan %q, want %s without a sort", c.q, p, c.index)
		}
	}
}

// A namespace log page holds at most the page size in resource entries
// too, a batch entry counting as its items: it ends before an entry that
// would take it past, but always holds one, so a batch larger than a page
// is a page of its own. Paging through still serves every entry once.
func TestNSLogPageItems(t *testing.T) {
	t.Parallel()
	lim := DefaultLimits()
	fast := Rate{1e9, 1e9}
	lim.RatePerResource, lim.RatePerPrincipal, lim.RatePerNamespace = fast, fast, fast
	e, err := Open(Options{Path: pgtest.FreshDB(t), BlobStore: fileBlobs(t), AuthDisabled: true, RetentionInterval: -1,
		Limits: lim, Purger: discardPurger{}})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	ctx := context.Background()
	mkNS(t, e, "n", map[string]any{"read": "public"})
	n := 0
	batch := func(k int) {
		var items []Item
		for i := 0; i < k; i++ {
			n++
			items = append(items, Item{Resource: fmt.Sprintf("b%d", n), IfNoneMatch: true,
				Steps: []Step{{Patches: []any{map[string]any{"op": "add", "path": "", "value": map[string]any{}}}}}})
		}
		if _, err := e.Batch(ctx, Request{NS: "n", Cred: Credentials{Author: "a"}}, items, nil, nil, false); err != nil {
			t.Fatal(err)
		}
	}
	single := func() {
		n++
		if _, err := put(e, "n", fmt.Sprintf("s%d", n), "", 0); err != nil {
			t.Fatal(err)
		}
	}
	// After the config genesis (1): a single (1), a batch of 3, a single,
	// a batch of 6 (larger than a page of 4), a single.
	single()
	batch(3)
	single()
	batch(6)
	single()
	var pages [][]int
	total, since := 0, ""
	for {
		lg, err := e.NamespaceLog(ctx, "n", "", since, 4, Credentials{})
		if err != nil || lg.Status != 200 {
			t.Fatalf("page after %q: %+v %v", since, lg, err)
		}
		var sizes []int
		for _, m := range lg.Entries {
			k := 1
			if es, ok := m["entries"].([]any); ok {
				k = len(es)
			}
			sizes = append(sizes, k)
			total++
		}
		pages = append(pages, sizes)
		if !lg.More {
			break
		}
		since = lg.Last
	}
	if got := fmt.Sprint(pages); got != "[[1 1] [3 1] [6] [1]]" || total != 6 {
		t.Fatalf("pages %s, %d entries", got, total)
	}
}

func mustID(s string) ids.ID {
	id, err := ids.Parse(s)
	if err != nil {
		panic(err)
	}
	return id
}
