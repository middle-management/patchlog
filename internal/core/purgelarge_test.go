package core

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// Every foreign key to a table a namespace purge deletes many rows of
// (revisions, ns_log, resources) has an index led by its column: a delete
// checks each such key once per row, and without the index each check
// scans the referencing table, whoever's rows it holds, while the purge
// holds the writer.
func TestPurgeForeignKeysIndexed(t *testing.T) {
	t.Parallel()
	skipOnPostgres(t)
	e := compressEngine(t, ":memory:", "", 0)
	rows, err := e.db.Query(`SELECT m.name, f."from", f."table",
		EXISTS (SELECT 1 FROM pragma_index_list(m.name) il JOIN pragma_index_info(il.name) ii
			WHERE il.partial = 0 AND ii.seqno = 0 AND ii.name = f."from")
		OR EXISTS (SELECT 1 FROM pragma_table_info(m.name) c WHERE c.name = f."from" AND c.pk = 1)
		FROM sqlite_master m JOIN pragma_foreign_key_list(m.name) f
		WHERE m.type = 'table' AND f."table" IN ('revisions', 'ns_log', 'resources')`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var table, col, ref string
		var ok bool
		if err := rows.Scan(&table, &col, &ref, &ok); err != nil {
			t.Fatal(err)
		}
		n++
		if !ok {
			t.Errorf("%s.%s references %s without an index", table, col, ref)
		}
	}
	if err := rows.Err(); err != nil || n == 0 {
		t.Fatalf("%d foreign keys, %v", n, err)
	}
}

// A write whose request is cancelled while it waits for the writer leaves
// the queue at once, having written nothing.
func TestCancelledWriteLeavesTheQueue(t *testing.T) {
	t.Parallel()
	skipOnPostgres(t)
	e := compressEngine(t, ":memory:", "", 0)
	mkNS(t, e, "m", map[string]any{})
	e.mu.Lock()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	ran := false
	go func() { done <- e.update(ctx, func(*tx) error { ran = true; return nil }) }()
	select {
	case err := <-done:
		t.Fatalf("it didn't wait for the writer: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) || ran {
			t.Fatalf("ran %v, err %v", ran, err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("it still waits for the writer")
	}
	e.mu.Unlock()
	if _, err := put(e, "m", "x", "", 1); err != nil {
		t.Fatal(err)
	}
}

// A purge cancelled within a long statement stops there, rolls back and
// frees the writer.
func TestCancelledPurgeStops(t *testing.T) {
	t.Parallel()
	skipOnPostgres(t)
	e := compressEngine(t, ":memory:", "", 0)
	mkNS(t, e, "m", map[string]any{})
	if _, err := put(e, "m", "x", "", 1); err != nil {
		t.Fatal(err)
	}
	count := func() (n int) {
		if err := e.db.QueryRow(`SELECT COUNT(*) FROM head_history`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := count()
	if before == 0 {
		t.Fatal("no rows to delete")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// A delete that would run for minutes, as an unindexed one did.
	const long = `DELETE FROM resources WHERE res IN (WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c WHERE x < 3000000000)
		SELECT -x FROM c WHERE x < 0)`
	e.onStatement = func(q string, _ []any) {
		if strings.HasPrefix(q, long) {
			time.AfterFunc(50*time.Millisecond, cancel)
		}
	}
	start := time.Now()
	err := e.update(ctx, func(t *tx) error {
		_, err := t.execLong(`DELETE FROM head_history`)
		t.must(err)
		_, err = t.execLong(long)
		return err
	})
	if d := time.Since(start); !errors.Is(err, context.Canceled) || d > 20*time.Second {
		t.Fatalf("after %v: %v", d, err)
	}
	e.onStatement = nil
	if n := count(); n != before {
		t.Fatalf("%d rows after the rollback, %d before", n, before)
	}
	if _, err := put(e, "m", "y", "", 1); err != nil {
		t.Fatalf("a write after it: %v", err)
	}
}
