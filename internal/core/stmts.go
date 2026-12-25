package core

import (
	"context"
	"database/sql"
	"sync"
	"sync/atomic"
)

// maxStmts bounds the prepared statements kept: queries are constant
// strings, except a few built with a variable number of placeholders.
const maxStmts = 512

// stmtCache keeps one prepared statement per query text. database/sql
// prepares it once per connection and a transaction reuses that, so a
// query is parsed once rather than on every execution (parsing was most of
// the cost of a small read).
//
// Statements are prepared between transactions, never inside one: an
// in-memory database has a single connection, which the transaction holds,
// so preparing on the database from inside it would wait forever. A query
// first seen in a transaction runs unprepared and is prepared before the
// next transaction begins.
type stmtCache struct {
	mu      sync.Mutex
	m       map[string]*sql.Stmt
	wanted  map[string]bool
	pending atomic.Bool
	closed  bool
}

// get returns the statement for q, or nil (and notes q) if it isn't
// prepared yet.
func (c *stmtCache) get(q string) *sql.Stmt {
	c.mu.Lock()
	defer c.mu.Unlock()
	if s := c.m[q]; s != nil || c.closed || len(c.m)+len(c.wanted) >= maxStmts {
		return s
	}
	if c.wanted == nil {
		c.wanted = map[string]bool{}
	}
	c.wanted[q] = true
	c.pending.Store(true)
	return nil
}

// prepare prepares the queries noted since the last call. It must be called
// outside any transaction, and doesn't hold the lock while preparing, so
// transactions of other goroutines keep using the cache meanwhile.
func (c *stmtCache) prepare(db *sql.DB) {
	if !c.pending.Load() {
		return
	}
	c.mu.Lock()
	qs := make([]string, 0, len(c.wanted))
	for q := range c.wanted {
		qs = append(qs, q)
	}
	c.wanted = nil
	c.pending.Store(false)
	c.mu.Unlock()
	for _, q := range qs {
		s, err := db.Prepare(q)
		if err != nil {
			// Left unprepared: the query reports its own error.
			continue
		}
		c.mu.Lock()
		if c.closed || c.m[q] != nil {
			s.Close()
		} else {
			if c.m == nil {
				c.m = map[string]*sql.Stmt{}
			}
			c.m[q] = s
		}
		c.mu.Unlock()
	}
}

func (c *stmtCache) close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, s := range c.m {
		s.Close()
	}
	c.m, c.wanted, c.closed = nil, nil, true
}

// QueryRow, Query and Exec shadow the embedded *sql.Tx's, running cached
// prepared statements within the transaction. Like sql.Tx's, they use no
// context of their own: the transaction's context already ends it.
//
// On Postgres they rewrite the query for the dialect (dialect.go) and leave
// statement caching to pgx, which prepares each query once per connection.
//
// A statement that inserts or updates namespaces rows drops the rows the
// transaction keeps of its branches' chains (chain.go): all of them go
// through here.

func (t *tx) QueryRow(q string, args ...any) *sql.Row {
	if t.solo {
		return t.soloQueryRow(q, args)
	}
	if h := t.e.onStatement; h != nil && t.oracle == 0 {
		h(q, args)
	}
	if t.kept != nil && writesNS(q) {
		t.changedNS()
	}
	if t.e.pg {
		return t.Tx.QueryRow(rebind(q), pgArgs(args)...)
	}
	if s := t.e.stmts.get(q); s != nil {
		return t.Tx.StmtContext(context.Background(), s).QueryRow(args...)
	}
	return t.Tx.QueryRow(q, args...)
}

func (t *tx) Query(q string, args ...any) (*sql.Rows, error) {
	if t.solo {
		return t.soloQuery(q, args)
	}
	if h := t.e.onStatement; h != nil && t.oracle == 0 {
		h(q, args)
	}
	if t.kept != nil && writesNS(q) {
		t.changedNS()
	}
	if t.e.pg {
		return t.Tx.Query(rebind(q), pgArgs(args)...)
	}
	if s := t.e.stmts.get(q); s != nil {
		return t.Tx.StmtContext(context.Background(), s).Query(args...)
	}
	return t.Tx.Query(q, args...)
}

func (t *tx) Exec(q string, args ...any) (sql.Result, error) {
	return t.exec(context.Background(), q, args)
}

// execLong is Exec for a statement whose work grows with a namespace (a
// purge's deletes): it stops within the statement once the request is
// cancelled, not only before the next one, so the transaction rolls back
// and gives the writer up at once.
func (t *tx) execLong(q string, args ...any) (sql.Result, error) {
	return t.exec(t.ctx, q, args)
}

func (t *tx) exec(ctx context.Context, q string, args []any) (sql.Result, error) {
	if t.solo {
		panic(errNeedsTx) // a read writes nothing
	}
	if h := t.e.onStatement; h != nil && t.oracle == 0 {
		h(q, args)
	}
	if t.kept != nil && writesNS(q) {
		t.changedNS()
	}
	t.wrote()
	if t.e.pg {
		return t.Tx.ExecContext(ctx, rebind(q), pgArgs(args)...)
	}
	if s := t.e.stmts.get(q); s != nil {
		return t.Tx.StmtContext(ctx, s).ExecContext(ctx, args...)
	}
	return t.Tx.ExecContext(ctx, q, args...)
}

// insert runs an INSERT … RETURNING of one integer key and returns the
// key. Both dialects support RETURNING; Postgres has no LastInsertId.
func (t *tx) insert(q string, args ...any) (int64, error) {
	t.wrote()
	var id int64
	err := t.QueryRow(q, args...).Scan(&id)
	return id, err
}

// mustInsert is insert for an INSERT that fails only by a bug.
func (t *tx) mustInsert(q string, args ...any) int64 {
	id, err := t.insert(q, args...)
	t.must(err)
	return id
}
