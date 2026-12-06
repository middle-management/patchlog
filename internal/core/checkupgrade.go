package core

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/middle-management/patchlog/internal/jsonv"
	"github.com/middle-management/patchlog/internal/schema"
	"github.com/middle-management/patchlog/internal/sqlitedsn"
)

// UpgradeReport is what CheckUpgrade finds: what this version won't read
// in a database, and the migrations it would apply.
type UpgradeReport struct {
	// Pending lists the migrations this version would apply, by file
	// name; the database has none of them yet.
	Pending []string
	// EarlierDraft is the encrypted data an earlier draft wrote, which
	// keeps this version from opening the database (earlierdraft.go).
	EarlierDraft []EarlierDraftData
	// Documents are the namespaces holding documents this version's
	// parser refuses: a namespace document an earlier draft wrote, which
	// answers 500 until an operator's forced purge, or documents typed by
	// a schema revision that doesn't compile now.
	Documents []EarlierDraftData
	// NotChecked names the checks that couldn't run, and why.
	NotChecked []string
}

// Unreadable reports whether the report names anything this version
// won't read, or a check that couldn't run.
func (r *UpgradeReport) Unreadable() bool {
	return len(r.EarlierDraft) > 0 || len(r.Documents) > 0 || len(r.NotChecked) > 0
}

// CheckUpgrade lists what this version won't read in the database at
// opt.Path (patchlog check-upgrade), opening it for reading only: no
// migration runs and nothing is written. The documents are checked only
// on a database at this version's schema; with migrations pending, that
// check is named in NotChecked. opt's limits, as serve would give them,
// judge the namespace documents (their defaults if unset).
func CheckUpgrade(ctx context.Context, opt Options) (*UpgradeReport, error) {
	if opt.Limits == (Limits{}) {
		opt.Limits = DefaultLimits()
		if opt.Maximums == (Limits{}) {
			opt.Maximums = DefaultMaximums()
		}
	}
	if opt.Maximums == (Limits{}) {
		opt.Maximums = opt.Limits
	}
	defaultBlobLimits(&opt.Limits, DefaultLimits())
	defaultBlobLimits(&opt.Maximums, opt.Limits)
	if opt.Now == nil {
		opt.Now = time.Now
	}
	db, pg, err := openReadOnly(opt.Path)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	rep := &UpgradeReport{}
	if rep.EarlierDraft, err = earlierDraftData(db, pg); err != nil {
		return nil, fmt.Errorf("checking for encrypted data an earlier draft wrote: %w", err)
	}
	if rep.Pending, err = pendingMigrations(ctx, db, pg); err != nil {
		return nil, fmt.Errorf("reading the migrations applied: %w", err)
	}
	// Namespace documents are in every schema's ns_config.
	if rep.Documents, err = unreadableNSDocs(db, opt); err != nil {
		return nil, fmt.Errorf("checking namespace documents: %w", err)
	}
	if len(rep.Pending) > 0 {
		rep.NotChecked = append(rep.NotChecked, fmt.Sprintf("schema revisions documents are typed by: %d migrations are pending, and they are checked on this version's schema only; check again once a start of this version has migrated the database", len(rep.Pending)))
		return rep, nil
	}
	e := &Engine{db: db, pg: pg, opt: opt, validator: schema.NewValidator(), docs: newDocCache(defaultDocCacheBytes),
		schemaDocs: newParsedCache(4096), deks: newDEKCache(4096), cfgCache: map[int64]*Config{}, stop: make(chan struct{})}
	if err := e.openStoreCodec(); err != nil {
		return nil, err
	}
	defer e.comp.close()
	docs, notChecked, err := e.unreadableSchemas(ctx)
	if err != nil {
		return nil, fmt.Errorf("checking schema revisions: %w", err)
	}
	rep.Documents = mergeFindings(rep.Documents, docs)
	rep.NotChecked = append(rep.NotChecked, notChecked...)
	return rep, nil
}

// unreadableNSDocs finds the namespaces not purged whose namespace
// document in force this version's parser refuses (configErr), by SQL
// alone, at whatever migration the schema is.
func unreadableNSDocs(db *sql.DB, opt Options) ([]EarlierDraftData, error) {
	var out []EarlierDraftData
	err := schemaProbe{db: db}.each(`SELECT n.name, c.doc FROM namespaces n JOIN ns_config c ON c.seq = n.config_seq WHERE n.purged = 0 ORDER BY n.name`, func(r *sql.Rows) error {
		var name, doc string
		if err := r.Scan(&name, &doc); err != nil {
			return err
		}
		v, err := jsonv.Parse([]byte(doc))
		if err == nil {
			_, err = parseConfigIn(v, opt.Limits, opt.Maximums, configMode{stored: true})
		}
		if err != nil {
			out = append(out, EarlierDraftData{Namespace: name, What: []string{"its namespace document, which this version's parser refuses (it answers 500 until an operator's forced purge): " + err.Error()}})
		}
		return nil
	})
	return out, err
}

// mergeFindings joins two lists of findings by namespace.
func mergeFindings(a, b []EarlierDraftData) []EarlierDraftData {
	m := map[string][]string{}
	for _, l := range [][]EarlierDraftData{a, b} {
		for _, f := range l {
			m[f.Namespace] = append(m[f.Namespace], f.What...)
		}
	}
	out := make([]EarlierDraftData, 0, len(m))
	for ns, what := range m {
		out = append(out, EarlierDraftData{Namespace: ns, What: what})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Namespace < out[j].Namespace })
	return out
}

// openReadOnly opens the database at path for reading only: SQLite in
// mode=ro with query_only, Postgres in read-only transactions.
func openReadOnly(path string) (*sql.DB, bool, error) {
	if isPostgresURL(path) {
		raw, _, err := parsePGPool(path)
		if err != nil {
			return nil, true, err
		}
		u, err := url.Parse(raw)
		if err != nil {
			return nil, true, err
		}
		q := u.Query()
		q.Set("default_transaction_read_only", "on")
		u.RawQuery = q.Encode()
		db, err := sql.Open("pgx", u.String())
		return db, true, err
	}
	if path == ":memory:" {
		return nil, false, errors.New("core: an in-memory database has nothing to check")
	}
	db, err := sql.Open("sqlite", sqlitedsn.DSN(path, "mode=ro&_pragma=busy_timeout(10000)&_pragma=query_only(1)"))
	if err != nil {
		return nil, false, err
	}
	db.SetMaxOpenConns(1)
	return db, false, db.Ping()
}

// pendingMigrations lists the embedded migrations db hasn't applied, as
// mmmigrate records them (dbmigrate).
func pendingMigrations(ctx context.Context, db *sql.DB, pg bool) ([]string, error) {
	dir, q, ns := "migrations/sqlite", `SELECT version FROM mmmigrate_applied WHERE namespace = ?`, "patchlog"
	probe := schemaProbe{db: db, pg: pg}
	has, err := probe.table("mmmigrate_applied")
	if pg {
		dir, q = "migrations/postgres", `SELECT version FROM mmmigrate.applied WHERE namespace = $1`
		var schemaName string
		if err := db.QueryRowContext(ctx, `SELECT current_schema()`).Scan(&schemaName); err != nil {
			return nil, err
		}
		ns += "@" + schemaName
		err = db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = 'mmmigrate' AND table_name = 'applied')`).Scan(&has)
	}
	if err != nil {
		return nil, err
	}
	applied := map[int]bool{}
	if has {
		rows, err := db.QueryContext(ctx, q, ns)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var v int
			if err := rows.Scan(&v); err != nil {
				rows.Close()
				return nil, err
			}
			applied[v] = true
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	ents, err := fs.ReadDir(migrations, dir)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range ents {
		v, err := strconv.Atoi(strings.SplitN(e.Name(), "_", 2)[0])
		if err == nil && !applied[v] {
			out = append(out, e.Name())
		}
	}
	sort.Strings(out)
	return out, nil
}

// unreadableSchemas finds, in namespaces not purged, the schema revisions
// live documents are typed by ($schema) that don't compile now. One that
// is unknown, purged or pruned is no failure of the check's: a write meets
// it as schema_unavailable. One it can't load for another reason, such as
// a branch's draft or a document it can't open, is named in notChecked.
func (e *Engine) unreadableSchemas(ctx context.Context) (out []EarlierDraftData, notChecked []string, err error) {
	found := map[string][]string{}
	err = e.read(ctx, func(t *tx) error {
		rows, err := t.Query(`SELECT DISTINCT n.name, v.schema_ref FROM resources r JOIN namespaces n ON n.ns = r.ns JOIN revisions v ON v.seq = r.head_seq
			WHERE n.purged = 0 AND r.state = ? AND v.schema_ref IS NOT NULL ORDER BY n.name, v.schema_ref`, stateLive)
		t.must(err)
		type typed struct{ ns, ref string }
		var refs []typed
		for rows.Next() {
			var x typed
			t.must(rows.Scan(&x.ns, &x.ref))
			refs = append(refs, x)
		}
		rows.Close()
		var branch error
		load := func(r schema.Ref) (any, error) {
			n := t.schemaNS(r.NS)
			if n == nil {
				return nil, schema.ErrUnavailable
			}
			if n.isBranch() {
				branch = fmt.Errorf("%s is a branch's draft", r.Path())
				return nil, branch
			}
			return loadSafely(func() (any, error) { return t.schemaRevIn(n, r) })
		}
		for _, x := range refs {
			if _, ok := schema.ParseRef(x.ref); !ok {
				continue
			}
			branch = nil
			_, err := e.validator.ValidateBudget(map[string]any{"$schema": x.ref}, load, 0)
			var se *schema.SchemaError
			var ve *schema.ValidationError
			var ue *schema.UnavailableError
			switch {
			case err == nil, errors.As(err, &ve), errors.As(err, &ue), errors.Is(err, schema.ErrUnavailable) && branch == nil:
			case errors.As(err, &se):
				found[x.ns] = append(found[x.ns], fmt.Sprintf("documents typed by %s, a schema revision this version doesn't compile: %s", x.ref, se.Msg))
			default:
				notChecked = append(notChecked, fmt.Sprintf("namespace %s: documents typed by %s: %v", x.ns, x.ref, err))
			}
		}
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	for ns, what := range found {
		out = append(out, EarlierDraftData{Namespace: ns, What: what})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Namespace < out[j].Namespace })
	return out, notChecked, nil
}

// loadSafely runs load, a schema revision's load, turning a panic of the
// engine's (a document it can't open) into an error.
func loadSafely(load func() (any, error)) (d any, err error) {
	defer func() {
		if r := recover(); r != nil {
			d, err = nil, fmt.Errorf("%v", r)
		}
	}()
	return load()
}
