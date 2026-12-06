package core

import (
	"context"
	"database/sql"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/middle-management/patchlog/internal/dbmigrate"
	"github.com/middle-management/patchlog/internal/grant"
	"github.com/middle-management/patchlog/internal/pgtest"
	"github.com/middle-management/patchlog/internal/sqlitedsn"
)

// migrationsUpTo is the embedded migrations up to version n, without
// current.sql: the schema a release that stopped there left.
func migrationsUpTo(t *testing.T, n int) fs.FS {
	t.Helper()
	out := fstest.MapFS{}
	for _, dir := range []string{"migrations/sqlite", "migrations/postgres", "migrations/seed"} {
		ents, err := fs.ReadDir(migrations, dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range ents {
			name := e.Name()
			if dir != "migrations/seed" {
				v, err := strconv.Atoi(strings.SplitN(name, "_", 2)[0])
				if err != nil || v > n {
					continue
				}
			}
			b, err := fs.ReadFile(migrations, dir+"/"+name)
			if err != nil {
				t.Fatal(err)
			}
			out[dir+"/"+name] = &fstest.MapFile{Data: b}
		}
	}
	return out
}

// oldDB is a database at path whose schema an earlier release left
// (migrations up to n, or all of them for n < 0), written to by SQL alone.
type oldDB struct {
	t    *testing.T
	path string
	db   *sql.DB
	pg   bool
}

func newOldDB(t *testing.T, n int) *oldDB {
	t.Helper()
	o := &oldDB{t: t, path: filepath.Join(t.TempDir(), "old.db")}
	driver, dsn := "sqlite", sqlitedsn.DSN(o.path, "_pragma=busy_timeout(10000)")
	if pgtest.Enabled() {
		o.path, o.pg = pgtest.FreshDB(t), true
		driver, dsn = "pgx", pgtest.DSN(o.path)
	}
	db, err := sql.Open(driver, dsn)
	if err != nil {
		t.Fatal(err)
	}
	o.db = db
	t.Cleanup(func() { db.Close() })
	fsys := fs.FS(migrations)
	if n >= 0 {
		fsys = migrationsUpTo(t, n)
	}
	if err := dbmigrate.Migrate(context.Background(), db, fsys, "patchlog"); err != nil {
		t.Fatal(err)
	}
	// What any database that served something holds: an author, a
	// namespace a.
	o.exec(`INSERT INTO authors (author, name) VALUES (1, 'alice')`)
	o.exec(`INSERT INTO namespaces (ns, name) VALUES (1, 'a')`)
	return o
}

func (o *oldDB) exec(q string, args ...any) {
	o.t.Helper()
	if o.pg {
		for i := 1; strings.Contains(q, "?"); i++ {
			q = strings.Replace(q, "?", fmt.Sprintf("$%d", i), 1)
		}
	}
	if _, err := o.db.Exec(q, args...); err != nil {
		o.t.Fatalf("%s: %v", q, err)
	}
}

func (o *oldDB) has(table string) bool {
	o.t.Helper()
	ok, err := schemaProbe{db: o.db, pg: o.pg}.table(table)
	if err != nil {
		o.t.Fatal(err)
	}
	return ok
}

func (o *oldDB) options() Options {
	return Options{Path: o.path, AuthDisabled: true, RetentionInterval: -1, BlobSweepInterval: -1, Purger: discardPurger{}, BlobStore: fileBlobs(o.t)}
}

// An unencrypted database an earlier release left (migrations up to 015,
// v0.26.1) opens and migrates, and a grant it stored without its root sub
// and kid gets them (fillGrantRoots).
func TestEarlierDraftUnencryptedOpens(t *testing.T) {
	o := newOldDB(t, 15)
	_, priv := grant.GenerateKey()
	g, err := grant.MintUnvalidated(map[string]any{"kid": "k", "sub": "user:alice", "ns": []any{"a"}, "can": []any{"read"}, "exp": time.Now().Add(time.Hour).Format(time.RFC3339)}, priv)
	if err != nil {
		t.Fatal(err)
	}
	id := g.ID()
	blocks := any(string(g.Stored()))
	if o.pg {
		blocks = g.Stored()
	}
	o.exec(`INSERT INTO grants (id, blocks) VALUES (?, ?)`, id[:], blocks)
	// An entry recording it, so no migration collects it as unreferenced.
	o.exec(`INSERT INTO ns_log (seq, ns, id, kind, body, config_seq, author, created, grant_id) VALUES (1, 1, ?, 3, '{}', 1, 1, 0, ?)`, make([]byte, 20), id[:])
	found, err := earlierDraftData(o.db, o.pg)
	if err != nil || len(found) != 0 {
		t.Fatalf("an unencrypted database: %v %v", found, err)
	}
	e, err := Open(o.options())
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer e.Close()
	var sub, kid sql.NullString
	err = e.read(context.Background(), func(t *tx) error {
		return t.QueryRow(`SELECT root_sub, root_kid FROM grants WHERE id = ?`, id[:]).Scan(&sub, &kid)
	})
	if err != nil || sub.String != "user:alice" || kid.String != "k" {
		t.Fatalf("root %v %v %v", sub, kid, err)
	}
	if !o.has("upgrades") {
		t.Error("not migrated")
	}
}

// A database holding encrypted data an earlier draft wrote, of each kind
// this version no longer reads, is refused before anything is migrated,
// naming the namespace.
func TestEarlierDraftEncryptedRefused(t *testing.T) {
	cases := map[string]func(o *oldDB){
		"raised to e2e before v0.78": func(o *oldDB) {
			o.exec(`INSERT INTO e2e_raises (ns, config_seq, level, epoch, pad, created) VALUES (1, 1, 2, 1, 0, 0)`)
		},
		"a --purge-raised-e2e start that didn't finish": func(o *oldDB) {
			o.exec(`CREATE TABLE legacy_e2e_pending (kind TEXT NOT NULL, name TEXT NOT NULL, PRIMARY KEY (kind, name))`)
			o.exec(`INSERT INTO legacy_e2e_pending (kind, name) VALUES ('raised', 'a')`)
		},
		"a namespace document sealed under K_e": func(o *oldDB) {
			o.exec(`INSERT INTO sealed (ns, kind, key, jwe, created) VALUES (1, 'config', 'k', 'x.y.z', 0)`)
		},
		"a blob sealed under K_r": func(o *oldDB) {
			o.exec(`INSERT INTO blob_epochs (ns, name, bid, epoch, data, created) VALUES (1, 'r', ?, 1, ?, 0)`, make([]byte, 20), []byte{2})
		},
		"a keyring written before v0.93": func(o *oldDB) {
			o.exec(`INSERT INTO e2e_epochs (ns, epoch, created) VALUES (1, 1, 0)`)
			o.exec(`INSERT INTO resources (res, ns, name, head_seq, state) VALUES (1, 1, 'keyring', 1, 0)`)
			o.exec(`INSERT INTO revisions (seq, res, id, kind, author, created) VALUES (1, 1, ?, 0, 1, 0)`, make([]byte, 20))
		},
		"a prune snapshot of an earlier draft": func(o *oldDB) {
			o.exec(`INSERT INTO resources (res, ns, name, head_seq, state) VALUES (2, 1, 'p', 2, 0)`)
			o.exec(`INSERT INTO revisions (seq, res, id, kind, author, created) VALUES (2, 2, ?, 0, 1, 0)`, make([]byte, 20))
			o.exec(`INSERT INTO e2e_snapshots (seq, res, jwe) VALUES (2, 2, 'eyJ6aXAiOiJERUYifQ.x.y.z.w')`)
		},
	}
	for name, write := range cases {
		t.Run(name, func(t *testing.T) {
			o := newOldDB(t, 15)
			write(o)
			_, err := Open(o.options())
			if err == nil || !strings.Contains(err.Error(), "namespace a (") || !strings.Contains(err.Error(), "earlier draft") || !strings.Contains(err.Error(), "Upgrading to v0.93") {
				t.Fatalf("Open: %v", err)
			}
			if strings.Contains(err.Error(), "e2e rotate") {
				t.Errorf("the refusal advises e2e rotate: %v", err)
			}
			if o.has("upgrades") {
				t.Error("migrated before refusing")
			}
		})
	}
	// At the current schema: a document sealed under K_r (kver 1).
	t.Run("kver", func(t *testing.T) {
		o := newOldDB(t, -1)
		o.exec(`INSERT INTO sealed (ns, kind, key, jwe, created, kver) VALUES (1, 'doc', 'x/y', 'x.y.z', 0, 1)`)
		if _, err := Open(o.options()); err == nil || !strings.Contains(err.Error(), "namespace a (documents or log entries sealed under K_r") {
			t.Fatalf("Open: %v", err)
		}
		// A purged namespace's rows are gone with it.
		o.exec(`UPDATE namespaces SET purged = 1`)
		e, err := Open(o.options())
		if err != nil {
			t.Fatalf("Open with the namespace purged: %v", err)
		}
		e.Close()
	})
}

// check-upgrade on a database an earlier release left: the migrations it
// would apply listed, the documents not checked (they are on this
// version's schema only), so it answers as not all read; and nothing
// written.
func TestCheckUpgradePending(t *testing.T) {
	o := newOldDB(t, 15)
	sum := func() string {
		if o.pg {
			return ""
		}
		b, err := os.ReadFile(o.path)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	before := sum()
	rep, err := CheckUpgrade(context.Background(), Options{Path: o.path})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Pending) == 0 || len(rep.NotChecked) != 1 || !rep.Unreadable() || len(rep.EarlierDraft) != 0 {
		t.Fatalf("%+v", rep)
	}
	if sum() != before || o.has("upgrades") {
		t.Error("check-upgrade wrote to the database")
	}
}

// In a database upgraded at T, holding data from an earlier draft then
// (upgrades.earlier), a keyring whose head was written before T is an
// earlier draft's; one written after it is this version's.
func TestEarlierDraftKeyringUpgradeTime(t *testing.T) {
	for _, c := range []struct {
		created int64
		refused bool
	}{{500, true}, {2000, false}} {
		o := newOldDB(t, -1)
		o.exec(`UPDATE upgrades SET at = 1000, earlier = ? WHERE spec = '0.93'`, true)
		o.exec(`INSERT INTO e2e_epochs (ns, epoch, created) VALUES (1, 1, 0)`)
		o.exec(`INSERT INTO resources (res, ns, name, head_seq, state) VALUES (1, 1, 'keyring', 1, 0)`)
		o.exec(`INSERT INTO revisions (seq, res, id, kind, author, created) VALUES (1, 1, ?, 0, 1, ?)`, make([]byte, 20), c.created)
		found, err := earlierDraftData(o.db, o.pg)
		if err != nil || (len(found) > 0) != c.refused {
			t.Errorf("keyring written at %d: %v %v", c.created, found, err)
		}
	}
}
