package core

import (
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/middle-management/patchlog/internal/ids"
	"github.com/middle-management/patchlog/internal/jsonv"
)

// Encrypted data an earlier draft wrote. Drafts promise no compatibility
// (Reading this spec: Upgrading to v0.93): sealed and end-to-end data an
// earlier draft wrote under keys or in forms this version doesn't read is
// lost unless it is first exported with the earlier implementation. This
// version keeps no code to convert or skip it; Open refuses a database
// that holds any, before it migrates anything, so the earlier version can
// still open it to export (earlierDraftData), and patchlog check-upgrade
// lists it without opening the database for writing (CheckUpgrade).
//
// What it finds, in namespaces not purged:
//   - a namespace an earlier version raised to e2e by a config write
//     (before v0.78: e2e_raises), or one a start with the removed
//     --purge-raised-e2e didn't finish purging (legacy_e2e_pending);
//   - stored sealings of resource documents and log entries under K_r
//     (before v0.89: sealed.kver below 2), and of namespace documents and
//     grants under K_e (before v0.81: kver 0, or a database from before
//     the kver column);
//   - blob sealings under K_r (before v0.89), in a database no v0.89 or
//     later version opened (no '~blobs-v0.89' marker of seal_counts);
//   - keyrings of e2e namespaces written before the deployment first ran
//     v0.93 or later (the upgrades row, migration SQLite 036, Postgres
//     038), whose entries are X25519 wraps, unsigned, or carry a $nonce
//     of before v0.76: no client opens them;
//   - end-to-end prune snapshots a version before v0.82 left behind a
//     moved horizon, or whose header binds another revision than §E.3.1's
//     (at a tombstone horizon, the tombstone itself), carries a pl kind
//     from before v0.63, or a zip member.
//
// An unencrypted database holds none of it, and opens and migrates as
// before.

// EarlierDraftData is what of one namespace this version can't read.
type EarlierDraftData struct {
	Namespace string
	What      []string
}

// earlierDraftError is Open's refusal of a database that holds data an
// earlier draft wrote encrypted.
func earlierDraftError(found []EarlierDraftData) error {
	var parts []string
	for _, f := range found {
		parts = append(parts, fmt.Sprintf("namespace %s (%s)", f.Namespace, strings.Join(f.What, "; ")))
	}
	return fmt.Errorf("core: this database holds sealed or end-to-end data an earlier draft wrote, which this version can't read: %s. "+
		"Nothing was changed, and no migration ran. Before upgrading, export these namespaces with the version that wrote them, which can still open the database "+
		"(spec, Reading this spec: Upgrading to v0.93: such data is lost unless its keys are first exported with an earlier implementation), "+
		"then purge them with that version, or start this one on a new database and import what you exported; patchlog check-upgrade lists what this version won't read",
		strings.Join(parts, ", "))
}

// earlierDraftData finds the encrypted data an earlier draft wrote in db,
// at whatever migration its schema is, with SELECTs alone.
func earlierDraftData(db *sql.DB, pg bool) ([]EarlierDraftData, error) {
	s := schemaProbe{db: db, pg: pg}
	if ok, err := s.table("namespaces"); err != nil || !ok {
		return nil, err // a new database
	}
	found := map[string][]string{}
	add := func(ns, what string) {
		for _, w := range found[ns] {
			if w == what {
				return
			}
		}
		found[ns] = append(found[ns], what)
	}
	names := func(what, table, q string) error {
		if ok, err := s.table(table); err != nil || !ok {
			return err
		}
		return s.each(q, func(r *sql.Rows) error {
			var name string
			if err := r.Scan(&name); err != nil {
				return err
			}
			add(name, what)
			return nil
		})
	}
	if err := names("raised to e2e by a config write before v0.78", "e2e_raises",
		`SELECT n.name FROM e2e_raises r JOIN namespaces n ON n.ns = r.ns WHERE n.purged = 0`); err != nil {
		return nil, err
	}
	if err := names("raised to e2e before v0.78, recorded by a --purge-raised-e2e start that didn't finish", "legacy_e2e_pending",
		`SELECT name FROM legacy_e2e_pending WHERE kind = 'raised'`); err != nil {
		return nil, err
	}

	// Sealings under an earlier draft's keys.
	if ok, err := s.table("sealed"); err != nil {
		return nil, err
	} else if ok {
		kver, err := s.column("sealed", "kver")
		if err != nil {
			return nil, err
		}
		cond := `s.kind IN ('doc', 'entry', 'config', 'grant')`
		if kver {
			cond = `(s.kind IN ('doc', 'entry') AND s.kver < 2 OR s.kind IN ('config', 'grant') AND s.kver < 1)`
		}
		err = s.each(`SELECT DISTINCT n.name, s.kind FROM sealed s JOIN namespaces n ON n.ns = s.ns WHERE n.purged = 0 AND `+cond, func(r *sql.Rows) error {
			var name, kind string
			if err := r.Scan(&name, &kind); err != nil {
				return err
			}
			switch kind {
			case "doc", "entry":
				add(name, "documents or log entries sealed under K_r, before v0.89")
			default:
				add(name, "namespace documents or grants sealed under K_e, before v0.81")
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	if ok, err := s.table("blob_epochs"); err != nil {
		return nil, err
	} else if ok {
		marked := false
		if counts, err := s.table("seal_counts"); err != nil {
			return nil, err
		} else if counts {
			if err := db.QueryRow(`SELECT EXISTS (SELECT 1 FROM seal_counts WHERE ns = 0 AND name = '~blobs-v0.89')`).Scan(&marked); err != nil {
				return nil, err
			}
		}
		if !marked {
			err := s.each(`SELECT DISTINCT n.name FROM blob_epochs b JOIN namespaces n ON n.ns = b.ns WHERE n.purged = 0 AND (b.data IS NOT NULL OR b.file IS NOT NULL)`, func(r *sql.Rows) error {
				var name string
				if err := r.Scan(&name); err != nil {
					return err
				}
				add(name, "blobs sealed under K_r, before v0.89")
				return nil
			})
			if err != nil {
				return nil, err
			}
		}
	}

	// Keyrings written before v0.93: before the upgrade time, or in a
	// database that never ran v0.93.
	if ok, err := s.table("e2e_epochs"); err != nil {
		return nil, err
	} else if ok {
		// A database created at v0.93 or later holds none; one upgraded,
		// those written before its upgrade time.
		before, none := ``, false
		if up, err := s.table("upgrades"); err != nil {
			return nil, err
		} else if up {
			var at int64
			var earlier bool
			err := db.QueryRow(`SELECT at, earlier FROM upgrades WHERE spec = '0.93'`).Scan(&at, &earlier)
			switch {
			case err != nil && !errors.Is(err, sql.ErrNoRows):
				return nil, err
			case err != nil, !earlier:
				// No record in a schema that has the table, which the
				// migration adding it fills: as loadAudTransition reads
				// it, a database without data from an earlier draft.
				none = true
			default:
				before = fmt.Sprintf(` AND v.created < %d`, at)
			}
		}
		err := s.each(`SELECT n.name FROM namespaces n JOIN resources r ON r.ns = n.ns JOIN revisions v ON v.seq = r.head_seq
			WHERE n.purged = 0 AND r.name = '`+KeyringName+`' AND r.state = 0 AND EXISTS (SELECT 1 FROM e2e_epochs e WHERE e.ns = n.ns)`+before, func(r *sql.Rows) error {
			if none {
				return nil
			}
			var name string
			if err := r.Scan(&name); err != nil {
				return err
			}
			add(name, "a keyring written before v0.93 (X25519 wraps or unsigned entries), which no client opens")
			return nil
		})
		if err != nil {
			return nil, err
		}
	}

	// End-to-end prune snapshots.
	if ok, err := s.table("e2e_snapshots"); err != nil {
		return nil, err
	} else if ok {
		stale := `SELECT DISTINCT n.name FROM e2e_snapshots s JOIN resources r ON r.res = s.res JOIN namespaces n ON n.ns = r.ns
			WHERE n.purged = 0 AND (r.horizon_seq IS NOT NULL AND r.horizon_seq <> s.seq
				OR r.horizon_seq IS NULL AND (SELECT COUNT(*) FROM e2e_snapshots o WHERE o.res = s.res) > 1)`
		err := s.each(stale, func(r *sql.Rows) error {
			var name string
			if err := r.Scan(&name); err != nil {
				return err
			}
			add(name, "prune snapshots a version before v0.82 left behind a moved horizon")
			return nil
		})
		if err != nil {
			return nil, err
		}
		err = s.each(fmt.Sprintf(`SELECT n.name, r.name, s.jwe, v.id, v.kind, p.id FROM e2e_snapshots s JOIN resources r ON r.res = s.res JOIN namespaces n ON n.ns = r.ns
			JOIN revisions v ON v.seq = s.seq LEFT JOIN revisions p ON p.seq = v.parent_seq
			WHERE n.purged = 0 AND r.state <> %d`, statePurged), func(r *sql.Rows) error {
			var ns, name, jwe string
			var id, parent []byte
			var kind int
			if err := r.Scan(&ns, &name, &jwe, &id, &kind, &parent); err != nil {
				return err
			}
			want := ids.FromBytes(id).String()
			if kind == kindTombstone {
				want = ""
				if parent != nil {
					want = ids.FromBytes(parent).String()
				}
			}
			if !snapshotHeaderCurrent(jwe, ns, name, want) {
				add(ns, "a prune snapshot whose header binds another revision than §E.3.1's, or a pl or zip from before v0.63")
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}

	out := make([]EarlierDraftData, 0, len(found))
	for ns, what := range found {
		sort.Strings(what)
		out = append(out, EarlierDraftData{Namespace: ns, What: what})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Namespace < out[j].Namespace })
	return out, nil
}

// snapshotHeaderCurrent reports, from its protected header alone, whether
// a stored prune snapshot is §E.3.1's for revision id of resource name of
// ns, as a prune now checks it (checkSnapshot): pl exactly {ns, name, id},
// no zip, and kid naming ns. At a tombstone horizon id is the tombstone's
// parent.
func snapshotHeaderCurrent(jwe, ns, name, id string) bool {
	seg, _, ok := strings.Cut(jwe, ".")
	if !ok {
		return false
	}
	raw, err := base64.RawURLEncoding.DecodeString(seg)
	if err != nil {
		return false
	}
	v, err := jsonv.Parse(raw)
	if err != nil {
		return false
	}
	h, _ := v.(map[string]any)
	if _, zip := h["zip"]; zip || h == nil {
		return false
	}
	pl, _ := h["pl"].(map[string]any)
	kid, _ := h["kid"].(string)
	i := strings.LastIndexByte(kid, '#')
	if len(pl) != 3 || i <= 0 || kid[:i] != ns {
		return false
	}
	return pl["ns"] == ns && pl["name"] == name && pl["id"] == id
}

// schemaProbe reads a database at whatever migration its schema is.
type schemaProbe struct {
	db *sql.DB
	pg bool
}

// table reports whether the schema has table name.
func (s schemaProbe) table(name string) (bool, error) {
	var n int
	q := `SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = '` + name + `'`
	if s.pg {
		q = `SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = current_schema() AND table_name = '` + name + `'`
	}
	err := s.db.QueryRow(q).Scan(&n)
	return n > 0, err
}

// column reports whether table has column name.
func (s schemaProbe) column(table, name string) (bool, error) {
	var n int
	q := `SELECT COUNT(*) FROM pragma_table_info('` + table + `') WHERE name = '` + name + `'`
	if s.pg {
		q = `SELECT COUNT(*) FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = '` + table + `' AND column_name = '` + name + `'`
	}
	err := s.db.QueryRow(q).Scan(&n)
	return n > 0, err
}

// each runs q and calls f for each row.
func (s schemaProbe) each(q string, f func(*sql.Rows) error) error {
	rows, err := s.db.Query(q)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		if err := f(rows); err != nil {
			return err
		}
	}
	return rows.Err()
}

// markBlobSealings records that this version opened the database (the
// '~blobs-v0.89' marker of seal_counts), so blob sealings it stores are
// never taken for an earlier draft's (earlierDraftData).
func (e *Engine) markBlobSealings() error {
	_, err := e.db.Exec(`INSERT INTO seal_counts (ns, epoch, name, sealed, reserved) VALUES (0, 0, '~blobs-v0.89', 0, 0) ON CONFLICT (ns, epoch, name) DO NOTHING`)
	return err
}
