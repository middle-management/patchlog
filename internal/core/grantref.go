package core

// Grant references of namespace entries (§5, §7.4). Each entry written on
// a request stores the id of the grant it was written under
// (ns_log.grant_id, D.2), and the log serves it as
// "grant": { "id", "sub", "kid" }: the grant id in text form (§C.3, §3.2)
// and its root sub and kid, read from the stored grant. Merge tools and the
// janitor match the root sub and kid against merge.authors (§F.3, §F.6).
//
// Entries written on a request while authentication is disabled (§1)
// serve "grant": null instead (ns_log.no_auth, tx.noAuth), which merge
// tools and the janitor match on the author alone while GET / says
// "auth": "disabled". Entries the server writes itself (propagated purges,
// retention's prunes, rotations) serve no grant at all.
// Neither do entries written before grant references (v0.38), which
// stored nothing to tell them from the server's own.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sync"

	"github.com/middle-management/patchlog/internal/grant"
	"github.com/middle-management/patchlog/internal/ids"
)

// grantRoot is the root sub and kid of a stored grant.
type grantRoot struct{ sub, kid string }

// grantRootCache caches grantRoot by grant id. A grant id determines the
// root block (§C.3), so an entry never goes stale; the cache is bounded by
// starting over when it is full.
type grantRootCache struct {
	mu sync.Mutex
	m  map[ids.ID]grantRoot
}

const grantRootMax = 4096

func (c *grantRootCache) get(id ids.ID) (grantRoot, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	r, ok := c.m[id]
	return r, ok
}

// reset forgets every cached root, after a purge removed stored grants
// (collectShared): their subjects stay in no cache either.
func (c *grantRootCache) reset() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.m = nil
}

func (c *grantRootCache) put(id ids.ID, r grantRoot) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil || len(c.m) >= grantRootMax {
		c.m = map[ids.ID]grantRoot{}
	}
	c.m[id] = r
}

// grantRef is the grant reference a namespace entry serves for the grant
// stored under id (§7.4). The root sub and kid are stored in plaintext next
// to the grant (storeGrantBlocks; fillGrantRoots for rows stored before
// them), so reading a log never needs the key store. It is nil if the
// grant isn't stored or its root couldn't be read, which a server that
// stores every grant it records never sees: the entry then serves no
// grant, and counts for no one's merge.authors.
func (t *tx) grantRef(id []byte) map[string]any {
	gid := ids.FromBytes(id)
	r, ok := t.e.grantRoots.get(gid)
	if !ok {
		var sub, kid sql.NullString
		err := t.QueryRow(`SELECT root_sub, root_kid FROM grants WHERE id = ?`, id).Scan(&sub, &kid)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		t.must(err)
		if !sub.Valid {
			return nil
		}
		r = grantRoot{sub: sub.String, kid: kid.String}
		t.e.grantRoots.put(gid, r)
	}
	return map[string]any{"id": gid.String(), "sub": r.sub, "kid": r.kid}
}

// fillGrantRoots stores, once, the root sub and kid of the grants stored
// before they were (root_sub NULL), a data migration of this version's
// first Open: grantRef reads them from the row alone. A grant encrypted at
// rest is opened with the deployment key of grants (§E.1); one whose
// blocks don't parse keeps none, and serves no grant reference. A marker
// row of seal_counts (namespace 0) says it ran.
func (e *Engine) fillGrantRoots(ctx context.Context) error {
	return e.update(ctx, func(t *tx) error {
		res, err := t.Exec(`INSERT INTO seal_counts (ns, epoch, name, sealed, reserved) VALUES (0, 0, '~grant-roots', 0, 0) ON CONFLICT (ns, epoch, name) DO NOTHING`)
		t.must(err)
		if n, err := res.RowsAffected(); err != nil || n == 0 {
			return err
		}
		rows, err := t.Query(`SELECT id, blocks FROM grants WHERE root_sub IS NULL`)
		t.must(err)
		type row struct{ id, blocks []byte }
		var todo []row
		for rows.Next() {
			var r row
			t.must(rows.Scan(&r.id, &r.blocks))
			todo = append(todo, r)
		}
		rows.Close()
		for _, r := range todo {
			blocks := r.blocks
			if isSealed(string(blocks)) {
				plain, err := openRow(t.dek(grantsDEK, false), grantAAD(r.id), blocks)
				if err != nil {
					return fmt.Errorf("the stored grant %s does not decrypt: %w", ids.FromBytes(r.id), err)
				}
				blocks = plain
			}
			g, err := grant.ParseStoredBlock(blocks)
			if err != nil || len(g.Blocks) == 0 {
				continue
			}
			_, err = t.Exec(`UPDATE grants SET root_sub = ?, root_kid = ? WHERE id = ?`, g.Blocks[0].Sub, g.Blocks[0].Kid, r.id)
			t.must(err)
		}
		return nil
	})
}
