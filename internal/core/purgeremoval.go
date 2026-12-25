package core

// The removal of purged namespaces (§8.5).
//
// A namespace's rows may be many, and removing them all in the purge's own
// transaction would hold off every other write for as long (SQLite has one
// writer) and lose the work when the caller gives up. §8.5 lets the 204
// come first: the purge destroys the keys, deletes the archives, marks the
// namespace purged and queues it in purge_removals (purgeNSNow), and the
// leader removes the rest in short transactions (RemovePurged), between
// which other writes take their turn. The queue commits with the purge, so
// a restart carries on where the removal stopped.
//
// Meanwhile every request to the namespace is answered from its row, which
// says purged, as once its rows are gone. What looks across namespaces
// leaves out those in purge_removals: the copies of a schema revision
// (copyRows), the first entry of the deployment (firstEntrySQL), the
// pending uploads swept (SweepBlobs) and the keys in force at an upgrade
// (loadAudTransition). Its authors and grants stay until its last rows go
// (releaseShared).
//
// The purge's commit flushes what is cached by the rows' numbers
// (Engine.trims). Nothing reads the rows after it, so nothing caches them
// again, and the removal itself, which frees the numbers, flushes nothing.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"slices"
	"time"
)

const (
	// removalRows is how many rows of a table one step removes at most,
	// and removalBytes how many of blob_bytes, whose rows may be large.
	removalRows  = 200
	removalBytes = 10
	// defaultRemovalTurn is how long a removal's transaction takes further
	// steps, so roughly how long another write waits for it.
	defaultRemovalTurn = 20 * time.Millisecond
)

// notRemoving is a condition leaving out the namespaces being removed.
func notRemoving(col string) string { return col + ` NOT IN (SELECT ns FROM purge_removals)` }

// firstEntrySQL reads the created time of the deployment's first namespace
// entry.
var firstEntrySQL = `SELECT MIN(` + nsLogCreated + `) FROM ns_log l WHERE l.seq = (SELECT MIN(seq) FROM ns_log WHERE ` + notRemoving("ns") + `)`

// RemovePurged removes what is left of purged namespaces and returns how
// many it finished. One it can't remove doesn't keep it from the others.
func (e *Engine) RemovePurged(ctx context.Context) (int, error) {
	// Newest first: a branch's rows refer to its base's, which is older.
	var due []int64
	if err := e.read(ctx, func(t *tx) error {
		due = t.int64s(`SELECT ns FROM purge_removals ORDER BY ns DESC`)
		return nil
	}); err != nil {
		return 0, err
	}
	n := 0
	var errs []error
	for _, ns := range due {
		for done := false; !done; {
			if err := e.jobStep(ctx); err != nil {
				return n, errors.Join(append(errs, err)...)
			}
			err := e.update(ctx, func(t *tx) error {
				done = t.removeTurn(ns)
				return nil
			})
			if err != nil {
				errs = append(errs, fmt.Errorf("namespace %d: %w", ns, err))
				break
			}
			if done {
				n++
			}
		}
	}
	return n, errors.Join(errs...)
}

// removeTurn takes steps of the removal of namespace ns until e.removalTurn
// has passed, and reports whether nothing is left of it.
func (t *tx) removeTurn(ns int64) bool {
	t.nsByIDLocked(ns, lockExclusive)
	if len(t.int64s(`SELECT ns FROM purge_removals WHERE ns = ?`, ns)) == 0 {
		return true // another caller finished it
	}
	t.wrote()
	for start := time.Now(); t.removeStep(ns); {
		if time.Since(start) >= t.e.removalTurn {
			return false
		}
	}
	// The last rows that refer to its authors and grants are gone.
	t.releaseShared(ns)
	if t.e.pg {
		// The other instances forget the authors collected (tailer.go).
		_, err := t.Exec(`UPDATE namespaces SET purged_xid = pg_current_xact_id() WHERE ns = ?`, ns)
		t.must(err)
	}
	_, err := t.Exec(`DELETE FROM purge_removals WHERE ns = ?`, ns)
	t.must(err)
	return true
}

// removeStep removes some rows of namespace ns, and reports whether it
// found any: a bounded number, those that refer to others before them (the
// foreign keys, and §8.5's numbers "given again only once nothing kept
// refers to them").
func (t *tx) removeStep(ns int64) bool {
	del := func(q string, args ...any) int64 {
		res, err := t.execLong(q, args...)
		t.must(err)
		n, err := res.RowsAffected()
		t.must(err)
		return n
	}
	in := func(col string) string { return t.e.inArray(col, "bigint") }

	if del(`DELETE FROM sealed WHERE (ns, kind, key) IN (SELECT ns, kind, key FROM sealed WHERE ns = ? LIMIT ?)`, ns, removalRows) > 0 {
		return true
	}
	if t.delFiles(`DELETE FROM blob_epochs WHERE (ns, name, bid, epoch) IN (SELECT ns, name, bid, epoch FROM blob_epochs WHERE ns = ? LIMIT ?) RETURNING file`, ns, removalBytes) > 0 {
		return true
	}

	// The log, and the heads its entries set.
	if seqs := t.int64s(`SELECT seq FROM ns_log WHERE ns = ? ORDER BY seq LIMIT ?`, ns, removalRows); len(seqs) > 0 {
		del(`DELETE FROM head_history WHERE `+in("ns_seq"), t.e.arrayArg(seqs))
		del(`DELETE FROM ns_log WHERE `+in("seq"), t.e.arrayArg(seqs))
		return true
	}

	// The resources, some at a time: what they hold, then themselves.
	if res := t.int64s(`SELECT res FROM resources WHERE ns = ? ORDER BY res LIMIT ?`, ns, removalRows); len(res) > 0 {
		of := t.e.arrayArg(res)
		if del(`DELETE FROM blob_refs WHERE (res, bid, from_seq) IN (SELECT res, bid, from_seq FROM blob_refs WHERE `+in("res")+` LIMIT ?)`, of, removalRows) > 0 {
			return true
		}
		if t.delAttachments(`DELETE FROM blob_pending WHERE (res, bid, uploader) IN (SELECT res, bid, uploader FROM blob_pending WHERE `+in("res")+` LIMIT ?) RETURNING owner, hash`, of) > 0 {
			return true
		}
		if t.delAttachments(`DELETE FROM blobs WHERE (res, bid) IN (SELECT res, bid FROM blobs WHERE `+in("res")+` LIMIT ?) RETURNING owner, hash`, of) > 0 {
			return true
		}
		// Their own bytes, encrypted under the keys the purge destroyed.
		if t.delFiles(`DELETE FROM blob_bytes WHERE (owner, hash) IN (SELECT owner, hash FROM blob_bytes WHERE `+in("owner")+` LIMIT ?) RETURNING file`, of, removalBytes) > 0 {
			return true
		}
		if seqs := t.int64s(`SELECT seq FROM revisions WHERE `+in("res")+` LIMIT ?`, of, removalRows); len(seqs) > 0 {
			for _, table := range []string{"snapshots", "e2e_snapshots", "rev_epochs", "revisions"} {
				del(`DELETE FROM `+table+` WHERE `+in("seq"), t.e.arrayArg(seqs))
			}
			return true
		}
		del(`DELETE FROM heads WHERE `+in("res"), of)
		del(`DELETE FROM resources WHERE `+in("res"), of)
		return true
	}

	if del(`DELETE FROM ns_config WHERE seq IN (SELECT seq FROM ns_config WHERE ns = ? LIMIT ?)`, ns, removalRows) > 0 {
		return true
	}
	if del(`DELETE FROM e2e_epochs WHERE (ns, epoch) IN (SELECT ns, epoch FROM e2e_epochs WHERE ns = ? LIMIT ?)`, ns, removalRows) > 0 {
		return true
	}
	if t.e.pg && del(`DELETE FROM blob_uploaders WHERE (ns, uploader) IN (SELECT ns, uploader FROM blob_uploaders WHERE ns = ? LIMIT ?)`, ns, removalRows) > 0 {
		return true
	}
	const named = `ns = (SELECT name FROM namespaces WHERE ns = ?)`
	if del(`DELETE FROM filtered_views WHERE (ns, view) IN (SELECT ns, view FROM filtered_views WHERE `+named+` LIMIT ?)`, ns, removalRows) > 0 {
		return true
	}
	if del(`DELETE FROM filtered_view_exps WHERE (ns, view, exp) IN (SELECT ns, view, exp FROM filtered_view_exps WHERE `+named+` LIMIT ?)`, ns, removalRows) > 0 {
		return true
	}
	return del(`DELETE FROM filtered_served WHERE `+named, ns) > 0
}

// delFiles runs q, a DELETE returning the deleted rows' files, which go
// once the transaction commits. It returns how many rows it deleted.
func (t *tx) delFiles(q string, args ...any) int {
	rows, err := t.Query(q, args...)
	t.must(err)
	defer rows.Close()
	n := 0
	for ; rows.Next(); n++ {
		var f sql.NullString
		t.must(rows.Scan(&f))
		t.dropFile(f.String)
	}
	t.must(rows.Err())
	return n
}

// delAttachments runs q, a DELETE of attachments or pending uploads
// returning their owner and hash, and deletes the shared bytes nothing
// names any more. It returns how many rows it deleted.
func (t *tx) delAttachments(q string, of any) int {
	rows, err := t.Query(q, of, removalRows)
	t.must(err)
	n := 0
	var shared []string
	for ; rows.Next(); n++ {
		var owner int64
		var hash []byte
		t.must(rows.Scan(&owner, &hash))
		if owner == 0 {
			shared = append(shared, string(hash))
		}
	}
	t.must(rows.Err())
	rows.Close()
	// In order, as the rows are locked (gcBytes).
	slices.Sort(shared)
	for _, h := range slices.Compact(shared) {
		t.gcBytes(0, []byte(h))
	}
	return n
}

// removalLoop runs RemovePurged on the leader at once, after each purge of
// this instance, and every interval, until Close.
func (e *Engine) removalLoop(interval time.Duration) {
	defer e.bg.Done()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		<-e.stop
		cancel()
	}()
	tk := time.NewTicker(interval)
	defer tk.Stop()
	for {
		if e.leader(ctx) {
			if _, err := e.RemovePurged(leaderJob(ctx)); err != nil && ctx.Err() == nil {
				log.Printf("removing purged namespaces: %v", err)
			}
		}
		select {
		case <-e.stop:
			return
		case <-e.removeDue:
		case <-tk.C:
		}
	}
}
