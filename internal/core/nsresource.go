package core

import (
	"context"

	"github.com/middle-management/patchlog/internal/grant"
	"github.com/middle-management/patchlog/internal/ids"
)

// HeadAt is the answer of GET /ns/{ns}/rev/{ns_id}/r/{name} (§7.4, v0.92):
// the namespace revision's /heads row for the name. State Live is a 302
// to Head; Tombstoned a 410 as at the tombstone's /rev/{id}, Head the
// tombstone and Last its parent; Purged a purge's 410; NotFound a 404, for
// a name without a row there and for a read the reader may not make,
// judged on the row's revision, which a resource URL answers as an id
// the resource doesn't have (§7, §C.2 item 5).
type HeadAt struct {
	State  State
	Head   string
	Last   string
	Public bool
}

// ResourceAt resolves name as of ns_id nsID of namespace ns, its own
// chain only: an ns_id of a base's chain, or of none, is 404 here (§7.4).
// In a branch, a name read through answers with the base's head as of the
// branch's at, under the branch (§7.6). It is one of the resource's URLs
// (§7 step 4, §C.5 The stream is metadata): the reader needs read on the
// resource, a partial reader of a namespace §7.9 covers included, and is
// answered in place; a reader judged per revision (readsByDoc) is judged
// on the row's revision, a purged resource with its rules on /doc set
// aside (purgedReadable), as at that revision's /rev/{id}.
func (e *Engine) ResourceAt(ctx context.Context, ns, nsID, name string, cred Credentials) (*HeadAt, error) {
	var out *HeadAt
	err := e.read(ctx, func(t *tx) error {
		n := t.nsByName(ns)
		if n == nil {
			return t.absentNS(ns, cred)
		}
		if n.purged {
			return t.purgedRead(n) // before every check (§8.5)
		}
		a, aerr := t.reader(n, cred, name)
		if aerr != nil {
			return aerr
		}
		out = &HeadAt{State: NotFound, Public: t.cachePublic(n)}
		id, perr := ids.Parse(nsID)
		seq, ok := t.nsLogSeq(n.id, id)
		if perr != nil || !ok {
			return nil
		}
		v := t.resolve(n, name, &seq)
		byDoc := t.readsByDoc(n, a)
		switch v.state {
		case Purged:
			if byDoc && !t.purgedReadable(a, n, name) {
				return nil
			}
			out.State = Purged
		case Live, Tombstoned:
			if byDoc && !t.mayReadRow(a, n, name, v.head) {
				return nil
			}
			out.State, out.Head = v.state, v.head.id.String()
			if v.state == Tombstoned && v.head.parentSeq.Valid {
				out.Last = t.revID(v.head.parentSeq.Int64).String()
			}
		}
		return nil
	})
	return out, err
}

// PurgedGrantShape is the request-shape refusal of the grant in
// Authorization, bearer, of a request to purged namespace ns (§8.5
// Answers afterwards, §C.2 item 1, v0.92): its 413 over grantSize or
// rulesPerGrant, or its 401 where it doesn't decode or its rules don't
// compile, which come before the namespace's 410 even where it was
// public, as every request-shape error does (§6.2). Anything else about
// the grant, its absence, an expiry, a namespace it doesn't name, a key
// nobody configured, is left to the 410: nothing is left to verify it
// against. nil for a namespace that isn't purged, whose own checks decide
// what an unusable grant gets (a public one ignores it, §7), and with
// authentication disabled.
func (e *Engine) PurgedGrantShape(ctx context.Context, ns, bearer string) error {
	if e.opt.AuthDisabled || bearer == "" || e.cachedGrant(bearer) != nil {
		return nil
	}
	_, err := grant.DecodeLimited(bearer, e.grantLimits())
	if err == nil {
		return nil
	}
	shape := grantLimit(err)
	if shape == nil {
		if shape = authErr(err); shape.Status != 401 {
			return nil
		}
	}
	purged := false
	if rerr := e.read(ctx, func(t *tx) error {
		n := t.nsByName(ns)
		purged = n != nil && n.purged
		return nil
	}); rerr != nil {
		return rerr
	}
	if !purged {
		return nil
	}
	return shape
}
