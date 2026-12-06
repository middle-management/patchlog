package client

import (
	"context"
	"math/rand/v2"
	"time"
)

// Backoff tunes AppendLatest. The zero value is the default.
type Backoff struct {
	// Base is the ceiling of the wait after the first lost race; it
	// doubles with each further loss in a row, up to Max. Defaults: 2 ms
	// and 16 ms. The wait itself is random between zero and the ceiling
	// (full jitter), so writers that lost together don't retry together.
	//
	// Max trades wasted requests against fairness. A writer that just won
	// holds the newest head and waits for nothing, so the longer the
	// losers wait, the more often it wins again: with writers that never
	// pause, a Max of 250 ms left one of 8 writers doing more than half the
	// appends and another none, while 16 ms gave every writer a share at about
	// half the 412s of retrying at once (docs/CAPACITY.md).
	Base, Max time.Duration
	// MaxAttempts bounds the appends tried (default 50); the last refusal
	// is returned once it is reached.
	MaxAttempts int
	// OnRetry, if set, is told each refusal that is retried: a 412 (or a
	// 429).
	OnRetry func(err error)
}

// AppendLatest appends to ns/name the patch set build returns for the
// current head, and when another writer got there first (412) tries
// again on the head the refusal names (§7.2), without reading the head
// again, after a short random wait that grows with each loss in a row.
// A 429 waits its Retry-After, reads the head again and doesn't count as
// a loss.
//
// head is the head the caller last saw; "" reads it first. build is
// called once per attempt with the head the attempt is made on: return
// the same patch set for a change that doesn't depend on the document (a
// counter's replace, an array append), or read the document at that head
// and build the change anew. An error from build ends the call.
//
// Writers contending for one document can't all succeed at once: every
// append needs the head the one before it made (§7.2: writes are never
// unconditional). Retrying at once makes it worse, since everyone who
// lost fires at the same new head; the wait spreads them out.
func (c *Client) AppendLatest(ctx context.Context, ns, name, head string, b Backoff, build func(head string) (any, error), opts ...WriteOption) (*WriteResult, error) {
	if b.Base <= 0 {
		b.Base = 2 * time.Millisecond
	}
	if b.Max <= 0 {
		b.Max = 16 * time.Millisecond
	}
	if b.MaxAttempts <= 0 {
		b.MaxAttempts = 50
	}
	if head == "" {
		h, err := c.Head(ctx, ns, name)
		if err != nil {
			return nil, err
		}
		head = h.ID
	}
	losses := 0
	for attempt := 1; ; attempt++ {
		patches, err := build(head)
		if err != nil {
			return nil, err
		}
		res, err := c.Append(ctx, ns, name, head, patches, opts...)
		if err == nil {
			return res, nil
		}
		ae, ok := AsAPIError(err)
		if ok && ae.Status == 412 && attempt == 1 {
			// Only the first send can have been written already, by an
			// earlier call whose answer was lost: past the retry lookup's
			// reach, its retry is a 412 (§7.2). Every later attempt's
			// answer was read.
			if w, landed, lerr := c.landed(ctx, ns, name, head, patches, ae.Head()); lerr != nil {
				return nil, lerr
			} else if landed {
				return w, nil
			}
		}
		if !ok || attempt >= b.MaxAttempts {
			return nil, err
		}
		var wait time.Duration
		switch ae.Status {
		case 412:
			losses++
			if h := ae.Head(); h != "" {
				head = h
			} else {
				hd, herr := c.Head(ctx, ns, name)
				if herr != nil {
					return nil, herr
				}
				head = hd.ID
			}
			ceiling := b.Base << min(losses-1, 20)
			if ceiling > b.Max || ceiling <= 0 {
				ceiling = b.Max
			}
			wait = time.Duration(rand.Int64N(int64(ceiling) + 1))
		case 429:
			wait = ae.RetryAfter
			if wait <= 0 {
				wait = 100 * time.Millisecond
			}
		default:
			return nil, err
		}
		if b.OnRetry != nil {
			b.OnRetry(err)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(wait):
		}
		if ae.Status == 429 {
			// The head moved on while this writer waited for a token, and
			// a 412 would spend the token it waited for (reads draw none).
			hd, herr := c.Head(ctx, ns, name)
			if herr != nil {
				return nil, herr
			}
			head = hd.ID
		}
	}
}

// landed reports whether patches, sent on parent ("" for a create), were
// written by this client though the server answered 412 with head (§3.3,
// §7.2, TOOLS §11): whether the entry right after parent on head's log is
// the id they produce there, written by the client's principal. A retry
// the retry lookup no longer reaches is answered as a new write, a 412
// once the write moved the head on, so a client checks this before it
// rebases, or it applies the same change twice. The principal is checked
// too: another writer's identical set on the same head has the same id,
// and the client's own is then still to be written. Where the entry
// doesn't say who wrote it (served sealed), the id decides. The result
// stands for the write: Status 200, as an idempotent retry's, and ID the
// revision; the server didn't name its namespace entry, so NSID is "". A
// head the 412 doesn't name is read. Only a 404, parent not on head's
// log, means not written; any other refusal of the read is returned.
func (c *Client) landed(ctx context.Context, ns, name, parent string, patches any, head string) (*WriteResult, bool, error) {
	want, err := ExpectedRevision(parent, patches)
	if err != nil {
		return nil, false, err
	}
	if head == "" {
		h, err := c.Head(ctx, ns, name)
		if err != nil {
			return nil, false, err
		}
		if h.State != Live && h.State != Tombstoned {
			return nil, false, nil
		}
		head = h.ID
	}
	// One page of the range after parent up to head: its first entry is
	// the one written on parent (§7.1).
	es, _, err := c.LogPage(ctx, ns, name, head, parent)
	if err != nil {
		if ae, api := AsAPIError(err); api && ae.Status == 404 {
			return nil, false, nil
		}
		return nil, false, err
	}
	if len(es) == 0 || es[0].ID != want {
		return nil, false, nil
	}
	if mine, err := c.wroteEntry(ctx, es[0]); err != nil || !mine {
		return nil, false, err
	}
	return &WriteResult{Status: 200, ID: want}, true, nil
}

// wroteEntry reports whether e was written by the client's principal
// (Principal), as §7.2's retry lookup judges it (TOOLS §11, v0.93): the
// root sub and kid of the grant it records, or, while authentication is
// disabled, its author. Under grants an entry without a grant (written
// while authentication was disabled) is no one's. An entry that names
// neither, as one served sealed, counts as the client's.
func (c *Client) wroteEntry(ctx context.Context, e LogEntry) (bool, error) {
	if e.Grant == nil && e.Author == "" {
		return true, nil
	}
	sub, kid, err := c.Principal(ctx)
	if err != nil {
		return false, err
	}
	if e.Grant != nil {
		return e.Grant.Sub == sub && e.Grant.Kid == kid, nil
	}
	root, err := c.Root(ctx)
	if err != nil {
		return false, err
	}
	return root.AuthDisabled() && e.Author == sub, nil
}
