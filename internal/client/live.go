package client

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/middle-management/patchlog/internal/jsonv"
	"github.com/middle-management/patchlog/internal/seal"
)

// LongPollResult is one answer of a long-poll read (§7.7).
type LongPollResult struct {
	Entries []NSEntry // oldest first; empty on timeout
	// Since is the next since: X-Namespace-Revision, the last entry
	// returned, or the request's since on timeout. In a filtered log
	// (§7.9) it names the newest entry scanned, visible or not, on a
	// timeout too, so a follower moves past hidden entries.
	Since   string
	Cursor  string // X-Cursor, to echo in the next request
	Timeout bool   // 204: no entry arrived within the interval
	// FilteredAt names the log the answer came from: NS, and View, the
	// view of a partial reader's filtered log (§7.9, auto.go), "" for the
	// unfiltered log. Filtered() reports the former, whose entries
	// aren't chain-verifiable (§10). A long-poll has no at.
	FilteredAt
}

// LongPoll waits for namespace entries after since (§7.7). Echo the
// returned Cursor and Since in the next call. It returns at once when
// entries exist, and otherwise at the server's interval boundary with
// Timeout set; without a cursor, or with one behind the server's, at once.
// Errors are as for NSLog (404 since not in chain, …). A cursor more than
// an hour's worth of intervals behind or ahead of the server's, after a
// long pause or a clock change, is 400 bad_input (IsBadInput): poll again
// once without it, as a follower does.
//
// A partial reader (§7.9, auto.go) waits on its view's filtered log
// instead, /ns/{ns}/view/{view}/log?live=long-poll: redirected there in a
// namespace that isn't public, through the view the client remembers in a
// public one. The result says so (Filtered()). Only visible entries
// answer 200 or end a wait, so an interval with none ends 204, whose
// X-Namespace-Revision, the newest entry scanned, becomes Since even when
// it is hidden; a since naming a hidden entry is accepted. Filtered logs
// carry no branch entries: a follower learns of branches from Branches
// (§10). WithUnfilteredOnly makes the redirect a *FilteredError.
func (c *Client) LongPoll(ctx context.Context, ns, since, cursor string) (*LongPollResult, error) {
	if err := checkNS(ns); err != nil {
		return nil, err
	}
	res, _, err := autoRead(ctx, c, ns, c.unfilteredOnly, func(follow bool) (*LongPollResult, FilteredAt, bool, error) {
		r, err := c.longPoll(ctx, "/ns/"+ns+"/log", since, cursor, true)
		if err != nil {
			return nil, FilteredAt{}, false, err
		}
		if r.status == 302 {
			view, _, rerr := c.filteredRedirect(r, ns, "log", false)
			switch {
			case rerr != nil:
				return nil, FilteredAt{}, false, r.apiError()
			case !follow:
				return nil, FilteredAt{}, false, &FilteredError{NS: ns, View: view, Err: r.apiError()}
			}
			res, err := c.viewLongPoll(ctx, ns, view, since, cursor)
			if err != nil {
				return nil, FilteredAt{}, false, err
			}
			return res, res.FilteredAt, false, nil
		}
		res, err := c.nsLongPollResult(ctx, ns, "", since, r)
		if err != nil {
			return nil, FilteredAt{}, shared(r), err
		}
		return res, res.FilteredAt, shared(r), nil
	}, func(view string) (*LongPollResult, FilteredAt, error) {
		res, err := c.viewLongPoll(ctx, ns, view, since, cursor)
		if err != nil {
			return nil, FilteredAt{}, err
		}
		return res, res.FilteredAt, nil
	})
	return res, err
}

// viewLongPoll is LongPoll on the filtered log of view, /ns/{ns}/view/
// {view}/log?live=long-poll (§7.9 Long-poll, §7.7).
func (c *Client) viewLongPoll(ctx context.Context, ns, view, since, cursor string) (*LongPollResult, error) {
	if err := checkID("view", view); err != nil {
		return nil, err
	}
	r, err := c.longPoll(ctx, "/ns/"+ns+"/view/"+view+"/log", since, cursor, false)
	if err != nil {
		return nil, err
	}
	return c.nsLongPollResult(ctx, ns, view, since, r)
}

// nsLongPollResult reads a namespace long-poll answer r (200 or 204) to
// since, of the filtered log of view, or the unfiltered one for "".
func (c *Client) nsLongPollResult(ctx context.Context, ns, view, since string, r *response) (*LongPollResult, error) {
	var err error
	res := &LongPollResult{Since: r.header.Get("X-Namespace-Revision"), Cursor: r.header.Get("X-Cursor"), FilteredAt: FilteredAt{NS: ns, View: view}}
	if r.status == 204 {
		res.Timeout = true
		if res.Since == "" {
			res.Since = since
		}
		return res, nil
	}
	body := r.value()
	switch {
	case view != "":
		// A filtered answer: sealed, under the view's K_view, bound to
		// [since, the newest entry scanned] (§7.9 Sealed namespaces).
		if body, err = c.filteredBody(ctx, r, ns, func() (any, error) {
			return c.openFiltered(ctx, ns, view, string(r.body), fixedPL(seal.RangePL(ns, since, res.Since)))
		}); err != nil {
			return nil, err
		}
	case isJOSE(r):
		if body, err = c.openRange(ctx, ns, since, res.Since, string(r.body)); err != nil {
			return nil, fmt.Errorf("client: namespace log %s: %w", ns, err)
		}
	}
	res.Entries, err = parseNSLog(body, r.path)
	if err != nil {
		return nil, err
	}
	if res.Since == "" && len(res.Entries) > 0 {
		res.Since = res.Entries[len(res.Entries)-1].ID
	}
	return res, nil
}

// ResourceLongPollResult is one answer of a resource long-poll read.
type ResourceLongPollResult struct {
	Entries []LogEntry
	Since   string
	Cursor  string
	Timeout bool
}

// ResourceLongPoll waits for resource log entries after since (§7.7), as
// LongPoll does; a resource with no entries waits as for an empty since.
func (c *Client) ResourceLongPoll(ctx context.Context, ns, name, since, cursor string) (*ResourceLongPollResult, error) {
	if err := checkRes(ns, name); err != nil {
		return nil, err
	}
	r, err := c.longPoll(ctx, "/r/"+ns+"/"+name+"/log", since, cursor, false)
	if err != nil {
		return nil, err
	}
	res := &ResourceLongPollResult{Since: r.header.Get("X-Revision"), Cursor: r.header.Get("X-Cursor")}
	if r.status == 204 {
		res.Timeout = true
		if res.Since == "" {
			res.Since = since
		}
		return res, nil
	}
	res.Entries, err = c.openLog(ctx, ns, name, since, res.Since, r)
	if err != nil {
		return nil, err
	}
	if res.Since == "" && len(res.Entries) > 0 {
		res.Since = res.Entries[len(res.Entries)-1].ID
	}
	return res, nil
}

// IsBadInput reports a 400 bad_input: a request-shape error (§12.1), such
// as a long-poll cursor more than an hour's worth of intervals behind or
// ahead of the server's (§7.7), after which a follower polls again without
// the cursor.
func IsBadInput(err error) bool { return statusIs(err, 400, "bad_input") }

// longPoll asks path?live=long-poll with since and cursor, answered 200
// or 204, or, with redirect, also a 302 the caller reads.
func (c *Client) longPoll(ctx context.Context, path, since, cursor string, redirect bool) (*response, error) {
	if err := checkOptID("since", since); err != nil {
		return nil, err
	}
	q := url.Values{"live": {"long-poll"}}
	if since != "" {
		q.Set("since", since)
	}
	if cursor != "" {
		q.Set("cursor", cursor)
	}
	r, err := c.do(ctx, "GET", path, q, nil)
	if err != nil {
		return nil, err
	}
	if r.status != 200 && r.status != 204 && (r.status != 302 || !redirect) {
		return nil, r.apiError()
	}
	return r, nil
}

// Event is one server-sent event.
type Event struct {
	Type string // the entry's kind (namespace streams) or revision/tombstone/purge/prune
	// ID is the event's id: field, the entry's id; a resource stream's
	// purge and prune events have none (§7.3).
	ID   string
	Data any // parsed data (jsonv model); decrypted in a sealed namespace
	// JWE is the data as served in a sealed namespace (Addendum E.2).
	JWE string
}

// NSEvents streams namespace entries after since over SSE (§7.4) and calls
// fn for each, in order, until ctx is done, the stream ends, or fn returns
// an error (which NSEvents returns). A clean end of stream returns nil;
// callers usually reconnect from the last id they processed.
//
// A partial reader of a namespace the origin filters (§7.9) is
// redirected to /ns/{ns}/view/{view}/events, which NSEvents doesn't follow, as
// a client made WithUnfilteredOnly's LongPoll doesn't: it returns the 302
// as a *FilteredError naming view, and a caller that accepts a filtered
// log streams it with FilteredNSEvents, or long-polls with LongPoll.
func (c *Client) NSEvents(ctx context.Context, ns, since string, fn func(NSEntry) error) error {
	if err := checkNS(ns); err != nil {
		return err
	}
	redirected := func(r *response) error { return c.filteredError(r, ns, "events") }
	return c.nsEvents(ctx, ns, "/ns/"+ns+"/events", since, redirected, fn)
}

// FilteredNSEvents streams, as NSEvents does, the entries after since of
// the filtered log of view, /ns/{ns}/view/{view}/events (§7.9 Events, §7.3):
// only visible entries, judged again with each read check the stream
// repeats; since may name a hidden entry. As for a filtered LongPoll, branch
// entries never appear, and a change of visibility writes no entry (§10).
func (c *Client) FilteredNSEvents(ctx context.Context, ns, view, since string, fn func(NSEntry) error) error {
	if err := checkNS(ns); err != nil {
		return err
	}
	if err := checkID("view", view); err != nil {
		return err
	}
	return c.eventsAt(ctx, "/ns/"+ns+"/view/"+view+"/events", since, nil, func(ev Event) error {
		if ev.JWE != "" {
			// Sealed: one JWE per event under the view's K_view, bound to
			// { ns, view, event: id } (§7.9 Sealed namespaces, §E.2.2).
			v, err := c.openFiltered(ctx, ns, view, ev.JWE, fixedPL(seal.NamespaceEventPL(ns, ev.ID)))
			if err != nil {
				return fmt.Errorf("client: event %s: %w", ev.ID, err)
			}
			ev.Data = v
		} else if held := c.levels.held(ns); held == "sealed" || held == "e2e" {
			return fmt.Errorf("client: event %s in the clear in a namespace this client holds as %s (§7.9): %w", ev.ID, held, ErrLevelLowered)
		}
		e, err := ParseNSEntry(ev.Data)
		if err != nil {
			return err
		}
		if ev.JWE != "" && e.ID != ev.ID {
			return fmt.Errorf("client: event %s carries entry %s: %w", ev.ID, e.ID, seal.ErrMismatch)
		}
		return fn(e)
	})
}

// nsEvents streams the namespace events at path, a 302 being the error
// redirected gives when it is set.
func (c *Client) nsEvents(ctx context.Context, ns, path, since string, redirected func(*response) error, fn func(NSEntry) error) error {
	return c.eventsAt(ctx, path, since, redirected, func(ev Event) error {
		if ev.JWE != "" {
			// One entry per event, under K_n with the event's own pl,
			// {ns, event: id}, compared in full; the plaintext is the
			// entry object itself (§E.2.2). The range form sealed before
			// v0.82, {ns, range: [prev, id]}, is refused: there is no
			// fallback.
			v, err := c.openNSEvent(ctx, ns, ev.ID, ev.JWE)
			if err != nil {
				return fmt.Errorf("client: event %s: %w", ev.ID, err)
			}
			if _, ok := v.(map[string]any); !ok {
				return fmt.Errorf("client: event %s: sealed data is not an entry object (§E.2.2): %w", ev.ID, seal.ErrMismatch)
			}
			ev.Data = v
		}
		e, err := ParseNSEntry(ev.Data)
		if err != nil {
			return err
		}
		if ev.JWE != "" && e.ID != ev.ID {
			return fmt.Errorf("client: event %s carries entry %s: %w", ev.ID, e.ID, seal.ErrMismatch)
		}
		return fn(e)
	})
}

// ResourceEvents streams a resource's events after since over SSE (§7.3):
// revision and tombstone events, whose Data is the resource log entry and
// ID its id, and purge and prune events, whose Data is the namespace entry
// that records them, without id and prev, and which have no ID. A stream
// ends after its purge event. To resume, pass the ID of the last revision
// or tombstone event as since. In a sealed namespace a purge or prune
// event opens only as §E.2.2 seals it, under the resource's K_r with pl
// {ns, name, kind}; the namespace range form of servers before v0.73 is a
// mismatch.
func (c *Client) ResourceEvents(ctx context.Context, ns, name, since string, fn func(Event) error) error {
	if err := checkRes(ns, name); err != nil {
		return err
	}
	return c.events(ctx, "/r/"+ns+"/"+name+"/events", since, func(ev Event) error {
		if ev.JWE == "" {
			if m, ok := ev.Data.(map[string]any); ok && (ev.Type == "purge" || ev.Type == "prune") {
				ev.ID, ev.Data = "", withoutIDPrev(m)
			}
			return fn(ev)
		}
		if h, err := seal.ParseHeader(ev.JWE); err == nil && h.PL["view"] != nil {
			// A partial reader's, filtered: under its view's K_view, the
			// unfiltered form's pl with view, a hidden event's kind
			// "hidden"; a revision shown with patches is its stored JWE
			// under its K_log (§7.9 Sealed namespaces, §E.2.2).
			return c.filteredResourceEvent(ctx, ns, name, ev, fn)
		}
		switch ev.Type {
		case "revision", "tombstone":
			e, err := c.openEntry(ctx, ns, name, ev.JWE)
			if err != nil {
				return fmt.Errorf("client: event %s: %w", ev.ID, err)
			}
			if e.ID != ev.ID {
				return fmt.Errorf("client: event %s carries entry %s: %w", ev.ID, e.ID, seal.ErrMismatch)
			}
			ev.Data = e.Raw
		case "purge", "prune":
			m, err := c.openResourceEvent(ctx, ns, name, ev)
			if err != nil {
				return err
			}
			if m["kind"] != ev.Type || m["resource"] != name {
				return fmt.Errorf("client: %s event carries a %v entry of %v: %w", ev.Type, m["kind"], m["resource"], seal.ErrMismatch)
			}
			ev.ID, ev.Data = "", withoutIDPrev(m)
		default:
			return fmt.Errorf("client: sealed event of type %q", ev.Type)
		}
		return fn(ev)
	})
}

// filteredResourceEvent opens ev, a partial reader's sealed event of
// ns/name (ResourceEvents), and calls fn with its data in the clear.
func (c *Client) filteredResourceEvent(ctx context.Context, ns, name string, ev Event, fn func(Event) error) error {
	var pl seal.PL
	switch ev.Type {
	case "revision", "tombstone", "hidden":
		kind := ev.Type
		if kind == "revision" {
			kind = seal.KindRev
		}
		pl = seal.ResourcePL(ns, name, ev.ID, kind)
	case "purge", "prune":
		pl = seal.ResourceEventPL(ns, name, ev.Type)
	default:
		return fmt.Errorf("client: sealed event of type %q", ev.Type)
	}
	body, err := c.openFiltered(ctx, ns, "", ev.JWE, fixedPL(pl))
	if err != nil {
		return fmt.Errorf("client: %s event: %w", ev.Type, err)
	}
	if s, ok := body.(string); ok {
		e, err := c.openEntry(ctx, ns, name, s)
		if err != nil {
			return fmt.Errorf("client: event %s: %w", ev.ID, err)
		}
		if e.ID != ev.ID {
			return fmt.Errorf("client: event %s carries entry %s: %w", ev.ID, e.ID, seal.ErrMismatch)
		}
		ev.Data = e.Raw
		return fn(ev)
	}
	m, ok := body.(map[string]any)
	if !ok {
		return fmt.Errorf("client: %s event: %w", ev.Type, seal.ErrMismatch)
	}
	if ev.Type == "purge" || ev.Type == "prune" {
		if m["kind"] != ev.Type || m["resource"] != name {
			return fmt.Errorf("client: %s event carries a %v entry of %v: %w", ev.Type, m["kind"], m["resource"], seal.ErrMismatch)
		}
		ev.ID, ev.Data = "", withoutIDPrev(m)
		return fn(ev)
	}
	if m["id"] != ev.ID {
		return fmt.Errorf("client: event %s carries entry %v: %w", ev.ID, m["id"], seal.ErrMismatch)
	}
	ev.Data = m
	return fn(ev)
}

// openResourceEvent opens a sealed purge or prune event ev of resource name.
func (c *Client) openResourceEvent(ctx context.Context, ns, name string, ev Event) (map[string]any, error) {
	// The namespace entry that records it, without id and prev, sealed
	// under the resource's K_r of the current epoch with pl { ns, name,
	// kind }: a grant for this resource alone opens it (§7.3, §E.2.2).
	pt, err := c.open(ctx, ns, name, ev.JWE, fixedPL(seal.ResourceEventPL(ns, name, ev.Type)))
	if err != nil {
		return nil, fmt.Errorf("client: %s event: %w", ev.Type, err)
	}
	v, err := jsonv.Parse(pt)
	m, _ := v.(map[string]any)
	if err != nil || m == nil {
		return nil, fmt.Errorf("client: %s event: sealed data is not an entry", ev.Type)
	}
	return m, nil
}

// withoutIDPrev is a resource stream's purge or prune event data m, the
// namespace entry recording it, without its id and prev (§7.3).
func withoutIDPrev(m map[string]any) map[string]any {
	if _, ok := m["id"]; !ok {
		if _, ok := m["prev"]; !ok {
			return m
		}
	}
	d := make(map[string]any, len(m))
	for k, v := range m {
		if k != "id" && k != "prev" {
			d[k] = v
		}
	}
	return d
}

func (c *Client) events(ctx context.Context, path, since string, fn func(Event) error) error {
	return c.eventsAt(ctx, path, since, nil, fn)
}

// eventsAt streams the events at path after since. Any answer but 200 is
// an API error, or, for a 302 with redirected set, the error it gives.
func (c *Client) eventsAt(ctx context.Context, path, since string, redirected func(*response) error, fn func(Event) error) error {
	if err := checkOptID("since", since); err != nil {
		return err
	}
	u := c.base + path
	if since != "" {
		u += "?since=" + since
	}
	hr, err := http.NewRequestWithContext(ctx, "GET", u, nil)
	if err != nil {
		return err
	}
	hr.Header.Set("Accept", "text/event-stream")
	c.setAuth(hr)
	res, err := c.sendChecked(hr)
	if err != nil {
		return err
	}
	if res.StatusCode != 200 {
		r := &response{status: res.StatusCode, header: res.Header, method: "GET", path: path}
		r.body, _ = io.ReadAll(io.LimitReader(res.Body, 1<<20))
		res.Body.Close()
		if res.StatusCode == 302 && redirected != nil {
			return redirected(r)
		}
		if r, err = c.checkPurge(ctx, r); err != nil {
			return err
		}
		return r.apiError()
	}
	defer res.Body.Close()
	sc := bufio.NewScanner(res.Body)
	sc.Buffer(make([]byte, 64<<10), 64<<20)
	var ev Event
	var data strings.Builder
	for sc.Scan() {
		line := sc.Text()
		switch {
		case line == "":
			if data.Len() > 0 {
				if d := data.String(); d[0] != '{' && d[0] != '[' {
					ev.JWE = d // sealed (Addendum E.2)
				} else {
					v, err := jsonv.Parse([]byte(d))
					if err != nil {
						return fmt.Errorf("client: bad event data: %w", err)
					}
					ev.Data = v
				}
				if err := fn(ev); err != nil {
					return err
				}
			}
			ev = Event{}
			data.Reset()
		case strings.HasPrefix(line, ":"):
		case strings.HasPrefix(line, "event:"):
			ev.Type = strings.TrimSpace(line[len("event:"):])
		case strings.HasPrefix(line, "id:"):
			ev.ID = strings.TrimSpace(line[len("id:"):])
		case strings.HasPrefix(line, "data:"):
			if data.Len() > 0 {
				data.WriteByte('\n')
			}
			data.WriteString(strings.TrimPrefix(line[len("data:"):], " "))
		}
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return sc.Err()
}
