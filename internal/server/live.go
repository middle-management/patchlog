package server

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/middle-management/patchlog/internal/core"
	"github.com/middle-management/patchlog/internal/jsonv"
	"github.com/middle-management/patchlog/internal/lifecycle"
)

// Live reads: event streams (§7.3) and long-poll (§7.7).

// liveQuery reads a log URL's live and cursor (§7.7): live absent, for
// the 302 to the immutable range, or long-poll; cursor, if given, a decimal
// number (^[0-9]+$), else -1. Any other live, an empty one included, and
// any other cursor, such as an empty one or +5, is 400 (§7, §12.4), before
// authorisation.
func liveQuery(q url.Values) (live bool, cursor int64, err error) {
	cursor = -1
	if q.Has("live") {
		if q.Get("live") != "long-poll" {
			return false, 0, badInput("live must be long-poll (§7.7)")
		}
		live = true
	}
	if q.Has("cursor") {
		c := q.Get("cursor")
		n, perr := strconv.ParseInt(c, 10, 64)
		if c == "" || strings.Trim(c, "0123456789") != "" || perr != nil {
			return false, 0, badInput("cursor must be a decimal number (§7.7)")
		}
		cursor = n
	}
	return live, cursor, nil
}

// liveClock is a log's long-poll intervals (§7.7 Intervals and cursors):
// fixed intervals counted from the Unix epoch plus the log's phase
// (LongPollPhase), so the logs of a deployment don't all end their waits at
// one instant. Interval n starts at epoch + phase + n × interval. Every
// follower of one log URL, on any instance, shares its boundaries and
// cursors, so identical waits still collapse at a CDN.
type liveClock struct{ interval, phase time.Duration }

// The path of a log's long-poll URL, without the query, which its phase
// is drawn from (§7.7): built from the names, never from the request's
// URL, so a prefix an edge adds or another spelling of the path can't
// change it. Namespace and resource names (§3.6) and a view need no
// escaping in a path.
func resourceLogPath(ns, name string) string { return "/r/" + ns + "/" + name + "/log" }
func nsLogPath(ns string) string             { return "/ns/" + ns + "/log" }
func filteredLogPath(ns, view string) string { return "/ns/" + ns + "/view/" + view + "/log" }

// clockOf is the long-poll clock of the log at path (resourceLogPath,
// nsLogPath or filteredLogPath).
func (s *Server) clockOf(path string) liveClock {
	return newLiveClock(s.e.LongPollInterval(), path)
}

func newLiveClock(interval time.Duration, path string) liveClock {
	return liveClock{interval: interval, phase: LongPollPhase(path, interval)}
}

// LongPollPhase is a log's phase (§7.7, §I.25): the first 8 bytes of the
// SHA-256 of its long-poll URL's path ("/ns/{ns}/log", "/r/{ns}/{name}/log"
// or "/ns/{ns}/view/{view}/log", no query), as an unsigned big-endian integer,
// modulo the interval in milliseconds, in milliseconds: one phase for all
// the log's followers, spread evenly over the interval across logs. An
// interval is a positive whole number of milliseconds (§7.7, v0.88; the
// engine refuses any other); given one under a millisecond, the phase is 0.
func LongPollPhase(path string, interval time.Duration) time.Duration {
	ms := uint64(interval / time.Millisecond)
	if ms == 0 {
		return 0
	}
	h := sha256.Sum256([]byte(path))
	return time.Duration(binary.BigEndian.Uint64(h[:8])%ms) * time.Millisecond
}

// LongPollCursor is the cursor at t of the log at path (§7.7): the number
// of the interval t falls in, counted from the Unix epoch plus the log's
// phase.
func LongPollCursor(path string, interval time.Duration, t time.Time) int64 {
	return newLiveClock(interval, path).cursor(t)
}

// cursor is the number of the interval t falls in.
func (c liveClock) cursor(t time.Time) int64 {
	return (t.UnixNano() - int64(c.phase)) / int64(c.interval)
}

// end is when interval cursor ends: the next boundary.
func (c liveClock) end(cursor int64) time.Time {
	return time.Unix(0, (cursor+1)*int64(c.interval)+int64(c.phase))
}

// judgeCursor judges a long-poll's cursor (-1: none) at now (§7.7
// Intervals and cursors): it returns this server's cursor, the number of
// the interval now falls in, or 400 for a cursor more than an hour's worth
// of intervals ahead of or behind it. Exactly an hour's worth is not more:
// a cursor that is that far behind in one interval is too far behind in
// the next, since the server's cursor advanced.
func judgeCursor(now time.Time, clock liveClock, reqCursor int64) (int64, error) {
	current := clock.cursor(now)
	hour := int64(time.Hour / clock.interval)
	switch {
	case reqCursor > current+hour:
		return current, badInput("cursor too far ahead (§7.7)")
	case reqCursor >= 0 && reqCursor < current-hour:
		return current, badInput("cursor too far behind: poll again without it (§7.7)")
	}
	return current, nil
}

// longPoll implements §7.7 for a log fetched by fetch, with the request's
// cursor (liveQuery), -1 without one, on the log's clock (clockOf). wait
// returns the channel closed on the next commit that may change what fetch returns: the namespace's
// (Engine.Wait) for its log, the resource's (Engine.WaitResource) for a
// resource's, so a resource's waiters sleep through the namespace's other
// writes.
//
// A cursor more than an hour's worth of intervals ahead of or behind this
// server's is 400; the client then omits it. A request without a cursor,
// or with one behind the server's, is answered at once: with the entries
// after since, or else 204 with the current cursor. A current cursor, or
// one ahead, waits until this server's interval boundary at the latest
// (§7.7 Intervals and cursors).
func (s *Server) longPoll(w http.ResponseWriter, r *http.Request, ns, header string, tags []string, reqCursor int64, clock liveClock,
	wait func() <-chan struct{}, fetch func(ctx context.Context, since string) (*core.Log, error)) {
	// One read request, one budget of validationSteps for every fetch's
	// read check (§6.6 Validation work).
	r = r.WithContext(s.e.ReadBudget(r.Context()))
	since := r.URL.Query().Get("since")
	interval := clock.interval
	current, err := judgeCursor(time.Now(), clock, reqCursor)
	if err != nil {
		writeErr(w, err)
		return
	}
	atOnce := reqCursor < current
	deadline := clock.end(current)
	// noChange is the 204 of a wait that shows nothing: header names
	// since, the last entry judged whole, which the next poll gives back.
	noChange := func(public bool) {
		cur := clock.cursor(time.Now())
		if reqCursor+1 > cur {
			cur = reqCursor + 1
		}
		s.setLive(w, r, public, "public, max-age=0, s-maxage=2", tags)
		if since != "" {
			// Without since the header is absent, so the client's next
			// since stays empty (§7.7 Answer).
			w.Header().Set(header, since)
		}
		w.Header().Set("X-Cursor", strconv.FormatInt(cur, 10))
		w.WriteHeader(204)
	}
	public := false
	for {
		woken := wait()
		if testLongPollFetch != nil {
			testLongPollFetch()
		}
		lg, err := fetch(r.Context(), since)
		if core.ReadBudgetRanOut(err) {
			// The wait's one budget ran out, at a read check or judging
			// an entry, before anything was shown: 204 naming since, the
			// last entry judged whole, never the refusal a range's read
			// gives (§6.6 Validation work, §7.7, v0.90). Only that
			// refusal: a revoked or expired grant's, a purge's or any
			// other error answers as it is, whatever the budget.
			noChange(public)
			return
		}
		if err != nil {
			// A partial reader, by its grant: the filtered long-poll
			// (§7.9 URLs).
			if s.writeFilteredRedirect(w, err, "/log", keep(r.URL.Query(), "since", "live", "cursor")) {
				return
			}
			if s.writeErrShort(w, r, err, tags...) {
				return
			}
			writeErr(w, err)
			return
		}
		if lg.Status != 200 {
			s.writeLog(w, r, lg, ns, tags)
			return
		}
		public = lg.Public
		if len(lg.Entries) == 0 && s.e.ReadBudgetSpent(r.Context()) {
			// Ran out in a fetch that shows nothing yet passed: the wait
			// has run out (§6.6: running out fails the whole request),
			// so 204 now, never a wait on whose next fetch's refusal,
			// another's, the spent budget would hide.
			noChange(public)
			return
		}
		if len(lg.Entries) > 0 {
			// A page, as a range's (fetch asks for the log page size,
			// §7.1): header names its last entry, the next since. It
			// carries no X-Log-Next, which continues an immutable range
			// up to a fixed id; a live reader polls again at once anyway.
			s.setLive(w, r, lg.Public, fmt.Sprintf("public, max-age=0, s-maxage=%d", int(interval.Seconds())), tags)
			w.Header().Set(header, lg.Last)
			w.Header().Set("X-Cursor", strconv.FormatInt(clock.cursor(time.Now()), 10))
			writeLogBody(w, lg)
			return
		}
		if !atOnce {
			if testLongPollWaiting != nil {
				testLongPollWaiting()
			}
			select {
			case <-woken:
				continue
			case <-time.After(time.Until(deadline)):
			case <-lifecycle.Stopping(r.Context()):
				// The server is shutting down: the normal "no change"
				// answer now, so the client polls again (elsewhere).
			case <-r.Context().Done():
				return
			}
		}
		noChange(lg.Public)
		return
	}
}

// testLongPollFetch, if set, is called before each read of a long-poll
// (tests count them).
var testLongPollFetch func()

// testLongPollWaiting, if set, is called when a long-poll, its read done
// and showing nothing, starts to wait: a test that changes something
// "mid-wait" waits for it, since testLongPollFetch comes before the read's
// checks, which a change made then would already see.
var testLongPollWaiting func()

// setLive sets the headers of a long-poll answer (§7.7, §9), private as
// cache sets them.
func (s *Server) setLive(w http.ResponseWriter, r *http.Request, public bool, cc string, tags []string) {
	if public {
		w.Header().Set("Cache-Control", cc)
	} else {
		w.Header().Set("Cache-Control", "private, max-age=0")
		s.edge.Private(w.Header(), r, strings.TrimPrefix(cc, "public, "))
	}
	w.Header().Set("Cache-Tag", strings.Join(tags, ","))
	w.Header().Set("Surrogate-Key", strings.Join(tags, " "))
}

func (s *Server) resourceLive(w http.ResponseWriter, r *http.Request) {
	ns, name := r.PathValue("ns"), r.PathValue("name")
	if err := validNames(ns, name); err != nil {
		writeErr(w, err)
		return
	}
	live, cursor, err := liveQuery(r.URL.Query())
	if err != nil {
		writeErr(w, err)
		return
	}
	lim := s.e.Limits().LogPageSize
	if !live {
		h, err := s.e.ResourceHead(r.Context(), ns, name, creds(r))
		if err != nil {
			if s.writeErrShort(w, r, err, resTags(ns, name)...) {
				return
			}
			writeErr(w, err)
			return
		}
		if h.Head == "" {
			code := 404
			if h.State == core.Purged {
				code = 410
			}
			if code == 404 {
				// Unknown resource: §9's short class, as resourceHead does.
				s.cache(w, r, ccShort, h.Public, resTags(ns, name)...)
			} else {
				// A purged resource is 410, "long" (§9).
				s.cache(w, r, ccLong, h.Public, resTags(ns, name)...)
			}
			writeJSON(w, code, map[string]any{"code": map[int]string{404: "not_found", 410: "gone"}[code]})
			return
		}
		s.cache(w, r, ccHead, h.Public, resTags(ns, name)...)
		loc := "/r/" + ns + "/" + name + "/rev/" + h.Head + "/log"
		if sn := r.URL.Query().Get("since"); sn != "" {
			loc += "?since=" + sn
		}
		w.Header().Set("Location", loc)
		w.WriteHeader(302)
		return
	}
	// A quiet resource's long-poll from its head is answered without a
	// transaction (core/live.go, quiet resources).
	wait := func() <-chan struct{} { return s.e.WaitResource(ns, name) }
	s.longPoll(w, r, ns, "X-Revision", resTags(ns, name), cursor, s.clockOf(resourceLogPath(ns, name)), wait, func(ctx context.Context, since string) (*core.Log, error) {
		return s.e.ResourceLiveLog(ctx, ns, name, since, lim, creds(r))
	})
}

func (s *Server) nsLive(w http.ResponseWriter, r *http.Request) {
	ns := r.PathValue("ns")
	if err := validNames(ns, ""); err != nil {
		writeErr(w, err)
		return
	}
	live, cursor, err := liveQuery(r.URL.Query())
	if err != nil {
		writeErr(w, err)
		return
	}
	lim := s.e.Limits().LogPageSize
	if !live {
		info, err := s.e.NamespaceLogHead(r.Context(), ns, creds(r))
		if err != nil {
			// A partial reader's is the filtered range at the current at
			// (§7.9 URLs).
			if s.writeFilteredRedirect(w, err, "/log", keep(r.URL.Query(), "since")) {
				return
			}
			writeErr(w, err)
			return
		}
		s.cache(w, r, ccHead, info.Public, "ns:"+ns)
		loc := "/ns/" + ns + "/rev/" + info.Head + "/log"
		if sn := r.URL.Query().Get("since"); sn != "" {
			loc += "?since=" + sn
		}
		w.Header().Set("Location", loc)
		w.WriteHeader(302)
		return
	}
	// The request's read check, while it holds, stands for its later
	// reads, which are then shared with the other waiters (core/live.go).
	var pass *core.LivePass
	wait := func() <-chan struct{} { return s.e.Wait(ns) }
	s.longPoll(w, r, ns, "X-Namespace-Revision", []string{"ns:" + ns}, cursor, s.clockOf(nsLogPath(ns)), wait, func(ctx context.Context, since string) (*core.Log, error) {
		// A partial reader's first read is redirected to the filtered
		// long-poll (§7.9 URLs), which longPoll answers.
		lg, p, err := s.e.NamespaceLiveLog(ctx, ns, since, lim, creds(r), pass)
		pass = p
		return lg, err
	})
}

// sseKeepAlive is how often an idle event stream sends a keep-alive
// comment, after judging its read check again (§7.3). A variable for
// tests.
var sseKeepAlive = 30 * time.Second

// sse writes one server-sent event, with no id: field when id is "".
func sse(w http.ResponseWriter, event, id string, data any) {
	sseRaw(w, event, id, string(jsonv.Canonical(jsonv.FromGo(toModel(data)))))
}

// sseRaw writes one server-sent event whose data is one line of text (a
// JWE in sealed namespaces, Addendum E.2), with no id: field when id is
// "": a resource stream's purge and prune events carry none (§7.3), so an
// EventSource's Last-Event-ID stays the last revision it received.
func sseRaw(w http.ResponseWriter, event, id, data string) {
	if id == "" {
		fmt.Fprintf(w, "event: %s\ndata: %s\n\n", event, data)
	} else {
		fmt.Fprintf(w, "event: %s\nid: %s\ndata: %s\n\n", event, id, data)
	}
	flush(w)
}

func flush(w http.ResponseWriter) {
	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}
}

// sseKeepAliveComment writes the comment an idle stream sends.
func sseKeepAliveComment(w http.ResponseWriter) {
	fmt.Fprint(w, ": keep-alive\n\n")
	flush(w)
}

// sseEntry writes entry i of lg: its JWE in a sealed namespace.
func sseEntry(w http.ResponseWriter, event string, lg *core.Log, i int) {
	e := lg.Entries[i]
	if lg.Sealed {
		sseRaw(w, event, e["id"].(string), lg.EntryJWEs[i])
		return
	}
	sse(w, event, e["id"].(string), e)
}

// sseResourceEvent writes event i of a resource stream's purge and prune
// events lg (ResourceEvents): the namespace entry without id and prev, or
// its JWE under the resource's K_r, with no id: field (§7.3, §E.2.2).
func sseResourceEvent(w http.ResponseWriter, lg *core.Log, i int) {
	d := lg.Entries[i]
	if lg.Sealed {
		sseRaw(w, d["kind"].(string), "", lg.EntryJWEs[i])
		return
	}
	sse(w, d["kind"].(string), "", d)
}

// sseLogErr answers an event stream request whose replay failed (404, 410
// or 410 pruned). Like every SSE response it is no-store (§9).
func sseLogErr(w http.ResponseWriter, lg *core.Log) {
	noStore(w)
	switch {
	case lg.Status == 404:
		writeJSON(w, 404, map[string]any{"code": "not_found"})
	case lg.Horizon != "":
		writeJSON(w, 410, prunedBody(lg.Horizon, lg.Archive))
	default:
		writeJSON(w, 410, map[string]any{"code": "gone"})
	}
}

func startSSE(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(200)
	flush(w)
}

// admissionEnds returns a channel that fires when the credential an event
// stream was admitted under expires (core.Log.Until, zero: never), by the
// engine's clock, and a function to stop it. The stream ends there even
// when idle (§7.3, §C.2, §C.5.3).
func (s *Server) admissionEnds(until time.Time) (<-chan time.Time, func()) {
	if until.IsZero() {
		return nil, func() {}
	}
	t := time.NewTimer(max(until.Sub(s.e.Now()), 0))
	return t.C, func() { t.Stop() }
}

// Event streams (§7.3) judge their read check again before each page they
// send, as for a request made then: every page is a fetch, checked as any
// read, and an idle stream fetches before each keep-alive comment, so a
// grant revoked, a role withdrawn or a time rule that no longer holds ends
// it without a write to wake it. It ends instead of sending anything when
// a check fails, and at the latest when the credential it was admitted
// under expires (admissionEnds).

func (s *Server) nsEvents(w http.ResponseWriter, r *http.Request) {
	ns := r.PathValue("ns")
	if err := validNames(ns, ""); err != nil {
		writeErr(w, err)
		return
	}
	since := sinceParam(r)
	cred := creds(r)
	// Catching up reads a log page at a time (§7.1 Paging), so a stream
	// from far back costs the server a page per fetch, not the whole
	// history (for a sealed namespace, a JWE per entry) at once.
	page := s.e.Limits().LogPageSize
	// Wait before every fetch, so no entry committed in between is missed.
	wait := s.e.Wait(ns)
	lg, err := s.e.NamespaceEvents(r.Context(), ns, since, page, cred)
	if err != nil {
		// A partial reader, by its grant: the filtered stream (§7.9
		// URLs).
		if s.writeFilteredRedirect(w, err, "/events", keep(r.URL.Query(), "since")) {
			return
		}
		writeErr(w, err)
		return
	}
	if lg.Status != 200 {
		sseLogErr(w, lg)
		return
	}
	startSSE(w)
	expired, stop := s.admissionEnds(lg.Until)
	defer stop()
	for {
		for i, e := range lg.Entries {
			sseEntry(w, e["kind"].(string), lg, i)
			since = e["id"].(string)
		}
		keepAlive := false
		if !lg.More {
			select {
			case <-wait:
			case <-time.After(sseKeepAlive):
				keepAlive = true
			case <-expired:
				return
			case <-lifecycle.Stopping(r.Context()):
				// The server is shutting down: end the stream; EventSource
				// reconnects with Last-Event-ID (elsewhere).
				return
			case <-r.Context().Done():
				return
			}
		} else if r.Context().Err() != nil {
			return
		}
		wait = s.e.Wait(ns)
		lg, err = s.e.NamespaceEvents(r.Context(), ns, since, page, cred)
		if err != nil || lg.Status != 200 {
			return
		}
		if keepAlive && len(lg.Entries) == 0 {
			sseKeepAliveComment(w)
		}
	}
}

func (s *Server) resourceEvents(w http.ResponseWriter, r *http.Request) {
	ns, name := r.PathValue("ns"), r.PathValue("name")
	if err := validNames(ns, name); err != nil {
		writeErr(w, err)
		return
	}
	cred := creds(r)
	since := sinceParam(r)
	// Wait before every fetch, so no entry committed in between is missed:
	// on the resource, whose writes, purges and prunes are what the stream
	// sends, and which commits concerning the whole namespace also wake.
	wait := s.e.WaitResource(ns, name)
	// Catching up reads a log page at a time (§7.1 Paging), as nsEvents.
	page := s.e.Limits().LogPageSize
	// The namespace log is followed for this resource's purges and prunes
	// from its current head, with read on the resource alone (§C.5).
	head, err := s.e.ResourceEvents(r.Context(), ns, name, "", page, cred)
	if err != nil {
		writeErr(w, err)
		return
	}
	nsSince := head.Last
	// Without since, a resource with no entries yet is an empty range:
	// the stream starts and waits for its first (§7.3).
	lg, err := s.e.ResourceEventLog(r.Context(), ns, name, since, page, cred)
	if err != nil {
		writeErr(w, err)
		return
	}
	if lg.Status != 200 {
		sseLogErr(w, lg)
		return
	}
	startSSE(w)
	expired, stop := s.admissionEnds(lg.Until)
	defer stop()
	sent := false // since the last wake: whether any event was sent
	emit := func(lg *core.Log) {
		for i, e := range lg.Entries {
			ev := "revision"
			switch e["kind"] {
			case "tombstone":
				ev = "tombstone"
			case "hidden":
				// A hidden revision whose parent is visible (§7.9).
				ev = "hidden"
			}
			sseEntry(w, ev, lg, i)
			sent = true
		}
		// Past every entry scanned, those a filtered page drops too.
		if lg.Last != "" {
			since = lg.Last
		}
	}
	// nsEntries emits this resource's purge and prune events after
	// nsSince, a page per fetch; ok is false when a read failed, done
	// is true after a purge, which ends the stream.
	nsEntries := func() (ok, done bool) {
		for {
			nl, err := s.e.ResourceEvents(r.Context(), ns, name, nsSince, page, cred)
			if err != nil || nl.Status != 200 {
				return false, false
			}
			nsSince = nl.Last
			for i, d := range nl.Entries {
				sseResourceEvent(w, nl, i)
				sent = true
				if d["kind"] == "purge" {
					return true, true
				}
			}
			if !nl.More || r.Context().Err() != nil {
				return true, false
			}
		}
	}
	emit(lg)
	// The rest of the catch-up, a page per fetch. A read failing in
	// between (a purge, or a prune past since) ends the stream as it does
	// below.
	for lg.More && r.Context().Err() == nil {
		if lg, err = s.e.ResourceEventLog(r.Context(), ns, name, since, page, cred); err != nil || lg.Status != 200 {
			nsEntries()
			return
		}
		emit(lg)
	}
	for {
		keepAlive := false
		select {
		case <-wait:
		case <-time.After(sseKeepAlive):
			keepAlive = true
		case <-expired:
			return
		case <-lifecycle.Stopping(r.Context()):
			// The server is shutting down: end the stream; EventSource
			// reconnects with Last-Event-ID (elsewhere).
			return
		case <-r.Context().Done():
			return
		}
		wait = s.e.WaitResource(ns, name)
		sent = false
		if ok, done := nsEntries(); !ok || done {
			return
		}
		for {
			lg, err := s.e.ResourceEventLog(r.Context(), ns, name, since, page, cred)
			if err != nil || lg.Status != 200 {
				// A purge that committed after the namespace read above:
				// send its event before ending the stream.
				nsEntries()
				return
			}
			emit(lg)
			if !lg.More || r.Context().Err() != nil {
				break
			}
		}
		if keepAlive && !sent {
			sseKeepAliveComment(w)
		}
	}
}
