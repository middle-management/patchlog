package client

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/middle-management/patchlog/internal/jsonv"
	"github.com/middle-management/patchlog/internal/schema"
	"github.com/middle-management/patchlog/internal/seal"
)

// State is a resource's state as seen through its head pointer (§7.1).
type State int

const (
	// NotFound: never existed, or not readable by the caller.
	NotFound State = iota
	// Live: the head is a revision.
	Live
	// Tombstoned: the head is a tombstone; Head.Last is the last live revision.
	Tombstoned
	// Purged: the resource (or its namespace) was purged.
	Purged
)

func (s State) String() string {
	return [...]string{"notfound", "live", "tombstoned", "purged"}[s]
}

// Head is the answer of GET /r/{ns}/{name}.
type Head struct {
	State State
	ID    string // head revision (Live) or tombstone (Tombstoned) id
	Last  string // Tombstoned: last live revision id
	// Successor is, for a Tombstoned head, where the resource moved as the
	// 410 names it (§8.1): a bare name in the same namespace or
	// /r/{ns}/{name} (ResolveSuccessor). Servers name it only outside
	// sealed and e2e namespaces; Moved reads the document at Last there,
	// and E2E.Moved always does.
	Successor string
	// PurgedNS is, for a Purged head, the purge-ns entry of a purged
	// namespace, whose every name is 410 purged with it as head (§8.5);
	// "" for a resource purged on its own (§8.3).
	PurgedNS string
}

// Head reads a resource's head pointer without following the redirect.
// NotFound and Purged are states, not errors.
func (c *Client) Head(ctx context.Context, ns, name string) (*Head, error) {
	if err := checkRes(ns, name); err != nil {
		return nil, err
	}
	r, err := c.do(ctx, "GET", "/r/"+ns+"/"+name, nil, nil)
	if err != nil {
		return nil, err
	}
	switch r.status {
	case 302:
		return &Head{State: Live, ID: r.etag()}, nil
	case 404:
		return &Head{State: NotFound}, nil
	case 410:
		m := r.obj()
		if t := str(m, "tombstone"); t != "" {
			h := &Head{State: Tombstoned, ID: t, Last: str(m, "last")}
			if s := str(m, "successor"); schema.Successor(s) {
				h.Successor = s
			}
			return h, nil
		}
		h := &Head{State: Purged}
		if str(m, "code") == "purged" {
			h.PurgedNS = str(m, "head")
		}
		return h, nil
	}
	return nil, r.apiError()
}

// HeadAt reads name's head as of namespace revision nsID, as that
// revision's /heads row gives it (GET /ns/{ns}/rev/{ns_id}/r/{name},
// §7.4), without following the redirect: Live with the head then,
// Tombstoned with its tombstone and last, Purged, or NotFound where the
// name had no row, the caller may not read the revision it names, or
// nsID isn't in ns's own chain. It is one of the resource's URLs: a grant
// that reads only that resource reads it.
func (c *Client) HeadAt(ctx context.Context, ns, nsID, name string) (*Head, error) {
	if err := checkRes(ns, name); err != nil {
		return nil, err
	}
	if err := checkID("ns_id", nsID); err != nil {
		return nil, err
	}
	r, err := c.do(ctx, "GET", "/ns/"+ns+"/rev/"+nsID+"/r/"+name, nil, nil)
	if err != nil {
		return nil, err
	}
	switch r.status {
	case 302:
		return &Head{State: Live, ID: r.etag()}, nil
	case 404:
		return &Head{State: NotFound}, nil
	case 410:
		m := r.obj()
		if t := str(m, "tombstone"); t != "" {
			return &Head{State: Tombstoned, ID: t, Last: str(m, "last")}, nil
		}
		h := &Head{State: Purged}
		if str(m, "code") == "purged" {
			h.PurgedNS = str(m, "head")
		}
		return h, nil
	}
	return nil, r.apiError()
}

// SuccessorOf is a document's top-level $successor if it has the form of
// §8.1, which validation leaves out (§6.2 step 5), and "" otherwise.
func SuccessorOf(doc any) string {
	m, _ := doc.(map[string]any)
	if s := m["$successor"]; schema.Successor(s) {
		return s.(string)
	}
	return ""
}

// ResolveSuccessor resolves a successor that namespace ns names (§8.1): a
// bare name is a resource of ns, the namespace serving the 410, so a move
// survives merges out of a branch; /r/{ns2}/{name2} is one of ns2.
func ResolveSuccessor(ns, successor string) (ns2, name2 string, ok bool) {
	if !schema.Successor(successor) {
		return "", "", false
	}
	if rest, cross := strings.CutPrefix(successor, "/r/"); cross {
		ns2, name2, _ = strings.Cut(rest, "/")
		return ns2, name2, true
	}
	return ns, successor, true
}

// Moved reports where a tombstoned resource moved (§8.1, §11): the
// successor h, its head, names, or, where the 410 carries none, as in
// sealed namespaces, the $successor of the document at h.Last, read with
// the client's keys. "" if h isn't tombstoned or nothing names one. The
// 410's successor is as authentic as any plaintext answer, the server's
// or a cache's: a conforming server names none in a sealed namespace, so
// a client that trusts caches there with no more than sealed content reads
// the document itself (Doc, SuccessorOf). An e2e namespace's document is
// folded by E2E.Moved instead, which ignores the 410's. A client offers
// the successor as a link, and follows it on its own only into a namespace
// it already trusts (§11).
func (c *Client) Moved(ctx context.Context, ns, name string, h *Head) (string, error) {
	if h == nil || h.State != Tombstoned {
		return "", nil
	}
	if h.Successor != "" {
		return h.Successor, nil
	}
	d, err := c.Doc(ctx, ns, name, h.Last)
	if err != nil {
		return "", err
	}
	return SuccessorOf(d.Value), nil
}

// Doc is a document at a revision.
type Doc struct {
	ID    string
	Raw   []byte // canonical bytes as served
	Value any    // parsed (jsonv model)
	// Modified is the revision's created time, from Last-Modified (to the
	// second, and no later than the server's clock), zero if the server
	// sent none. Digest is Raw's sha-256 in the RFC 9530 form /heads
	// entries use (HeadItem.Digest, ReprDigest), from Repr-Digest; "" if
	// the server sent none. Servers send both only outside sealed and e2e
	// namespaces (§7.1), and responses cached before a server sent them
	// lack them.
	Modified time.Time
	Digest   string
	// Rules is the schema rules marker of a schema document (§6.1), from
	// schema.RulesHeader, which RulesKnown says the server sent: Legacy
	// when it didn't, as a server from before markers, a sealed or e2e
	// namespace, and any document that isn't a schema leave it out. A
	// validator compiles the revision under it, as its server does
	// (schema.Validator.ValidateMarked).
	Rules      schema.Rules
	RulesKnown bool
	// Kid is the kid of the sealed document as served, "{ns}#{e}" naming
	// the epoch the revision is served under (§E.2.2), "" for a document
	// served in the clear.
	Kid string
}

// DocKid returns the kid a sealed (E2) namespace serves the document at
// revision id under, read from the JWE's protected header without a key,
// and "" for a document served in the clear: for a reader that needs the
// epoch of a revision whose key its grant doesn't get (§E.2.3; SERVICES
// §E.2.6, where such an entry is served by name only). The header isn't
// authenticated without the key; it must still name ns and bind this
// document, pl { ns, name, id, kind: "doc" }, else seal.ErrMismatch.
func (c *Client) DocKid(ctx context.Context, ns, name, id string) (string, error) {
	if err := checkRes(ns, name); err != nil {
		return "", err
	}
	if err := checkID("revision", id); err != nil {
		return "", err
	}
	r, err := c.do(ctx, "GET", "/r/"+ns+"/"+name+"/rev/"+id, nil, nil)
	if err != nil {
		return "", err
	}
	if r.status != 200 {
		return "", r.apiError()
	}
	// "Not sealed" is an answer its caller acts on: refused, as Doc
	// refuses the document itself, where sealed or e2e is held (levels.go).
	if err := c.refusePlain(ctx, ns, name, r); err != nil {
		return "", err
	}
	if !isJOSE(r) {
		return "", nil
	}
	h, err := seal.ParseHeader(string(r.body))
	if err != nil {
		return "", fmt.Errorf("client: document %s/%s@%s: %w", ns, name, id, err)
	}
	kns, _, err := seal.ParseKid(h.Kid)
	if err != nil || kns != ns || !jsonv.Equal(jsonv.FromGo(map[string]any(h.PL)), jsonv.FromGo(map[string]any(seal.ResourcePL(ns, name, id, seal.KindDoc)))) {
		return "", fmt.Errorf("client: document %s/%s@%s is sealed under %s with pl %v: %w", ns, name, id, h.Kid, h.PL, seal.ErrMismatch)
	}
	return h.Kid, nil
}

// RevServed asks whether the server serves the document at revision id,
// without opening it: nil for a 200, whatever its form (in the clear,
// sealed, or an e2e resource's stored snapshot, §8.6), and the *APIError
// otherwise, as Doc gives it. For a caller that needs to know a revision
// is there and holds no key to read it with.
func (c *Client) RevServed(ctx context.Context, ns, name, id string) error {
	if err := checkRes(ns, name); err != nil {
		return err
	}
	if err := checkID("revision", id); err != nil {
		return err
	}
	r, err := c.do(ctx, "GET", "/r/"+ns+"/"+name+"/rev/"+id, nil, nil)
	if err != nil {
		return err
	}
	if r.status != 200 {
		return r.apiError()
	}
	return nil
}

// Doc fetches the document at revision id (immutable). A tombstone id, a
// purge or a pruned revision is a 410 *APIError (IsGone / IsPruned).
func (c *Client) Doc(ctx context.Context, ns, name, id string) (*Doc, error) {
	if err := checkRes(ns, name); err != nil {
		return nil, err
	}
	if err := checkID("revision", id); err != nil {
		return nil, err
	}
	r, err := c.do(ctx, "GET", "/r/"+ns+"/"+name+"/rev/"+id, nil, nil)
	if err != nil {
		return nil, err
	}
	if r.status != 200 {
		return nil, r.apiError()
	}
	// A namespace held as sealed serves no document in the clear, and one
	// held as e2e none but its keyring (§7.1, levels.go).
	if err := c.refusePlain(ctx, ns, name, r); err != nil {
		return nil, err
	}
	body := r.body
	kid := ""
	if isJOSE(r) {
		if body, err = c.open(ctx, ns, name, string(r.body), fixedPL(seal.ResourcePL(ns, name, id, seal.KindDoc))); err != nil {
			return nil, fmt.Errorf("client: document %s/%s@%s: %w", ns, name, id, err)
		}
		if h, err := seal.ParseHeader(string(r.body)); err == nil {
			kid = h.Kid
		}
	}
	v, err := jsonv.Parse(body)
	if err != nil {
		return nil, fmt.Errorf("client: document %s/%s@%s: %w", ns, name, id, err)
	}
	d := &Doc{ID: id, Raw: body, Value: v, Kid: kid}
	if t, err := http.ParseTime(r.header.Get("Last-Modified")); err == nil {
		d.Modified = t
	}
	d.Rules, d.RulesKnown = schema.ParseRules(r.header.Get(schema.RulesHeader))
	if !isJOSE(r) {
		d.Digest = reprSHA256(r.header.Get("Repr-Digest"))
	}
	return d, nil
}

// SchemaRules reads the schema rules marker of revision id of ns/name, as
// Doc.Rules and Doc.RulesKnown give it, with a HEAD request (immutable).
func (c *Client) SchemaRules(ctx context.Context, ns, name, id string) (schema.Rules, bool, error) {
	if err := checkRes(ns, name); err != nil {
		return schema.Legacy, false, err
	}
	if err := checkID("revision", id); err != nil {
		return schema.Legacy, false, err
	}
	r, err := c.do(ctx, "HEAD", "/r/"+ns+"/"+name+"/rev/"+id, nil, nil)
	if err != nil {
		return schema.Legacy, false, err
	}
	if r.status != 200 {
		return schema.Legacy, false, r.apiError()
	}
	rules, known := schema.ParseRules(r.header.Get(schema.RulesHeader))
	return rules, known, nil
}

// ReprDigest is the sha-256 of b in the RFC 9530 form, sha-256=:<base64>:,
// as Doc.Digest and HeadItem.Digest give it: a document's Raw bytes hash
// to its head's digest.
func ReprDigest(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha-256=:" + base64.StdEncoding.EncodeToString(sum[:]) + ":"
}

// reprSHA256 is the sha-256 member of a Repr-Digest field (RFC 9530, a
// structured dictionary) in ReprDigest's form, or "" if it has none.
func reprSHA256(field string) string {
	for _, m := range strings.Split(field, ",") {
		k, v, _ := strings.Cut(strings.TrimSpace(m), "=")
		if k != "sha-256" || len(v) < 2 || v[0] != ':' || v[len(v)-1] != ':' {
			continue
		}
		if b, err := base64.StdEncoding.DecodeString(v[1 : len(v)-1]); err == nil && len(b) == sha256.Size {
			return "sha-256=" + v
		}
	}
	return ""
}

// Load reads the head and, if live, the document at it (§11 load).
// For a resource that is not live, doc is nil.
func (c *Client) Load(ctx context.Context, ns, name string) (*Head, *Doc, error) {
	h, err := c.Head(ctx, ns, name)
	if err != nil || h.State != Live {
		return h, nil, err
	}
	d, err := c.Doc(ctx, ns, name, h.ID)
	return h, d, err
}

// LogEntry is one entry of a resource log (§7.1).
type LogEntry struct {
	ID      string
	Parent  string // "" for genesis
	Kind    string // "rev" or "tombstone"
	Patches any    // canonical patch set (jsonv model); nil if absent
	// HasPatches is false for a tombstone, or a revision whose patch set is
	// absent (pruned or purged).
	HasPatches bool
	Author     string
	// Via is the delegation chain of the grant the entry was written
	// under, its delegatees in order (§7.1, §C.1); nil when there are
	// none, and from servers before v0.63, which don't serve it.
	Via       []string
	Created   string
	Signature string // author signature (§C.3), if served
	// Grant is the grant the entry was written under (§7.1, §C.3), if
	// served: its id and root sub and kid.
	Grant *NSGrant
	// Gesture and Undoes are the gesture ids the entry was written with
	// (§7.1, §7.2), "" if none; not hashed.
	Gesture, Undoes string
	Raw             map[string]any // the entry as served
	// Kid is the kid of the JWE a sealed namespace served the entry as
	// (§E.2.2), "" for an entry served in the clear: "{ns}#{e}", the
	// epoch the server serves that revision under.
	Kid string
}

// ParseLogEntry reads one entry of a resource log page served in the
// clear (§7.1), as parsed JSON (jsonv).
func ParseLogEntry(v any) (LogEntry, error) { return parseLogEntry(v) }

func parseLogEntry(v any) (LogEntry, error) {
	m, ok := v.(map[string]any)
	if !ok {
		return LogEntry{}, fmt.Errorf("client: log entry is not an object")
	}
	e := LogEntry{
		ID: str(m, "id"), Parent: str(m, "parent"), Kind: str(m, "kind"),
		Author: str(m, "author"), Created: str(m, "created"), Signature: str(m, "signature"),
		Gesture: str(m, "gesture"), Undoes: str(m, "undoes"), Raw: m,
	}
	if p, has := m["patches"]; has {
		e.Patches, e.HasPatches = p, true
	}
	if via := strList(m["via"]); len(via) > 0 {
		e.Via = via
	}
	if gm, ok := m["grant"].(map[string]any); ok {
		e.Grant = &NSGrant{ID: str(gm, "id"), Sub: str(gm, "sub"), Kid: str(gm, "kid")}
	}
	return e, nil
}

func parseLog(r *response) ([]LogEntry, error) {
	arr, ok := r.value().([]any)
	if !ok {
		return nil, fmt.Errorf("client: %s: log is not an array", r.path)
	}
	out := make([]LogEntry, 0, len(arr))
	for _, x := range arr {
		e, err := parseLogEntry(x)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, nil
}

// Log fetches the resource log after since (exclusive; "" = from genesis)
// up to id (inclusive), oldest first, following its pages (§7.1). With id
// "" it resolves the current head (a revision or tombstone) first. A range
// crossing the pruning horizon is a 410 pruned *APIError; a since that is
// not an ancestor is a 404. In an e2e namespace, a range from a pruning
// horizon holds only the entries after it: the horizon's sealed snapshot
// is served as /rev/{H} (§7.1 Paging, §8.6; E2E folds fetch it).
func (c *Client) Log(ctx context.Context, ns, name, id, since string) ([]LogEntry, error) {
	if err := checkRes(ns, name); err != nil {
		return nil, err
	}
	if err := checkOptID("since", since); err != nil {
		return nil, err
	}
	if id == "" {
		h, err := c.Head(ctx, ns, name)
		if err != nil {
			return nil, err
		}
		switch h.State {
		case NotFound:
			return nil, &APIError{Status: 404, Code: "not_found", Method: "GET", Path: "/r/" + ns + "/" + name}
		case Purged:
			return nil, &APIError{Status: 410, Code: "gone", Method: "GET", Path: "/r/" + ns + "/" + name}
		}
		id = h.ID
	}
	if err := checkID("revision", id); err != nil {
		return nil, err
	}
	all := []LogEntry{}
	for cur := since; ; {
		es, next, err := c.resLogPage(ctx, ns, name, id, cur)
		if err != nil {
			return nil, err
		}
		all = append(all, es...)
		if next == "" {
			return all, nil
		}
		cur = next
	}
}

// LogPage fetches one page of the resource log range after since up to id
// (§7.1 Paging): its entries, oldest first, and next, the since of the
// following page, or "" when the page ends at id. It answers whether since is an ancestor of id (a 404 when not; a 410 pruned
// when the range crosses the horizon) for the price of one page.
func (c *Client) LogPage(ctx context.Context, ns, name, id, since string) (entries []LogEntry, next string, err error) {
	if err := checkRes(ns, name); err != nil {
		return nil, "", err
	}
	if err := checkOptID("since", since); err != nil {
		return nil, "", err
	}
	if err := checkID("revision", id); err != nil {
		return nil, "", err
	}
	return c.resLogPage(ctx, ns, name, id, since)
}

func (c *Client) resLogPage(ctx context.Context, ns, name, id, since string) (entries []LogEntry, next string, err error) {
	next, err = c.logPage(ctx, "/r/"+ns+"/"+name+"/rev/"+id+"/log", since, id, func(r *response, end string) (string, error) {
		es, err := c.openLog(ctx, ns, name, since, end, r)
		if err != nil {
			return "", err
		}
		entries = es
		if len(es) == 0 {
			return "", nil
		}
		return es[len(es)-1].ID, nil
	})
	if err != nil {
		return nil, "", err
	}
	return entries, next, nil
}

// --- writes ------------------------------------------------------------

// WriteResult is the outcome of a resource write.
type WriteResult struct {
	Status int    // 201 created, or 200 for an idempotent retry (§7.2)
	ID     string // the new revision or tombstone id (ETag)
	NSID   string // X-Namespace-Revision: the namespace entry of the write
	Entry  *LogEntry
	// Gesture and Undoes are the response's Gesture and Undoes headers:
	// what the entry recorded (§7.2). An idempotent retry is answered with
	// the entry as first recorded, so they may differ from what it sent.
	Gesture, Undoes string
}

// Replayed reports an idempotent retry answered with the existing entry.
func (w *WriteResult) Replayed() bool { return w.Status == 200 }

// WriteOption adjusts one write request.
type WriteOption func(*request)

// WithSignature sends an author signature header (§C.3), "alg:kid:sig".
func WithSignature(sig string) WriteOption {
	return func(r *request) { r.header["Signature"] = sig }
}

// WithGesture sends Gesture: id, naming the user action the write belongs
// to (§7.2, §11.2): a gesture id (NewGesture). "" sends nothing.
func WithGesture(id string) WriteOption {
	return func(r *request) {
		if id != "" {
			r.header["Gesture"] = id
		}
	}
}

// WithUndoes sends Undoes: id, naming the gesture the write undoes (§7.2,
// §11.2). "" sends nothing.
func WithUndoes(id string) WriteOption {
	return func(r *request) {
		if id != "" {
			r.header["Undoes"] = id
		}
	}
}

// WithSourceGrants sends each grant as a repeated Source-Authorization
// header: any that verifies for a branch holding draft schema revisions
// lets the write resolve them there (§6.1).
func WithSourceGrants(grants ...string) WriteOption {
	return func(r *request) { r.sourceAuth = append(r.sourceAuth, grants...) }
}

func (c *Client) patchResource(ctx context.Context, ns, name string, precond map[string]string, patches any, opts []WriteOption) (*WriteResult, error) {
	if err := checkRes(ns, name); err != nil {
		return nil, err
	}
	b, err := encodeJSON(patches)
	if err != nil {
		return nil, err
	}
	rq := &request{header: precond, body: b, ct: "application/json-patch+json"}
	for _, o := range opts {
		o(rq)
	}
	if err := c.signHeader(ctx, rq, ns, name, strings.Trim(precond["If-Match"], `"`), patches, false); err != nil {
		return nil, err
	}
	r, err := c.do(ctx, "PATCH", "/r/"+ns+"/"+name, nil, rq)
	if err != nil {
		return nil, err
	}
	if r.status != 200 && r.status != 201 {
		return nil, r.apiError()
	}
	res := &WriteResult{Status: r.status, ID: r.etag(), NSID: r.header.Get("X-Namespace-Revision"),
		Gesture: r.header.Get("Gesture"), Undoes: r.header.Get("Undoes")}
	if m := r.obj(); m != nil {
		if e, err := parseLogEntry(m); err == nil {
			res.Entry = &e
		}
	}
	return res, nil
}

// Create creates a resource with its genesis patch set (If-None-Match: *).
func (c *Client) Create(ctx context.Context, ns, name string, patches any, opts ...WriteOption) (*WriteResult, error) {
	return c.patchResource(ctx, ns, name, map[string]string{"If-None-Match": "*"}, patches, opts)
}

// CreateDoc creates a resource whose genesis is [{op:add, path:"", value:doc}].
func (c *Client) CreateDoc(ctx context.Context, ns, name string, doc any, opts ...WriteOption) (*WriteResult, error) {
	return c.Create(ctx, ns, name, GenesisPatches(doc), opts...)
}

// Append appends a patch set on parent (If-Match). A 412 names the current
// head (APIError.Head).
func (c *Client) Append(ctx context.Context, ns, name, parent string, patches any, opts ...WriteOption) (*WriteResult, error) {
	if err := checkID("parent", parent); err != nil {
		return nil, err
	}
	return c.patchResource(ctx, ns, name, map[string]string{"If-Match": quote(parent)}, patches, opts)
}

// Restore restores a tombstoned resource: patches apply to the last live
// document ([] restores it unchanged, §8.2).
func (c *Client) Restore(ctx context.Context, ns, name, tombstone string, patches any, opts ...WriteOption) (*WriteResult, error) {
	return c.Append(ctx, ns, name, tombstone, patches, opts...)
}

// Delete tombstones a resource whose head is head. The result's ID is the
// tombstone id. Of opts, WithGesture, WithUndoes and WithSignature apply
// (§7.2, §C.3.1); a client with a signer signs the tombstone.
func (c *Client) Delete(ctx context.Context, ns, name, head string, opts ...WriteOption) (*WriteResult, error) {
	if err := checkRes(ns, name); err != nil {
		return nil, err
	}
	if err := checkID("head", head); err != nil {
		return nil, err
	}
	rq := &request{header: map[string]string{"If-Match": quote(head)}}
	for _, o := range opts {
		o(rq)
	}
	if err := c.signHeader(ctx, rq, ns, name, head, nil, true); err != nil {
		return nil, err
	}
	r, err := c.do(ctx, "DELETE", "/r/"+ns+"/"+name, nil, rq)
	if err != nil {
		return nil, err
	}
	if r.status != 200 {
		return nil, r.apiError()
	}
	id := str(r.obj(), "tombstone")
	if id == "" {
		id = r.etag()
	}
	return &WriteResult{Status: r.status, ID: id, NSID: r.header.Get("X-Namespace-Revision"),
		Gesture: r.header.Get("Gesture"), Undoes: r.header.Get("Undoes")}, nil
}

// Purge purges a resource whose head (revision or tombstone) is head
// (§8.3). force purges a referenced schema (needs a * key). It returns the
// purge entry's ns_id.
func (c *Client) Purge(ctx context.Context, ns, name, head string, force bool) (string, error) {
	if err := checkRes(ns, name); err != nil {
		return "", err
	}
	if err := checkID("head", head); err != nil {
		return "", err
	}
	var q url.Values
	if force {
		q = url.Values{"force": {"1"}}
	}
	r, err := c.do(ctx, "POST", "/r/"+ns+"/"+name+"/purge", q, &request{header: map[string]string{"If-Match": quote(head)}})
	if err != nil {
		return "", err
	}
	if r.status != 204 {
		return "", r.apiError()
	}
	return r.header.Get("X-Namespace-Revision"), nil
}

// PruneRequest is the body of POST /r/{ns}/{name}/prune (§8.6).
type PruneRequest struct {
	Horizon string
	// Keep, when not nil, replaces the resource's keep set, and an empty
	// slice clears it; nil leaves the stored set alone (§8.6).
	Keep []string
	// Snapshot is the horizon's document sealed by a key holder, required
	// for resources of e2e namespaces (§8.6; see E2E.Prune).
	Snapshot string
}

// PruneResult is the outcome of a prune.
type PruneResult struct {
	Horizon string // the effective horizon (may be lower than requested)
	// NSID is the prune entry, "" when the prune neither moved the
	// horizon nor changed the keep set, or ran in a branch (§8.6).
	NSID string
}

// Prune prunes a resource's history below a horizon (§8.6). It takes no
// precondition.
func (c *Client) Prune(ctx context.Context, ns, name string, p PruneRequest) (*PruneResult, error) {
	if err := checkRes(ns, name); err != nil {
		return nil, err
	}
	body := map[string]any{"horizon": p.Horizon}
	if p.Keep != nil {
		body["keep"] = p.Keep
	}
	if p.Snapshot != "" {
		body["snapshot"] = p.Snapshot
	}
	b, err := encodeJSON(body)
	if err != nil {
		return nil, err
	}
	r, err := c.do(ctx, "POST", "/r/"+ns+"/"+name+"/prune", nil, &request{body: b, ct: "application/json"})
	if err != nil {
		return nil, err
	}
	if r.status != 200 {
		return nil, r.apiError()
	}
	return &PruneResult{Horizon: str(r.obj(), "horizon"), NSID: r.header.Get("X-Namespace-Revision")}, nil
}

// GenesisPatches is the patch set that creates doc: [{op:add, path:"", value:doc}].
func GenesisPatches(doc any) []any {
	return []any{map[string]any{"op": "add", "path": "", "value": doc}}
}
