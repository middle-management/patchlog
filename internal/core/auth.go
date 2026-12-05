package core

import (
	"context"
	"errors"
	"fmt"
	"log"
	"math"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/middle-management/patchlog/internal/grant"
	"github.com/middle-management/patchlog/internal/grantcheck"
	"github.com/middle-management/patchlog/internal/jsonv"
	"github.com/middle-management/patchlog/internal/lru"
	"github.com/middle-management/patchlog/internal/rules"
)

// Credentials are what a request presents: a bearer grant, or with
// authentication disabled an X-Author name.
type Credentials struct {
	Bearer string
	Author string
	// Edge is a verified edge grant (§C.5), for GET and HEAD under its
	// prefix only: the server sets it from a cookie, never for writes.
	Edge *EdgeGrant
	// viewed is set by ViewCredentials for a request at a view's content
	// URL (§7.9 Content), once admitted there: the resource read paths
	// then judge each revision by the view, as they judge a grant's.
	viewed *viewedBy
}

// viewedBy is a request admitted at a view's content URL: of namespace
// ns, judged by j, or reading unrestricted where j is nil (an
// unrestricted reader's /ns/{ns} cookie).
type viewedBy struct {
	ns, view string
	j        *judge
	reader   *actor
}

// Viewed reports whether cred stands for a request at a view's content
// URL (ViewCredentials).
func (c Credentials) Viewed() bool { return c.viewed != nil }

// actor is the authenticated principal of a request in one namespace.
type actor struct {
	principal grant.Principal
	verified  *grant.Verified // nil with auth disabled
	star      bool
	// bucketKey keys the principal's write buckets: root sub and kid,
	// each bucket also the namespace's own (§6.6, principalDraw).
	bucketKey string
	// exchangeKey keys its exchangeRate bucket: root sub and the
	// verifying key's thumbprint, across namespaces, since a kid is unique
	// only within one (§C.5.2 Rate, v0.88); "" for bucketKey.
	exchangeKey string
	keyRate     *grant.Rate
	// attrsSteps are the validation steps the check of the grant's attrs
	// against its key's attrs schema took (§C.4), which every check of
	// the grant counts against its budget (chargeAttrs, §6.6, v0.88);
	// attrsOver, that the check ran out, and so does every check then.
	attrsSteps int
	attrsOver  bool
	grant      *grant.Grant
	// noAuth: a request made while authentication is disabled (§1). The
	// namespace entries written for it record "grant": null (§7.4).
	noAuth bool
	// view is the view of a filtered read's cookie (§7.9,
	// filteredAdmit): such an actor never reads unrestricted (readsNS,
	// canRead).
	view string
	// judge is the per-revision read check of the grant (grantJudge),
	// once built.
	judge *judge
}

func (a *actor) id() string { return a.principal.ID }

// exchangeBucket keys a's exchangeRate bucket (exchangeKey).
func (a *actor) exchangeBucket() string {
	if a.exchangeKey != "" {
		return a.exchangeKey
	}
	return a.bucketKey
}

func (a *actor) envelope() any {
	if a.verified == nil {
		return nil
	}
	return a.principal.Envelope()
}

// authenticate verifies credentials against the configuration in force in
// namespace n (§C.2 item 1). keysOverride replaces the namespace's keys, for
// namespace creation with operator keys (then n and cfg may be nil).
func (t *tx) authenticate(nsName string, n *nsRow, cfg *Config, cred Credentials, keysOverride []grant.Key) (*actor, *Error) {
	if t.e.opt.AuthDisabled {
		name := cred.Author
		if name == "" {
			name = "anonymous"
		}
		return &actor{principal: grant.Principal{ID: name}, star: true, bucketKey: name, noAuth: true}, nil
	}
	g, err := t.decodeGrant(nsName, cred)
	if err != nil {
		return nil, err
	}
	a, err := t.verifyGrant(g, nsName, n, cfg, keysOverride)
	if err != nil {
		return nil, err
	}
	t.e.keepGrant(cred.Bearer, g)
	return a, nil
}

// decodeGrant decodes a bearer grant and checks, before anything is
// verified or looked up, the deployment's grantSize and rulesPerGrant (413,
// §C.8), and that every block carrying ns names the namespace (§C.2, §7):
// 401 without a parseable grant, one whose rules don't compile included
// (§6.6), 403 when it doesn't name the namespace, whether or not the
// namespace exists.
func (t *tx) decodeGrant(nsName string, cred Credentials) (*grant.Grant, *Error) {
	if cred.Bearer == "" {
		return nil, apiErr(401, "unauthenticated", "message", "missing grant")
	}
	g := t.e.cachedGrant(cred.Bearer)
	if g == nil {
		if d := t.decoded[cred.Bearer]; d != nil && t.e.audAccepted(d) {
			g = d
		}
	}
	if g == nil {
		var err error
		g, err = grant.DecodeLimited(cred.Bearer, t.e.grantLimits())
		if e := grantLimit(err); e != nil {
			return nil, e
		}
		if err != nil {
			return nil, authErr(err)
		}
	}
	if !g.NamesNS(nsName) {
		return nil, nsNotNamed(nsName)
	}
	return g, nil
}

// grantCache keeps bearer grants by their token once they have verified,
// so a grant presented again is neither decoded nor its signatures checked
// again (grant.Verify remembers the chain's root key). Verification still
// runs on every request against the configuration in force: times,
// revocation, key scope and rules are never cached.
//
// Only a grant that verified is stored (put, after verifyGrant): one that
// doesn't, such as a well-formed token signed by a key nobody configured,
// costs a decode on each request, as without the cache, and holds no
// memory. A decoded grant can be several times larger than its token (an
// 8 KiB token of empty JSON arrays decodes to about 100 KB), so the cache
// is bounded by the total length of its tokens as well as by their number.
// It keeps the most recently used: a fleet of devices each polling with a
// grant of its own (docs/CAPACITY.md) keeps its working set verified,
// where a cache that started over when full verified every request once
// the fleet outgrew it.
type grantCache struct {
	mu  sync.Mutex
	lru lru.Cache[string, *grant.Grant] // cost: the token's length
}

// The bounds by default (Options.GrantCacheEntries): typical tokens are a
// few hundred bytes, so 65,536 grants, and at most 32 MiB of tokens.
const (
	defaultGrantCacheEntries = 1 << 16
	maxGrantCacheBytes       = 32 << 20
)

// get returns the verified grant of token, or nil.
func (c *grantCache) get(token string) *grant.Grant {
	c.mu.Lock()
	defer c.mu.Unlock()
	g, _ := c.lru.Get(token)
	return g
}

// put keeps g, decoded from token, if its signature chain has verified,
// and reports whether it was newly kept.
func (c *grantCache) put(token string, g *grant.Grant) bool {
	if !g.ChainVerified() {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.lru.MaxEntries == 0 {
		c.lru.MaxEntries, c.lru.MaxBytes = defaultGrantCacheEntries, maxGrantCacheBytes
	}
	if _, ok := c.lru.Get(token); ok {
		return false
	}
	c.lru.Put(token, g, len(token))
	return true
}

// grantLimits are the deployment's bounds on a bearer, grantSize and
// rulesPerGrant, both deployment only (§12.2), which every decode of a
// bearer checks before anything else (§C.8), and its canonical origin,
// which the root block's aud must be (§C.1, §C.2 item 1).
func (e *Engine) grantLimits() grant.Limits {
	return grant.Limits{Size: e.opt.Maximums.GrantSize, Rules: e.opt.Maximums.RulesPerGrant, Aud: e.opt.Origin, AcceptMissingAud: e.audGraceOn()}
}

// audGraceOn reports whether a bearer without aud is accepted now
// (Options.AcceptGrantsWithoutAudUntil, by the engine's clock).
func (e *Engine) audGraceOn() bool {
	d := e.opt.AcceptGrantsWithoutAudUntil
	return !d.IsZero() && e.now().Before(d)
}

// audAccepted reports whether g, decoded earlier, may still be used for
// its aud: it carries one, or the grace for grants without one is on.
func (e *Engine) audAccepted(g *grant.Grant) bool {
	return len(g.Blocks) == 0 || g.Blocks[0].Aud != "" || e.audGraceOn()
}

// cachedGrant is the verified grant kept for token, nil for none, or for
// one without aud once the grace for such grants is over: it is decoded
// again, and refused (§C.1).
func (e *Engine) cachedGrant(token string) *grant.Grant {
	g := e.bearers.get(token)
	if g == nil || !e.audAccepted(g) {
		return nil
	}
	return g
}

// keepGrant keeps g, verified, for token (grantCache.put); a grant without
// aud newly kept is logged, at most once a minute (audGraceLog).
func (e *Engine) keepGrant(token string, g *grant.Grant) {
	if e.bearers.put(token, g) && len(g.Blocks) > 0 && g.Blocks[0].Aud == "" {
		e.audGrace.note(e.now(), g.Blocks[0], e.opt.AcceptGrantsWithoutAudUntil)
	}
}

// audGraceLog logs the grants accepted without aud, at most once a
// minute, with the count of those not logged since.
type audGraceLog struct {
	mu      sync.Mutex
	last    time.Time
	skipped int
}

func (l *audGraceLog) note(now time.Time, root grant.Block, until time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.last.IsZero() && now.Sub(l.last) < time.Minute {
		l.skipped++
		return
	}
	more := ""
	if l.skipped > 0 {
		more = fmt.Sprintf(" (and %d more since the last such line)", l.skipped)
	}
	l.last, l.skipped = now, 0
	log.Printf("warning: accepted a grant without aud (kid %s, sub %s)%s: --accept-grants-without-aud-until %s, a deviation from §C.1; mint it again with aud before then", root.Kid, root.Sub, more, until.UTC().Format(time.RFC3339))
}

// grantLimit is the 413 of a bearer over grantSize or rulesPerGrant (§C.8),
// nil for any other error. Both are checked as it is decoded, before any
// namespace is consulted, so max is the deployment's (§6.6).
func grantLimit(err error) *Error {
	var te *grant.TooLargeError
	if errors.As(err, &te) {
		return limitErr(413, "grantSize", int64(te.Size), int64(te.Max), "grant too large")
	}
	var tr *grant.TooManyRulesError
	if errors.As(err, &tr) {
		return limitErr(413, "rulesPerGrant", int64(tr.Count), int64(tr.Max), "too many rules in the grant's blocks")
	}
	return nil
}

// rulesPerGrant is the bound on a grant's rules (§6.6): the deployment's,
// whatever cfg says, since the limit is deployment only (§12.2).
func (t *tx) rulesPerGrant(*Config) int { return t.e.opt.Maximums.RulesPerGrant }

func nsNotNamed(ns string) *Error {
	return forbidden(fmt.Sprintf("the grant does not apply to namespace %q", ns))
}

// verifyGrant verifies a decoded grant against namespace n's configuration
// in force, or against keysOverride (operator keys).
func (t *tx) verifyGrant(g *grant.Grant, nsName string, n *nsRow, cfg *Config, keysOverride []grant.Key) (*actor, *Error) {
	var attrsSteps int
	var attrsOver bool
	env := grant.Env{
		Now: t.now,
		NS:  nsName,
		ValidateAttrs: func(schema any, attrs map[string]any) error {
			m := rules.Budget(t.e.opt.MaxValidationSteps)
			err := validateAttrs(schema, attrs, m)
			attrsSteps, attrsOver = m.Steps, m.Over
			if m.Over && t.stepOneAttrs {
				// Ran out in a write's check: its step 1 counts that
				// against its budget (chargeAttrs) and runs out, answered
				// after any check that fails outright (§6.6). Anywhere
				// else the grant is refused, fail closed.
				return nil
			}
			return err
		},
	}
	if keysOverride != nil {
		// Operator grants (§C.4 bootstrapping) name the namespace, which
		// may not exist yet, or "*".
		env.Keys = keysOverride
		env.Operator = true
		env.Revoked = map[string]bool{}
	} else {
		env.Keys = t.effectiveKeys(n, cfg)
		env.Revoked = t.effectiveRevoked(n, cfg)
		env.Roles = cfg.Roles
	}
	// grantSize and rulesPerGrant were checked as the bearer was decoded,
	// at the deployment's values (decodeGrant, §C.8).
	v, err := grant.Verify(g, env)
	if err != nil {
		return nil, authErr(err)
	}
	a := &actor{principal: v.Principal, verified: v, star: v.StarKey, grant: g, keyRate: v.Key.Rate, attrsSteps: attrsSteps, attrsOver: attrsOver}
	a.bucketKey = v.Principal.ID + "\x00" + v.Key.Kid
	a.exchangeKey = v.Principal.ID + "\x00" + keyThumbprint(v.Key.Pub)
	return a, nil
}

// absentNS answers a request to a namespace that doesn't exist exactly as
// one to an existing namespace whose read isn't public (§7), so existence
// is not revealed: 401 without a usable grant, 403 for a grant that
// doesn't name the namespace, and 401 for any other grant naming it, since
// no key of the namespace can verify it. Operator grants authorise only
// creating namespaces, forcing purges and listing the deployment's
// namespaces (§C.4, nslist.go): any other request under
// one is 401, as for an existing namespace whose keys don't list it.
func (t *tx) absentNS(nsName string, cred Credentials) *Error {
	return t.absentNSOp(nsName, cred, false)
}

// absentNSOp is absentNS for a request an operator grant may authorise
// (operator: a forced purge): a usable operator grant then gets 404.
func (t *tx) absentNSOp(nsName string, cred Credentials, operator bool) *Error {
	if t.e.opt.AuthDisabled {
		return notFound()
	}
	g, err := t.decodeGrant(nsName, cred)
	if err != nil {
		return err
	}
	if _, ok := findKey(t.operatorKeys(), g.Blocks[0].Kid); !ok || !operator {
		return apiErr(401, "unauthenticated", "message", "no key can verify the grant")
	}
	if _, err := t.verifyGrant(g, nsName, nil, nil, t.operatorKeys()); err != nil {
		return err
	}
	t.e.keepGrant(cred.Bearer, g)
	return notFound()
}

func authErr(err error) *Error {
	var ae *grant.AuthError
	if errors.As(err, &ae) {
		if ae.Status == 401 {
			return apiErr(401, "unauthenticated", "message", ae.Msg)
		}
		return forbidden(ae.Msg)
	}
	return apiErr(401, "unauthenticated", "message", err.Error())
}

func contains(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}

// validateAttrs checks key-scope attrs against a JSON Schema by evaluating a
// rule with that schema, on meter m: attrs whose check runs out don't
// match. The steps it takes count against the budget of every check of
// the grant (chargeAttrs, §6.6 Validation work).
func validateAttrs(schema any, attrs map[string]any, m *rules.Meter) error {
	r, err := rules.Compile(map[string]any{"op": "test", "path": "/attrs", "schema": schema})
	if err != nil {
		return fmt.Errorf("invalid attrs schema: %v", err)
	}
	var a any = map[string]any{}
	if attrs != nil {
		a = attrs
	}
	if !r.Passes(map[string]any{"attrs": a}, m) {
		return fmt.Errorf("attrs do not match the key scope")
	}
	return nil
}

// effectiveKeys applies "keys follow the base" (§C.4): a branch accepts its
// base's current keys, recursively through every local base, as well as
// its own. A kid the base has is the base's: only the base's entry is
// accepted, whatever the branch's entry says. A key the branch copied from
// its base at creation that the base has since removed stops working. Keys
// added only to the branch are its own.
func (t *tx) effectiveKeys(n *nsRow, cfg *Config) []grant.Key {
	if !n.isBranch() {
		return cfg.Keys
	}
	base := t.base(n)
	copied := t.config(n.baseConfigSeq.Int64)
	baseKeys := t.effectiveKeys(base, t.config(base.configSeq))
	out := append([]grant.Key(nil), baseKeys...)
	for _, k := range cfg.Keys {
		if hasKid(baseKeys, k.Kid) || hasKid(copied.Keys, k.Kid) {
			continue
		}
		out = append(out, k)
	}
	return out
}

func hasKid(ks []grant.Key, kid string) bool { _, ok := findKey(ks, kid); return ok }

func findKey(ks []grant.Key, kid string) (grant.Key, bool) {
	for _, k := range ks {
		if k.Kid == kid {
			return k, true
		}
	}
	return grant.Key{}, false
}

// effectiveRevoked merges the revocations of the namespace and all its
// bases (§7.6).
func (t *tx) effectiveRevoked(n *nsRow, cfg *Config) map[string]bool {
	if !n.isBranch() {
		return cfg.Revoked
	}
	out := map[string]bool{}
	for k := range cfg.Revoked {
		out[k] = true
	}
	for b := n; b.isBranch(); {
		b = t.base(b)
		for k := range t.config(b.configSeq).Revoked {
			out[k] = true
		}
	}
	return out
}

// admitOnce is admit, once for a request: a write whose transaction runs
// again (Postgres, pglock.go) keeps its draw (rateDrawn).
func (t *tx) admitOnce(draws []draw) *Error {
	if t.rateDrawn != nil && *t.rateDrawn {
		return nil
	}
	if err := t.admit(draws); err != nil {
		return err
	}
	if t.rateDrawn != nil {
		*t.rateDrawn = true
	}
	return nil
}

// basicEnvelope is the envelope of step 1 and of reads. A read envelope
// carries only action, resource and principal: it has no now, and rules
// that refer to /now fail for it (§6.4.1, §C.2 item 5, scopeRules).
func (t *tx) basicEnvelope(action, resource string, a *actor) map[string]any {
	env := map[string]any{"action": action}
	if action != "read" {
		env["now"] = t.now.Format("2006-01-02T15:04:05.000Z")
	}
	if resource != "" {
		env["resource"] = resource
	}
	if p := a.envelope(); p != nil {
		env["principal"] = p
	}
	return env
}

// authorize is step 1 of §6.2 for one verb: verbs, and the grant, key and
// role rules that refer only to the request. It does not rate-limit.
//
// The rules' schema tests draw on the write's meter. If they run out and
// no rule fails outright, the error is the write's 422 marked ranOut,
// which its caller answers only after the step's other checks and the
// rate limits (§6.6 Validation work, stepOneRanOut); answering it as it
// is refuses the write all the same.
func (t *tx) authorize(a *actor, verb, resource string) *Error {
	if a.verified == nil {
		return nil
	}
	ok, roles := a.verified.Allows(verb)
	if !ok {
		return forbidden(fmt.Sprintf("the grant does not allow %s", verb))
	}
	env := t.basicEnvelope(verb, resource, a)
	// Only writes are authorised here, and a write's rules draw on its
	// meter from step 1 on (§6.6 Validation work).
	defer t.metered(nil)()
	m := t.meter
	m.stepOne = true
	defer func() { m.stepOne = false }()
	return t.grantRulesMode(a, verb, roles, env, true, nil, m)
}

// stepOneRanOut ends step 1 for a write that authorize refused, once the
// step's other checks have passed: err as it is unless the write's rules
// ran out of validationSteps there, and then the rate limits first, 429
// if a bucket of draws is empty, else its tokens deducted and the 422
// (§6.2 step 1, §6.6 Validation work). draws are the caller's own buckets
// only (ownDraws), none for a write that is exempt.
func (t *tx) stepOneRanOut(err *Error, draws []draw) *Error {
	if err == nil || !err.ranOut || len(draws) == 0 {
		return err
	}
	if rerr := t.admitOnce(draws); rerr != nil {
		return rerr
	}
	return err
}

// ownDraws are writeDraws without the namespace's bucket: what a write
// whose step 1 ran out of validationSteps draws, only buckets keyed by
// its principal (§6.6 Validation work), which the reference's
// per-resource buckets are too.
func (t *tx) ownDraws(n *nsRow, cfg *Config, a *actor, resources []string, items int) []draw {
	var out []draw
	for _, d := range t.writeDraws(n, cfg, a, resources, items) {
		if d.name != "ratePerNamespace" {
			out = append(out, d)
		}
	}
	return out
}

// joinDraws is the draws of a and b as one admission, the costs of draws
// on one bucket added up, so that a request drawing for two reasons is
// refused or admitted at once (admit).
func joinDraws(a, b []draw) []draw {
	out := append([]draw(nil), a...)
	for _, d := range b {
		i := slices.IndexFunc(out, func(o draw) bool { return o.key == d.key })
		if i < 0 {
			out = append(out, d)
			continue
		}
		out[i].cost += d.cost
	}
	return out
}

var ruleCache sync.Map // canonical rule -> *rules.Rule

func compileCached(v any) (*rules.Rule, error) {
	k := string(jsonv.Canonical(v))
	if r, ok := ruleCache.Load(k); ok {
		return r.(*rules.Rule), nil
	}
	r, err := rules.Compile(v)
	if err != nil {
		return nil, err
	}
	ruleCache.Store(k, r)
	return r, nil
}

// canRead decides read access to a namespace, optionally for one resource
// (§C.2 item 5, §C.5).
func (t *tx) canRead(n *nsRow, cfg *Config, a *actor, resource string) bool {
	if cfg.Read == "public" || t.e.opt.AuthDisabled {
		return true
	}
	if a == nil || a.verified == nil || a.view != "" {
		return false
	}
	if !a.verified.Can["read"] {
		return false
	}
	if t.grantRules(a, "read", nil, t.basicEnvelope("read", resource, a), false) != nil {
		return false
	}
	// Rules on /doc are left to the revision the read concerns
	// (mayReadRow); the parts of them that don't refer to /doc, alls
	// flattened, hold for every revision it may read.
	if j := t.grantJudge(a); resource != "" && j != nil && j.doc && !j.byNameOnly(resource) {
		return false
	}
	return true
}

// reader authenticates a read of a resource URL (/r/{ns}/{name} and the
// URLs under it), if it carries credentials, and decides access. A grant
// that doesn't name the namespace is 403 (§7), as for a namespace that
// doesn't exist, except that public namespaces ignore it and answer as to
// an unauthenticated request; other refusals, a key-scope failure
// included, answer 404 rather than 403, so that neither the resource's
// nor the namespace's existence is revealed (§7, §C.2 item 1).
func (t *tx) reader(n *nsRow, cred Credentials, resource string) (*actor, *Error) {
	cfg := t.config(n.configSeq)
	var a *actor
	var err *Error
	if v := cred.viewed; v != nil {
		// Admitted at the view's URL (ViewCredentials): each revision is
		// judged by the view (mayReadRow).
		if v.ns != n.name {
			return nil, notFound()
		}
		return &actor{principal: v.reader.principal, bucketKey: v.reader.bucketKey, view: v.view, judge: v.j}, nil
	}
	if cred.Edge != nil && cfg.Read != "public" && !t.e.opt.AuthDisabled {
		a, err = t.edgeReader(n, cred.Edge, resource)
	} else {
		a, err = t.readerCheckURL(n, cred, func(a *actor) bool { return t.canRead(n, cfg, a, resource) }, readResource)
	}
	return a, err
}

// nsReader is reader for /ns/{ns} and the URLs under it, but the gestures
// listing (anyReader): they need unrestricted read (readsNS, §2.1). A
// grant that may read only some resources gets the answer of any read it
// may not make.
func (t *tx) nsReader(n *nsRow, cred Credentials) (*actor, *Error) {
	cfg := t.config(n.configSeq)
	if cred.Edge != nil && cfg.Read != "public" && !t.e.opt.AuthDisabled {
		return t.edgeReader(n, cred.Edge, "")
	}
	return t.readerCheck(n, cred, func(a *actor) bool { return t.readsNS(n, cfg, a, false) })
}

// accessKind classifies a reader of a namespace (§7.9 Partial reader).
type accessKind int

const (
	accessNone         accessKind = iota
	accessUnrestricted            // reads the namespace unrestricted (readsNS, §2.1)
	accessPartial                 // a partial reader of a covered namespace
)

// nsAccess authenticates a read of n's /ns/{ns} URLs as nsReader does,
// and classifies the reader: unrestricted where nsReader admits it;
// partial where n is covered (filteredScope, returned then) and the grant
// verifies there, its key's scope included (§C.2 item 1), and allows read
// through its verbs and an effective role without a rule on /now (item 2,
// item 5, readRoles), without reading n unrestricted. A grant whose blocks
// or key scope refer to /now is refused in the read check itself
// (readerCheckURL), before any redirect. Anything else is nsReader's
// refusal. An edge grant for a
// filtered read (a view's) is none: filteredAdmit judges it at filtered URLs.
func (t *tx) nsAccess(n *nsRow, cred Credentials) (*actor, accessKind, *fscope, *Error) {
	cfg := t.config(n.configSeq)
	if cred.Edge != nil && cfg.Read != "public" && !t.e.opt.AuthDisabled {
		a, err := t.edgeReader(n, cred.Edge, "")
		if err != nil {
			return nil, accessNone, nil, err
		}
		return a, accessUnrestricted, nil, nil
	}
	kind, fs := accessNone, (*fscope)(nil)
	a, err := t.readerCheck(n, cred, func(a *actor) bool {
		if t.readsNS(n, cfg, a, false) {
			kind = accessUnrestricted
			return true
		}
		if a == nil || a.verified == nil {
			return false
		}
		if !t.partialReader(a) {
			return false
		}
		if fs = t.filteredScope(n); fs != nil {
			kind = accessPartial
			return true
		}
		return false
	})
	if err != nil {
		return nil, accessNone, nil, err
	}
	return a, kind, fs, nil
}

// viewAccess is nsAccess for the grant in Authorization at a URL under
// a view prefix of covered n (§7.9 URLs), which takes the grant in a
// public namespace too (§7 step 1, v0.90): there as anywhere, a request
// without a grant that verifies is 401, a grant that doesn't name n or
// that its key's scope refuses 403, and one whose rules refer to /now
// 403; then a grant that reads n unrestricted by its own rules
// (grantReadsNS) is accessUnrestricted and a partial reader
// accessPartial, any other grant refused 403.
func (t *tx) viewAccess(n *nsRow, cred Credentials) (*actor, accessKind, *Error) {
	kind := accessNone
	a, err := t.readerCheckURL(n, cred, func(a *actor) bool {
		if t.grantReadsNS(a, false) {
			kind = accessUnrestricted
			return true
		}
		if a == nil || a.verified == nil || !t.partialReader(a) {
			return false
		}
		kind = accessPartial
		return true
	}, readView)
	if err != nil {
		return nil, accessNone, err
	}
	return a, kind, nil
}

// anyReader is reader for a request that answers any reader of the
// namespace, filtered to what it may read (the gestures listing, §7.4):
// a grant with read, through a role without a rule on /now if it carries
// roles (readRoles), whatever its rules say about resources. One whose
// blocks or key scope refer to /now is refused before the namespace's 410
// or not_offered (readerCheckURL, §C.2 item 5).
func (t *tx) anyReader(n *nsRow, cred Credentials) (*actor, *Error) {
	cfg := t.config(n.configSeq)
	if cred.Edge != nil && cfg.Read != "public" && !t.e.opt.AuthDisabled {
		return t.edgeReader(n, cred.Edge, "")
	}
	return t.readerCheck(n, cred, func(a *actor) bool {
		if cfg.Read == "public" || t.e.opt.AuthDisabled {
			return true
		}
		if a == nil || a.verified == nil {
			return false
		}
		_, ok := readRoles(a)
		return ok
	})
}

// readerCheck authenticates a read that isn't of a resource URL, such as
// /ns/{ns} and the URLs under it, or POST /ns/{ns}/keys, and decides
// access with may. A grant its key's scope doesn't allow (sub, groups,
// maxTtl, readScope …) is 403 there, as for a write: only a
// read of a resource URL in a private namespace answers 404 (§C.2 item
// 1, §7). A verified grant that may not read is 403 too (§7, v0.74).
func (t *tx) readerCheck(n *nsRow, cred Credentials, may func(*actor) bool) (*actor, *Error) {
	return t.readerCheckURL(n, cred, may, readNS)
}

// keysReader is readerCheck for POST /ns/{ns}/keys, which doesn't ignore
// the grant in a public namespace either (§7, §E.2.3): there too, a grant
// that doesn't name the namespace is 403, one that can't be used 401, and
// one its key's scope refuses 403 (§C.2 item 1), as at
// GET /ns/{ns}/principal. A grant with roles has read only through a role
// that counts for read (readRoles, §C.2 item 5): one whose read roles all
// have a rule on /now reads nothing, so /keys relays it no key (§E.2.3)
// and is 403, whatever its other rules say about /resource.
func (t *tx) keysReader(n *nsRow, cred Credentials, may func(*actor) bool) (*actor, *Error) {
	return t.readerCheckURL(n, cred, func(a *actor) bool {
		if !may(a) {
			return false
		}
		if t.e.opt.AuthDisabled || a == nil || a.verified == nil {
			return true
		}
		_, ok := readRoles(a)
		return ok
	}, readKeys)
}

// readKind is the kind of read readerCheckURL authenticates.
type readKind int

const (
	readNS       readKind = iota // /ns/{ns} and the URLs under it (readerCheck)
	readResource                 // a resource URL (reader)
	readKeys                     // POST /ns/{ns}/keys (keysReader)
	readView                     // a URL under a view prefix (viewAccess)
)

// takesGrant reports whether a read of kind in a namespace with document
// cfg takes the grant it carries: every read but in a public namespace,
// where only POST /ns/{ns}/keys and the URLs under a view prefix do (§7
// step 1, v0.90).
func takesGrant(cfg *Config, kind readKind) bool {
	return cfg.Read != "public" || kind == readKeys || kind == readView
}

// readerCheckURL is readerCheck for a kind of read: a public namespace
// ignores the grant, but at POST /ns/{ns}/keys and under a view prefix
// (takesGrant, v0.90), and a key-scope failure,
// or a verified grant that may not read, is 404 at a resource URL and 403
// elsewhere (§7, §C.2). A grant whose blocks or key scope refer to /now
// is refused every read where its grant counts (§C.2 item 5): here, as
// part of the read check, so before a purged namespace's 410, a
// not_offered and a partial reader's 302 to its filtered URL.
func (t *tx) readerCheckURL(n *nsRow, cred Credentials, may func(*actor) bool, kind readKind) (*actor, *Error) {
	cfg := t.config(n.configSeq)
	var a *actor
	if t.e.opt.AuthDisabled {
		a, _ = t.authenticate(n.name, n, cfg, cred, nil)
	} else if cred.Bearer != "" {
		g, err := t.decodeGrant(n.name, cred)
		if err == nil {
			a, err = t.verifyGrant(g, n.name, n, cfg, nil)
		}
		switch {
		case err == nil:
			t.e.keepGrant(cred.Bearer, g)
		case !takesGrant(cfg, kind):
			// Public content doesn't need the grant: one that is unusable,
			// or doesn't name the namespace, is ignored (§7).
			a = nil
		case g == nil && err.Status == 403:
			return nil, err // not named
		case err.Status == 401 || err.Status == 413:
			return nil, err
		case kind != readResource:
			// The key's scope refuses the grant (403, §C.2 item 1).
			return nil, err
		default:
			return nil, notFound()
		}
	}
	if a != nil && takesGrant(cfg, kind) && scopeReferToNow(a) {
		if kind == readResource {
			return nil, notFound()
		}
		return nil, forbidden("a grant or key rule refers to /now, which no read passes (§C.2 item 5): the grant does not allow this read in " + n.name)
	}
	if !may(a) {
		if a == nil {
			return nil, apiErr(401, "unauthenticated", "message", "missing grant")
		}
		if kind != readResource {
			// Only a resource URL hides existence from a verified grant
			// that may not read (§7, §C.2, §E.2.3).
			return nil, forbidden("the grant does not allow this read in " + n.name)
		}
		return nil, notFound()
	}
	return a, nil
}

// readsNS reports whether a reads namespace n unrestricted (§2.1, §C.5 "The
// stream is metadata"): anyone does in a public namespace or with
// authentication disabled, and otherwise a grant that may read there
// through rules none of which refers to /resource (unrestrictedRoles)
// and that pass for a read, so none on /now (§C.2 item 5). /ns/{ns} and everything under it but the gestures listing need it, as
// do a batch's source check (§7.5), branching (§7.6): a grant whose rules hide some resources could
// otherwise list their names and heads, or read them through a branch.
// Branching checks it as step 1 checks verbs (stepOne,
// §6.2, §2.1, §C.2 item 2), in a public namespace too: the grant must read
// n unrestricted and allow read, and its key-scope and block rules that
// refer only to /action or /principal must pass with /action read,
// rules over the rest of the envelope applying to their own write at step
// 6; a role that counts for read must pass all its rules against the read
// envelope, as a read does (item 5), whatever they refer to. A key-scope,
// block or role rule that refers to /now fails it, as for any read: the
// read envelope has no now (scopeRules, roleRules).
func (t *tx) readsNS(n *nsRow, cfg *Config, a *actor, stepOne bool) bool {
	if cfg.Read == "public" && !stepOne || t.e.opt.AuthDisabled {
		return true
	}
	return t.grantReadsNS(a, stepOne)
}

// grantReadsNS is readsNS judged by a's grant alone, whatever n's read
// mode: under a view prefix, where a public namespace takes the grant as
// a filter (§7 step 1, §7.9 Where, v0.90), a grant that reads it
// unrestricted keeps the unfiltered URLs and every other is filtered.
func (t *tx) grantReadsNS(a *actor, stepOne bool) bool {
	if t.e.opt.AuthDisabled {
		return true
	}
	if a == nil {
		return false
	}
	if a.verified == nil {
		// A namespace's edge grant (edgeReader), but not a filtered
		// read's (§7.9).
		return a.view == ""
	}
	roles, ok := a.unrestrictedRoles()
	if !ok {
		return false
	}
	env := t.basicEnvelope("read", "", a)
	// One budget of validationSteps for the check (§6.6 Validation work).
	defer t.readScope()()
	return t.scopeRules(a, env, stepOne, nil, t.readMeter) == nil && t.roleRules(a, "read", roles, env, false, nil, t.readMeter) == nil
}

// unrestrictedRoles reports whether a grant's rules leave every resource
// and revision readable (§2.1 Unrestricted read): its key has no
// readScope, no rule of its blocks or key scope refers to /resource or
// /doc, and, if it carries roles, some role listing read has no rule that
// refers to /resource, /doc or /now. Those roles are returned, nil for a
// grant without roles; roles are alternatives (§C.1.1), so one is enough.
// A role with a rule on /now doesn't count for read (§C.2 item 5), so it
// gives no unrestricted read either: it is left out here, not only by the
// read envelope its callers then evaluate (readsNS, the /keys relay of
// K_e), so that no caller can take it for one (v0.82).
func (a *actor) unrestrictedRoles() ([]string, bool) {
	v := a.verified
	if v.Key.ReadScopeResource || refersToResource(v.KeyRules) || refersToResource(v.BlockRules) ||
		refersToDoc(v.KeyRules) || refersToDoc(v.BlockRules) {
		return nil, false
	}
	ok, roles := v.Allows("read")
	if !ok || !v.HasRoles() {
		return nil, ok
	}
	var out []string
	for _, r := range roles {
		if rs := v.RoleRules(r); !refersToResource(rs) && !refersToDoc(rs) && !rulesReferToNow(rs) {
			out = append(out, r)
		}
	}
	return out, len(out) > 0
}

// refersToResource reports whether a rule of rs refers to /resource, or
// to the whole envelope. A rule that doesn't compile counts.
func refersToResource(rs []any) bool {
	for _, rv := range rs {
		r, err := compileCached(rv)
		if err != nil || r.Refs()["resource"] || r.Refs()["*"] {
			return true
		}
	}
	return false
}

// refersToDoc reports whether a rule of rs refers to /doc, or to the
// whole envelope (grantcheck.RefersToDoc). A rule that doesn't compile
// counts.
func refersToDoc(rs []any) bool {
	for _, rv := range rs {
		r, err := compileCached(rv)
		if err != nil || grantcheck.RefersToDoc(r) {
			return true
		}
	}
	return false
}

// rateLimiter holds the token buckets of §6.6: one per namespace, per
// principal, per (namespace, resource, principal) written, and so on. A
// bucket that has refilled to its burst is the same as one never drawn on
// (admit creates them full), so sweep drops those, at most once a minute
// once there are many: buckets were never dropped, and memory grew with
// every resource and principal written until restart.
//
// On Postgres, unless Options.LocalRateBuckets, the buckets live in the
// store instead, shared by every instance (store, ratebuckets.go).
type rateLimiter struct {
	mu    sync.Mutex
	b     map[string]*bucket
	swept time.Time
	store *bucketStore
}

type bucket struct {
	tokens float64
	last   time.Time
	rate   Rate // the rate last drawn under, for sweep
}

// sweepAbove is how many buckets there are before admit sweeps.
const sweepAbove = 1024

// sweep drops the buckets that have refilled to their burst by now.
func (rl *rateLimiter) sweep(now time.Time) {
	for k, b := range rl.b {
		if b.rate.Rate > 0 && b.tokens+now.Sub(b.last).Seconds()*b.rate.Rate >= b.rate.Burst {
			delete(rl.b, k)
		}
	}
	rl.swept = now
}

// refill adds what a bucket refilled since it was last drawn on, up to its
// burst. A request that read the clock before another drew on the bucket
// finds it there already: time doesn't run backwards for a bucket.
func (b *bucket) refill(now time.Time, r Rate) {
	if el := now.Sub(b.last); el > 0 {
		b.tokens = math.Min(r.Burst, b.tokens+el.Seconds()*r.Rate)
		b.last = now
	}
}

func newRateLimiter() *rateLimiter { return &rateLimiter{b: map[string]*bucket{}} }

// close closes the store's pool, if the buckets are in the store.
func (rl *rateLimiter) close() error {
	if rl.store == nil {
		return nil
	}
	return rl.store.close()
}

type draw struct {
	key  string
	rate Rate
	cost float64
	name string // the limit of §6.6, reported in a 429
}

// admit checks every bucket holds a token, then deducts each cost (§6.6).
// It returns the wait until the first empty bucket refills, and the limit
// that has the longest wait.
func (rl *rateLimiter) admit(now time.Time, draws []draw) (time.Duration, string, bool) {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	if len(rl.b) > sweepAbove && now.Sub(rl.swept) > time.Minute {
		rl.sweep(now)
	}
	var wait time.Duration
	var hit string
	bs := make([]*bucket, len(draws))
	for i, d := range draws {
		b := rl.b[d.key]
		if b == nil {
			b = &bucket{tokens: d.rate.Burst, last: now}
			rl.b[d.key] = b
		}
		b.rate = d.rate
		b.refill(now, d.rate)
		bs[i] = b
		if b.tokens < 1 {
			w := time.Duration((1 - b.tokens) / d.rate.Rate * float64(time.Second))
			if w > wait {
				wait, hit = w, d.name
			}
		}
	}
	if wait > 0 {
		return wait, hit, false
	}
	for i, d := range draws {
		bs[i].tokens -= d.cost
	}
	return 0, "", true
}

// rateLimit draws a request's tokens: one per resource from each
// per-resource bucket, and items from the principal and namespace buckets.
func (t *tx) rateLimit(n *nsRow, cfg *Config, a *actor, resources []string, items int) *Error {
	return t.admit(t.writeDraws(n, cfg, a, resources, items))
}

// writeDraws are the draws of a write (rateLimit).
func (t *tx) writeDraws(n *nsRow, cfg *Config, a *actor, resources []string, items int) []draw {
	l := cfg.Limits
	// An allowance's own bucket replaces the principal and namespace
	// buckets; per-resource buckets still apply (§6.6).
	d := t.principalDraw(n, cfg, a, float64(items))
	draws := []draw{d}
	if d.name != "allowance" {
		draws = append(draws, draw{"n\x00" + n.name, l.RatePerNamespace, float64(items), "ratePerNamespace"})
	}
	for _, r := range resources {
		draws = append(draws, draw{"r\x00" + n.name + "\x00" + r + "\x00" + a.bucketKey, l.RatePerResource, 1, "ratePerResource"})
	}
	return draws
}

// principalDraw is the draw of cost tokens from the principal's bucket in
// n, lowered to its key's rate, or from its allowance's bucket if that
// has a rate (§6.6).
func (t *tx) principalDraw(n *nsRow, cfg *Config, a *actor, cost float64) draw {
	if al := t.allowanceOf(cfg, a); al != nil && al.Rate.Rate > 0 {
		return draw{"a\x00" + n.name + "\x00" + al.Sub + "\x00" + al.Kid, al.Rate, cost, "allowance"}
	}
	pr := cfg.Limits.RatePerPrincipal
	if a.keyRate != nil && a.keyRate.Rate < pr.Rate {
		pr = Rate{a.keyRate.Rate, math.Min(a.keyRate.Burst, pr.Burst)}
	}
	return draw{"p\x00" + n.name + "\x00" + a.bucketKey, pr, cost, "ratePerPrincipal"}
}

// blobDraw is the draw of an upload's bytes from the principal's blobRate
// bucket, or its allowance's (§6.6, §7.8).
func (t *tx) blobDraw(n *nsRow, cfg *Config, a *actor, size int64) draw {
	if al := t.allowanceOf(cfg, a); al != nil && al.BlobRate.Rate > 0 {
		return draw{"ab\x00" + n.name + "\x00" + al.Sub + "\x00" + al.Kid, al.BlobRate, float64(size), "allowance.blobRate"}
	}
	return draw{"b\x00" + n.name + "\x00" + a.bucketKey, cfg.Limits.BlobRate, float64(size), "blobRate"}
}

// admit draws tokens, or answers 429 (§6.6).
//
// In a write's check outside the lock (checkOutside, drawLater) on the
// store's buckets it only records the draws, which checkOutside makes
// once the check's read transaction has ended, so that no connection of
// the main pool waits, idle in a transaction, for the bucket pool and
// the buckets' row locks: the check goes on as if admitted. Unless this
// instance last found a bucket of draws empty and it hasn't refilled
// since (bucketStore.knownEmpty): then the check stops here (errDrawFirst),
// as it would at a 429, and runs again once the draw admits it.
func (t *tx) admit(draws []draw) *Error {
	var wait time.Duration
	var hit string
	var ok bool
	if s := t.e.rate.store; s != nil {
		if l := t.drawLater; l != nil {
			l.draws = append(l.draws, draws)
			if s.knownEmpty(t.now, draws) {
				l.first = true
				return errDrawFirst
			}
			return nil
		}
		var err error
		wait, hit, ok, err = s.admit(t.ctx, t.now, draws)
		t.must(err)
	} else {
		wait, hit, ok = t.e.rate.admit(t.now, draws)
	}
	if !ok {
		return rateRefused(wait, hit)
	}
	return nil
}

// rateRefused is the 429 of a refused draw (§6.6): Retry-After in whole
// seconds, rounded up, and in the body retryAfter, the wait in seconds as
// a decimal (rounded up to the millisecond), which a client under a fast
// allowance waits by instead.
func rateRefused(wait time.Duration, hit string) *Error {
	secs := int(math.Ceil(wait.Seconds()))
	if secs < 1 {
		secs = 1
	}
	e := apiErr(429, "rate", "message", "rate limit exceeded", "limit", hit, "retryAfter", math.Ceil(wait.Seconds()*1000)/1000)
	e.Header = map[string][]string{"Retry-After": {fmt.Sprint(secs)}}
	return e
}

// drawLater holds the draws a write's check recorded (admit), in order,
// for checkOutside to make after its read transaction.
type drawLater struct {
	draws [][]draw
	// first: the check stopped at the last of draws (errDrawFirst).
	first bool
}

// errDrawFirst stops a write's check at a draw on a bucket this instance
// found empty (admit). checkOutside never answers it.
var errDrawFirst = &Error{Status: 429, Body: map[string]any{"code": "rate"}}

// drawAfter makes the draws a write's check recorded (drawLater), one
// atomic draw after another as the check would have, and answers the
// first refusal's 429.
func (e *Engine) drawAfter(ctx context.Context, now time.Time, l *drawLater) error {
	for _, draws := range l.draws {
		wait, hit, ok, err := e.rate.store.admit(ctx, now, draws)
		if err != nil {
			return err
		}
		if !ok {
			return rateRefused(wait, hit)
		}
	}
	return nil
}

// charge deducts more from a bucket an admitted request drew on: an
// upload's bytes beyond what it declared (§7.8).
func (rl *rateLimiter) charge(now time.Time, d draw) {
	if rl.store != nil {
		// The upload is stored: a failure to charge leaves its bytes
		// undrawn, which only the log tells.
		if err := rl.store.charge(context.Background(), now, d); err != nil {
			log.Printf("rate buckets: charging %s: %v", d.name, err)
		}
		return
	}
	rl.mu.Lock()
	defer rl.mu.Unlock()
	b := rl.b[d.key]
	if b == nil {
		b = &bucket{tokens: d.rate.Burst, last: now}
		rl.b[d.key] = b
	}
	b.rate = d.rate
	b.refill(now, d.rate)
	b.tokens -= d.cost
}

// allowanceOf returns the actor's allowance in a configuration, if any:
// the first matching entry whose until hasn't passed, so one that has
// ended doesn't hide a later one (§6.6 Allowances). Without a verified
// grant (authentication disabled) there is no signing key, and an entry
// matches on sub alone.
func (t *tx) allowanceOf(cfg *Config, a *actor) *Allowance {
	kid := ""
	if a.verified != nil {
		kid = a.verified.Key.Kid
	}
	return cfg.allowanceAt(t.now, a.principal.ID, kid)
}

// guardedPaths need a grant chained to a * key (§7.4, §C.2): a config
// write or a branch's patches covering or overlapping one of them.
var guardedPaths = []string{"/keys", "/roles", "/revoked", "/limits", "/allowances", "/merge", "/retention", "/encryption", "/signatures", "/nonce", "/schemaReads"}

func touchesGuarded(writes []string) bool {
	for _, w := range writes {
		for _, g := range guardedPaths {
			if pointerOverlaps(w, g) {
				return true
			}
		}
	}
	return false
}

func pointerOverlaps(a, b string) bool {
	return a == b || strings.HasPrefix(b, a+"/") || strings.HasPrefix(a, b+"/") || a == ""
}
