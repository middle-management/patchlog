package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/middle-management/patchlog/internal/core"
	"github.com/middle-management/patchlog/internal/edge"
)

// WithEdgeGrants enables POST /edge-grants (§C.5.2): grants are exchanged
// for edge grants as cookies, issued with c's newest key and verified
// with any it holds, so its keys rotate (edge.Cookies.AddKey). Without
// it the origin still issues them, named edge.DefaultKid, under a random
// key of this process, which no edge can verify: never under the key
// derived from the edge secret (WithEdge), which every holder of the
// secret, services included, can derive (edge.Verifier.CookieKey).
func WithEdgeGrants(c *edge.Cookies) Option { return func(s *Server) { s.cookies = c } }

type edgeGrantKey struct{}

// edgeCred is the edge grant a GET or HEAD carries in a cookie covering
// its path, checked as an edge checks it (edge.Cookies.Check), when it
// carries no Authorization, not even an empty one (§C.5.3). Writes, POST /edge-grants included,
// never get one. Its namespace and resource are those of its prefix, and
// for a partial reader's prefix /ns/{ns}/view/{view} its view (§7.9); a
// cookie for a prefix the origin doesn't issue is ignored.
func (s *Server) edgeCred(r *http.Request) *http.Request {
	if s.cookies == nil || len(r.Header.Values("Authorization")) > 0 {
		return r
	}
	cl := s.cookies.FromRequest(r, s.e.Now())
	if cl == nil {
		return r
	}
	p, ok := edge.ParseCorePrefix(cl.Prefix)
	if !ok {
		return r
	}
	eg := &core.EdgeGrant{NS: p.NS, Resource: p.Resource, View: p.View, Prefix: cl.Prefix, Exp: time.Unix(cl.Exp, 0)}
	return r.WithContext(context.WithValue(r.Context(), edgeGrantKey{}, eg))
}

// referrerCache sets Cache-Control for a schema revision served under
// schemaReads to a reader of a referrer (§6.1, core.Rev.Referrer). It
// depends on the referrer, so it is private, revalidated before every
// reuse, and no shared cache stores it, whatever the edge's headers say
// (§9).
func referrerCache(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", ccPrivate)
	edge.NoStore(w.Header())
}

// edgeGrants is POST /edge-grants (§C.5.2): with the grant in
// Authorization, or several in the body (edgeGrantBearers), 200 with
// { prefixes, exp } and one Set-Cookie per prefix: Path the prefix
// (/r/{ns}/{name}, /r/{ns}, /ns/{ns}, covering what lies below), Secure,
// HttpOnly, SameSite as the Cookies say (None with credentialed origins,
// else Lax), named per prefix. Each grant's cookies last until its exp or
// MaxGrantTTL, whichever is sooner; a prefix several grants give gets one
// cookie, lasting as long as the longest, and exp is the earliest. The
// prefixes are in the order the grants first give them. no-store.
func (s *Server) edgeGrants(w http.ResponseWriter, r *http.Request) {
	noStore(w)
	if err := s.e.EdgeGrantsOffered(); err != nil {
		writeErr(w, err) // whatever the body (§C.5.2)
		return
	}
	bearers, err := s.edgeGrantBearers(r)
	if err != nil {
		writeErr(w, err)
		return
	}
	res, err := s.e.IssueEdgeGrantsWithin(r.Context(), bearers, s.cookies.MaxTTL())
	if err != nil {
		writeErr(w, err)
		return
	}
	prefixes := []string{}
	exps := map[string]time.Time{}
	for _, g := range res.Grants {
		exp := s.cookies.Lifetime(res.Now, g.Exp)
		for _, p := range g.Prefixes() {
			old, ok := exps[p]
			if !ok {
				prefixes = append(prefixes, p)
			}
			if !ok || exp.After(old) {
				exps[p] = exp
			}
		}
	}
	var first time.Time
	for _, p := range prefixes {
		http.SetCookie(w, s.cookies.Issue(edge.Claims{Prefix: p, Exp: exps[p].Unix()}, res.Now))
		if first.IsZero() || exps[p].Before(first) {
			first = exps[p]
		}
	}
	writeJSON(w, 200, map[string]any{"prefixes": prefixes, "exp": first.UTC().Format(time.RFC3339)})
}

// edgeGrantBearers are the grants POST /edge-grants exchanges (§C.5.2):
// those of a body { "grants": [ … ] }, 1 to core.MaxEdgeGrants tokens as
// they would follow "Bearer ", which takes no Authorization (400
// otherwise); without a body, the grant in Authorization, if any. A
// cookie never authorises issuing another. The body must be
// application/json (415 otherwise): a cross-site form can send text/plain
// without a CORS preflight, and would set cookies of its own grant in the
// reader's browser. It is compared as a media type: a charset naming UTF-8
// is the only parameter it may carry (§7.2).
func (s *Server) edgeGrantBearers(r *http.Request) ([]string, error) {
	// Room for every grant at the largest grant size, as base64 with its
	// optional prefix and padding, quoted, and some whitespace.
	max := core.MaxEdgeGrants*(len("biscuit:")+base64.URLEncoding.EncodedLen(s.e.Limits().GrantSize)+4) + 4096
	body, err := io.ReadAll(io.LimitReader(r.Body, int64(max)+1))
	if err != nil {
		return nil, badInput("could not read body")
	}
	// More than room for the grants an exchange takes is over its limits:
	// 400 bad_input (§12, §C.5.2), not a grant's grantSize, which no grant
	// was measured against. A grant too large is grantSize when decoded.
	if len(body) > max {
		return nil, tooLarge(len(body), noLimit)
	}
	if len(body) == 0 {
		if c := creds(r); c.Bearer != "" {
			return []string{c.Bearer}, nil
		}
		return nil, nil
	}
	// Authorization counts as present even when empty (§C.5.2, §C.5.3).
	if len(r.Header.Values("Authorization")) > 0 {
		return nil, badInput("grants in the body take no Authorization (§C.5.2)")
	}
	if err := requireType(r, jsonType); err != nil {
		return nil, err
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	v, err := readJSON(r, max, noLimit)
	if err != nil {
		return nil, err
	}
	m, _ := v.(map[string]any)
	grants, ok := m["grants"].([]any)
	if !ok || len(m) != 1 || len(grants) < 1 || len(grants) > core.MaxEdgeGrants {
		return nil, badInput(fmt.Sprintf("body must be { grants: [ … ] }, 1 to %d grants (§C.5.2)", core.MaxEdgeGrants))
	}
	out := make([]string, len(grants))
	for i, g := range grants {
		if out[i], ok = g.(string); !ok {
			return nil, badInput("each grant is a string: the token as it would follow \"Bearer \" (§C.5.2)")
		}
		out[i] = strings.TrimSpace(out[i]) // as in Authorization (creds)
	}
	return out, nil
}
