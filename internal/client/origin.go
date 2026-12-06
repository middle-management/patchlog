package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
)

// A consumer that reads through a mirror or CDN it doesn't control
// confirms a 410 (purged), which carries nothing to verify, at the origin
// before dropping anything (TOOLS §G.2 Verification, §10). WithOrigin
// names that origin; the client then confirms every 410 purged its base
// answers there (confirmPurge) before returning it, so every consumer
// built on the client (follow, verify, the index, the janitor) acts only
// on a purge the origin confirms. The origin can't be learnt from the
// mirror's own GET / (§7): that is the mirror's word, so it is configured.

// WithOrigin names the URL the client reaches the deployment's origin at,
// when the base URL New was given is a mirror or CDN in front of it. A 410
// purged from the base is then confirmed at the origin, with the same
// grant, before it is returned (ConfirmPurge): GET /ns/{ns} there, which
// §8.5 answers as every URL of a purged namespace. An origin that serves
// the namespace, or names another purge-ns entry, gives a
// *PurgeDisputedError instead; one that can't be reached, or answers 408,
// 429 or 5xx, a *PurgeUnconfirmedError. Both are Retryable: nothing is
// dropped, and a later read tries again.
//
// Without it, or with the base URL itself, the base is taken to be the
// origin, as before: that is safe only when it is.
func WithOrigin(originURL string) Option {
	return func(c *Client) { c.origin = strings.TrimRight(originURL, "/") }
}

// CheckOriginURL reports whether s is a URL WithOrigin can use: an
// absolute http or https URL.
func CheckOriginURL(s string) error {
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("client: invalid origin URL %q", s)
	}
	return nil
}

// OriginURL is the URL the client confirms purges at (WithOrigin), ""
// where it takes its base URL to be the origin.
func (c *Client) OriginURL() string { return c.origin }

// normOrigin drops an origin that is the base itself: nothing to confirm.
func (c *Client) normOrigin() {
	if strings.EqualFold(c.origin, c.base) {
		c.origin = ""
	}
}

// PurgeDisputedError is a 410 purged from a mirror (the client's base URL)
// that the origin (WithOrigin) disputes: it serves the namespace, names
// another purge-ns entry, or refuses the request otherwise. Nothing should
// be dropped on it; it is reported, and the read tried again later.
type PurgeDisputedError struct {
	NS     string
	Mirror string // the base URL that answered 410 purged
	Origin string // the origin's URL
	// Head is the purge-ns entry the mirror's 410 named ("" if none).
	Head string
	// OriginStatus, OriginCode and OriginHead are the origin's answer to
	// GET /ns/{ns}: 302 with the namespace's head where it is live.
	OriginStatus int
	OriginCode   string
	OriginHead   string
	// Method and Path are the request the mirror answered.
	Method, Path string
}

func (e *PurgeDisputedError) Error() string {
	s := fmt.Sprintf("patchlog: %s %s: %s answers 410 purged", e.Method, e.Path, e.Mirror)
	if e.Head != "" {
		s += " (purge-ns " + e.Head + ")"
	}
	s += fmt.Sprintf(", but the origin %s answers %d", e.Origin, e.OriginStatus)
	if e.OriginCode != "" {
		s += " " + e.OriginCode
	}
	if e.OriginHead != "" {
		s += " at " + e.OriginHead
	}
	return s + " for /ns/" + e.NS + ": the purge isn't confirmed, so nothing is dropped (TOOLS §G.2)"
}

// PurgeUnconfirmedError is a 410 purged from a mirror that the origin
// couldn't confirm for now: it couldn't be reached, or answered 408, 429
// or 5xx (Err). Unreachability is never confirmation: nothing should be
// dropped, and the read tried again later.
type PurgeUnconfirmedError struct {
	NS           string
	Mirror       string
	Origin       string
	Head         string
	Method, Path string
	Err          error
}

func (e *PurgeUnconfirmedError) Error() string {
	return fmt.Sprintf("patchlog: %s %s: %s answers 410 purged, which can't be confirmed at the origin %s for now, so nothing is dropped (TOOLS §G.2): %v",
		e.Method, e.Path, e.Mirror, e.Origin, e.Err)
}

// Unwrap is the origin's failure: never a 410.
func (e *PurgeUnconfirmedError) Unwrap() error { return e.Err }

// ConfirmPurge confirms at the origin (WithOrigin) that namespace ns is
// purged, as a read of the base answered, at purge-ns entry head ("" where
// that answer named none): nil once the origin answers GET /ns/{ns} 410
// purged too, naming the same entry where both name one, and at once
// without an origin. Otherwise a *PurgeDisputedError or a
// *PurgeUnconfirmedError, or ctx's error.
func (c *Client) ConfirmPurge(ctx context.Context, ns, head string) error {
	_, err := c.confirmPurge(ctx, ns, head, "GET", "/ns/"+ns)
	return err
}

// confirmPurge is ConfirmPurge for a request method path that the base
// answered 410 purged; it returns the origin's answer.
func (c *Client) confirmPurge(ctx context.Context, ns, head, method, path string) (*response, error) {
	if c.origin == "" {
		return nil, nil
	}
	unconfirmed := func(err error) error {
		return &PurgeUnconfirmedError{NS: ns, Mirror: c.base, Origin: c.origin, Head: head, Method: method, Path: path, Err: err}
	}
	if err := checkNS(ns); err != nil {
		return nil, unconfirmed(err)
	}
	// The origin's own client: the same grant and author, and no origin
	// of its own, so it never confirms again. It sends the grant under
	// the client's transport rules (§7 Transport, sendChecked): over
	// https, plain http to loopback, or plain http to an origin of
	// WithPlainHTTPOrigin at an address in its ranges. An origin it won't
	// send the grant to can't confirm anything (ErrPlainHTTP): the purge
	// stays unconfirmed.
	oc := &Client{base: c.origin, hc: c.hc, bearer: c.bearer, author: c.author, plain: c.plain, ownTransport: c.ownTransport}
	r, err := oc.do(ctx, "GET", "/ns/"+ns, nil, nil)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil {
		return nil, unconfirmed(err)
	}
	if r.status == 408 || r.status == 429 || r.status >= 500 {
		return nil, unconfirmed(r.apiError())
	}
	ae := r.apiError()
	oh := ae.Head()
	if r.status == 302 {
		oh = r.etag()
	}
	if r.status == 410 && ae.Code == "purged" && (head == "" || oh == "" || oh == head) {
		return r, nil
	}
	return nil, &PurgeDisputedError{NS: ns, Mirror: c.base, Origin: c.origin, Head: head,
		OriginStatus: r.status, OriginCode: ae.Code, OriginHead: oh, Method: method, Path: path}
}

// checkPurge confirms r at the origin (WithOrigin) if it is a 410 purged:
// it returns r once confirmed, naming the origin's purge-ns entry where r
// named none, and the error otherwise. Any other answer, and every answer
// without an origin, is returned as it is.
//
// The namespace confirmed is the one the request's path names, never one
// the mirror's body names instead, or a mirror could have a live
// namespace dropped on another's purge. Only a write that names other
// namespaces (a batch's local source, §7.5), or a path naming none (an
// exchange, §C.5.2), is confirmed for the namespace its body names. A
// sealed read's POST /ns/{ns}/keys is a read.
func (c *Client) checkPurge(ctx context.Context, r *response) (*response, error) {
	if c.origin == "" || r.status != 410 {
		return r, nil
	}
	m := r.obj()
	if str(m, "code") != "purged" {
		return r, nil
	}
	ns := nsOfPath(r.path)
	read := r.method == "GET" || r.method == "HEAD" || strings.HasSuffix(r.path, "/keys")
	if b := str(m, "ns"); b != "" && (ns == "" || !read) {
		ns = b
	}
	head := str(m, "head")
	o, err := c.confirmPurge(ctx, ns, head, r.method, r.path)
	if err != nil {
		return nil, err
	}
	oh := str(o.obj(), "head")
	if head != "" || oh == "" {
		return r, nil
	}
	body := map[string]any{}
	for k, v := range m {
		body[k] = v
	}
	body["head"] = oh
	b, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	return &response{status: r.status, header: r.header, body: b, method: r.method, path: r.path}, nil
}

// nsOfPath is the namespace a core URL path names: /ns/{ns}… or
// /r/{ns}/…, "" for any other.
func nsOfPath(p string) string {
	for _, pre := range []string{"/ns/", "/r/"} {
		if rest, ok := strings.CutPrefix(p, pre); ok {
			ns, _, _ := strings.Cut(rest, "/")
			ns, _, _ = strings.Cut(ns, "?")
			return ns
		}
	}
	return ""
}

// IsPurgeDisputed reports a 410 purged from a mirror that the origin
// disputes (*PurgeDisputedError).
func IsPurgeDisputed(err error) bool {
	var pd *PurgeDisputedError
	return errors.As(err, &pd)
}

// IsPurgeUnconfirmed reports a 410 purged from a mirror that the origin
// couldn't confirm for now (*PurgeUnconfirmedError).
func IsPurgeUnconfirmed(err error) bool {
	var pu *PurgeUnconfirmedError
	return errors.As(err, &pu)
}
