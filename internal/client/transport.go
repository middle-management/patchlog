package client

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/middle-management/patchlog/internal/sig"
	"github.com/middle-management/patchlog/internal/telemetry"
)

// ErrPlainHTTP is a credential the client won't send: over plain http to
// a host that isn't loopback, but to an origin it is configured for with
// its declared network's ranges, and at an address in them (§7 Transport,
// TOOLS §11).
var ErrPlainHTTP = errors.New("client: credentials go only over https, plain http to loopback, or plain http to an origin configured with its declared network (§7 Transport)")

// Loopback reports whether host, a URL's host with or without a port, is a
// loopback address (127.0.0.0/8, ::1) or localhost (§7 Transport), over
// which plain http may carry credentials.
func Loopback(host string) bool {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// SecureURL reports whether a credential may go to u whatever the client
// is configured for: over https, or over plain http to loopback (§7
// Transport). Every request carrying a grant (Authorization,
// Source-Authorization) or an edge-grant cookie, and every read of keys a
// verifier trusts, goes so, or to an origin of PlainHTTPOrigins.
func SecureURL(u *url.URL) bool {
	switch strings.ToLower(u.Scheme) {
	case "https":
		return true
	case "http":
		return Loopback(u.Host)
	}
	return false
}

// CheckCredentials refuses req if it carries a credential (Authorization,
// Source-Authorization or a Cookie) to a URL SecureURL refuses, so that no
// tool sends one over plain http but to loopback (§7 Transport, TOOLS
// §11). Requests without one pass. A client configured with
// WithPlainHTTPOrigin checks with its own (Client.CheckCredentials).
func CheckCredentials(req *http.Request) error {
	return (*PlainHTTPOrigins)(nil).Check(req)
}

func carriesCredential(req *http.Request) string {
	for _, h := range []string{"Authorization", "Source-Authorization", "Cookie"} {
		if len(req.Header.Values(h)) > 0 {
			return h
		}
	}
	return ""
}

// PlainHTTPOrigins are the origins a client may send credentials to over
// plain http, and read keys from so, each with its declared network's
// address ranges (§7 Transport, TOOLS §11): never a default for every
// host. A request to one goes only through RoundTripper, whose
// connections are dialed directly (no proxy) and kept only when the
// connection's own peer address is in the origin's ranges, so a name
// that resolves outside them gets nothing. The zero value, and nil, hold
// none.
type PlainHTTPOrigins struct {
	mu      sync.Mutex
	origins map[string][]netip.Prefix // canonical origin → ranges
	byAddr  map[string][]netip.Prefix // host:port dialed → ranges
	tr      *http.Transport
	rt      http.RoundTripper
}

// ParsePlainHTTPOrigin reads ORIGIN=CIDR, the form of the tools'
// --plain-http-origin: an http origin in canonical form (§C.3) and one
// range of its declared network (a bare address is a /32 or /128).
func ParsePlainHTTPOrigin(s string) (origin string, p netip.Prefix, err error) {
	i := strings.LastIndex(s, "=")
	if i < 0 {
		return "", p, fmt.Errorf("%q: want ORIGIN=CIDR, e.g. http://patchlog:8080=10.244.0.0/16", s)
	}
	origin = s[:i]
	if p, err = ParseRange(s[i+1:]); err != nil {
		return "", p, fmt.Errorf("%q: %v", s, err)
	}
	return origin, p, nil
}

// ParseRange reads one range of a declared network strictly: a CIDR
// without host bits set, or a bare address (a /32 or /128), without a zone
// or an IPv4-mapped IPv6 form.
func ParseRange(v string) (netip.Prefix, error) {
	var p netip.Prefix
	if strings.Contains(v, "/") {
		var err error
		if p, err = netip.ParsePrefix(v); err != nil {
			return p, fmt.Errorf("not a CIDR range: %v", err)
		}
		if p != p.Masked() {
			return p, fmt.Errorf("host bits are set (the range is %s)", p.Masked())
		}
	} else {
		addr, err := netip.ParseAddr(v)
		if err != nil {
			return p, fmt.Errorf("not a CIDR range or an IP address: %v", err)
		}
		if addr.Zone() != "" {
			return p, errors.New("an address with a zone")
		}
		p = netip.PrefixFrom(addr, addr.BitLen())
	}
	if p.Addr().Is4In6() {
		return p, errors.New("give the IPv4 range itself, not an IPv4-mapped IPv6 one")
	}
	return p, nil
}

// Add configures origin, an http origin in canonical form (§C.3), with
// ranges of its declared network; adding an origin again adds ranges.
func (p *PlainHTTPOrigins) Add(origin string, ranges ...netip.Prefix) error {
	if !strings.HasPrefix(origin, "http://") || !sig.CanonicalOrigin(origin) {
		return fmt.Errorf("client: plain http origin %q: an http origin in canonical form, scheme://host[:port] in lowercase without a default port, path or trailing slash (§C.3)", origin)
	}
	if len(ranges) == 0 {
		return fmt.Errorf("client: plain http origin %s: give its declared network's ranges (§7 Transport)", origin)
	}
	u, _ := url.Parse(origin)
	addr := u.Host
	if u.Port() == "" {
		addr = net.JoinHostPort(u.Hostname(), "80")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.origins == nil {
		p.origins, p.byAddr = map[string][]netip.Prefix{}, map[string][]netip.Prefix{}
	}
	p.origins[origin] = append(p.origins[origin], ranges...)
	p.byAddr[addr] = p.origins[origin]
	return nil
}

// Origins lists the configured origins with their ranges, for logging.
func (p *PlainHTTPOrigins) Origins() map[string][]netip.Prefix {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make(map[string][]netip.Prefix, len(p.origins))
	for o, r := range p.origins {
		out[o] = append([]netip.Prefix(nil), r...)
	}
	return out
}

// Allows reports whether u is plain http to a configured origin.
func (p *PlainHTTPOrigins) Allows(u *url.URL) bool {
	if p == nil || !strings.EqualFold(u.Scheme, "http") {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	_, ok := p.origins["http://"+strings.ToLower(u.Host)]
	if !ok && u.Port() == "80" {
		_, ok = p.origins["http://"+strings.ToLower(u.Hostname())]
	}
	return ok
}

// Check refuses req if it carries a credential to a URL that is neither
// SecureURL nor a configured origin's (§7 Transport, TOOLS §11). A request
// it lets through to a configured origin must be sent through
// RoundTripper, which checks the address.
func (p *PlainHTTPOrigins) Check(req *http.Request) error {
	if SecureURL(req.URL) || p.Allows(req.URL) {
		return nil
	}
	if h := carriesCredential(req); h != "" {
		return fmt.Errorf("%w: refusing to send %s to %s", ErrPlainHTTP, h, req.URL.Redacted())
	}
	return nil
}

// CheckRedirect is the CheckRedirect of an http.Client sending through
// RoundTripper (§7 Transport, TOOLS §11, v0.95): a redirect from a
// configured origin is followed with a credential only to that same
// origin (scheme, host and port), its connection checked again by
// RoundTripper; net/http would keep Authorization on a redirect to a
// subdomain, or to another port of the host. Every hop is checked as the
// first request was (Check), and at most 10 are followed.
func (p *PlainHTTPOrigins) CheckRedirect(next *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return errors.New("stopped after 10 redirects")
	}
	if first := via[0]; p.Allows(first.URL) && !sameOrigin(first.URL, next.URL) {
		if h := carriesCredential(next); h != "" {
			return fmt.Errorf("%w: refusing to follow a redirect from %s to another origin, %s, with %s", ErrPlainHTTP, originOf(first.URL), originOf(next.URL), h)
		}
	}
	return p.Check(next)
}

// originOf is u's origin, scheme://host:port, in lowercase with the port
// given.
func originOf(u *url.URL) string {
	port := u.Port()
	if port == "" {
		port = "80"
		if strings.EqualFold(u.Scheme, "https") {
			port = "443"
		}
	}
	return strings.ToLower(u.Scheme) + "://" + strings.ToLower(net.JoinHostPort(u.Hostname(), port))
}

func sameOrigin(a, b *url.URL) bool { return originOf(a) == originOf(b) }

// RoundTripper sends requests to the configured origins over plain http
// through connections dialed directly to an address in the origin's
// ranges, and every other request through next (nil: the default
// transport).
func (p *PlainHTTPOrigins) RoundTripper(next http.RoundTripper) http.RoundTripper {
	if next == nil {
		next = telemetry.Transport(nil)
	}
	if p == nil {
		return next
	}
	return &plainRT{p: p, next: next}
}

type plainRT struct {
	p    *PlainHTTPOrigins
	next http.RoundTripper
}

func (r *plainRT) RoundTrip(req *http.Request) (*http.Response, error) {
	if r.p.Allows(req.URL) {
		return r.p.transport().RoundTrip(req)
	}
	return r.next.RoundTrip(req)
}

// transport is the guarded transport, made once.
func (p *PlainHTTPOrigins) transport() http.RoundTripper {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.rt == nil {
		d := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
		p.tr = &http.Transport{
			Proxy: nil, // the peer must be the origin's own address
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				p.mu.Lock()
				ranges := p.byAddr[addr]
				p.mu.Unlock()
				if ranges == nil {
					return nil, fmt.Errorf("%w: %s is not a configured origin's", ErrPlainHTTP, addr)
				}
				conn, err := d.DialContext(ctx, network, addr)
				if err != nil {
					return nil, err
				}
				if !inRanges(conn.RemoteAddr(), ranges) {
					conn.Close()
					return nil, fmt.Errorf("%w: %s connected to %s, outside its declared network", ErrPlainHTTP, addr, conn.RemoteAddr())
				}
				return conn, nil
			},
			MaxIdleConns:          100,
			MaxIdleConnsPerHost:   16,
			IdleConnTimeout:       90 * time.Second,
			ExpectContinueTimeout: time.Second,
		}
		p.rt = telemetry.Transport(p.tr)
	}
	return p.rt
}

// inRanges reports whether a connection's peer address is in ranges.
func inRanges(a net.Addr, ranges []netip.Prefix) bool {
	ta, ok := a.(*net.TCPAddr)
	if !ok {
		return false
	}
	ip, ok := netip.AddrFromSlice(ta.IP)
	if !ok {
		return false
	}
	ip = ip.Unmap()
	for _, r := range ranges {
		if r.Contains(ip) {
			return true
		}
	}
	return false
}

// WithPlainHTTPOrigin lets the client send credentials (Authorization,
// Source-Authorization, cookies) over plain http to origin, an http
// origin in canonical form, and read its operator keys so (OperatorKeys),
// but only through a connection whose peer address is in one of ranges,
// the origin's declared network (§7 Transport, TOOLS §11). Give it once
// per origin (or again to add ranges), to New; a jwks_uri outside the
// origin still needs https or loopback. A client given none sends
// credentials over plain http to loopback only. A bad origin or no range
// makes New fail.
func WithPlainHTTPOrigin(origin string, ranges ...netip.Prefix) Option {
	return func(c *Client) {
		if err := c.plain.Add(origin, ranges...); err != nil && c.optErr == nil {
			c.optErr = err
		}
	}
}

// PlainHTTPOrigins are the origins the client may send credentials to
// over plain http (WithPlainHTTPOrigin), for a consumer that sends
// requests of its own with the client's grant, such as to a derived
// service: check them with CheckCredentials, and send them through
// PlainHTTPOrigins().RoundTripper.
func (c *Client) PlainHTTPOrigins() *PlainHTTPOrigins { return c.plain }

// CheckCredentials is the package's CheckCredentials, but for the
// client's PlainHTTPOrigins, where the request must then go through their
// RoundTripper (the client's own requests do).
func (c *Client) CheckCredentials(req *http.Request) error {
	if !c.ownTransport {
		return CheckCredentials(req)
	}
	return c.plain.Check(req)
}

// sendChecked sends hr through the client's HTTP client after
// CheckCredentials.
func (c *Client) sendChecked(hr *http.Request) (*http.Response, error) {
	if err := c.CheckCredentials(hr); err != nil {
		return nil, err
	}
	return c.hc.Do(hr)
}

// ParsePlainHTTPOrigins reads specs of the form ORIGIN=CIDR (the tools'
// --plain-http-origin, ParsePlainHTTPOrigin) into a set; nil for none.
func ParsePlainHTTPOrigins(specs ...string) (*PlainHTTPOrigins, error) {
	if len(specs) == 0 {
		return nil, nil
	}
	p := &PlainHTTPOrigins{}
	for _, s := range specs {
		o, r, err := ParsePlainHTTPOrigin(s)
		if err != nil {
			return nil, fmt.Errorf("--plain-http-origin %v", err)
		}
		if err := p.Add(o, r); err != nil {
			return nil, err
		}
	}
	return p, nil
}

// WithPlainHTTPOriginSpecs is WithPlainHTTPOrigin for specs of the form
// ORIGIN=CIDR (ParsePlainHTTPOrigin), as the tools' --plain-http-origin
// gives them: one that doesn't parse makes New fail.
func WithPlainHTTPOriginSpecs(specs ...string) Option {
	return func(c *Client) {
		for _, s := range specs {
			o, r, err := ParsePlainHTTPOrigin(s)
			if err == nil {
				err = c.plain.Add(o, r)
			} else {
				err = fmt.Errorf("--plain-http-origin %v", err)
			}
			if err != nil && c.optErr == nil {
				c.optErr = err
			}
		}
	}
}
