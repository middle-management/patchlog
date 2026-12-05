package client

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
)

// ErrPlainHTTP is a credential the client won't send: over plain http to
// a host that isn't loopback (§7 Transport, TOOLS §11, v0.93).
var ErrPlainHTTP = errors.New("client: credentials go only over https, or plain http to loopback (§7 Transport)")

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

// SecureURL reports whether a credential may go to u: over https, or over
// plain http to loopback (§7 Transport). Every request carrying a grant
// (Authorization, Source-Authorization) or an edge-grant cookie, and every
// read of keys a verifier trusts, goes so.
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
// §11). Requests without one pass.
func CheckCredentials(req *http.Request) error {
	if SecureURL(req.URL) {
		return nil
	}
	for _, h := range []string{"Authorization", "Source-Authorization", "Cookie"} {
		if len(req.Header.Values(h)) > 0 {
			return fmt.Errorf("%w: refusing to send %s to %s", ErrPlainHTTP, h, req.URL.Redacted())
		}
	}
	return nil
}

// WithInsecureCredentialTransport lets the client send credentials
// (Authorization, Source-Authorization, cookies) over plain http to a
// host that isn't loopback, and read the operator keys of its base URL so
// (OperatorKeys): a deviation from §7 Transport, for a deployment whose
// network is otherwise protected, such as a cluster network between pods
// (docs/GUIDE.md, TLS and plain http). A jwks_uri on another host is
// still read over https or loopback only. Off by default.
func WithInsecureCredentialTransport() Option {
	return func(c *Client) { c.insecureCreds = true }
}

// InsecureCredentialTransport reports whether WithInsecureCredentialTransport
// was given.
func (c *Client) InsecureCredentialTransport() bool { return c.insecureCreds }

// CheckCredentials is the package's CheckCredentials, unless the client
// was given WithInsecureCredentialTransport: for requests a consumer sends
// itself with the client's grant, such as to a derived service.
func (c *Client) CheckCredentials(req *http.Request) error {
	if c.insecureCreds {
		return nil
	}
	return CheckCredentials(req)
}

// sendChecked sends hr through the client's HTTP client after
// CheckCredentials.
func (c *Client) sendChecked(hr *http.Request) (*http.Response, error) {
	if err := c.CheckCredentials(hr); err != nil {
		return nil, err
	}
	return c.hc.Do(hr)
}
