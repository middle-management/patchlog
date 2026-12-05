package main

import (
	"crypto/tls"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"

	"github.com/middle-management/patchlog/internal/client"
	"github.com/middle-management/patchlog/internal/sig"
)

// tlsArgs are serve's --tls-cert and --tls-key: the origin ends TLS
// itself, for a hop that isn't loopback (§7 Transport).
type tlsArgs struct {
	TLSCert string `arg:"--tls-cert" placeholder:"FILE" help:"PEM certificate chain: serve HTTPS (HTTP/2 and HTTP/1.1) on --addr, for a proxy, load balancer or edge on another host, whose onward hop must be TLS too (§7 Transport); needs --tls-key"`
	TLSKey  string `arg:"--tls-key" placeholder:"FILE" help:"PEM private key of --tls-cert"`
}

// listener wraps ln in TLS when --tls-cert is given.
func (a tlsArgs) listener(ln net.Listener) (net.Listener, error) {
	if (a.TLSCert == "") != (a.TLSKey == "") {
		return nil, fmt.Errorf("--tls-cert and --tls-key go together")
	}
	if a.TLSCert == "" {
		return ln, nil
	}
	cert, err := tls.LoadX509KeyPair(a.TLSCert, a.TLSKey)
	if err != nil {
		return nil, fmt.Errorf("--tls-cert, --tls-key: %w", err)
	}
	return tls.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"h2", "http/1.1"}, MinVersion: tls.VersionTLS12}), nil
}

// trustArgs is serve's --trust-plain-http-from: peers whose credentials
// over plain http are kept, a deviation from §7 Transport.
type trustArgs struct {
	TrustPlainHTTPFrom []string `arg:"--trust-plain-http-from,separate,env:PATCHLOG_TRUST_PLAIN_HTTP_FROM" placeholder:"CIDR" help:"keep credentials (grants, edge-grant cookies, the edge's headers) that reach serve over plain http from a TCP peer in this range, such as a cluster's pod network, e.g. 10.0.0.0/8 (a bare IP is one address); X-Forwarded-For is never consulted; with one given, --origin may be http. A deviation from spec §7 Transport, for a network that is otherwise protected (repeatable or comma-separated)"`
}

// prefixes parses --trust-plain-http-from strictly: CIDRs without host
// bits set, or bare addresses (a /32 or /128), without zones or
// IPv4-mapped IPv6 forms.
func (a trustArgs) prefixes() ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, v := range splitList(a.TrustPlainHTTPFrom...) {
		var p netip.Prefix
		if strings.Contains(v, "/") {
			var err error
			if p, err = netip.ParsePrefix(v); err != nil {
				return nil, fmt.Errorf("--trust-plain-http-from %q: not a CIDR range: %v", v, err)
			}
			if p != p.Masked() {
				return nil, fmt.Errorf("--trust-plain-http-from %q: host bits are set (the range is %s)", v, p.Masked())
			}
		} else {
			addr, err := netip.ParseAddr(v)
			if err != nil {
				return nil, fmt.Errorf("--trust-plain-http-from %q: not a CIDR range or an IP address: %v", v, err)
			}
			if addr.Zone() != "" {
				return nil, fmt.Errorf("--trust-plain-http-from %q: an address with a zone", v)
			}
			p = netip.PrefixFrom(addr, addr.BitLen())
		}
		if p.Addr().Is4In6() {
			return nil, fmt.Errorf("--trust-plain-http-from %q: give the IPv4 range itself, not an IPv4-mapped IPv6 one", v)
		}
		out = append(out, p)
	}
	return out, nil
}

// checkOrigin refuses a canonical origin that isn't https, but for http on
// loopback, which is for development (§7 Transport, §C.3, v0.93); with
// trusted ranges (--trust-plain-http-from), an http origin in canonical
// form is allowed too, a deviation from §7 Transport.
func checkOrigin(origin string, trusted bool) error {
	u, err := url.Parse(origin)
	if err != nil {
		return fmt.Errorf("--origin %q: %v", origin, err)
	}
	if u.Scheme == "https" || u.Scheme == "http" && client.Loopback(u.Host) {
		return nil
	}
	if u.Scheme == "http" && trusted {
		if !sig.CanonicalOrigin(origin) {
			return fmt.Errorf("--origin %s: not a canonical origin: scheme://host[:port] in lowercase ASCII, without a default port, path or trailing slash (§C.3)", origin)
		}
		return nil
	}
	return fmt.Errorf("--origin %s: a canonical origin is https, or http on loopback only, for development (§7 Transport); an http origin needs --trust-plain-http-from", origin)
}

// plainCredentials treats a credential that reaches the origin over plain
// http other than over loopback as absent (§7 Transport, v0.93): a grant
// in Authorization or Source-Authorization, an edge-grant cookie, and the
// verifying edge's headers (names). A request over TLS (--tls-cert), or
// from a loopback peer such as a reverse proxy on the same host, keeps
// them; so does one whose TCP peer is in trusted (--trust-plain-http-from,
// a deviation from §7 Transport). The peer is the connection's
// (RemoteAddr), never a forwarding header such as X-Forwarded-For.
func plainCredentials(h http.Handler, trusted []netip.Prefix, names ...string) http.Handler {
	drop := append([]string{"Authorization", "Source-Authorization", "Cookie"}, names...)
	var once sync.Once
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil && !loopbackPeer(r.RemoteAddr) && !trustedPeer(r.RemoteAddr, trusted) {
			stripped := false
			for _, k := range drop {
				if len(r.Header.Values(k)) > 0 {
					r.Header.Del(k)
					stripped = true
				}
			}
			if stripped {
				once.Do(func() {
					log.Printf("warning: credentials reached the origin over plain http from %s, not loopback: treated as absent (§7 Transport); end TLS here (--tls-cert) or at a proxy on this host, or, on a network that is otherwise protected, trust its range (--trust-plain-http-from)", r.RemoteAddr)
				})
			}
		}
		h.ServeHTTP(w, r)
	})
}

// trustedPeer reports whether a request's RemoteAddr, the TCP peer, is in
// one of trusted.
func trustedPeer(remote string, trusted []netip.Prefix) bool {
	if len(trusted) == 0 {
		return false
	}
	var addr netip.Addr
	if ap, err := netip.ParseAddrPort(remote); err == nil {
		addr = ap.Addr()
	} else if a, err := netip.ParseAddr(remote); err == nil {
		addr = a
	} else {
		return false
	}
	addr = addr.Unmap().WithZone("")
	for _, p := range trusted {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// loopbackPeer reports whether a request's RemoteAddr is a loopback
// address (§7 Transport).
func loopbackPeer(remote string) bool {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		host = remote
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
