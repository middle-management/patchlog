package main

import (
	"crypto/tls"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"sync"

	"github.com/middle-management/patchlog/internal/client"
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

// checkOrigin refuses a canonical origin that isn't https, but for http on
// loopback, which is for development (§7 Transport, §C.3, v0.93).
func checkOrigin(origin string) error {
	u, err := url.Parse(origin)
	if err != nil {
		return fmt.Errorf("--origin %q: %v", origin, err)
	}
	if u.Scheme == "https" || u.Scheme == "http" && client.Loopback(u.Host) {
		return nil
	}
	return fmt.Errorf("--origin %s: a canonical origin is https, or http on loopback only, for development (§7 Transport)", origin)
}

// plainCredentials treats a credential that reaches the origin over plain
// http other than over loopback as absent (§7 Transport, v0.93): a grant
// in Authorization or Source-Authorization, an edge-grant cookie, and the
// verifying edge's headers (names). A request over TLS (--tls-cert), or
// from a loopback peer such as a reverse proxy on the same host, keeps
// them.
func plainCredentials(h http.Handler, names ...string) http.Handler {
	drop := append([]string{"Authorization", "Source-Authorization", "Cookie"}, names...)
	var once sync.Once
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil && !loopbackPeer(r.RemoteAddr) {
			stripped := false
			for _, k := range drop {
				if len(r.Header.Values(k)) > 0 {
					r.Header.Del(k)
					stripped = true
				}
			}
			if stripped {
				once.Do(func() {
					log.Printf("warning: credentials reached the origin over plain http from %s, not loopback: treated as absent (§7 Transport); end TLS here (--tls-cert) or at a proxy on this host", r.RemoteAddr)
				})
			}
		}
		h.ServeHTTP(w, r)
	})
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
