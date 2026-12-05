package main

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"
)

// v0.93 §7 Transport: a canonical origin is https, or http on loopback
// only, for development.
func TestV093CheckOrigin(t *testing.T) {
	for origin, ok := range map[string]bool{
		"https://cms.example": true, "https://cms.example:8443": true,
		"http://localhost:8080": true, "http://127.0.0.1": true, "http://[::1]:8080": true,
		"http://cms.example": false, "http://10.0.0.1:8080": false, "http://patchlog:8080": false,
	} {
		if err := checkOrigin(origin, false); (err == nil) != ok {
			t.Errorf("checkOrigin(%s) = %v", origin, err)
		}
	}
}

// v0.93 §7 Transport (CONFORMANCE scenario 128): a credential reaching
// the origin over plain http from a peer other than loopback is treated
// as absent: grants, edge-grant cookies and the edge's headers are
// dropped. Over TLS, or from loopback, they reach the handler.
func TestV093PlainCredentials(t *testing.T) {
	var seen http.Header
	h := plainCredentials(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { seen = r.Header.Clone() }), nil, "X-Edge-Verified", "X-Edge-Prefix")
	creds := map[string]string{"Authorization": "Bearer t", "Source-Authorization": "Bearer s", "Cookie": "a=b", "X-Edge-Verified": "secret", "X-Edge-Prefix": "/r/a"}
	for _, c := range []struct {
		remote string
		tls    bool
		kept   bool
	}{
		{"10.0.0.5:4242", false, false},
		{"203.0.113.9:1", false, false},
		{"127.0.0.1:4242", false, true},
		{"[::1]:4242", false, true},
		{"10.0.0.5:4242", true, true},
	} {
		r := httptest.NewRequest("GET", "/r/a/b", nil)
		r.RemoteAddr = c.remote
		if c.tls {
			r.TLS = &tls.ConnectionState{}
		}
		for k, v := range creds {
			r.Header.Set(k, v)
		}
		r.Header.Set("Accept", "application/json")
		h.ServeHTTP(httptest.NewRecorder(), r)
		for k := range creds {
			if (seen.Get(k) != "") != c.kept {
				t.Errorf("%s (tls %v): %s kept %v, want %v", c.remote, c.tls, k, seen.Get(k) != "", c.kept)
			}
		}
		if seen.Get("Accept") == "" {
			t.Errorf("%s: other headers dropped", c.remote)
		}
	}
}
