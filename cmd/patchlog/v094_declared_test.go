package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/middle-management/patchlog/internal/client"
)

// Declared networks (spec v0.94 §7 Transport, TOOLS §11, Grant scope
// scenarios 127 and 128): serve's --declared-network, and the clients'
// per-origin --plain-http-origin.

func TestDeclaredNetworkParsed(t *testing.T) {
	got, err := (declaredArgs{DeclaredNetwork: []string{"10.0.0.0/8, 192.168.1.7", "fd00::/8", "2001:db8::1"}}).prefixes()
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"10.0.0.0/8", "192.168.1.7/32", "fd00::/8", "2001:db8::1/128"}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for i := range want {
		if got[i].String() != want[i] {
			t.Errorf("%d: %s, want %s", i, got[i], want[i])
		}
	}
	for _, bad := range []string{"10.0.0.1/8", "10.0.0.0/33", "10.0.0", "patchlog", "fe80::1%eth0", "::ffff:10.0.0.0/104", "10.0.0.0/8/1", "*"} {
		if _, err := (declaredArgs{DeclaredNetwork: []string{bad}}).prefixes(); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if p, err := (declaredArgs{}).prefixes(); err != nil || len(p) != 0 {
		t.Errorf("none: %v %v", p, err)
	}
}

// With a declared network, --origin may be http on any host, in canonical
// form; without one, https or loopback only.
func TestCheckOriginDeclared(t *testing.T) {
	for _, c := range []struct {
		origin   string
		declared bool
		ok       bool
	}{
		{"http://patchlog:8080", false, false},
		{"http://patchlog:8080", true, true},
		{"http://10.0.0.1:8080", true, false}, // a name, never an IP address (v0.95)
		{"http://[fd00::1]:8080", true, false},
		{"https://cms.example", false, true},
		{"https://cms.example", true, true},
		{"http://localhost:8080", false, true},
		{"http://Patchlog:8080", true, false},
		{"http://patchlog:80", true, false},
		{"http://patchlog:8080/", true, false},
		{"ftp://patchlog", true, false},
	} {
		if err := checkOrigin(c.origin, c.declared); (err == nil) != c.ok {
			t.Errorf("checkOrigin(%s, %v) = %v", c.origin, c.declared, err)
		}
	}
}

// Credentials over plain http from a TCP peer in the declared network are
// kept; from one outside, dropped. X-Forwarded-For, Forwarded or X-Real-IP
// change nothing either way: only the connection's peer counts (scenario
// 128).
func TestPlainCredentialsDeclared(t *testing.T) {
	declared, err := (declaredArgs{DeclaredNetwork: []string{"10.0.0.0/8", "2001:db8::/32"}}).prefixes()
	if err != nil {
		t.Fatal(err)
	}
	var seen http.Header
	h := plainCredentials(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { seen = r.Header.Clone() }), declared, "X-Edge-Verified", "X-Edge-Prefix")
	creds := map[string]string{"Authorization": "Bearer t", "Source-Authorization": "Bearer s", "Cookie": "a=b", "X-Edge-Verified": "secret", "X-Edge-Prefix": "/r/a"}
	for _, c := range []struct {
		remote, forwarded string
		kept              bool
	}{
		{"10.1.2.3:4242", "", true},
		{"[2001:db8::7]:4242", "", true},
		{"[::ffff:10.1.2.3]:4242", "", true},
		{"192.168.1.1:4242", "", false},
		{"11.0.0.1:4242", "", false},
		{"[2001:db9::1]:1", "", false},
		{"192.168.1.1:4242", "10.0.0.5", false},
		{"10.1.2.3:4242", "203.0.113.9", true},
		{"127.0.0.1:1", "203.0.113.9", true},
		{"garbage", "10.0.0.1", false},
	} {
		r := httptest.NewRequest("GET", "/r/a/b", nil)
		r.RemoteAddr = c.remote
		for k, v := range creds {
			r.Header.Set(k, v)
		}
		if c.forwarded != "" {
			r.Header.Set("X-Forwarded-For", c.forwarded)
			r.Header.Set("X-Real-IP", c.forwarded)
			r.Header.Set("Forwarded", "for="+c.forwarded)
		}
		h.ServeHTTP(httptest.NewRecorder(), r)
		for k := range creds {
			if (seen.Get(k) != "") != c.kept {
				t.Errorf("%s (forwarded %q): %s kept %v, want %v", c.remote, c.forwarded, k, seen.Get(k) != "", c.kept)
			}
		}
	}
	// No ranges: loopback only.
	if trustedPeer("10.1.2.3:1", nil) || trustedPeer("10.1.2.3:1", []netip.Prefix{}) {
		t.Error("no ranges trust a peer")
	}
}

// Every command that takes --bearer takes --plain-http-origin too, from
// the flag or $PATCHLOG_PLAIN_HTTP_ORIGIN; no command offers credentials
// over plain http to every host.
func TestPlainHTTPOriginFlagEverywhere(t *testing.T) {
	var walk func(path string, typ reflect.Type)
	n := 0
	walk = func(path string, typ reflect.Type) {
		flags := map[string]bool{}
		var collect func(t reflect.Type)
		collect = func(t reflect.Type) {
			for i := 0; i < t.NumField(); i++ {
				f := t.Field(i)
				tag := f.Tag.Get("arg")
				if sub, ok := strings.CutPrefix(tag, "subcommand:"); ok {
					walk(path+" "+strings.Split(sub, ",")[0], f.Type.Elem())
					continue
				}
				if f.Anonymous && f.Type.Kind() == reflect.Struct {
					collect(f.Type)
					continue
				}
				flags[strings.Split(tag, ",")[0]] = true
			}
		}
		collect(typ)
		if flags["--bearer"] {
			n++
			if !flags["--plain-http-origin"] {
				t.Errorf("patchlog%s takes --bearer but not --plain-http-origin", path)
			}
		}
		for f := range flags {
			if strings.Contains(f, "insecure-credential") {
				t.Errorf("patchlog%s has %s", path, f)
			}
		}
	}
	walk("", reflect.TypeOf(cli{}))
	if n < 20 {
		t.Fatalf("only %d commands take --bearer", n)
	}

	for _, env := range []bool{false, true} {
		args := []string{"get", "--api", "http://patchlog:8080", "--bearer", "g", "ns/a"}
		if env {
			t.Setenv("PATCHLOG_PLAIN_HTTP_ORIGIN", "http://patchlog:8080=10.244.0.0/16,http://patchlog:8080=fd00::/8")
		} else {
			args = append(args[:1], append([]string{"--plain-http-origin", "http://patchlog:8080=10.244.0.0/16", "--plain-http-origin", "http://patchlog:8080=fd00::/8"}, args[1:]...)...)
		}
		var c cli
		p, err := newParser(&c, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := p.Parse(args); err != nil {
			t.Fatal(err)
		}
		o := c.Get.client().PlainHTTPOrigins().Origins()
		if got := o["http://patchlog:8080"]; len(got) != 2 || got[0].String() != "10.244.0.0/16" || got[1].String() != "fd00::/8" {
			t.Errorf("env %v: %v", env, o)
		}
	}
}

// Without --plain-http-origin a tool refuses to send its grant over plain
// http to a host that isn't loopback; configured for that origin, the
// request goes to it (here failing to connect, the host being
// unresolvable), and still not to another origin. The address check:
// configured for an origin whose name resolves outside its ranges, nothing
// is sent; inside them, it is (scenario 127).
func TestPlainHTTPOriginTool(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	tf := toolArgs{API: "http://patchlog.invalid:8080", Bearer: "g"}
	if _, err := tf.client().Root(ctx); !errors.Is(err, client.ErrPlainHTTP) {
		t.Errorf("default: %v, want ErrPlainHTTP", err)
	}
	tf.PlainHTTPOrigin = []string{"http://patchlog.invalid:8080=10.0.0.0/8"}
	if _, err := tf.client().Root(ctx); err == nil || errors.Is(err, client.ErrPlainHTTP) {
		t.Errorf("--plain-http-origin: %v, want a connection error", err)
	}
	tf.PlainHTTPOrigin = []string{"http://other.invalid:8080=10.0.0.0/8"}
	if _, err := tf.client().Root(ctx); !errors.Is(err, client.ErrPlainHTTP) {
		t.Errorf("--plain-http-origin for another origin: %v, want ErrPlainHTTP", err)
	}
	none, _ := client.ParsePlainHTTPOrigins()
	if _, err := serviceGet(ctx, "index", "http://patchlog.invalid:8081", "/x", nil, "g", none); !errors.Is(err, client.ErrPlainHTTP) {
		t.Errorf("search default: %v", err)
	}
	ix, err := client.ParsePlainHTTPOrigins("http://patchlog.invalid:8081=10.0.0.0/8")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := serviceGet(ctx, "index", "http://patchlog.invalid:8081", "/x", nil, "g", ix); err == nil || errors.Is(err, client.ErrPlainHTTP) {
		t.Errorf("search --plain-http-origin: %v", err)
	}

	// localhost resolves to loopback: outside 10.0.0.0/8, inside
	// 127.0.0.0/8 and ::1.
	var got atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got.Store(r.Header.Get("Authorization"))
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"origin":"http://localhost","spec":"0.94","auth":"grants"}`))
	}))
	defer srv.Close()
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	origin := "http://localhost:" + port
	tf = toolArgs{API: origin, Bearer: "g", credTransportArgs: credTransportArgs{PlainHTTPOrigin: []string{origin + "=10.0.0.0/8"}}}
	if _, err := tf.client().Root(ctx); !errors.Is(err, client.ErrPlainHTTP) || got.Load() != nil {
		t.Errorf("an address outside the ranges: %v, sent %v", err, got.Load())
	}
	tf.PlainHTTPOrigin = []string{origin + "=127.0.0.0/8", origin + "=::1"}
	if _, err := tf.client().Root(ctx); err != nil || got.Load() != "Bearer g" {
		t.Errorf("an address inside the ranges: %v, sent %v", err, got.Load())
	}
}
