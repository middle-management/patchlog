package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/middle-management/patchlog/internal/client"
)

// The operator opt-ins that deviate from v0.93 (docs/GUIDE.md, TLS and
// plain http; docs/SPEC-FEEDBACK.md, Deviations): serve
// --trust-plain-http-from, the tools' --allow-insecure-credential-transport,
// and --accept-grants-without-aud-until.

func TestTrustPlainHTTPFromParsed(t *testing.T) {
	got, err := (trustArgs{TrustPlainHTTPFrom: []string{"10.0.0.0/8, 192.168.1.7", "fd00::/8", "2001:db8::1"}}).prefixes()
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
		if _, err := (trustArgs{TrustPlainHTTPFrom: []string{bad}}).prefixes(); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if p, err := (trustArgs{}).prefixes(); err != nil || len(p) != 0 {
		t.Errorf("none: %v %v", p, err)
	}
}

// With a trusted range, --origin may be http on any host, in canonical
// form; without one, as v0.93 has it.
func TestCheckOriginTrusted(t *testing.T) {
	for _, c := range []struct {
		origin  string
		trusted bool
		ok      bool
	}{
		{"http://patchlog:8080", false, false},
		{"http://patchlog:8080", true, true},
		{"http://10.0.0.1:8080", true, true},
		{"https://cms.example", false, true},
		{"https://cms.example", true, true},
		{"http://localhost:8080", false, true},
		{"http://Patchlog:8080", true, false},
		{"http://patchlog:80", true, false},
		{"http://patchlog:8080/", true, false},
		{"ftp://patchlog", true, false},
	} {
		if err := checkOrigin(c.origin, c.trusted); (err == nil) != c.ok {
			t.Errorf("checkOrigin(%s, %v) = %v", c.origin, c.trusted, err)
		}
	}
}

// Credentials over plain http from a TCP peer in a trusted range are kept;
// from one outside, dropped. X-Forwarded-For (or Forwarded, X-Real-IP)
// changes nothing either way: only RemoteAddr counts.
func TestPlainCredentialsTrusted(t *testing.T) {
	trusted, err := (trustArgs{TrustPlainHTTPFrom: []string{"10.0.0.0/8", "2001:db8::/32"}}).prefixes()
	if err != nil {
		t.Fatal(err)
	}
	var seen http.Header
	h := plainCredentials(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { seen = r.Header.Clone() }), trusted, "X-Edge-Verified", "X-Edge-Prefix")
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
		{"192.168.1.1:4242", "10.0.0.1", false},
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
	// No ranges: as v0.93.
	if trustedPeer("10.1.2.3:1", nil) || trustedPeer("10.1.2.3:1", []netip.Prefix{}) {
		t.Error("no ranges trust a peer")
	}
}

// serve exits at startup on a bad range, and on an http --origin without
// one; with one, it starts past those checks, logging the deviation (it
// then fails on the database, which can't be opened).
func TestServeTrustPlainHTTPStartup(t *testing.T) {
	if os.Getenv("OPTIN_SERVE") == "1" {
		os.Exit(run(append([]string{"serve"}, strings.Fields(os.Getenv("OPTIN_ARGS"))...), os.Stdout, os.Stderr))
		return
	}
	db := filepath.Join(t.TempDir(), "missing", "dir", "p.db")
	serve := func(args string, env ...string) string {
		cmd := exec.Command(os.Args[0], "-test.run=^TestServeTrustPlainHTTPStartup$")
		cmd.Env = append(append(os.Environ(), "OPTIN_SERVE=1", "OPTIN_ARGS="+args+" --addr 127.0.0.1:0 --db "+db), env...)
		out, err := cmd.CombinedOutput()
		if err == nil {
			t.Fatalf("serve %s: exited 0\n%s", args, out)
		}
		return string(out)
	}
	for args, want := range map[string]string{
		"--origin http://patchlog:8080":                                                             "needs --trust-plain-http-from",
		"--origin http://patchlog:8080 --trust-plain-http-from 10.0.0.1/8":                          "host bits are set",
		"--origin http://patchlog:8080 --trust-plain-http-from pods":                                "not a CIDR range or an IP address",
		"--origin http://patchlog:8080 --trust-plain-http-from 10.0.0.0/8":                          "deviation from spec §7 Transport",
		"--accept-grants-without-aud-until tomorrow":                                                "not an RFC 3339 time",
		"--accept-grants-without-aud-until 2000-01-01T00:00:00Z":                                    "is past: ignored",
		"--accept-grants-without-aud-until " + time.Now().Add(time.Hour).UTC().Format(time.RFC3339): "deviation from spec §C.1",
	} {
		if out := serve(args); !strings.Contains(out, want) {
			t.Errorf("serve %s: want %q in\n%s", args, want, out)
		}
	}
	// The environment too, comma-separated.
	if out := serve("--origin http://patchlog:8080", "PATCHLOG_TRUST_PLAIN_HTTP_FROM=10.0.0.0/8,fd00::/8"); !strings.Contains(out, "10.0.0.0/8, fd00::/8") {
		t.Errorf("$PATCHLOG_TRUST_PLAIN_HTTP_FROM:\n%s", out)
	}
}

func TestAudGraceDeadline(t *testing.T) {
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	var logged []string
	logf := func(f string, a ...any) { logged = append(logged, f) }
	if d, err := (audGraceArgs{}).deadline(now, logf); err != nil || !d.IsZero() || len(logged) != 0 {
		t.Errorf("none: %v %v %v", d, err, logged)
	}
	d, err := (audGraceArgs{AcceptGrantsWithoutAudUntil: "2027-02-01T00:00:00+01:00"}).deadline(now, logf)
	if err != nil || !d.Equal(time.Date(2027, 1, 31, 23, 0, 0, 0, time.UTC)) || !strings.HasPrefix(logged[0], "warning:") {
		t.Errorf("future: %v %v %v", d, err, logged)
	}
	logged = nil
	if d, err := (audGraceArgs{AcceptGrantsWithoutAudUntil: "2026-12-31T00:00:00Z"}).deadline(now, logf); err != nil || !d.IsZero() || !strings.HasPrefix(logged[0], "error:") {
		t.Errorf("past: %v %v %v", d, err, logged)
	}
	if _, err := (audGraceArgs{AcceptGrantsWithoutAudUntil: "2027-02-01"}).deadline(now, logf); err == nil {
		t.Error("a date without a time accepted")
	}
}

// Every command that takes --bearer takes --allow-insecure-credential-transport
// too, from the flag or $PATCHLOG_ALLOW_INSECURE_CREDENTIAL_TRANSPORT.
func TestInsecureCredentialTransportFlagEverywhere(t *testing.T) {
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
			if !flags["--allow-insecure-credential-transport"] {
				t.Errorf("patchlog%s takes --bearer but not --allow-insecure-credential-transport", path)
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
			t.Setenv("PATCHLOG_ALLOW_INSECURE_CREDENTIAL_TRANSPORT", "1")
		} else {
			args = append(args[:1], append([]string{"--allow-insecure-credential-transport"}, args[1:]...)...)
		}
		var c cli
		p, err := newParser(&c, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := p.Parse(args); err != nil {
			t.Fatal(err)
		}
		if !c.Get.AllowInsecureCredentialTransport || !c.Get.client().InsecureCredentialTransport() {
			t.Errorf("env %v: not set", env)
		}
	}
}

// Without the flag a tool refuses to send its grant over plain http to a
// host that isn't loopback; with it, the request is sent (and here fails
// to connect, the host being unresolvable).
func TestInsecureCredentialTransportTool(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	tf := toolArgs{API: "http://patchlog.invalid:8080", Bearer: "g"}
	if _, err := tf.client().Root(ctx); !errors.Is(err, client.ErrPlainHTTP) {
		t.Errorf("default: %v, want ErrPlainHTTP", err)
	}
	tf.AllowInsecureCredentialTransport = true
	if _, err := tf.client().Root(ctx); err == nil || errors.Is(err, client.ErrPlainHTTP) {
		t.Errorf("--allow-insecure-credential-transport: %v, want a connection error", err)
	}
	if _, err := serviceGet(ctx, "index", "http://patchlog.invalid:8081", "/x", nil, "g", false); !errors.Is(err, client.ErrPlainHTTP) {
		t.Errorf("search default: %v", err)
	}
	if _, err := serviceGet(ctx, "index", "http://patchlog.invalid:8081", "/x", nil, "g", true); err == nil || errors.Is(err, client.ErrPlainHTTP) {
		t.Errorf("search --allow-insecure-credential-transport: %v", err)
	}
}
