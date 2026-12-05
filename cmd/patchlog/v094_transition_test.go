package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The operator opt-ins that deviate from v0.93 (docs/GUIDE.md, TLS and
// plain http; docs/SPEC-FEEDBACK.md, Deviations): serve
// --trust-plain-http-from, the tools' --allow-insecure-credential-transport,
// and --accept-grants-without-aud-until.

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
		"--origin http://patchlog:8080":                                                             "or for a declared network (--declared-network",
		"--origin http://patchlog:8080 --declared-network 10.0.0.1/8":                               "host bits are set",
		"--origin http://patchlog:8080 --declared-network pods":                                     "not a CIDR range or an IP address",
		"--origin http://patchlog:8080 --declared-network 10.0.0.0/8":                               "declared network (--declared-network, §7 Transport): 10.0.0.0/8",
		"--accept-grants-without-aud-until tomorrow":                                                "not an RFC 3339 time",
		"--accept-grants-without-aud-until 2000-01-01T00:00:00Z":                                    "is past: ignored",
		"--accept-grants-without-aud-until " + time.Now().Add(time.Hour).UTC().Format(time.RFC3339): "deviation from spec §C.1",
	} {
		if out := serve(args); !strings.Contains(out, want) {
			t.Errorf("serve %s: want %q in\n%s", args, want, out)
		}
	}
	// The environment too, comma-separated.
	if out := serve("--origin http://patchlog:8080", "PATCHLOG_DECLARED_NETWORK=10.0.0.0/8,fd00::/8"); !strings.Contains(out, "10.0.0.0/8, fd00::/8") {
		t.Errorf("$PATCHLOG_DECLARED_NETWORK:\n%s", out)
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
