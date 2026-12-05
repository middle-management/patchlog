package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/middle-management/patchlog/internal/grant"
)

func TestMintArgs(t *testing.T) {
	dir := t.TempDir()
	pub, priv, _ := ed25519.GenerateKey(nil)
	seed := priv.Seed()
	write := func(name, s string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	hexFile := write("hex", "  "+hex.EncodeToString(seed)+"\n")
	b64File := write("b64", base64.RawURLEncoding.EncodeToString(seed)+"\n")
	block := `{"kid":"ops","sub":"svc:deploy","ns":["schemas"],"can":["read","create","append"]}`
	deadline := time.Date(2026, 12, 4, 10, 30, 15, 500, time.FixedZone("x", 3600))

	decode := func(tok string) *grant.Grant {
		t.Helper()
		g, err := grant.Decode(tok, 0)
		if err != nil {
			t.Fatal(err)
		}
		return g
	}

	// Without aud in the block, it is the origin at --api's GET / (§C.1).
	origin := func() (string, error) { return "https://cms.example", nil }

	// Hex and base64url seeds give the same grant (same root block and id),
	// each verifying under the key's public half.
	var ids []string
	for _, f := range []string{hexFile, b64File} {
		tok, err := mintArgs{GrantKeyFile: f, GrantBlock: block}.bearer("", deadline, origin, io.Discard)
		if err != nil {
			t.Fatal(f, err)
		}
		g := decode(tok)
		if g.Blocks[0].Aud != "https://cms.example" {
			t.Fatalf("aud = %q, want the --api's origin", g.Blocks[0].Aud)
		}
		if !g.SignedBy(pub) {
			t.Fatalf("%s: the minted grant doesn't verify under the key", f)
		}
		other, _, _ := ed25519.GenerateKey(nil)
		if g.SignedBy(other) {
			t.Fatal("verifies under another key")
		}
		ids = append(ids, g.ID().String())
		// exp defaults to the deadline, in whole seconds, UTC.
		if exp := g.Blocks[0].Exp; exp == nil || !exp.Equal(deadline.Truncate(time.Second)) || exp.Location() != time.UTC {
			t.Fatalf("exp = %v, want %v in UTC", exp, deadline.Truncate(time.Second))
		}
	}
	if ids[0] != ids[1] {
		t.Fatalf("hex and base64url seeds minted different grants: %v", ids)
	}

	// A block's own exp is kept.
	tok, err := mintArgs{GrantKeyFile: hexFile, GrantBlock: `{"kid":"ops","sub":"s","ns":["schemas"],"can":["read"],"exp":"2030-01-01T00:00:00Z"}`}.bearer("", deadline, origin, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if exp := decode(tok).Blocks[0].Exp; exp == nil || exp.Year() != 2030 {
		t.Fatalf("exp = %v, want the block's", exp)
	}

	// A block's own aud is kept, and needs no --api.
	tok, err = mintArgs{GrantKeyFile: hexFile, GrantBlock: `{"aud":"https://other.example","kid":"ops","sub":"s","ns":["schemas"],"can":["read"]}`}.bearer("", deadline, nil, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if aud := decode(tok).Blocks[0].Aud; aud != "https://other.example" {
		t.Fatalf("aud = %q, want the block's", aud)
	}

	// No key file: no grant, and --grant-block alone is an error.
	if tok, err := (mintArgs{}).bearer("B", deadline, origin, io.Discard); tok != "" || err != nil {
		t.Fatalf("no key file: %q %v", tok, err)
	}
	for name, c := range map[string]struct {
		m      mintArgs
		bearer string
		want   string
	}{
		"with --bearer":       {mintArgs{GrantKeyFile: hexFile, GrantBlock: block}, "a-grant", "exclusive with --bearer"},
		"no block":            {mintArgs{GrantKeyFile: hexFile}, "", "needs --grant-block"},
		"block without key":   {mintArgs{GrantBlock: block}, "", "needs --grant-key-file"},
		"bad seed":            {mintArgs{GrantKeyFile: write("bad", "not a seed"), GrantBlock: block}, "", "32-byte ed25519 seed"},
		"short hex":           {mintArgs{GrantKeyFile: write("short", hex.EncodeToString(seed[:31])), GrantBlock: block}, "", "32-byte ed25519 seed"},
		"missing file":        {mintArgs{GrantKeyFile: filepath.Join(dir, "none"), GrantBlock: block}, "", "--grant-key-file"},
		"block not an object": {mintArgs{GrantKeyFile: hexFile, GrantBlock: `[1]`}, "", "must be a JSON object"},
		"invalid block":       {mintArgs{GrantKeyFile: hexFile, GrantBlock: `{"kid":"ops"}`}, "", "--grant-block"},
		"aud not an origin":   {mintArgs{GrantKeyFile: hexFile, GrantBlock: `{"aud":"cms.example","kid":"ops","sub":"s","ns":["schemas"],"can":["read"]}`}, "", "not a canonical origin"},
	} {
		_, err := c.m.bearer(c.bearer, deadline, origin, io.Discard)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want %q", name, err, c.want)
		}
	}
	// No aud and no --api: refused, saying why.
	if _, err := (mintArgs{GrantKeyFile: hexFile, GrantBlock: block}).bearer("", deadline, nil, io.Discard); err == nil || !strings.Contains(err.Error(), "no aud") {
		t.Errorf("no aud, no --api: err = %v", err)
	}
	// An --api that doesn't answer: the error says so.
	failing := func() (string, error) { return "", errors.New("connection refused") }
	if _, err := (mintArgs{GrantKeyFile: hexFile, GrantBlock: block}).bearer("", deadline, failing, io.Discard); err == nil || !strings.Contains(err.Error(), "connection refused") {
		t.Errorf("--api failing: err = %v", err)
	}
}

func TestParseSeed(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(nil)
	seed := priv.Seed()
	for _, s := range []string{
		hex.EncodeToString(seed),
		strings.ToUpper(hex.EncodeToString(seed)),
		base64.RawURLEncoding.EncodeToString(seed),
		base64.URLEncoding.EncodeToString(seed),
		"\n " + hex.EncodeToString(seed) + " \n",
	} {
		k, err := grant.ParseSeed(s)
		if err != nil || !k.Equal(priv) {
			t.Errorf("ParseSeed(%q) = %v", s, err)
		}
	}
}
