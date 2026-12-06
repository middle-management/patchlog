package grant

import (
	"crypto/ed25519"
	"testing"

	"github.com/middle-management/patchlog/internal/jsonv"
	"github.com/middle-management/patchlog/internal/sig"
)

// Spec v0.93 §C.1, §C.2 item 1, §C.3.1: a bearer's root block carries aud,
// the canonical origin of the deployment it is for; DecodeLimited refuses
// one without it, or for another deployment, with 401 at the block forms,
// before rulesPerGrant. The stored form of a root block minted before
// v0.93, without aud, still parses and verifies: verifiers don't check aud.
func TestV093Aud(t *testing.T) {
	f := newFixture(t, nil)
	g := mustMint(t, f, nil)
	if g.Blocks[0].Aud != "https://cms.example" {
		t.Fatalf("aud %q", g.Blocks[0].Aud)
	}
	tok := g.Encode()
	if _, err := DecodeLimited(tok, Limits{Aud: "https://cms.example"}); err != nil {
		t.Fatal(err)
	}
	_, err := DecodeLimited(tok, Limits{Aud: "https://other.example"})
	wantStatus(t, err, 401)
	// Before rulesPerGrant: a grant for another deployment over it is 401.
	many := make([]any, 40)
	for i := range many {
		many[i] = map[string]any{"op": "test", "path": "/resource", "value": "a"}
	}
	_, err = DecodeLimited(mustMint(t, f, map[string]any{"rules": many}).Encode(), Limits{Aud: "https://other.example", Rules: 32})
	wantStatus(t, err, 401)

	// Minting needs aud, as a canonical origin.
	for _, bad := range []any{nil, "", "cms.example", "https://cms.example/", "HTTPS://cms.example", 1.0} {
		if _, err := Mint(rootBlock(map[string]any{"aud": bad}), f.priv); err == nil {
			t.Errorf("aud %v minted", bad)
		}
	}
	// aud only in the root block.
	if _, err := g.Narrow(map[string]any{"aud": "https://cms.example"}); err == nil {
		t.Error("a narrowing block with aud")
	}
	n, err := g.NarrowUnvalidated(map[string]any{"aud": "https://cms.example"})
	if err != nil {
		t.Fatal(err)
	}
	_, err = Decode(n.Encode(), 0)
	wantStatus(t, err, 401)

	// A root block minted before v0.93: refused as a bearer, but its stored
	// form parses and its signature verifies (§C.3.1).
	old, err := MintUnvalidated(rootBlock(map[string]any{"aud": nil}), f.priv)
	if err != nil {
		t.Fatal(err)
	}
	_, err = Decode(old.Encode(), 0)
	wantStatus(t, err, 401)
	stored, err := ParseStoredBlock(old.Stored())
	if err != nil {
		t.Fatalf("stored v0.92 grant: %v", err)
	}
	if stored.Blocks[0].Aud != "" || !stored.SignedBy(f.priv.Public().(ed25519.PublicKey)) {
		t.Fatal("the stored v0.92 grant doesn't verify")
	}
}

// Limits.AcceptMissingAud (§C.1 Grants from before aud, v0.94): a root
// block without aud decodes (HasAud false); one whose aud is another
// deployment's, an empty or any other non-origin string (another
// deployment's, v0.94), a non-string aud, and aud in a narrowing block
// are 401 all the same.
func TestAcceptMissingAud(t *testing.T) {
	f := newFixture(t, nil)
	lim := Limits{Aud: "https://cms.example", AcceptMissingAud: true}
	root := rootBlock(nil)
	delete(root, "aud")
	old, err := MintUnvalidated(root, f.priv)
	if err != nil {
		t.Fatal(err)
	}
	_, err = DecodeLimited(old.Encode(), Limits{Aud: "https://cms.example"})
	wantStatus(t, err, 401)
	g, err := DecodeLimited(old.Encode(), lim)
	if err != nil || g.Blocks[0].Aud != "" || g.Blocks[0].HasAud {
		t.Fatalf("without aud: %v", err)
	}
	if _, err := DecodeLimited(mustMint(t, f, nil).Encode(), lim); err != nil {
		t.Errorf("own aud: %v", err)
	}
	_, err = DecodeLimited(mustMint(t, f, map[string]any{"aud": "https://other.example"}).Encode(), lim)
	wantStatus(t, err, 401)
	for _, bad := range []any{"", "cms", "https://CMS.example", 1.0} {
		r := rootBlock(map[string]any{"aud": bad})
		b, err := MintUnvalidated(r, f.priv)
		if err != nil {
			t.Fatal(err)
		}
		_, err = DecodeLimited(b.Encode(), lim)
		wantStatus(t, err, 401)
	}
	n, err := old.NarrowUnvalidated(map[string]any{"aud": "https://cms.example"})
	if err != nil {
		t.Fatal(err)
	}
	_, err = DecodeLimited(n.Encode(), lim)
	wantStatus(t, err, 401)
}

// ParseSeed reads a private key file's JWK form (TOOLS §11, v0.94): OKP
// Ed25519 with d; an ML-DSA-65 key is no grant signing key.
func TestParseSeedJWK(t *testing.T) {
	_, priv := GenerateKey()
	m, err := sig.PrivateJWK(priv)
	if err != nil {
		t.Fatal(err)
	}
	k, err := ParseSeed(" " + string(jsonv.Canonical(m)) + "\n")
	if err != nil || !k.Equal(priv) {
		t.Fatalf("JWK: %v", err)
	}
	ml, err := sig.NewPrivateKey(sig.AlgMLDSA65, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	mm, _ := sig.PrivateJWK(ml)
	if _, err := ParseSeed(string(jsonv.Canonical(mm))); err == nil {
		t.Error("an ML-DSA-65 JWK taken as a grant key")
	}
}
