package vectors_test

// v0.93 (§12.10, §C.3.1): §I.4's ML-DSA-65 signer and signature, computed
// through the reference's production signing and verification (package
// sig) and compared with the values docs/SPEC.md prints, which are copied
// here, never computed.

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/middle-management/patchlog/internal/grant"
	"github.com/middle-management/patchlog/internal/ids"
	"github.com/middle-management/patchlog/internal/jsonv"
	"github.com/middle-management/patchlog/internal/sig"
)

// §I.4's ML-DSA-65 values, as the spec prints them.
const (
	i4MLDSAPubSHA256 = "038ac795d20158e76eb81acff2c81c3350140ef26504e9627b2e1d460d03d8d5"
	i4MLDSASigSHA256 = "ac61cada3fb410c0cd9c1bf4ae8ae4a371e6d0e4e3f734383ea1428b8f320e64"
	i4MLDSAPrefix    = "ML-DSA-65:key-2:EOS4x4hRILAzX3gM"
)

// I.4 (v0.93): the ML-DSA-65 signer of seed ξ e0 e1 … ff, kid key-2, its
// 1952-byte pub, and its deterministic signature (rnd 32 zero bytes,
// empty context) over I.4's signing input, 3309 bytes, 4412 characters
// in the header, which verifies as a deployment verifies one against a
// grant's signers. A signer ML-DSA-65 whose pub has 43 characters makes
// the grant invalid.
func TestV093I4MLDSASignature(t *testing.T) {
	t.Parallel()
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = 0xe0 + byte(i)
	}
	priv, err := sig.NewPrivateKey(sig.AlgMLDSA65, seed)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := sig.PublicOf(priv)
	if err != nil {
		t.Fatal(err)
	}
	if s := sha256.Sum256(pub.Key); len(pub.Key) != 1952 || hex.EncodeToString(s[:]) != i4MLDSAPubSHA256 {
		t.Errorf("pub: %d bytes, sha-256 %x, want 1952, %s", len(pub.Key), s, i4MLDSAPubSHA256)
	}
	if len(pub.Pub()) != 2603 {
		t.Errorf("pub of %d characters", len(pub.Pub()))
	}

	g := ids.Revision(nil, []byte(patches1))
	d := sig.Digest("https://cms.example", "matches", "derby", &g, []byte(patches2))
	if hex.EncodeToString(d) != i4Digest {
		t.Fatalf("signing input %x, want %s", d, i4Digest)
	}
	raw, err := sig.SignMessageDeterministic(priv, d)
	if err != nil {
		t.Fatal(err)
	}
	if s := sha256.Sum256(raw); len(raw) != 3309 || hex.EncodeToString(s[:]) != i4MLDSASigSHA256 {
		t.Errorf("signature: %d bytes, sha-256 %x, want 3309, %s", len(raw), s, i4MLDSASigSHA256)
	}
	header := sig.Signature{Alg: sig.AlgMLDSA65, Kid: "key-2", Sig: raw}.String()
	if !strings.HasPrefix(header, i4MLDSAPrefix) || len(header)-len("ML-DSA-65:key-2:") != 4412 {
		t.Errorf("header %s… of %d sig characters, want %s…, 4412", header[:40], len(header)-len("ML-DSA-65:key-2:"), i4MLDSAPrefix)
	}

	// Listed in a grant's signers beside I.4's Ed25519 key-1, it verifies
	// as the gate verifies a write's Signature.
	_, key := grant.GenerateKey()
	root := jsonv.MustParse([]byte(i4Root)).(map[string]any)
	root["signers"] = []any{
		map[string]any{"kid": "key-1", "alg": "Ed25519", "pub": i4Pub},
		map[string]any{"kid": "key-2", "alg": "ML-DSA-65", "pub": pub.Pub()},
	}
	minted, err := grant.Mint(root, key)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := grant.Decode(minted.Encode(), 0)
	if err != nil {
		t.Fatal(err)
	}
	signer, ok := sig.Find(decoded.Blocks[0].Signers, "key-2")
	if !ok {
		t.Fatal("key-2 not among the signers")
	}
	s, err := sig.ParseInput(header)
	if err != nil {
		t.Fatal(err)
	}
	if !sig.Verify(signer, s, d) {
		t.Error("the ML-DSA-65 signature doesn't verify")
	}
	// Hedged, as production signs, it verifies too.
	if h, _ := sig.Parse(sig.Key{Kid: "key-2", Priv: priv}.Sign(d)); !sig.Verify(signer, h, d) {
		t.Error("a hedged signature doesn't verify")
	}
	if sig.Verify(signer, s, sig.Digest("https://cms.example", "matches", "derby", &g, []byte(patches1))) {
		t.Error("it verifies over another signing input")
	}

	// A signer ML-DSA-65 whose pub has 43 characters: the grant is invalid.
	root["signers"] = []any{map[string]any{"kid": "key-2", "alg": "ML-DSA-65", "pub": i4Pub}}
	bad, err := grant.Mint(root, key)
	if err == nil {
		_, err = grant.Decode(bad.Encode(), 0)
	}
	if err == nil {
		t.Error("a grant with an ML-DSA-65 signer of a 43-character pub decodes")
	}
}
