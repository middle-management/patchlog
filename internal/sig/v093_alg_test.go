package sig

import (
	"crypto/ed25519"
	"strings"
	"testing"

	"github.com/middle-management/patchlog/internal/ids"
)

func seq(start byte) []byte {
	b := make([]byte, 32)
	for i := range b {
		b[i] = start + byte(i)
	}
	return b
}

// v0.93 (§12.10, §C.3.1): ML-DSA-65 signers and signatures beside
// Ed25519's, each of its alg's lengths, a signature of one alg refused
// under a signer of the other.
func TestV093MLDSASigners(t *testing.T) {
	t.Parallel()
	ml, err := NewPrivateKey(AlgMLDSA65, seq(0xe0))
	if err != nil {
		t.Fatal(err)
	}
	k := Key{Kid: "key-2", Priv: ml}
	e := k.Entry()
	if e["alg"] != AlgMLDSA65 || len(e["pub"].(string)) != 2603 {
		t.Fatalf("entry %v", e["alg"])
	}
	signers, err := ParseSigners([]any{e, Key{Kid: "key-1", Priv: ed25519.NewKeyFromSeed(seq(0))}.Entry()})
	if err != nil {
		t.Fatal(err)
	}
	parent := ids.Of([]byte("p"))
	d := Digest("https://cms.example", "matches", "derby", &parent, []byte("[]"))
	h := k.Sign(d)
	if p := h[strings.LastIndexByte(h, ':')+1:]; len(p) != 4412 {
		t.Fatalf("sig of %d characters", len(p))
	}
	s, err := ParseInput(h)
	if err != nil {
		t.Fatal(err)
	}
	if !Verify(signers[0], s, d) {
		t.Fatal("ML-DSA-65 signature doesn't verify")
	}
	if Verify(signers[0], s, Digest("https://cms.example", "matches", "derby", nil, []byte("[]"))) {
		t.Fatal("verified over another input")
	}
	// Named Ed25519, the 4412-character sig is well formed but refused.
	wrong := s
	wrong.Alg = AlgEd25519
	if _, err := ParseInput(wrong.String()); err != nil {
		t.Fatal(err)
	}
	if Verify(signers[0], wrong, d) {
		t.Fatal("a signature naming another alg verified")
	}
	// An Ed25519 signature under the ML-DSA-65 signer's kid.
	ed := Key{Kid: "key-2", Priv: ed25519.NewKeyFromSeed(seq(0))}
	es, _ := Parse(ed.Sign(d))
	if Verify(signers[0], es, d) {
		t.Fatal("an Ed25519 signature verified under an ML-DSA-65 signer")
	}
	// Lengths: 100 characters is a shape error.
	if _, err := ParseInput("ML-DSA-65:key-2:" + strings.Repeat("A", 100)); err == nil {
		t.Fatal("a 100-character sig parsed")
	}
	// A signer ML-DSA-65 with a 43-character pub, or Ed25519 with 2603.
	for _, bad := range []map[string]any{
		{"kid": "k", "alg": AlgMLDSA65, "pub": Key{Priv: ed25519.NewKeyFromSeed(seq(0))}.Entry()["pub"]},
		{"kid": "k", "alg": AlgEd25519, "pub": e["pub"]},
		{"kid": "k", "alg": "ML-DSA-44", "pub": e["pub"]},
	} {
		if _, err := ParseSigners([]any{bad}); err == nil {
			t.Errorf("signer %v %d accepted", bad["alg"], len(bad["pub"].(string)))
		}
	}
	// Private JWK round trip, and ParseKey's alg prefix.
	jwk, err := PrivateJWK(ml)
	if err != nil || jwk["kty"] != "AKP" || jwk["priv"] != b64.EncodeToString(seq(0xe0)) {
		t.Fatalf("private JWK %v %v", jwk["kty"], err)
	}
	back, err := ParsePrivateJWK(jwk)
	if err != nil || AlgOf(back) != AlgMLDSA65 {
		t.Fatal(err)
	}
	pk, err := ParsePublicJWK(map[string]any{"kty": "AKP", "alg": AlgMLDSA65, "pub": e["pub"]})
	if err != nil || pk.Pub() != e["pub"] {
		t.Fatal(err)
	}
	if _, err := ParsePublicJWK(jwk); err == nil {
		t.Fatal("a private JWK was taken as a public key")
	}
	pk2, err := ParseKey("ML-DSA-65:key-2:" + b64.EncodeToString(seq(0xe0)))
	if err != nil || pk2.Alg() != AlgMLDSA65 || pk2.Kid != "key-2" {
		t.Fatal(pk2, err)
	}
}
