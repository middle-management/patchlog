package server

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/middle-management/patchlog/internal/seal"
	"github.com/middle-management/patchlog/internal/sig"
)

// mlKey is an ML-DSA-65 signer for these tests.
func mlKey(t *testing.T, kid string, seed byte) sig.Key {
	t.Helper()
	s := make([]byte, 32)
	s[0] = seed
	priv, err := sig.NewPrivateKey(sig.AlgMLDSA65, s)
	if err != nil {
		t.Fatal(err)
	}
	return sig.Key{Kid: kid, Priv: priv}
}

// v0.93, §C.3.1, §12.10 (CONFORMANCE 89): a signer ML-DSA-65 of a 2603-
// character pub signs writes verified at the gate; a sig of its length
// naming Ed25519 is 422 signature; a sig of no length §12.10 gives is 400
// bad_input; a signer ML-DSA-65 with a 43-character pub makes the grant
// invalid, 401.
func TestV093MLDSASignaturesAtTheGate(t *testing.T) {
	t.Parallel()
	f := newAuthFixture(t, nil)
	e := f.tenv
	ml, ed := mlKey(t, "ml", 1), sigKey("ed", 2)
	g := e.grant(f.issuer, "user:alice", []string{"sec"}, []string{"read", "create", "append"},
		map[string]any{"signers": []any{ml.Entry(), ed.Entry()}})

	gen := addRoot(map[string]any{"t": "x"})
	h := signP(t, ml, "sec", "a", "", gen)
	if p := h[strings.LastIndexByte(h, ':')+1:]; len(p) != 4412 {
		t.Fatalf("an ML-DSA-65 sig of %d characters", len(p))
	}
	r := e.swrite("PATCH", "sec", "a", "", gen, g, h)
	expect(t, r, 201)
	a0 := etagOf(r)
	if le := e.lastLog("sec", "a", a0, g); le["signature"] != h {
		t.Fatalf("stored signature %v", le["signature"])
	}
	p1 := ops(op("add", "/y", "1"))
	// The same 4412 characters naming Ed25519: well formed, refused.
	renamed := "Ed25519" + strings.TrimPrefix(signP(t, ml, "sec", "a", a0, p1), "ML-DSA-65")
	expectCode(t, e.swrite("PATCH", "sec", "a", a0, p1, g, renamed), 422, "signature")
	// An Ed25519 sig under the ML-DSA-65 signer's kid.
	edAsML := strings.Replace(signP(t, sigKey("ml", 2), "sec", "a", a0, p1), "Ed25519:", "ML-DSA-65:", 1)
	expectCode(t, e.swrite("PATCH", "sec", "a", a0, p1, g, edAsML), 422, "signature")
	// A sig of 100 characters is a request-shape error.
	expectCode(t, e.swrite("PATCH", "sec", "a", a0, p1, g, "ML-DSA-65:ml:"+strings.Repeat("A", 100)), 400, "bad_input")
	// An Ed25519 signer beside it still verifies.
	expect(t, e.swrite("PATCH", "sec", "a", a0, p1, g, signP(t, ed, "sec", "a", a0, p1)), 201)
	// (A signer ML-DSA-65 whose pub has 43 characters makes the grant
	// invalid: vectors.TestV093I4MLDSASignature, sig.TestV093MLDSASigners.)
}

// v0.93, §C.4, §12.10 (CONFORMANCE 90): a namespace key of another alg
// than Ed25519 is refused.
func TestV093NamespaceKeysStayEd25519(t *testing.T) {
	t.Parallel()
	f := newAuthFixture(t, nil)
	e := f.tenv
	ml := mlKey(t, "ml", 1)
	entry := map[string]any{"kid": "ml", "alg": "ML-DSA-65", "pub": ml.Entry()["pub"], "can": []any{"read"}}
	r := e.patchNS("sec", ops(op("add", "/keys/-", entry)), f.adminG)
	if r.Code != 422 {
		t.Fatalf("a namespace key ML-DSA-65: %d %s", r.Code, r.Body)
	}
}

// v0.93, §E.2.3 Wrapping (CONFORMANCE 93): an enc whose ML-KEM-768 key
// fails FIPS 203's check is 401 at /keys, never a wrap, though the grant
// reads elsewhere; a good one gets 1168-byte wraps. (An enc of another
// form makes the grant invalid, 401 everywhere: grant.TestEncField.)
func TestV093EncForms(t *testing.T) {
	t.Parallel()
	e := newSealedAuthEnv(t)
	k := newKey("k")
	e.mkNS("s", map[string]any{"read": "grant", "keys": []any{k.entry("*")}, "encryption": map[string]any{"level": "sealed"}})
	jwk, priv, err := seal.GenerateRecipient()
	if err != nil {
		t.Fatal(err)
	}
	pub := jwk["pub"].(string)
	g := func(enc any) string {
		return e.grant(k, "user:r", []string{"s"}, []string{"read"}, map[string]any{"enc": enc})
	}
	keys, r := e.keysOf("s", nil, g(jwk))
	expect(t, r, 200)
	if len(keys) != 1 {
		t.Fatalf("keys %s", r.Body)
	}
	w, err := seal.ParseWrappedKey(r.Obj()["keys"].([]any)[0])
	if err != nil || len(w.Wrapped) != 1168 {
		t.Fatalf("wrapped %d bytes, %v", len(w.Wrapped), err)
	}
	if _, err := seal.UnwrapKey(priv, w); err != nil {
		t.Fatal(err)
	}
	// FIPS 203's check: a coefficient ≥ q. The grant reads; /keys is 401.
	raw, _ := base64.RawURLEncoding.DecodeString(pub)
	raw[0], raw[1] = 0xff, raw[1]|0x0f
	fips := g(map[string]any{"kty": "AKP", "alg": "MLKEM768-X25519", "pub": base64.RawURLEncoding.EncodeToString(raw)})
	if r := e.get("/ns/s", fips); r.Code == 401 || r.Code == 403 {
		t.Fatalf("a grant whose enc fails only FIPS 203's check reads the namespace: %d", r.Code)
	}
	if _, r := e.keysOf("s", nil, fips); r.Code != 401 {
		t.Fatalf("/keys for an enc failing FIPS 203's check: %d %s", r.Code, r.Body)
	}
}

// v0.93, §12.10 Sizes, §C.8 Transport (CONFORMANCE 91): a root block with
// enc and one ML-DSA-65 signer fits the default grantSize (8 KiB); with
// three it is 413 limit.
func TestV093GrantSizeWithPostQuantumKeys(t *testing.T) {
	t.Parallel()
	f := newAuthFixture(t, nil)
	e := f.tenv
	jwk, _, err := seal.GenerateRecipient()
	if err != nil {
		t.Fatal(err)
	}
	signers := func(n int) []any {
		var out []any
		for i := 0; i < n; i++ {
			out = append(out, mlKey(t, "ml"+string(rune('a'+i)), byte(i+1)).Entry())
		}
		return out
	}
	one := e.grant(f.issuer, "user:alice", []string{"sec"}, []string{"read"}, map[string]any{"enc": jwk, "signers": signers(1)})
	if r := e.get("/ns/sec", one); r.Code == 401 || r.Code == 413 {
		t.Fatalf("enc and one ML-DSA-65 signer: %d %s", r.Code, r.Body)
	}
	three := e.grant(f.issuer, "user:alice", []string{"sec"}, []string{"read"}, map[string]any{"enc": jwk, "signers": signers(3)})
	expectCode(t, e.get("/ns/sec", three), 413, "limit")
}
