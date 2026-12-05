package sig

import (
	"crypto"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/middle-management/patchlog/internal/jsonv"
)

// The signature algorithms of §12.10. Every signing key and signature
// names its alg; one of another alg is refused as the citing section says.
const (
	// AlgEd25519 is Ed25519 (RFC 8032), verified strictly (S < L, as
	// crypto/ed25519 does). Its JWK is OKP {crv: "Ed25519", x} (RFC 8037).
	AlgEd25519 = "Ed25519"
	// AlgMLDSA65 is ML-DSA-65 (FIPS 204), pure, with the empty context.
	// Its JWK is AKP {alg, pub} (RFC 9964).
	AlgMLDSA65 = "ML-DSA-65"
)

// Alg is the one algorithm grants carry (§C.8, §C.4): operator and
// namespace keys, and every key of a Biscuit token, are Ed25519.
const Alg = AlgEd25519

// algInfo gives an alg's sizes: its public key and signature in bytes and
// in base64url characters without padding (§12.10).
type algInfo struct{ pubBytes, sigBytes, pubChars, sigChars int }

var algs = map[string]algInfo{
	AlgEd25519: {ed25519.PublicKeySize, ed25519.SignatureSize, 43, 86},
	AlgMLDSA65: {mldsa.MLDSA65PublicKeySize, mldsa.MLDSA65SignatureSize, 2603, 4412},
}

// Known reports whether alg is one of §12.10's signature algorithms.
func Known(alg string) bool { _, ok := algs[alg]; return ok }

// SigChars is the length of a signature of alg in base64url without
// padding (86 or 4412), 0 for an alg §12.10 doesn't list.
func SigChars(alg string) int { return algs[alg].sigChars }

// PubChars is the length of a public key of alg in base64url without
// padding (43 or 2603), 0 for an alg §12.10 doesn't list.
func PubChars(alg string) int { return algs[alg].pubChars }

// sigCharsAny reports whether n is the length §12.10 gives a signature of
// some alg, whatever alg the signature names (§C.3.1's request shape).
func sigCharsAny(n int) bool {
	for _, a := range algs {
		if a.sigChars == n {
			return true
		}
	}
	return false
}

// PublicKey is a signing public key of an alg of §12.10.
type PublicKey struct {
	Alg string
	Key []byte // Ed25519's 32 bytes, or ML-DSA-65's 1952
}

// NewPublicKey parses pub, base64url without padding of the length
// §12.10 gives alg. Any other alg or length is an error.
func NewPublicKey(alg, pub string) (PublicKey, error) {
	a, ok := algs[alg]
	if !ok {
		return PublicKey{}, fmt.Errorf("alg %q is not one of §12.10's (%s, %s)", alg, AlgEd25519, AlgMLDSA65)
	}
	raw, err := b64.DecodeString(pub)
	if err != nil || len(pub) != a.pubChars || len(raw) != a.pubBytes {
		return PublicKey{}, fmt.Errorf("an %s pub is %d base64url characters without padding", alg, a.pubChars)
	}
	return PublicKey{Alg: alg, Key: raw}, nil
}

// Pub is the key in base64url without padding, as a signers entry's pub.
func (p PublicKey) Pub() string { return b64.EncodeToString(p.Key) }

// Equal reports whether p and q are the same key of the same alg.
func (p PublicKey) Equal(q PublicKey) bool { return p.Alg == q.Alg && string(p.Key) == string(q.Key) }

// Verify reports whether s, a signature of p's alg, verifies over msg
// under p: Ed25519 strictly (crypto/ed25519 refuses S ≥ L), ML-DSA-65 pure
// with the empty context (§12.10).
func (p PublicKey) Verify(msg, s []byte) bool {
	a, ok := algs[p.Alg]
	if !ok || len(p.Key) != a.pubBytes || len(s) != a.sigBytes {
		return false
	}
	switch p.Alg {
	case AlgEd25519:
		return ed25519.Verify(ed25519.PublicKey(p.Key), msg, s)
	case AlgMLDSA65:
		pk, err := mldsa.NewPublicKey(mldsa.MLDSA65(), p.Key)
		if err != nil {
			return false
		}
		return mldsa.Verify(pk, msg, s, nil) == nil
	}
	return false
}

// JWK is p's public JWK of the members its thumbprint covers: OKP {crv,
// kty, x} for Ed25519 (RFC 8037), AKP {alg, kty, pub} for ML-DSA-65 (RFC
// 9964).
func (p PublicKey) JWK() map[string]any {
	if p.Alg == AlgEd25519 {
		return map[string]any{"kty": "OKP", "crv": "Ed25519", "x": p.Pub()}
	}
	return map[string]any{"kty": "AKP", "alg": p.Alg, "pub": p.Pub()}
}

// Thumbprint is the RFC 7638 SHA-256 thumbprint of p's JWK, base64url
// without padding: a keyring entry's from (§E.3.2, §E.2.3).
func (p PublicKey) Thumbprint() string {
	s := sha256.Sum256(jsonv.Canonical(p.JWK()))
	return b64.EncodeToString(s[:])
}

// ParsePublicJWK reads a signing public key from a JWK: OKP {kty, crv:
// "Ed25519", x} or AKP {kty, alg: "ML-DSA-65", pub}. v is a model value
// or its JSON text. Members besides these (kid, use…) are ignored, but a
// JWK holding a private key (d, priv) is refused: trust is configured
// with public keys.
func ParsePublicJWK(v any) (PublicKey, error) {
	m, err := jwkObject(v)
	if err != nil {
		return PublicKey{}, err
	}
	if _, ok := m["d"]; ok {
		return PublicKey{}, errors.New("the JWK holds a private key; give the public one")
	}
	if _, ok := m["priv"]; ok {
		return PublicKey{}, errors.New("the JWK holds a private key; give the public one")
	}
	return publicFromJWK(m)
}

func publicFromJWK(m map[string]any) (PublicKey, error) {
	switch m["kty"] {
	case "OKP":
		if m["crv"] != "Ed25519" {
			return PublicKey{}, errors.New(`an OKP signing key must have crv "Ed25519"`)
		}
		if a, ok := m["alg"]; ok && a != AlgEd25519 {
			return PublicKey{}, fmt.Errorf("an Ed25519 JWK with alg %v", a)
		}
		x, _ := m["x"].(string)
		return NewPublicKey(AlgEd25519, x)
	case "AKP":
		alg, _ := m["alg"].(string)
		if alg != AlgMLDSA65 {
			return PublicKey{}, fmt.Errorf("an AKP signing key must have alg %q", AlgMLDSA65)
		}
		pub, _ := m["pub"].(string)
		return NewPublicKey(alg, pub)
	}
	return PublicKey{}, errors.New(`a signing key's JWK is OKP Ed25519 or AKP ML-DSA-65`)
}

func jwkObject(v any) (map[string]any, error) {
	switch t := v.(type) {
	case []byte:
		p, err := jsonv.Parse(t)
		if err != nil {
			return nil, fmt.Errorf("jwk: %v", err)
		}
		v = p
	case string:
		p, err := jsonv.Parse([]byte(t))
		if err != nil {
			return nil, fmt.Errorf("jwk: %v", err)
		}
		v = p
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, errors.New("a JWK is an object")
	}
	return m, nil
}

// ---- Private keys ----

// A private signing key is a crypto.Signer: ed25519.PrivateKey or
// *mldsa.PrivateKey (crypto/mldsa). Both are made from a 32-byte seed (RFC 8032's,
// FIPS 204's ξ).

// SeedSize is the size of both algs' seeds.
const SeedSize = 32

// NewPrivateKey makes the key of alg from seed.
func NewPrivateKey(alg string, seed []byte) (crypto.Signer, error) {
	if len(seed) != SeedSize {
		return nil, fmt.Errorf("a signing key's seed is %d bytes", SeedSize)
	}
	switch alg {
	case AlgEd25519:
		return ed25519.NewKeyFromSeed(seed), nil
	case AlgMLDSA65:
		return mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	}
	return nil, fmt.Errorf("alg %q is not one of §12.10's (%s, %s)", alg, AlgEd25519, AlgMLDSA65)
}

// GenerateKey makes a new key of alg from a random seed.
func GenerateKey(alg string) (crypto.Signer, error) {
	seed := make([]byte, SeedSize)
	rand.Read(seed)
	return NewPrivateKey(alg, seed)
}

// AlgOf is the alg of priv, "" for a key of no alg of §12.10.
func AlgOf(priv crypto.Signer) string {
	switch k := priv.(type) {
	case ed25519.PrivateKey:
		return AlgEd25519
	case *mldsa.PrivateKey:
		if k.PublicKey().Parameters() == mldsa.MLDSA65() {
			return AlgMLDSA65
		}
	}
	return ""
}

// PublicOf is the public key of priv.
func PublicOf(priv crypto.Signer) (PublicKey, error) {
	switch k := priv.(type) {
	case ed25519.PrivateKey:
		return PublicKey{Alg: AlgEd25519, Key: []byte(k.Public().(ed25519.PublicKey))}, nil
	case *mldsa.PrivateKey:
		if k.PublicKey().Parameters() == mldsa.MLDSA65() {
			return PublicKey{Alg: AlgMLDSA65, Key: k.PublicKey().Bytes()}, nil
		}
	}
	return PublicKey{}, fmt.Errorf("a signing key is %s or %s", AlgEd25519, AlgMLDSA65)
}

// seedOf is priv's seed.
func seedOf(priv crypto.Signer) ([]byte, error) {
	switch k := priv.(type) {
	case ed25519.PrivateKey:
		return k.Seed(), nil
	case *mldsa.PrivateKey:
		if s := k.Bytes(); len(s) == SeedSize {
			return s, nil
		}
		return nil, errors.New("the ML-DSA-65 key has no seed")
	}
	return nil, fmt.Errorf("a signing key is %s or %s", AlgEd25519, AlgMLDSA65)
}

// SignMessage signs msg with priv: Ed25519, or ML-DSA-65 pure with the
// empty context and hedged (FIPS 204's rnd drawn fresh).
func SignMessage(priv crypto.Signer, msg []byte) ([]byte, error) {
	return signMessage(priv, msg, true)
}

// SignMessageDeterministic is SignMessage with ML-DSA-65's deterministic
// variant (rnd 32 zero bytes), for test vectors (§I.4). Ed25519 is
// deterministic anyway.
func SignMessageDeterministic(priv crypto.Signer, msg []byte) ([]byte, error) {
	return signMessage(priv, msg, false)
}

func signMessage(priv crypto.Signer, msg []byte, hedged bool) ([]byte, error) {
	switch k := priv.(type) {
	case ed25519.PrivateKey:
		return ed25519.Sign(k, msg), nil
	case *mldsa.PrivateKey:
		if AlgOf(k) != AlgMLDSA65 {
			break
		}
		if hedged {
			return k.Sign(nil, msg, nil)
		}
		return k.SignDeterministic(msg, nil)
	}
	return nil, fmt.Errorf("a signing key is %s or %s", AlgEd25519, AlgMLDSA65)
}

// PrivateJWK is priv's private JWK: OKP {kty, crv, x, d} for Ed25519, AKP
// {kty, alg, pub, priv} for ML-DSA-65, d and priv being the 32-byte seed
// (RFC 8037, RFC 9964). Keep it secret.
func PrivateJWK(priv crypto.Signer) (map[string]any, error) {
	pub, err := PublicOf(priv)
	if err != nil {
		return nil, err
	}
	seed, err := seedOf(priv)
	if err != nil {
		return nil, err
	}
	m := pub.JWK()
	if pub.Alg == AlgEd25519 {
		m["d"] = b64.EncodeToString(seed)
	} else {
		m["priv"] = b64.EncodeToString(seed)
	}
	return m, nil
}

// ParsePrivateJWK reads a private signing key from its private JWK
// (PrivateJWK). The public member, if present, must match the seed.
func ParsePrivateJWK(v any) (crypto.Signer, error) {
	m, err := jwkObject(v)
	if err != nil {
		return nil, err
	}
	alg, member := AlgEd25519, "d"
	if m["kty"] == "AKP" {
		alg, member = AlgMLDSA65, "priv"
		if m["alg"] != AlgMLDSA65 {
			return nil, fmt.Errorf("an AKP signing key must have alg %q", AlgMLDSA65)
		}
	} else if m["kty"] != "OKP" || m["crv"] != "Ed25519" {
		return nil, errors.New(`a signing key's JWK is OKP Ed25519 or AKP ML-DSA-65`)
	}
	s, _ := m[member].(string)
	seed, err := b64.DecodeString(s)
	if err != nil || len(seed) != SeedSize {
		return nil, fmt.Errorf("the JWK's %s must be a 32-byte seed in base64url", member)
	}
	priv, err := NewPrivateKey(alg, seed)
	if err != nil {
		return nil, err
	}
	pub, _ := PublicOf(priv)
	for _, k := range []string{"x", "pub"} {
		if x, ok := m[k]; ok && x != pub.Pub() {
			return nil, fmt.Errorf("the JWK's %s doesn't match its seed", k)
		}
	}
	return priv, nil
}
