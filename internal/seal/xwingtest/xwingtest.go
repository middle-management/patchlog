// Package xwingtest wraps keys as package seal does, HPKE base mode with
// X-Wing, HKDF-SHA256 and AES-256-GCM (§12.10), but with the
// encapsulation's randomness given: draft-connolly-cfrg-xwing-kem-11's
// EncapsulateDerand, taking 64 bytes (eseed), ML-KEM-768's m then the
// ephemeral X25519 key. It exists for test vectors (Addendum I, §I.12,
// §I.17), which fix eseed; production wraps draw it fresh in crypto/hpke,
// and nothing outside tests imports this package. Its wraps are checked to
// open with crypto/hpke (seal.Unwrap), so the two agree byte for byte on
// everything but the randomness.
//
// ML-KEM-768's derandomized encapsulation is crypto/mlkem/mlkemtest's;
// X25519 is crypto/ecdh's; the combiner and RFC 9180's key schedule
// (sections 5.1 and 6.1) are written out here, as crypto/hpke keeps its
// own unexported.
//
// It also holds tests' fixtures: an admin signing key derived from an
// X-Wing key (Admin, AdminPub), and keyrings in the form before v0.93
// (BuildLegacyKeyring), which nothing reads any more.
package xwingtest

import (
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/mlkem/mlkemtest"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha3"
	"encoding/base64"
	"errors"

	"github.com/middle-management/patchlog/internal/seal"
	"github.com/middle-management/patchlog/internal/sig"
)

// ESeedSize is EncapsulateDerand's randomness: ML-KEM-768's m (32 bytes),
// then the ephemeral X25519 private key (32).
const ESeedSize = 64

// xwingLabel is X-Wing's combiner label, the ASCII bytes \.//^\ (§12.10:
// 5c2e2f2f5e5c).
const xwingLabel = `\.//^\`

// Encapsulate is X-Wing's EncapsulateDerand(pk, eseed): the shared secret
// SHA3-256(ss_M ‖ ss_X ‖ ct_X ‖ pk_X ‖ label) and the encapsulated key
// ct_M ‖ ct_X, 1120 bytes. pk's ML-KEM-768 key passes FIPS 203's check
// first.
func Encapsulate(pk *seal.PublicKey, eseed []byte) (ss, enc []byte, err error) {
	if len(eseed) != ESeedSize {
		return nil, nil, errors.New("xwingtest: eseed is 64 bytes")
	}
	ek, pkX, err := pk.EncapsulationKey()
	if err != nil {
		return nil, nil, err
	}
	ssM, ctM, err := mlkemtest.Encapsulate768(ek, eseed[:32])
	if err != nil {
		return nil, nil, err
	}
	ekX, err := ecdh.X25519().NewPrivateKey(eseed[32:])
	if err != nil {
		return nil, nil, err
	}
	peer, err := ecdh.X25519().NewPublicKey(pkX)
	if err != nil {
		return nil, nil, err
	}
	ssX, err := ekX.ECDH(peer)
	if err != nil {
		return nil, nil, err
	}
	ctX := ekX.PublicKey().Bytes()
	h := sha3.New256()
	for _, b := range [][]byte{ssM, ssX, ctX, pkX, []byte(xwingLabel)} {
		h.Write(b)
	}
	return h.Sum(nil), append(ctM, ctX...), nil
}

// suiteID is "HPKE" ‖ kem_id 0x647a ‖ kdf_id 0x0001 ‖ aead_id 0x0002
// (RFC 9180 section 5.1).
var suiteID = []byte{'H', 'P', 'K', 'E', 0x64, 0x7a, 0x00, 0x01, 0x00, 0x02}

func concat(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func labeledExtract(salt []byte, label string, ikm []byte) []byte {
	prk, err := hkdf.Extract(sha256.New, concat([]byte("HPKE-v1"), suiteID, []byte(label), ikm), salt)
	if err != nil {
		panic(err)
	}
	return prk
}

func labeledExpand(prk []byte, label string, info []byte, l int) []byte {
	out, err := hkdf.Expand(sha256.New, prk, string(concat([]byte{byte(l >> 8), byte(l)}, []byte("HPKE-v1"), suiteID, []byte(label), info)), l)
	if err != nil {
		panic(err)
	}
	return out
}

// Schedule is RFC 9180's KeySchedule(mode_base, shared_secret, info, "",
// "") for this suite: the AEAD key and base nonce.
func Schedule(shared, info []byte) (key, baseNonce []byte) {
	ctx := concat([]byte{0x00}, labeledExtract(nil, "psk_id_hash", nil), labeledExtract(nil, "info_hash", info))
	secret := labeledExtract(shared, "secret", nil)
	return labeledExpand(secret, "key", ctx, 32), labeledExpand(secret, "base_nonce", ctx, 12)
}

// Seal is the single-shot SealBase(pk, info, "", pt) with EncapsulateDerand
// under eseed: enc ‖ ct.
func Seal(pk *seal.PublicKey, eseed, info, pt []byte) ([]byte, error) {
	ss, enc, err := Encapsulate(pk, eseed)
	if err != nil {
		return nil, err
	}
	key, nonce := Schedule(ss, info)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return gcm.Seal(enc, nonce, pt, nil), nil
}

// Wrapper is a seal.Wrapper that seals with eseed: every wrap it makes
// shares one encapsulated key, which only a test vector may (§I.12).
func Wrapper(eseed []byte) seal.Wrapper {
	return func(pk *seal.PublicKey, info, pt []byte) ([]byte, error) {
		return Seal(pk, eseed, info, pt)
	}
}

// Admin is a keyring admin's signing key for tests, an Ed25519 key derived
// from priv's seed, so a test that holds an X-Wing key holds its admin
// key too; nil for a nil priv. Nothing outside tests derives one so.
func Admin(priv *seal.PrivateKey) crypto.Signer {
	if priv == nil {
		return nil
	}
	s := sha256.Sum256(append([]byte("patchlog-test-admin\n"), priv.Bytes()...))
	return ed25519.NewKeyFromSeed(s[:])
}

// AdminPub is Admin(priv)'s public key, as a reader trusts it.
func AdminPub(priv *seal.PrivateKey) sig.PublicKey {
	pub, err := sig.PublicOf(Admin(priv))
	if err != nil {
		panic(err)
	}
	return pub
}

// LegacyKeyring is a keyring document in the form before v0.93, which no
// reader opens and no server relays or takes (§E.3.2), for tests that
// check so.
type LegacyKeyring struct{ v map[string]any }

// Value is the document.
func (l *LegacyKeyring) Value() map[string]any { return l.v }

// BuildLegacyKeyring makes the keyring of ns as v0.92 wrote it: entries of
// only kid, to, from and wrapped, unsigned, each wrapped (here, 80 random
// bytes: DHKEM(X25519)'s enc and the key's ciphertext) in HPKE auth mode
// under an X25519 admin key. key and readers name the epoch's key and
// readers it stands for; it holds no key.
func BuildLegacyKeyring(ns string, epoch int, key []byte, readers []*seal.PublicKey) (*LegacyKeyring, error) {
	keys := []any{}
	for _, r := range readers {
		w := make([]byte, 80)
		rand.Read(w)
		from := make([]byte, 32)
		rand.Read(from)
		keys = append(keys, map[string]any{"kid": seal.Kid(ns, epoch), "to": seal.Thumbprint(r),
			"from": b64.EncodeToString(from), "wrapped": b64.EncodeToString(w)})
	}
	return &LegacyKeyring{v: map[string]any{"keys": keys}}, nil
}

var b64 = base64.RawURLEncoding
