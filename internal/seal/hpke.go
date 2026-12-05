package seal

import (
	"bytes"
	"crypto/hpke"
	"crypto/mlkem"
	"crypto/rand"
	"errors"
	"fmt"
)

// Key encapsulation (§12.10): every HPKE wrap (§E.2.3, §E.3.2, §G.5.1.1)
// is RFC 9180's single-shot Seal and Open in base mode, with an empty
// aad, under the suite hpke-base-0x647a-0x0001-0x0002: X-Wing (ML-KEM-768
// + X25519, draft-connolly-cfrg-xwing-kem-11, WebCrypto's
// MLKEM768-X25519), HKDF-SHA256 and AES-256-GCM. It is crypto/hpke's, and
// nothing else wraps in production: the one other path, which takes the
// encapsulation's randomness from a test vector (package xwingtest), is
// for vectors only, and its wraps are checked to open here.

// Suite names the HPKE ciphersuite of every wrap (§12.10): base mode,
// KEM X-Wing 0x647a, KDF HKDF-SHA256 0x0001, AEAD AES-256-GCM 0x0002.
// Sealed bundles name it per recipient (§G.5.1.1); /keys entries don't.
const Suite = "hpke-base-0x647a-0x0001-0x0002"

// XWingJWKAlg is the alg of an X-Wing public key's JWK (§E.2.3).
const XWingJWKAlg = "MLKEM768-X25519"

const (
	// PublicKeySize is an X-Wing public key's size: ML-KEM-768's
	// encapsulation key (1184 bytes), then X25519's (32).
	PublicKeySize = mlkem.EncapsulationKeySize768 + 32
	// EncSize is HPKE's encapsulated key under X-Wing: ML-KEM-768's
	// ciphertext (1088 bytes), then the ephemeral X25519 key (32).
	EncSize = mlkem.CiphertextSize768 + 32
	// PrivateKeySize is an X-Wing private key's size: the 32-byte seed
	// SHAKE256 expands (§12.10).
	PrivateKeySize = 32
	// WrappedKeySize is a wrapped 32-byte key: the encapsulated key, the
	// key's ciphertext and the AES-GCM tag, 1168 bytes (§E.2.3).
	WrappedKeySize = EncSize + KeySize + 16
)

var (
	hpkeKEM  = hpke.MLKEM768X25519()
	hpkeKDF  = hpke.HKDFSHA256()
	hpkeAEAD = hpke.AES256GCM()
)

// PublicKey is an X-Wing public key (§12.10): a grant's enc (§E.2.3), a
// keyring entry's recipient (§E.3.2), a sealed bundle's (§G.5.1.1).
//
// NewPublicKey checks only its size, as a grant's enc is checked for
// form (§E.2.3); FIPS 203's encapsulation key check (section 7.2) runs
// when a key is wrapped to it (Check), so neither /keys nor any client
// wraps to a key that fails it.
type PublicKey struct {
	raw []byte
}

// NewPublicKey takes an X-Wing public key's 1216 bytes.
func NewPublicKey(b []byte) (*PublicKey, error) {
	if len(b) != PublicKeySize {
		return nil, fmt.Errorf("%w: an X-Wing public key has %d bytes", ErrFormat, PublicKeySize)
	}
	return &PublicKey{raw: bytes.Clone(b)}, nil
}

// Bytes returns the key's 1216 bytes.
func (p *PublicKey) Bytes() []byte { return bytes.Clone(p.raw) }

// Equal reports whether p and q are the same key.
func (p *PublicKey) Equal(q *PublicKey) bool {
	return p != nil && q != nil && bytes.Equal(p.raw, q.raw)
}

// ErrBadEncapsulationKey is a public key whose ML-KEM-768 key fails FIPS
// 203's encapsulation key check (section 7.2): nothing is wrapped to it,
// and /keys answers a grant whose enc it is 401 (§E.2.3).
var ErrBadEncapsulationKey = errors.New("seal: the X-Wing key's ML-KEM-768 encapsulation key fails FIPS 203's check (section 7.2)")

// hpkeKey is p as crypto/hpke's key, which parses the ML-KEM-768 key
// with FIPS 203's check.
func (p *PublicKey) hpkeKey() (hpke.PublicKey, error) {
	if p == nil {
		return nil, errors.New("seal: no recipient key")
	}
	k, err := hpkeKEM.NewPublicKey(p.raw)
	if err != nil {
		return nil, ErrBadEncapsulationKey
	}
	return k, nil
}

// Check reports FIPS 203's encapsulation key check of p's ML-KEM-768 key
// (ErrBadEncapsulationKey), which every wrap to it runs first.
func (p *PublicKey) Check() error {
	_, err := p.hpkeKey()
	return err
}

// EncapsulationKey is p's ML-KEM-768 encapsulation key, parsed with FIPS
// 203's check, and its X25519 key: the halves an X-Wing encapsulation
// takes (for xwingtest).
func (p *PublicKey) EncapsulationKey() (*mlkem.EncapsulationKey768, []byte, error) {
	ek, err := mlkem.NewEncapsulationKey768(p.raw[:mlkem.EncapsulationKeySize768])
	if err != nil {
		return nil, nil, ErrBadEncapsulationKey
	}
	return ek, bytes.Clone(p.raw[mlkem.EncapsulationKeySize768:]), nil
}

// PrivateKey is an X-Wing private key: a 32-byte seed that SHAKE256
// expands to ML-KEM-768's d and z, then the X25519 key (§12.10).
type PrivateKey struct {
	seed []byte
	sk   hpke.PrivateKey
	pub  *PublicKey
}

// NewPrivateKey makes the X-Wing key of seed, as draft-connolly-cfrg-
// xwing-kem-11's GenerateKeyPairDerand does.
func NewPrivateKey(seed []byte) (*PrivateKey, error) {
	if len(seed) != PrivateKeySize {
		return nil, fmt.Errorf("%w: an X-Wing private key is a %d-byte seed", ErrFormat, PrivateKeySize)
	}
	sk, err := hpkeKEM.NewPrivateKey(seed)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrFormat, err)
	}
	return &PrivateKey{seed: bytes.Clone(seed), sk: sk, pub: &PublicKey{raw: sk.PublicKey().Bytes()}}, nil
}

// GenerateKey makes a new X-Wing key from a random seed.
func GenerateKey() (*PrivateKey, error) {
	seed := make([]byte, PrivateKeySize)
	rand.Read(seed)
	return NewPrivateKey(seed)
}

// PublicKey returns k's public key.
func (k *PrivateKey) PublicKey() *PublicKey { return k.pub }

// Bytes returns k's 32-byte seed (keep it secret).
func (k *PrivateKey) Bytes() []byte { return bytes.Clone(k.seed) }

// Equal reports whether k and o are the same key.
func (k *PrivateKey) Equal(o *PrivateKey) bool {
	return k != nil && o != nil && bytes.Equal(k.seed, o.seed)
}

// Wrapper wraps pt to pk with HPKE base mode under info, returning enc ‖
// ct. Production wraps are hpkeWrap's; xwingtest.Wrapper fixes the
// encapsulation's randomness for test vectors.
type Wrapper func(pk *PublicKey, info, pt []byte) ([]byte, error)

// hpkeWrap is the single-shot SealBase(pkR, info, "", pt) of crypto/hpke,
// after FIPS 203's check of pkR.
func hpkeWrap(pk *PublicKey, info, pt []byte) ([]byte, error) {
	k, err := pk.hpkeKey()
	if err != nil {
		return nil, err
	}
	return hpke.Seal(k, hpkeKDF, hpkeAEAD, info, pt)
}

// hpkeUnwrap is the single-shot OpenBase(enc, skR, info, "", ct) of
// encct = enc ‖ ct.
func hpkeUnwrap(priv *PrivateKey, info, encct []byte) ([]byte, error) {
	if priv == nil {
		return nil, errors.New("seal: no private key")
	}
	if len(encct) < EncSize+16 {
		return nil, ErrDecrypt
	}
	pt, err := hpke.Open(priv.sk, hpkeKDF, hpkeAEAD, info, encct)
	if err != nil {
		return nil, ErrDecrypt
	}
	return pt, nil
}

// Unwrap opens encct = enc ‖ ct with priv under info, HPKE base mode (for
// xwingtest's cross-check, and callers that wrap with their own info).
func Unwrap(priv *PrivateKey, info, encct []byte) ([]byte, error) {
	return hpkeUnwrap(priv, info, encct)
}
