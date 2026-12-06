// Package sig implements author signatures (§C.3, §C.3.1): the signing
// input, the Signature header form "<alg>:<kid>:<sig>", and the signer
// key entries a grant's root block lists.
package sig

import (
	"crypto"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	"github.com/middle-management/patchlog/internal/ids"
)

var b64 = base64.RawURLEncoding

// tombstoneBody stands in for canonical(patches) when signing a tombstone
// (§C.3.1). A canonical patch set starts with "[", so the two never collide.
var tombstoneBody = []byte("tombstone")

// Digest is sha256("patchlog-sig-v2\n" ‖ origin ‖ 0x0A ‖ ns ‖ 0x0A ‖ name ‖
// 0x0A ‖ bytes(parent) ‖ 0x0A ‖ body) (§C.3). parent is nil for a genesis.
// body is canonical(patches), or nil for a tombstone.
func Digest(origin, ns, name string, parent *ids.ID, body []byte) []byte {
	if body == nil {
		body = tombstoneBody
	}
	h := sha256.New()
	h.Write([]byte("patchlog-sig-v2\n"))
	h.Write([]byte(origin))
	h.Write([]byte{0x0A})
	h.Write([]byte(ns))
	h.Write([]byte{0x0A})
	h.Write([]byte(name))
	h.Write([]byte{0x0A})
	if parent != nil {
		h.Write(parent[:])
	}
	h.Write([]byte{0x0A})
	h.Write(body)
	return h.Sum(nil)
}

// Signature is a parsed Signature header.
type Signature struct {
	Alg, Kid string
	Sig      []byte
}

// String is the header form.
func (s Signature) String() string { return s.Alg + ":" + s.Kid + ":" + b64.EncodeToString(s.Sig) }

// SigLen is the length of an Ed25519 signature's <sig>: 64 bytes in
// base64url without padding (§12.10). An ML-DSA-65 one has 4412
// characters (SigChars).
const SigLen = 86

// Parse parses a stored "<alg>:<kid>:<sig>", as a bundle verifier reads
// it back: an algorithm other than Ed25519 parses (it is stored
// unverified unless its kid is listed), and the sig is unpadded base64url
// of any length, since a server at spec v0.55 stored an unlisted kid's
// signature whatever its length (§C.3.1). Request input is parsed with
// ParseInput.
func Parse(h string) (Signature, error) {
	parts := strings.Split(h, ":")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return Signature{}, errors.New(`a signature is "<alg>:<kid>:<sig>"`)
	}
	raw, err := b64.DecodeString(parts[2])
	if err != nil {
		return Signature{}, errors.New("the sig of a signature must be base64url without padding")
	}
	return Signature{Alg: parts[0], Kid: parts[1], Sig: raw}, nil
}

// ParseInput parses a Signature header or step signature of a request
// (§C.3.1): Parse's form with the sig of a length §12.10 gives some alg
// (86 or 4412 characters), whatever the alg or kid. Anything else is a
// request-shape error; a sig of another alg's length is the gate's to
// refuse (Verify).
func ParseInput(h string) (Signature, error) {
	s, err := Parse(h)
	if err != nil {
		return Signature{}, err
	}
	if p := h[strings.LastIndexByte(h, ':')+1:]; !sigCharsAny(len(p)) {
		return Signature{}, fmt.Errorf("the sig of a signature must be %d or %d base64url characters without padding", SigChars(AlgEd25519), SigChars(AlgMLDSA65))
	}
	return s, nil
}

// Signer is a key entry of a root block's signers (§C.3.1).
type Signer struct {
	Kid, Alg string
	Pub      PublicKey
}

// ParseSigners parses a root block's signers member: an array of
// { "kid", "alg", "pub" } with unique kids containing no ":", alg one of
// §12.10's and pub base64url of the length it gives that alg (43 or 2603
// characters). Anything else is an error.
func ParseSigners(v any) ([]Signer, error) {
	arr, ok := v.([]any)
	if !ok {
		return nil, errors.New("signers must be an array")
	}
	out := make([]Signer, 0, len(arr))
	seen := map[string]bool{}
	for i, e := range arr {
		m, ok := e.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("signers[%d] must be an object", i)
		}
		for k := range m {
			if k != "kid" && k != "alg" && k != "pub" {
				return nil, fmt.Errorf("signers[%d] has unknown member %q", i, k)
			}
		}
		kid, _ := m["kid"].(string)
		alg, _ := m["alg"].(string)
		pub, _ := m["pub"].(string)
		if kid == "" || strings.Contains(kid, ":") {
			return nil, fmt.Errorf("signers[%d].kid must be a non-empty string without ':'", i)
		}
		if seen[kid] {
			return nil, fmt.Errorf("signers[%d].kid %q is repeated", i, kid)
		}
		seen[kid] = true
		pk, err := NewPublicKey(alg, pub)
		if err != nil {
			return nil, fmt.Errorf("signers[%d]: %v", i, err)
		}
		out = append(out, Signer{Kid: kid, Alg: alg, Pub: pk})
	}
	return out, nil
}

// Find returns the signer with kid.
func Find(signers []Signer, kid string) (Signer, bool) {
	for _, s := range signers {
		if s.Kid == kid {
			return s, true
		}
	}
	return Signer{}, false
}

// Verify checks s against signer over digest: its alg must be the
// signer's (§C.3.1).
func Verify(signer Signer, s Signature, digest []byte) bool {
	return s.Alg == signer.Alg && s.Alg == signer.Pub.Alg && s.Kid == signer.Kid && signer.Pub.Verify(digest, s.Sig)
}

// Key is a private signing key with its kid, for clients and tools. Priv
// is an ed25519.PrivateKey or an *mldsa65.PrivateKey (§12.10).
type Key struct {
	Kid  string
	Priv crypto.Signer
}

// Alg is k's alg.
func (k Key) Alg() string { return AlgOf(k.Priv) }

// Entry is the signers entry for k, to list in a root block.
func (k Key) Entry() map[string]any {
	pub, err := PublicOf(k.Priv)
	if err != nil {
		panic(err)
	}
	return map[string]any{"kid": k.Kid, "alg": pub.Alg, "pub": pub.Pub()}
}

// Sign signs digest, returning the header form.
func (k Key) Sign(digest []byte) string {
	s, err := SignMessage(k.Priv, digest)
	if err != nil {
		panic(err)
	}
	return Signature{Alg: k.Alg(), Kid: k.Kid, Sig: s}.String()
}

// SignPatches signs a revision of ns/name on parent with canonical patches.
func (k Key) SignPatches(origin, ns, name string, parent *ids.ID, canonicalPatches []byte) string {
	return k.Sign(Digest(origin, ns, name, parent, canonicalPatches))
}

// SignTombstone signs a tombstone of ns/name on parent.
func (k Key) SignTombstone(origin, ns, name string, parent ids.ID) string {
	return k.Sign(Digest(origin, ns, name, &parent, nil))
}

// ParseKey parses "[<alg>:]<kid>:<seed>" with the seed in base64url (32
// bytes), the form tools take on their command lines and in the
// environment; alg is Ed25519 when left out, or ML-DSA-65 (§12.10). A kid
// contains no ":" (§C.3.1).
func ParseKey(s string) (Key, error) {
	parts := strings.Split(s, ":")
	alg := AlgEd25519
	if len(parts) == 3 {
		alg, parts = parts[0], parts[1:]
	}
	if len(parts) != 2 || parts[0] == "" {
		return Key{}, errors.New(`a signing key is "[<alg>:]<kid>:<seed>"`)
	}
	seed, err := b64.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil || len(seed) != SeedSize {
		return Key{}, errors.New("the seed of a signing key must be 32 bytes in base64url")
	}
	priv, err := NewPrivateKey(alg, seed)
	if err != nil {
		return Key{}, err
	}
	return Key{Kid: parts[0], Priv: priv}, nil
}

// CanonicalOrigin reports whether s is an http or https origin in the RFC
// 6454 ASCII serialisation that the signing input carries (§C.3):
// scheme://host[:port], lowercase, with no default port, path, query,
// fragment or user, and a port in decimal without leading zeros. A host
// in Unicode isn't that serialisation (its A-label is), so any non-ASCII
// byte refuses it. It is the one test for a deployment's own origin, a
// batch's source.origin (§3.5) and a bundle's (§G.4.1).
func CanonicalOrigin(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" && u.Scheme != "http" || u.Host == "" || u.User != nil || u.Opaque != "" ||
		u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || s != u.Scheme+"://"+u.Host || strings.ToLower(s) != s {
		return false
	}
	if p := u.Port(); p != "" || strings.HasSuffix(u.Host, ":") {
		n, err := strconv.Atoi(p)
		if err != nil || strconv.Itoa(n) != p || n < 1 || n > 65535 ||
			u.Scheme == "https" && n == 443 || u.Scheme == "http" && n == 80 {
			return false
		}
	}
	return true
}

// RecordedOrigin reports whether s is an origin a deployment records, as a
// batch's source.origin (§3.5, v0.94): canonical (CanonicalOrigin), and
// https or on loopback (http to localhost, 127.0.0.0/8 or [::1]). One
// recorded before v0.93 is kept as recorded: this is for new records only.
// An http origin of a declared network (§7 Transport) is canonical but
// isn't recorded.
func RecordedOrigin(s string) bool {
	if !CanonicalOrigin(s) {
		return false
	}
	if strings.HasPrefix(s, "https://") {
		return true
	}
	u, _ := url.Parse(s)
	h := u.Hostname()
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}
