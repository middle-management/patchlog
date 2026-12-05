package seal

import (
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"strconv"
	"strings"

	"github.com/middle-management/patchlog/internal/jsonv"
	"github.com/middle-management/patchlog/internal/sig"
)

// NewKey returns a fresh random 256-bit key (an epoch key K_e, a row key…).
func NewKey() []byte {
	k := make([]byte, KeySize)
	rand.Read(k)
	return k
}

// Kid is the key id of epoch e of namespace ns: "{ns}#{e}" (§E.2.1).
// Per-resource keys use the same kid: the key is derived, the header names
// the epoch.
func Kid(ns string, epoch int) string { return ns + "#" + strconv.Itoa(epoch) }

// ParseKid splits "{ns}#{e}". The epoch must be a canonical non-negative
// decimal.
func ParseKid(kid string) (ns string, epoch int, err error) {
	i := strings.LastIndexByte(kid, '#')
	if i <= 0 || i == len(kid)-1 {
		return "", 0, fmt.Errorf("%w: kid %q", ErrFormat, kid)
	}
	e, err := strconv.Atoi(kid[i+1:])
	if err != nil || e < 0 || strconv.Itoa(e) != kid[i+1:] {
		return "", 0, fmt.Errorf("%w: kid %q", ErrFormat, kid)
	}
	return kid[:i], e, nil
}

// ResourceKeySalt is the HKDF salt of per-resource keys.
const ResourceKeySalt = "patchlog-e2"

// ResourceKey derives K_r = HKDF-SHA256(ikm = K_e, salt = "patchlog-e2",
// info = ns ‖ 0x0A ‖ name), 32 bytes (§E.2.1).
func ResourceKey(epochKey []byte, ns, name string) ([]byte, error) {
	if len(epochKey) != KeySize {
		return nil, ErrKeySize
	}
	return hkdf.Key(sha256.New, epochKey, []byte(ResourceKeySalt), ns+"\n"+name, KeySize)
}

// ---- Recipients (X-Wing JWK) ----

// ParseRecipientJWK parses an X-Wing public key from its JWK (§E.2.3), as
// a grant's root block carries it in enc: an object of only kty "AKP",
// alg "MLKEM768-X25519" and pub, the key's 1216 bytes in base64url
// without padding (1622 characters). v is a jsonv model value (map
// [string]any) or its JSON text ([]byte or string). Any other form,
// another member (a private priv, WebCrypto's key_ops) included, is an
// error. FIPS 203's encapsulation key check isn't made here
// (PublicKey.Check).
func ParseRecipientJWK(v any) (*PublicKey, error) {
	switch t := v.(type) {
	case []byte:
		p, err := jsonv.Parse(t)
		if err != nil {
			return nil, fmt.Errorf("%w: jwk: %v", ErrFormat, err)
		}
		v = p
	case string:
		p, err := jsonv.Parse([]byte(t))
		if err != nil {
			return nil, fmt.Errorf("%w: jwk: %v", ErrFormat, err)
		}
		v = p
	}
	m, ok := v.(map[string]any)
	if !ok || len(m) != 3 || m["kty"] != "AKP" || m["alg"] != XWingJWKAlg {
		return nil, fmt.Errorf("%w: an enc is a JWK of only kty \"AKP\", alg %q and pub (§E.2.3)", ErrFormat, XWingJWKAlg)
	}
	ps, _ := m["pub"].(string)
	raw, err := b64.DecodeString(ps)
	if err != nil || len(ps) != b64.EncodedLen(PublicKeySize) || len(raw) != PublicKeySize {
		return nil, fmt.Errorf("%w: an enc's pub is %d bytes in base64url without padding", ErrFormat, PublicKeySize)
	}
	return NewPublicKey(raw)
}

// ParseRecipientPrivate parses an X-Wing private key: a private JWK
// { "kty": "AKP", "alg": "MLKEM768-X25519", "pub"?, "priv" } with priv
// the 32-byte seed (RFC 9964; pub, if present, must match), or the bare
// base64url of the seed. Used for identity files.
func ParseRecipientPrivate(b []byte) (*PrivateKey, error) {
	s := strings.TrimSpace(string(b))
	var seed []byte
	var pub string
	if strings.HasPrefix(s, "{") {
		v, err := jsonv.Parse([]byte(s))
		if err != nil {
			return nil, fmt.Errorf("%w: jwk: %v", ErrFormat, err)
		}
		m, _ := v.(map[string]any)
		if m == nil || m["kty"] != "AKP" || m["alg"] != XWingJWKAlg {
			return nil, fmt.Errorf("%w: an identity is an X-Wing JWK, kty \"AKP\" and alg %q (keys made before v0.93, X25519 ones, are no longer used)", ErrFormat, XWingJWKAlg)
		}
		ps, _ := m["priv"].(string)
		if seed, err = b64.DecodeString(ps); err != nil {
			return nil, fmt.Errorf("%w: jwk priv", ErrFormat)
		}
		pub, _ = m["pub"].(string)
	} else {
		var err error
		if seed, err = b64.DecodeString(s); err != nil {
			return nil, fmt.Errorf("%w: private key: %v", ErrFormat, err)
		}
	}
	priv, err := NewPrivateKey(seed)
	if err != nil {
		return nil, err
	}
	if pub != "" && pub != b64.EncodeToString(priv.PublicKey().Bytes()) {
		return nil, fmt.Errorf("%w: jwk pub doesn't match priv", ErrFormat)
	}
	return priv, nil
}

// RecipientPrivateJWK returns the private JWK model value {kty, alg, pub,
// priv} of priv, priv its seed (keep it secret).
func RecipientPrivateJWK(priv *PrivateKey) map[string]any {
	m := RecipientJWK(priv.PublicKey())
	m["priv"] = b64.EncodeToString(priv.Bytes())
	return m
}

// RecipientJWK returns the JWK model value {kty, alg, pub} of pub, an enc
// as §E.2.3 gives it.
func RecipientJWK(pub *PublicKey) map[string]any {
	return map[string]any{"kty": "AKP", "alg": XWingJWKAlg, "pub": b64.EncodeToString(pub.raw)}
}

// Thumbprint is the RFC 7638 SHA-256 thumbprint of pub as a JWK, over the
// members RFC 9964 requires of an AKP key (alg, kty, pub), base64url
// without padding (43 characters): it names a recipient in keyring
// entries (to), /keys relays and sealed bundles (§E.2.3, §E.3.2,
// §G.5.1.1).
func Thumbprint(pub *PublicKey) string {
	return jwkThumbprint(RecipientJWK(pub))
}

// jwkThumbprint hashes the canonical JSON of a JWK's required members,
// which is RFC 7638's input (§3): members in lexicographic order, no
// whitespace.
func jwkThumbprint(required map[string]any) string {
	s := sha256.Sum256(jsonv.Canonical(required))
	return b64.EncodeToString(s[:])
}

// GenerateRecipient makes a new X-Wing key pair and returns its public JWK
// and the private key (for tests and the CLI).
func GenerateRecipient() (jwk map[string]any, priv *PrivateKey, err error) {
	priv, err = GenerateKey()
	if err != nil {
		return nil, nil, err
	}
	return RecipientJWK(priv.PublicKey()), priv, nil
}

// ---- HPKE key wrapping ----

// WrapInfoPrefix starts the HPKE info of every wrapped key (§E.2.3):
// info = "patchlog-key-v1" ‖ 0x0A ‖ kid ‖ 0x0A ‖ name.
const WrapInfoPrefix = "patchlog-key-v1\n"

// WrappedKey is the wire form of a key wrapped to one recipient, an entry
// of a /keys answer (§E.2.3):
//
//	{ "kid": "{ns}#{e}", "name"?, "view"?, "from"?, "alg"?, "sig"?, "wrapped": base64url(enc ‖ ct) }
//
// name is set for a per-resource key K_r, view for a view key K_view
// (§E.2.1, v0.89), and from, alg and sig for a keyring entry relayed at
// E3 (§E.3.2), as stored: from is the thumbprint of the admin's signing
// key, sig its signature of the entry (UnwrapRelayed). The HPKE info
// binds kid and the resource name, or "view:{view}" for a K_view, which
// no resource name can be (wrapInfo), so a wrapped key can't be presented
// as another epoch's, resource's or view's.
type WrappedKey struct {
	Kid      string
	Resource string // the wire's name: "" for an epoch key
	View     string // the wire's view: set for a K_view only
	From     string // a keyring entry's from: its signer's thumbprint, "" otherwise
	Alg      string // a keyring entry's alg (§12.10)
	Sig      []byte // a keyring entry's sig
	Wrapped  []byte // HPKE enc ‖ ciphertext
}

// ViewWrapName is the name a K_view of view is wrapped under in the HPKE
// info: "view:{view}" (§E.2.3).
func ViewWrapName(view string) string { return viewWrapNamePfx + view }

// infoName is the name w's HPKE info ends in: its resource, its view's
// ViewWrapName, or "" for an epoch key.
func (w WrappedKey) infoName() string {
	if w.View != "" {
		return ViewWrapName(w.View)
	}
	return w.Resource
}

// wrapInfo is the HPKE info of kid's key: K_r of resource, K_view with
// name "view:{view}", or K_e with name "", whose info then ends in 0x0A
// (§E.2.3).
func wrapInfo(kid, name string) []byte {
	return []byte(WrapInfoPrefix + kid + "\n" + name)
}

// WrapViewKey wraps K_view of view, epoch kid, for recipient in HPKE base
// mode (§E.2.3): its info names "view:{view}".
func WrapViewKey(recipient *PublicKey, kid, view string, key []byte) (WrappedKey, error) {
	w, err := WrapKey(recipient, kid, ViewWrapName(view), key)
	if err != nil {
		return WrappedKey{}, err
	}
	w.Resource, w.View = "", view
	return w, nil
}

// WrapKey wraps key (K_e, or K_r when resource is non-empty) for recipient
// in HPKE base mode with an empty aad (§E.2.3). A recipient whose
// ML-KEM-768 key fails FIPS 203's check gets nothing
// (ErrBadEncapsulationKey).
func WrapKey(recipient *PublicKey, kid, resource string, key []byte) (WrappedKey, error) {
	return WrapKeyWith(hpkeWrap, recipient, kid, resource, key)
}

// WrapKeyWith is WrapKey with wrap's HPKE: for test vectors, whose
// encapsulation randomness is fixed (xwingtest.Wrapper).
func WrapKeyWith(wrap Wrapper, recipient *PublicKey, kid, resource string, key []byte) (WrappedKey, error) {
	if len(key) != KeySize {
		return WrappedKey{}, ErrKeySize
	}
	w, err := wrap(recipient, wrapInfo(kid, resource), key)
	if err != nil {
		return WrappedKey{}, err
	}
	return WrappedKey{Kid: kid, Resource: resource, Wrapped: w}, nil
}

// UnwrapKey recovers the key in w with the recipient's private key.
func UnwrapKey(priv *PrivateKey, w WrappedKey) ([]byte, error) {
	k, err := hpkeUnwrap(priv, wrapInfo(w.Kid, w.infoName()), w.Wrapped)
	if err != nil || len(k) != KeySize {
		return nil, ErrDecrypt
	}
	return k, nil
}

// Value returns the JSON model value of w (§E.2.3): kid, wrapped, and
// name and from where set.
func (w WrappedKey) Value() map[string]any {
	m := map[string]any{"kid": w.Kid, "wrapped": b64.EncodeToString(w.Wrapped)}
	if w.Resource != "" {
		m["name"] = w.Resource
	}
	if w.View != "" {
		m["view"] = w.View
	}
	if w.From != "" {
		m["from"] = w.From
	}
	if w.Alg != "" {
		m["alg"] = w.Alg
	}
	if w.Sig != nil {
		m["sig"] = b64.EncodeToString(w.Sig)
	}
	return m
}

// MarshalJSON returns canonical JSON of Value.
func (w WrappedKey) MarshalJSON() ([]byte, error) { return jsonv.Canonical(w.Value()), nil }

// ParseWrappedKey parses the model value (or JSON text) of a WrappedKey. It
// also accepts the form before v0.63, which named a K_r's resource
// `resource` and carried `suite`: a suite other than Suite is rejected, as
// is a `resource` beside a `name` that differs. A from must be a
// thumbprint (ValidThumbprint), and comes with an alg of §12.10 and a sig
// of its length (§E.3.2), which only an entry with a from has. wrapped is
// WrappedKeySize bytes. Other members are ignored.
func ParseWrappedKey(v any) (WrappedKey, error) {
	if b, ok := v.([]byte); ok {
		p, err := jsonv.Parse(b)
		if err != nil {
			return WrappedKey{}, fmt.Errorf("%w: wrapped key: %v", ErrFormat, err)
		}
		v = p
	}
	m, ok := v.(map[string]any)
	if !ok {
		return WrappedKey{}, fmt.Errorf("%w: wrapped key", ErrFormat)
	}
	var w WrappedKey
	w.Kid, _ = m["kid"].(string)
	for _, member := range []string{"name", "resource"} {
		r, ok := m[member]
		if !ok {
			continue
		}
		s, ok := r.(string)
		if !ok || s == "" || w.Resource != "" && w.Resource != s {
			return WrappedKey{}, fmt.Errorf("%w: wrapped key %s", ErrFormat, member)
		}
		w.Resource = s
	}
	if vv, ok := m["view"]; ok {
		s, ok := vv.(string)
		if !ok || s == "" || w.Resource != "" {
			return WrappedKey{}, fmt.Errorf("%w: wrapped key view", ErrFormat)
		}
		w.View = s
	}
	if f, ok := m["from"]; ok {
		if w.From, ok = f.(string); !ok || !ValidThumbprint(w.From) {
			return WrappedKey{}, fmt.Errorf("%w: wrapped key from must be a thumbprint", ErrFormat)
		}
	}
	_, hasAlg := m["alg"]
	_, hasSig := m["sig"]
	if w.From != "" || hasAlg || hasSig {
		as, _ := m["alg"].(string)
		ss, _ := m["sig"].(string)
		sb, err := b64.DecodeString(ss)
		if w.From == "" || !sig.Known(as) || err != nil || len(ss) != sig.SigChars(as) {
			return WrappedKey{}, fmt.Errorf("%w: a relayed keyring entry has from, an alg of §12.10 and a sig of its length", ErrFormat)
		}
		w.Alg, w.Sig = as, sb
	}
	if s, ok := m["suite"]; ok && s != Suite {
		return WrappedKey{}, fmt.Errorf("%w: unsupported suite", ErrFormat)
	}
	ws, _ := m["wrapped"].(string)
	wb, err := b64.DecodeString(ws)
	if err != nil || w.Kid == "" || len(wb) != WrappedKeySize {
		return WrappedKey{}, fmt.Errorf("%w: wrapped key", ErrFormat)
	}
	w.Wrapped = wb
	return w, nil
}

// UnmarshalJSON parses JSON produced by MarshalJSON.
func (w *WrappedKey) UnmarshalJSON(b []byte) error {
	p, err := ParseWrappedKey(b)
	if err != nil {
		return err
	}
	*w = p
	return nil
}
