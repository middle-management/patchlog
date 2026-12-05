package seal

import (
	"crypto"
	"crypto/sha256"
	"errors"
	"fmt"
	"sort"

	"github.com/middle-management/patchlog/internal/jsonv"
	"github.com/middle-management/patchlog/internal/sig"
)

// KeyringV2 is the document of the E3 `keyring` resource (§E.3.2), which
// a key-holding admin client writes in plaintext and the server only
// relays:
//
//	{ "keys": [{ "kid": "{ns}#{e}", "to", "from", "alg", "wrapped", "sig" }, …], "$nonce"?: "…" }
//
// Each entry is the epoch key K_e of kid wrapped for the recipient named
// by to in HPKE base mode, with the info of a K_e (WrapKey), and signed
// by the admin's signing key named by from, of alg (Sign). to is the RFC
// 7638 thumbprint of the recipient's X-Wing key (Thumbprint), from that
// of the signing key's JWK (sig.PublicKey.Thumbprint). Members are
// exactly these, with no two entries for one kid and to. A reader opens
// and seals only under an entry whose sig verifies under a signing key it
// trusts to distribute keys for the namespace kid names (Verify),
// configured out of band: anyone can wrap to a thumbprint, the server
// included.
type KeyringV2 struct {
	Entries []KeyringEntry
	// Nonce is the document's `$nonce` (§C.7), "" when absent.
	Nonce string
}

// KeyringEntry is one entry of a KeyringV2.
type KeyringEntry struct {
	Kid     string // "{ns}#{e}"
	To      string // thumbprint of the recipient's X-Wing key
	From    string // thumbprint of the admin's signing key
	Alg     string // the signing key's alg (§12.10)
	Wrapped []byte // HPKE base-mode enc ‖ ct of the 32-byte K_e
	Sig     []byte // the signature of SignedInput under the key from names
}

// KeyringSigPrefix starts the input a keyring entry's sig signs (§E.3.2).
const KeyringSigPrefix = "patchlog-keyring-v1\n"

// signed is the entry's canonical JSON without sig: c of §E.3.2.
func (e KeyringEntry) signed() []byte {
	return jsonv.Canonical(map[string]any{"kid": e.Kid, "to": e.To, "from": e.From, "alg": e.Alg, "wrapped": b64.EncodeToString(e.Wrapped)})
}

// SignedInput is the 32 bytes an entry's sig signs: sha256(
// "patchlog-keyring-v1" ‖ 0x0A ‖ c), c its canonical JSON without sig
// (§E.3.2). It binds the namespace and epoch, the recipient, the signer
// and the wrapped key with its encapsulation.
func (e KeyringEntry) SignedInput() []byte {
	h := sha256.Sum256(append([]byte(KeyringSigPrefix), e.signed()...))
	return h[:]
}

// Sign sets e's from and alg to signer's and signs it.
func (e *KeyringEntry) Sign(signer crypto.Signer) error {
	return e.sign(signer, sig.SignMessage)
}

// SignDeterministic is Sign with ML-DSA-65's deterministic variant, for
// test vectors; Ed25519 signs the same either way.
func (e *KeyringEntry) SignDeterministic(signer crypto.Signer) error {
	return e.sign(signer, sig.SignMessageDeterministic)
}

func (e *KeyringEntry) sign(signer crypto.Signer, signFn func(crypto.Signer, []byte) ([]byte, error)) error {
	pub, err := sig.PublicOf(signer)
	if err != nil {
		return err
	}
	e.From, e.Alg = pub.Thumbprint(), pub.Alg
	s, err := signFn(signer, e.SignedInput())
	if err != nil {
		return err
	}
	e.Sig = s
	return nil
}

// ErrKeyringSig reports a keyring entry whose sig doesn't verify under any
// signing key the reader trusts for its namespace (§E.3.2).
var ErrKeyringSig = errors.New("seal: the keyring entry's sig doesn't verify under a signing key trusted to distribute keys for its namespace (§E.3.2)")

// Verify reports whether e's sig verifies under one of trusted, the
// signing keys the reader trusts to distribute keys for the namespace e's
// kid names: the one its from names, whose alg must be e's (§E.3.2).
func (e KeyringEntry) Verify(trusted []sig.PublicKey) error {
	for _, k := range trusted {
		if k.Alg == e.Alg && k.Thumbprint() == e.From {
			if k.Verify(e.SignedInput(), e.Sig) {
				return nil
			}
			return ErrKeyringSig
		}
	}
	return ErrKeyringSig
}

// ParseKeyringV2 parses a keyring document (a model value or JSON text) and
// checks its shape (§E.3.2): an object with `keys` and at most a string
// `$nonce` besides; entries that are objects of exactly kid, to, from,
// alg, wrapped and sig; a kid "{ns}#{e}", thumbprints of 43 base64url
// characters, an alg of §12.10, a wrapped of base64url decoding to
// WrappedKeySize bytes, a sig of its alg's length; and no two entries for
// one kid and to. Errors wrap ErrFormat. Whether kid names the keyring's
// own namespace and an epoch it has is the caller's to check, and whether
// sig verifies the reader's (Verify): the server checks only the form.
//
// It reads stored keyrings, so it takes a $nonce of any form. A write is
// checked with CheckKeyringV2.
func ParseKeyringV2(v any) (*KeyringV2, error) { return parseKeyringV2(v, false) }

// CheckKeyringV2 is ParseKeyringV2 for a keyring being written (§E.3.2):
// besides the shape, a $nonce must be fresh (§C.7: 26 lowercase base32
// characters, ValidNonce). Errors wrap ErrFormat.
func CheckKeyringV2(v any) (*KeyringV2, error) { return parseKeyringV2(v, true) }

// keyringMembers are an entry's members, all strings (§E.3.2).
var keyringMembers = []string{"kid", "to", "from", "alg", "wrapped", "sig"}

func parseKeyringV2(v any, fresh bool) (*KeyringV2, error) {
	if b, ok := v.([]byte); ok {
		p, err := jsonv.Parse(b)
		if err != nil {
			return nil, fmt.Errorf("%w: keyring: %v", ErrFormat, err)
		}
		v = p
	}
	bad := func(format string, a ...any) (*KeyringV2, error) {
		return nil, fmt.Errorf("%w: keyring: %s", ErrFormat, fmt.Sprintf(format, a...))
	}
	m, ok := v.(map[string]any)
	if !ok {
		return bad("not an object")
	}
	kr := &KeyringV2{}
	for k, x := range m {
		switch k {
		case "keys":
		case "$nonce":
			if kr.Nonce, ok = x.(string); !ok {
				return bad("$nonce is not a string")
			}
			if fresh && !ValidNonce(kr.Nonce) {
				return bad("$nonce is not of the fresh form (§C.7)")
			}
		default:
			return bad("member %q: a keyring has only keys and $nonce", k)
		}
	}
	keys, ok := m["keys"].([]any)
	if !ok {
		return bad("keys must be an array")
	}
	seen := map[[2]string]bool{}
	for i, x := range keys {
		e, ok := x.(map[string]any)
		if !ok || len(e) != len(keyringMembers) {
			return bad("entry %d: members must be exactly kid, to, from, alg, wrapped and sig", i)
		}
		vals := map[string]string{}
		for _, name := range keyringMembers {
			if vals[name], ok = e[name].(string); !ok {
				return bad("entry %d: members must be exactly kid, to, from, alg, wrapped and sig, all strings", i)
			}
		}
		ent := KeyringEntry{Kid: vals["kid"], To: vals["to"], From: vals["from"], Alg: vals["alg"]}
		if _, _, err := ParseKid(ent.Kid); err != nil {
			return bad("entry %d: kid %q is not {ns}#{e}", i, ent.Kid)
		}
		if !ValidThumbprint(ent.To) || !ValidThumbprint(ent.From) {
			return bad("entry %d: to and from must be thumbprints, 43 base64url characters", i)
		}
		if !sig.Known(ent.Alg) {
			return bad("entry %d: alg %q is not one of §12.10's", i, ent.Alg)
		}
		w, err := b64.DecodeString(vals["wrapped"])
		if err != nil || len(w) != WrappedKeySize {
			return bad("entry %d: wrapped must be base64url of a wrapped key's %d bytes", i, WrappedKeySize)
		}
		s, err := b64.DecodeString(vals["sig"])
		if err != nil || len(vals["sig"]) != sig.SigChars(ent.Alg) {
			return bad("entry %d: sig must be an %s signature, %d base64url characters", i, ent.Alg, sig.SigChars(ent.Alg))
		}
		ent.Wrapped, ent.Sig = w, s
		if seen[[2]string{ent.Kid, ent.To}] {
			return bad("entry %d: a second entry for kid %q and to %q", i, ent.Kid, ent.To)
		}
		seen[[2]string{ent.Kid, ent.To}] = true
		kr.Entries = append(kr.Entries, ent)
	}
	return kr, nil
}

// ValidThumbprint reports whether s has the form of a thumbprint
// (Thumbprint): base64url without padding of 32 bytes, 43 characters.
func ValidThumbprint(s string) bool {
	if len(s) != 43 {
		return false
	}
	b, err := b64.DecodeString(s)
	return err == nil && len(b) == 32
}

// Value returns the entry's model value, sig included.
func (e KeyringEntry) Value() map[string]any {
	return map[string]any{"kid": e.Kid, "to": e.To, "from": e.From, "alg": e.Alg,
		"wrapped": b64.EncodeToString(e.Wrapped), "sig": b64.EncodeToString(e.Sig)}
}

// Value returns the keyring document as a jsonv model value, entries in
// their order.
func (kr *KeyringV2) Value() map[string]any {
	keys := make([]any, len(kr.Entries))
	for i, e := range kr.Entries {
		keys[i] = e.Value()
	}
	m := map[string]any{"keys": keys}
	if kr.Nonce != "" {
		m["$nonce"] = kr.Nonce
	}
	return m
}

// MarshalJSON returns the canonical JSON of Value.
func (kr *KeyringV2) MarshalJSON() ([]byte, error) { return jsonv.Canonical(kr.Value()), nil }

// Entry returns the entry for kid and the recipient thumbprint to.
func (kr *KeyringV2) Entry(kid, to string) (KeyringEntry, bool) {
	for _, e := range kr.Entries {
		if e.Kid == kid && e.To == to {
			return e, true
		}
	}
	return KeyringEntry{}, false
}

// Put adds e, replacing the entry for the same kid and to if there is one,
// so the keyring never holds two.
func (kr *KeyringV2) Put(e KeyringEntry) {
	for i := range kr.Entries {
		if kr.Entries[i].Kid == e.Kid && kr.Entries[i].To == e.To {
			kr.Entries[i] = e
			return
		}
	}
	kr.Entries = append(kr.Entries, e)
}

// NewKeyringEntry wraps epochKey, the K_e of kid, for recipient in HPKE
// base mode and signs the entry with signer, the admin's signing key
// (§E.3.2).
func NewKeyringEntry(signer crypto.Signer, recipient *PublicKey, kid string, epochKey []byte) (KeyringEntry, error) {
	return NewKeyringEntryWith(hpkeWrap, signer, recipient, kid, epochKey)
}

// NewKeyringEntryWith is NewKeyringEntry with wrap's HPKE, for test
// vectors (xwingtest.Wrapper).
func NewKeyringEntryWith(wrap Wrapper, signer crypto.Signer, recipient *PublicKey, kid string, epochKey []byte) (KeyringEntry, error) {
	if _, _, err := ParseKid(kid); err != nil {
		return KeyringEntry{}, err
	}
	w, err := WrapKeyWith(wrap, recipient, kid, "", epochKey)
	if err != nil {
		return KeyringEntry{}, err
	}
	e := KeyringEntry{Kid: kid, To: Thumbprint(recipient), Wrapped: w.Wrapped}
	if err := e.Sign(signer); err != nil {
		return KeyringEntry{}, err
	}
	return e, nil
}

// Add wraps epochKey, the K_e of kid, for recipient, signs it with the
// admin's signing key signer, and puts the entry (§E.3.2). Adding a reader
// wraps the current epoch's key for them; a rotation adds the new kid's
// entries for the remaining readers.
func (kr *KeyringV2) Add(signer crypto.Signer, recipient *PublicKey, kid string, epochKey []byte) error {
	e, err := NewKeyringEntry(signer, recipient, kid, epochKey)
	if err != nil {
		return err
	}
	kr.Put(e)
	return nil
}

// BuildKeyringV2 starts the keyring of ns with epochKey, the K_e of epoch,
// wrapped for each reader and signed by signer (Add). Readers repeated,
// or the same key as another, get one entry.
func BuildKeyringV2(signer crypto.Signer, ns string, epoch int, epochKey []byte, readers []*PublicKey) (*KeyringV2, error) {
	kr := &KeyringV2{}
	for _, r := range readers {
		if err := kr.Add(signer, r, Kid(ns, epoch), epochKey); err != nil {
			return nil, err
		}
	}
	return kr, nil
}

// Relayed is the entry as /keys relays it (§E.2.3): kid, from, alg, sig
// and wrapped, as stored.
func (e KeyringEntry) Relayed() WrappedKey {
	return WrappedKey{Kid: e.Kid, From: e.From, Alg: e.Alg, Sig: e.Sig, Wrapped: e.Wrapped}
}

// To returns the entries for the recipient thumbprint to, in order.
func (kr *KeyringV2) To(to string) []KeyringEntry {
	var out []KeyringEntry
	for _, e := range kr.Entries {
		if e.To == to {
			out = append(out, e)
		}
	}
	return out
}

// Recipients returns the recipient thumbprints of kid's entries, sorted.
func (kr *KeyringV2) Recipients(kid string) []string {
	var out []string
	for _, e := range kr.Entries {
		if e.Kid == kid {
			out = append(out, e.To)
		}
	}
	sort.Strings(out)
	return out
}

// Current returns the newest epoch of namespace ns that some entry holds
// a key of, 0 if none.
func (kr *KeyringV2) Current(ns string) int {
	eps := kr.Epochs(ns)
	if len(eps) == 0 {
		return 0
	}
	return eps[len(eps)-1]
}

// UnwrapRelayed opens a key /keys relays (§E.2.3) with priv. A keyring
// entry, which names its signer's thumbprint in From, opens only once its
// sig verifies under the one of trusted it names, of its alg, over the
// entry rebuilt with priv's thumbprint as to (§E.3.2): trusted are the
// signing keys the reader trusts to distribute keys for the namespace the
// entry's kid names. A key without From, as at E2, opens in base mode
// under the HPKE info of §E.2.3 (UnwrapKey), which binds the kid (and a
// K_r's name), so a key can't be presented as another epoch's.
func UnwrapRelayed(priv *PrivateKey, w WrappedKey, trusted []sig.PublicKey) ([]byte, error) {
	if w.From == "" {
		return UnwrapKey(priv, w)
	}
	if w.Resource != "" || w.View != "" {
		return nil, fmt.Errorf("seal: a keyring entry wraps an epoch key, not a resource's or view's")
	}
	e := KeyringEntry{Kid: w.Kid, To: Thumbprint(priv.PublicKey()), From: w.From, Alg: w.Alg, Wrapped: w.Wrapped, Sig: w.Sig}
	return e.Open(priv, trusted)
}

// Open verifies the entry's sig under trusted (Verify), then unwraps its
// key with the recipient's private key. It fails unless to is the
// thumbprint of priv's public key.
func (e KeyringEntry) Open(priv *PrivateKey, trusted []sig.PublicKey) ([]byte, error) {
	if Thumbprint(priv.PublicKey()) != e.To {
		return nil, fmt.Errorf("seal: keyring entry for %s is not to this key", e.Kid)
	}
	if err := e.Verify(trusted); err != nil {
		return nil, fmt.Errorf("%w: %s from %s", err, e.Kid, e.From)
	}
	return UnwrapKey(priv, WrappedKey{Kid: e.Kid, Wrapped: e.Wrapped})
}

// EpochKey returns the K_e of kid that the keyring holds for priv, under
// an entry whose sig verifies under one of trusted (Open).
func (kr *KeyringV2) EpochKey(priv *PrivateKey, kid string, trusted []sig.PublicKey) ([]byte, error) {
	e, ok := kr.Entry(kid, Thumbprint(priv.PublicKey()))
	if !ok {
		return nil, fmt.Errorf("seal: the keyring has no key of %s for this recipient", kid)
	}
	return e.Open(priv, trusted)
}

// Epochs returns the epochs of namespace ns that some entry holds a key
// of, ascending.
func (kr *KeyringV2) Epochs(ns string) []int {
	seen := map[int]bool{}
	var out []int
	for _, e := range kr.Entries {
		if kns, ep, err := ParseKid(e.Kid); err == nil && kns == ns && !seen[ep] {
			seen[ep] = true
			out = append(out, ep)
		}
	}
	sort.Ints(out)
	return out
}
