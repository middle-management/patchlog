package vectors_test

// §I.12 as v0.93 rewrote it for X-Wing (§12.10, §E.2.3, §E.3.2,
// §G.5.1.1): the recipient's X-Wing key and the admin's Ed25519 key with
// their thumbprints, the encapsulation under the fixed eseed, the three
// wraps of I.7's keys, the keyring entry the admin signs, the 422s of
// malformed entries, and the sealed-bundle envelope. Each value is
// computed through the reference's production code (seal.NewPrivateKey,
// seal.Thumbprint, seal.WrapKeyWith, seal.NewKeyringEntryWith,
// seal.CheckKeyringV2, seal.NewBundleWriterWith, opened with crypto/hpke
// through seal.UnwrapKey and seal.OpenBundle); only the encapsulation's
// randomness comes from xwingtest, whose wraps are checked to open with
// crypto/hpke. testdata/addendum_i.json copies the expected values from
// docs/SPEC.md.

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/middle-management/patchlog/internal/jsonv"
	"github.com/middle-management/patchlog/internal/seal"
	"github.com/middle-management/patchlog/internal/seal/xwingtest"
	"github.com/middle-management/patchlog/internal/sig"
	"github.com/middle-management/patchlog/internal/vectors/golden"
)

// i12 is §I.12 in testdata/addendum_i.json.
type i12 struct {
	RecipientPubSHA256, RecipientThumbprint, AdminX, AdminThumbprint string
	EncSHA256, CtX, SharedSecret                                     string
	Wraps                                                            []struct{ Key, Info, Ciphertext string }
	CSHA256, C, SignedSHA256, Sig                                    string
	EnvelopeKB, EnvelopeInfo                                         string
	EnvelopeWrappedChars                                             int
	EnvelopeSHA256, Envelope                                         string
}

func loadI12(t *testing.T) i12 {
	t.Helper()
	var v struct {
		I12 i12 `json:"I.12"`
	}
	if !golden.Load(t, "addendum_i", &v) {
		t.Fatal("testdata/addendum_i.json is missing")
	}
	return v.I12
}

// i12Envelope is §I.12's sealed-bundle envelope line, without its 0x0A, as
// seal.NewBundleWriterWith writes it: K_b of §I.17 wrapped to the
// recipient with §I.12's eseed, under §I.17's id.
func i12Envelope(t *testing.T, kb []byte) string {
	t.Helper()
	var buf bytes.Buffer
	if _, err := seal.NewBundleWriterWith(&buf, []*seal.PublicKey{x25519(t, recipientSeed).PublicKey()}, "auZ4P0-96RtuuItzpI7SRw", kb, xwingtest.Wrapper(encapSeed)); err != nil {
		t.Fatal(err)
	}
	line, ok := strings.CutSuffix(buf.String(), "\n")
	if !ok || strings.Contains(line, "\n") {
		t.Fatalf("the writer wrote %q before any line", buf.String())
	}
	return line
}

// elide replaces the value of the JSON string member name in s with "…",
// as §I.12 prints a value too long to show.
func elide(t *testing.T, s, name string) string {
	t.Helper()
	i := strings.Index(s, `"`+name+`":"`)
	if i < 0 {
		t.Fatalf("no %s in %s", name, s)
	}
	i += len(name) + 4
	j := strings.IndexByte(s[i:], '"')
	return s[:i] + "…" + s[i+j:]
}

func TestV093I12WrappedKeys(t *testing.T) {
	t.Parallel()
	p := loadI12(t)
	recipient := x25519(t, recipientSeed)
	admin := ed25519.NewKeyFromSeed(senderSeed)
	adminPub, err := sig.PublicOf(admin)
	if err != nil {
		t.Fatal(err)
	}
	if got := sha256Hex(recipient.PublicKey().Bytes()); got != p.RecipientPubSHA256 {
		t.Errorf("the recipient's pub sha-256 %s, want %s", got, p.RecipientPubSHA256)
	}
	if got := seal.Thumbprint(recipient.PublicKey()); got != p.RecipientThumbprint {
		t.Errorf("the recipient's thumbprint %s, want %s", got, p.RecipientThumbprint)
	}
	if got := adminPub.Pub(); got != p.AdminX {
		t.Errorf("the admin's x %s, want %s", got, p.AdminX)
	}
	if got := adminPub.Thumbprint(); got != p.AdminThumbprint {
		t.Errorf("the admin's thumbprint %s, want %s", got, p.AdminThumbprint)
	}

	// The encapsulation, X-Wing's EncapsulateDerand under eseed 60 61 … 9f.
	ss, enc, err := xwingtest.Encapsulate(recipient.PublicKey(), encapSeed)
	if err != nil {
		t.Fatal(err)
	}
	if got := sha256Hex(enc); len(enc) != 1120 || got != p.EncSHA256 {
		t.Errorf("the encapsulated key: %d bytes, sha-256 %s; want 1120, %s", len(enc), got, p.EncSHA256)
	}
	if got := hex.EncodeToString(enc[1088:]); got != p.CtX {
		t.Errorf("ct_X %s, want %s", got, p.CtX)
	}
	if got := hex.EncodeToString(ss); got != p.SharedSecret {
		t.Errorf("the shared secret %s, want %s", got, p.SharedSecret)
	}

	// The three wraps of I.7's keys, kid demo#3.
	k := i7Keys(t)
	keys := map[string]struct {
		name string
		key  []byte
	}{"K_e": {"", epochKey}, "K_r": {"derby", k.kr}, "K_view": {seal.ViewWrapName(i8View), k.view}}
	wrap := xwingtest.Wrapper(encapSeed)
	var keWrap seal.WrappedKey
	if len(p.Wraps) != 3 {
		t.Fatalf("%d wraps in addendum_i.json", len(p.Wraps))
	}
	for _, row := range p.Wraps {
		c, ok := keys[row.Key]
		if !ok {
			t.Fatalf("no key %s", row.Key)
		}
		if info := seal.WrapInfoPrefix + "demo#3\n" + c.name; info != row.Info {
			t.Errorf("%s: info %q, want %q", row.Key, info, row.Info)
		}
		w, err := seal.WrapKeyWith(wrap, recipient.PublicKey(), "demo#3", c.name, c.key)
		if err != nil {
			t.Fatal(err)
		}
		if len(w.Wrapped) != 1168 || !bytes.Equal(w.Wrapped[:seal.EncSize], enc) {
			t.Errorf("%s: wrapped of %d bytes, not after the encapsulated key", row.Key, len(w.Wrapped))
		}
		if got := hex.EncodeToString(w.Wrapped[seal.EncSize:]); got != row.Ciphertext {
			t.Errorf("%s: ciphertext %s, want %s", row.Key, got, row.Ciphertext)
		}
		if got, err := seal.UnwrapKey(recipient, w); err != nil || !bytes.Equal(got, c.key) {
			t.Errorf("%s: crypto/hpke opens it to %x, %v", row.Key, got, err)
		}
		if row.Key == "K_e" {
			keWrap = w
		}
	}

	// The keyring entry of the K_e wrap, signed by the admin.
	e, err := seal.NewKeyringEntryWith(wrap, admin, recipient.PublicKey(), "demo#3", epochKey)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(e.Wrapped, keWrap.Wrapped) {
		t.Error("the entry's wrapped isn't the K_e wrap")
	}
	v := e.Value()
	delete(v, "sig")
	c := string(jsonv.Canonical(v))
	// §I.12's sha-256 is of c with wrapped in full.
	if got := sha256Hex([]byte(c)); got != p.CSHA256 {
		t.Errorf("c's sha-256 %s, want %s", got, p.CSHA256)
	}
	if got := elide(t, c, "wrapped"); got != p.C {
		t.Errorf("c is\n%s\nwant\n%s", got, p.C)
	}
	if got := hex.EncodeToString(e.SignedInput()); got != p.SignedSHA256 {
		t.Errorf("the signed digest %s, want %s", got, p.SignedSHA256)
	}
	if got := b64u.EncodeToString(e.Sig); got != p.Sig {
		t.Errorf("sig %s, want %s", got, p.Sig)
	}
	doc := jsonv.Canonical((&seal.KeyringV2{Entries: []seal.KeyringEntry{e}}).Value())
	ring, err := seal.CheckKeyringV2(doc)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := ring.EpochKey(recipient, "demo#3", []sig.PublicKey{adminPub}); err != nil || !bytes.Equal(got, epochKey) {
		t.Errorf("the entry opens to %x, %v", got, err)
	}
	if got, err := seal.UnwrapRelayed(recipient, e.Relayed(), []sig.PublicKey{adminPub}); err != nil || !bytes.Equal(got, epochKey) {
		t.Errorf("relayed by /keys, the entry opens to %x, %v", got, err)
	}

	// 422 (§E.3.2): an entry without kid, wrapped or alg, a from that isn't
	// a thumbprint, a sig not of its alg's length.
	entry := func(edit func(m map[string]any)) []byte {
		m := e.Value()
		edit(m)
		return jsonv.Canonical(map[string]any{"keys": []any{m}})
	}
	for name, b := range map[string][]byte{
		"without kid":          entry(func(m map[string]any) { delete(m, "kid") }),
		"without wrapped":      entry(func(m map[string]any) { delete(m, "wrapped") }),
		"without alg":          entry(func(m map[string]any) { delete(m, "alg") }),
		"from admin":           entry(func(m map[string]any) { m["from"] = "admin" }),
		"sig of 4412 chars":    entry(func(m map[string]any) { m["sig"] = strings.Repeat("A", 4412) }),
		"ML-DSA-65 with 86":    entry(func(m map[string]any) { m["alg"] = "ML-DSA-65" }),
		"sig of 85 characters": entry(func(m map[string]any) { m["sig"] = m["sig"].(string)[:85] }),
	} {
		if _, err := seal.CheckKeyringV2(b); err == nil {
			t.Errorf("an entry %s is taken", name)
		}
	}

	// The sealed-bundle envelope: §I.17's K_b, wrapped with the same eseed
	// under the info "patchlog-bundle-v1\n" ‖ id.
	kb, err := hex.DecodeString(p.EnvelopeKB)
	if err != nil {
		t.Fatal(err)
	}
	if p.EnvelopeInfo != "patchlog-bundle-v1\nauZ4P0-96RtuuItzpI7SRw" {
		t.Fatalf("§I.12's envelope info %q", p.EnvelopeInfo)
	}
	line := i12Envelope(t, kb)
	if got := sha256Hex([]byte(line)); got != p.EnvelopeSHA256 {
		t.Errorf("the envelope line's sha-256 %s, want %s", got, p.EnvelopeSHA256)
	}
	if got := elide(t, line, "wrapped"); got != p.Envelope {
		t.Errorf("the envelope is\n%s\nwant\n%s", got, p.Envelope)
	}
	env, ok, err := seal.ParseBundleEnvelope([]byte(line))
	if err != nil || !ok {
		t.Fatalf("the envelope reads as %v %v", ok, err)
	}
	w := env.Recipients[p.RecipientThumbprint]
	if got := len(b64u.EncodeToString(w)); got != p.EnvelopeWrappedChars {
		t.Errorf("the envelope's wrapped of %d characters, want %d", got, p.EnvelopeWrappedChars)
	}
	if !bytes.Equal(w[:seal.EncSize], enc) {
		t.Error("the envelope's wrap doesn't share §I.12's encapsulated key")
	}
	if got := contentKey(t, recipient, env); !bytes.Equal(got, kb) {
		t.Errorf("the envelope opens to K_b %x, want %s", got, p.EnvelopeKB)
	}
}
