package seal

import (
	"bytes"
	"crypto/hpke"
	"errors"
	"testing"

	"github.com/middle-management/patchlog/internal/jsonv"
	"github.com/middle-management/patchlog/internal/sig"
)

// P18, ENC-8 (§E.2.3): a /keys entry is { kid, name?, from?, wrapped },
// name for a K_r and from for a relayed keyring entry, with no suite or
// resource member. ParseWrappedKey still reads the form before v0.63.
func TestV073WrappedKeyShape(t *testing.T) {
	t.Parallel()
	_, priv, _ := GenerateRecipient()
	ke := NewKey()
	w, err := WrapKey(priv.PublicKey(), "ns#3", "", ke)
	if err != nil {
		t.Fatal(err)
	}
	if got := string(jsonv.Canonical(w.Value())); got != `{"kid":"ns#3","wrapped":"`+b64.EncodeToString(w.Wrapped)+`"}` {
		t.Fatalf("K_e entry %s", got)
	}
	kr, _ := ResourceKey(ke, "ns", "derby")
	wr, _ := WrapKey(priv.PublicKey(), "ns#3", "derby", kr)
	v := wr.Value()
	if v["name"] != "derby" || len(v) != 3 {
		t.Fatalf("K_r entry %v", v)
	}
	for _, m := range []string{"suite", "resource", "from"} {
		if _, ok := v[m]; ok {
			t.Fatalf("K_r entry has %s: %v", m, v)
		}
	}
	back, err := ParseWrappedKey(jsonv.Canonical(v))
	if err != nil || back.Resource != "derby" || back.Kid != "ns#3" {
		t.Fatalf("round trip %+v %v", back, err)
	}

	// The form before v0.63: resource and suite.
	legacy := map[string]any{"kid": "ns#3", "resource": "derby", "suite": Suite, "wrapped": b64.EncodeToString(wr.Wrapped)}
	if got, err := ParseWrappedKey(legacy); err != nil || got.Resource != "derby" {
		t.Fatalf("legacy %+v %v", got, err)
	}
	for name, m := range map[string]map[string]any{
		"other suite":           {"kid": "ns#3", "suite": "hpke-x", "wrapped": "AAAA"},
		"name and resource":     {"kid": "ns#3", "name": "a", "resource": "b", "wrapped": "AAAA"},
		"from not a thumbprint": {"kid": "ns#3", "from": "abc", "wrapped": "AAAA"},
		"empty name":            {"kid": "ns#3", "name": "", "wrapped": "AAAA"},
	} {
		if _, err := ParseWrappedKey(m); !errors.Is(err, ErrFormat) {
			t.Errorf("%s: %v", name, err)
		}
	}

	// A relayed keyring entry carries its from, alg and sig.
	_, admin, _ := GenerateRecipient()
	ring, err := BuildKeyringV2(testAdmin(admin), "ns", 3, ke, []*PublicKey{priv.PublicKey()})
	if err != nil {
		t.Fatal(err)
	}
	rv := ring.Entries[0].Relayed().Value()
	if rv["from"] != testAdminPub(admin).Thumbprint() || rv["kid"] != "ns#3" || rv["alg"] != "Ed25519" || len(rv) != 5 {
		t.Fatalf("relayed entry %v", rv)
	}
	if got, err := ParseWrappedKey(rv); err != nil || got.From != testAdminPub(admin).Thumbprint() || got.Alg != "Ed25519" || len(got.Sig) != 64 {
		t.Fatalf("relayed parse %+v %v", got, err)
	}
}

// P18, ENC-9 and ENC-11 (§E.2.3, §E.3.2): a relayed keyring entry opens
// only once its sig verifies under the trusted signing key its from
// names, rebuilt with the reader's own thumbprint as to; a key without
// from (an E2 key) in base mode, under §E.2.3's info only.
func TestV073UnwrapRelayed(t *testing.T) {
	t.Parallel()
	_, reader, _ := GenerateRecipient()
	_, admin, _ := GenerateRecipient()
	_, other, _ := GenerateRecipient()
	ke := NewKey()
	ring, err := BuildKeyringV2(testAdmin(admin), "e", 1, ke, []*PublicKey{reader.PublicKey()})
	if err != nil {
		t.Fatal(err)
	}
	w := ring.Entries[0].Relayed()
	if k, err := UnwrapRelayed(reader, w, []sig.PublicKey{testAdminPub(other), testAdminPub(admin)}); err != nil || !bytes.Equal(k, ke) {
		t.Fatalf("known sender: %v", err)
	}
	if _, err := UnwrapRelayed(reader, w, []sig.PublicKey{testAdminPub(other)}); err == nil {
		t.Fatal("an entry from an unknown sender opened")
	}
	// A from that names a trusted key that didn't sign it fails to verify.
	forged := w
	forged.From = testAdminPub(other).Thumbprint()
	if _, err := UnwrapRelayed(reader, forged, []sig.PublicKey{testAdminPub(other)}); !errors.Is(err, ErrKeyringSig) {
		t.Fatalf("forged from: %v", err)
	}
	// Another reader can't take the entry as its own: the sig covers to.
	if _, err := UnwrapRelayed(other, w, []sig.PublicKey{testAdminPub(admin)}); !errors.Is(err, ErrKeyringSig) {
		t.Fatalf("relayed to another reader: %v", err)
	}
	// Base mode: an E2 key opens; an entry of a keyring stored before
	// v0.63, under that time's info, no longer does (v0.78: "Reading this
	// spec").
	base, _ := WrapKey(reader.PublicKey(), "e#1", "", ke)
	if k, err := UnwrapRelayed(reader, base, nil); err != nil || !bytes.Equal(k, ke) {
		t.Fatalf("base mode: %v", err)
	}
	pk, err := hpke.MLKEM768X25519().NewPublicKey(reader.PublicKey().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	lw, err := hpke.Seal(pk, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte("patchlog-keys-v1\ne#1"), ke)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := UnwrapRelayed(reader, WrappedKey{Kid: "e#1", Wrapped: lw}, nil); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("legacy info: %v", err)
	}
}

// P18, ENC-11: the keyring helpers name epochs, recipients and the newest
// epoch by the entries' kids.
func TestV073KeyringV2Helpers(t *testing.T) {
	t.Parallel()
	_, admin, _ := GenerateRecipient()
	_, r1, _ := GenerateRecipient()
	_, r2, _ := GenerateRecipient()
	k1, k2 := NewKey(), NewKey()
	kr, err := BuildKeyringV2(testAdmin(admin), "e", 1, k1, []*PublicKey{r1.PublicKey(), r2.PublicKey(), r1.PublicKey()})
	if err != nil {
		t.Fatal(err)
	}
	if len(kr.Entries) != 2 {
		t.Fatalf("a reader given twice has %d entries", len(kr.Entries))
	}
	if err := kr.Add(testAdmin(admin), r1.PublicKey(), "e#2", k2); err != nil {
		t.Fatal(err)
	}
	if kr.Current("e") != 2 || kr.Current("x") != 0 {
		t.Fatalf("current %d %d", kr.Current("e"), kr.Current("x"))
	}
	if got := kr.Recipients("e#1"); len(got) != 2 {
		t.Fatalf("recipients of e#1 %v", got)
	}
	if got := kr.To(Thumbprint(r1.PublicKey())); len(got) != 2 {
		t.Fatalf("entries to r1 %v", got)
	}
	if _, err := ParseKeyringV2(kr.Value()); err != nil {
		t.Fatalf("built keyring doesn't parse: %v", err)
	}
}
