package seal

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"strings"
	"testing"

	"github.com/middle-management/patchlog/internal/jsonv"
	"github.com/middle-management/patchlog/internal/sig"
)

// Spec v0.73, package P04: the byte formats of Addendum E.

// ---- ENC-2: sealed payloads are never compressed (§E.2.2, v0.65) ----

// Every way of sealing a JWE leaves the plaintext uncompressed and the
// header without zip, whatever the payload, however compressible.
func TestV073SealNeverCompresses(t *testing.T) {
	k := key(9)
	kid := Kid("matches", 2)
	pt := bytes.Repeat([]byte(`{"a":"bbbbbbbb"},`), 600) // 10 KiB, compresses well
	check := func(name, jwe string, plainLen int) {
		t.Helper()
		h, err := ParseHeader(jwe)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if h.Zip != "" || bytes.Contains(h.Raw, []byte(`"zip"`)) {
			t.Fatalf("%s: header %s", name, h.Raw)
		}
		ct, _ := b64.DecodeString(strings.Split(jwe, ".")[3])
		if len(ct) != plainLen {
			t.Fatalf("%s: %d bytes of ciphertext for %d of plaintext", name, len(ct), plainLen)
		}
	}
	for _, pl := range []PL{
		ResourcePL("matches", "derby", "1aaaa", KindDoc),
		ResourcePL("matches", "derby", "1aaaa", KindRev),
		ResourcePL("matches", "derby", "1aaaa", KindTombstone),
		NamespaceDocPL("matches", "1aaaa"),
		RangePL("matches", "", "1aaaa"),
		GrantPL("matches", "1gggg"),
		PatchSetPL("matches", "derby", ""),
		SnapshotPL("matches", "derby", "1aaaa"),
		ResourceEventPL("matches", "derby", KindPurge),
		{"ns": "matches", "view": "/matches/at/1aaaa?q=x"},
	} {
		name := string(jsonv.Canonical(map[string]any(pl)))
		jwe, err := Seal(k, kid, pl, pt)
		if err != nil {
			t.Fatal(err)
		}
		check("Seal "+name, jwe, len(pt))
		jwe, _ = SealUncompressed(k, kid, pl, pt)
		check("SealUncompressed "+name, jwe, len(pt))
		jwe, _ = SealMaybePadded(k, kid, pl, pt, false)
		check("SealMaybePadded "+name, jwe, len(pt))
		jwe, _ = SealPadded(k, kid, pl, pt)
		check("SealPadded "+name, jwe, PadLen(len(pt)))
	}
	doc := jsonv.MustParse(append(append([]byte(`{"text":"`), bytes.Repeat([]byte("patch log "), 500)...), '"', '}'))
	ps, err := SealPatchSet(k, kid, "matches", "derby", "", []any{map[string]any{"op": "add", "path": "", "value": doc}})
	if err != nil {
		t.Fatal(err)
	}
	jwe, _ := SealedJWE(ps)
	check("SealPatchSet", jwe, len(jsonv.Canonical([]any{map[string]any{"op": "add", "path": "", "value": doc}})))
	snap, err := SealSnapshot(k, kid, "matches", "derby", "1aaaa", doc)
	if err != nil {
		t.Fatal(err)
	}
	check("SealSnapshot", snap, len(jsonv.Canonical(doc)))
}

// Since v0.78 bytes sealed with zip "DEF" before v0.65 don't open: Open
// refuses a header with any zip member with ErrFormat ("Reading this
// spec", §E.2.2). ParseHeader still reads a "DEF" one's kid and pl, which
// detectors and ETags of the stored bytes need; any other zip value
// doesn't parse. Inverted from TestV073OpenInflatesLegacyZip.
func TestV073OpenRefusesLegacyZip(t *testing.T) {
	k := key(10)
	big := bytes.Repeat([]byte("abc"), 2000)
	for _, zip := range []string{`"DEF"`, `"other"`, `""`, `null`} {
		jwe := handJWE(t, k, `{"alg":"dir","enc":"A256GCM","kid":"m#1","pl":{"id":"1a","kind":"doc","name":"r","ns":"m"},"zip":`+zip+`}`, big, zip == `"DEF"`)
		h, err := ParseHeader(jwe)
		if zip == `"DEF"` {
			if err != nil || h.Zip != ZipDeflate || h.Kid != "m#1" || h.PL["id"] != "1a" {
				t.Fatalf("zip %s: ParseHeader %+v %v", zip, h, err)
			}
		} else if !errors.Is(err, ErrFormat) {
			t.Fatalf("zip %s: ParseHeader %v", zip, err)
		}
		if _, _, err := Open(jwe, k); !errors.Is(err, ErrFormat) {
			t.Fatalf("zip %s: Open %v", zip, err)
		}
		if _, err := OpenExpect(jwe, k, "m#1", ResourcePL("m", "r", "1a", KindDoc)); !errors.Is(err, ErrFormat) {
			t.Fatalf("zip %s: OpenExpect %v", zip, err)
		}
	}
}

// ---- Deterministic hooks: a fixed IV for test vectors ----

func TestV073SealWithIV(t *testing.T) {
	k := key(11)
	iv := []byte("0123456789ab")
	pl := ResourcePL("matches", "derby", "1aaaa", KindDoc)
	a, err := SealWithIV(k, "matches#1", pl, []byte(`{"a":1}`), iv)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := SealWithIV(k, "matches#1", pl, []byte(`{"a":1}`), iv)
	if a != b || strings.Split(a, ".")[2] != b64.EncodeToString(iv) {
		t.Fatalf("not deterministic: %s %s", a, b)
	}
	// It is the JWE an independent RFC 7516 construction gives for the
	// canonical header.
	hdr := `{"alg":"dir","enc":"A256GCM","kid":"matches#1","pl":{"id":"1aaaa","kind":"doc","name":"derby","ns":"matches"}}`
	if want := handJWE(t, k, hdr, []byte(`{"a":1}`), false); a != want {
		t.Fatalf("SealWithIV\n %s\nwant\n %s", a, want)
	}
	if got, err := OpenExpect(a, k, "matches#1", pl); err != nil || string(got) != `{"a":1}` {
		t.Fatal(err)
	}
	if _, err := SealWithIV(k, "matches#1", pl, nil, iv[:11]); err == nil {
		t.Fatal("an 11-byte IV accepted")
	}
	// Seal itself draws a fresh IV each time.
	c, _ := Seal(k, "matches#1", pl, []byte(`{"a":1}`))
	d, _ := Seal(k, "matches#1", pl, []byte(`{"a":1}`))
	if c == d {
		t.Fatal("Seal repeated an IV")
	}
}

// ---- ENC-1, ENC-21, resource events: pl shapes (§E.2.2, §E.3.1, v0.63) ----

func TestV073PLShapes(t *testing.T) {
	for _, tc := range []struct {
		pl   PL
		want string
	}{
		{NamespaceDocPL("matches", "1aaaa"), `{"id":"1aaaa","kind":"doc","ns":"matches"}`},
		{SnapshotPL("matches", "derby", "1aaaa"), `{"id":"1aaaa","name":"derby","ns":"matches"}`},
		{ResourceEventPL("matches", "derby", KindPurge), `{"kind":"purge","name":"derby","ns":"matches"}`},
		{ResourceEventPL("matches", "derby", KindPrune), `{"kind":"prune","name":"derby","ns":"matches"}`},
	} {
		if got := string(jsonv.Canonical(map[string]any(tc.pl))); got != tc.want {
			t.Errorf("pl %s, want %s", got, tc.want)
		}
	}
	// What Seal and SealSnapshot put in the header.
	k := key(12)
	jwe, _ := Seal(k, "matches#1", NamespaceDocPL("matches", "1aaaa"), []byte(`{}`))
	if h, _ := ParseHeader(jwe); string(h.Raw) != `{"alg":"dir","enc":"A256GCM","kid":"matches#1","pl":{"id":"1aaaa","kind":"doc","ns":"matches"}}` {
		t.Errorf("namespace document header %s", h.Raw)
	}
	snap, _ := SealSnapshot(k, "matches#1", "matches", "derby", "1aaaa", map[string]any{})
	if h, _ := ParseHeader(snap); string(h.Raw) != `{"alg":"dir","enc":"A256GCM","kid":"matches#1","pl":{"id":"1aaaa","name":"derby","ns":"matches"}}` {
		t.Errorf("snapshot header %s", h.Raw)
	}
}

// Readers match pl exactly: since v0.78 the pl of bytes sealed before
// v0.63 is refused for the payloads whose pl changed too ("Reading this
// spec", §E.2.2, §E.3.1). Inverted from TestV073LegacyPLAccepted.
func TestV073LegacyPLRefused(t *testing.T) {
	k := key(13)
	mk := func(pl string) string {
		return handJWE(t, k, `{"alg":"dir","enc":"A256GCM","kid":"m#1","pl":`+pl+`}`, []byte(`{"a":1}`), false)
	}
	legacyDoc := mk(`{"id":"1aaaa","kind":"config","ns":"m"}`)
	legacySnap := mk(`{"id":"1aaaa","kind":"snapshot","name":"r","ns":"m"}`)
	if _, err := OpenExpect(legacyDoc, k, "m#1", NamespaceDocPL("m", "1aaaa")); !errors.Is(err, ErrMismatch) {
		t.Fatalf("legacy namespace document: %v", err)
	}
	if _, err := OpenSnapshot(legacySnap, k, "m#1", "m", "r", "1aaaa"); !errors.Is(err, ErrMismatch) {
		t.Fatalf("legacy snapshot: %v", err)
	}
	if _, err := OpenExpect(mk(`{"id":"1aaaa","kind":"doc","ns":"m"}`), k, "m#1", NamespaceDocPL("m", "1aaaa")); err != nil {
		t.Fatalf("namespace document: %v", err)
	}
	if _, err := OpenSnapshot(mk(`{"id":"1aaaa","name":"r","ns":"m"}`), k, "m#1", "m", "r", "1aaaa"); err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	for name, c := range map[string]struct {
		jwe  string
		kid  string
		want PL
	}{
		"legacy doc, other id":           {legacyDoc, "m#1", NamespaceDocPL("m", "1bbbb")},
		"legacy doc, other kid":          {legacyDoc, "m#2", NamespaceDocPL("m", "1aaaa")},
		"legacy doc as a resource doc":   {legacyDoc, "m#1", ResourcePL("m", "r", "1aaaa", KindDoc)},
		"legacy doc as a snapshot":       {legacyDoc, "m#1", SnapshotPL("m", "r", "1aaaa")},
		"legacy snapshot, other id":      {legacySnap, "m#1", SnapshotPL("m", "r", "1bbbb")},
		"legacy snapshot, other name":    {legacySnap, "m#1", SnapshotPL("m", "s", "1aaaa")},
		"legacy snapshot as a resource":  {legacySnap, "m#1", ResourcePL("m", "r", "1aaaa", KindDoc)},
		"resource doc as a snapshot":     {mk(`{"id":"1aaaa","kind":"doc","name":"r","ns":"m"}`), "m#1", SnapshotPL("m", "r", "1aaaa")},
		"revision entry as a snapshot":   {mk(`{"id":"1aaaa","kind":"rev","name":"r","ns":"m"}`), "m#1", SnapshotPL("m", "r", "1aaaa")},
		"config pl as a resource doc":    {mk(`{"id":"1aaaa","kind":"config","name":"r","ns":"m"}`), "m#1", ResourcePL("m", "r", "1aaaa", KindDoc)},
		"purge event as a prune event":   {mk(`{"kind":"purge","name":"r","ns":"m"}`), "m#1", ResourceEventPL("m", "r", KindPrune)},
		"resource event as a namespace":  {mk(`{"kind":"purge","name":"r","ns":"m"}`), "m#1", NamespaceDocPL("m", "1aaaa")},
		"legacy doc with an extra claim": {mk(`{"id":"1aaaa","kind":"config","ns":"m","x":1}`), "m#1", NamespaceDocPL("m", "1aaaa")},
	} {
		if _, err := OpenExpect(c.jwe, k, c.kid, c.want); !errors.Is(err, ErrMismatch) {
			t.Errorf("%s: err = %v, want ErrMismatch", name, err)
		}
	}
}

// ---- ENC-7: the HPKE info of wrapped keys (§E.2.3, v0.63) ----

// The info is "patchlog-key-v1" 0x0A kid 0x0A name, name empty for K_e, so
// that K_e's info ends in 0x0A; checked against crypto/hpke with the info
// spelled out, both ways.
func TestV073WrapInfo(t *testing.T) {
	_, priv, err := GenerateRecipient()
	if err != nil {
		t.Fatal(err)
	}
	pk, _ := hpke.MLKEM768X25519().NewPublicKey(priv.PublicKey().Bytes())
	sk, _ := hpke.MLKEM768X25519().NewPrivateKey(priv.Bytes())
	k := NewKey()
	for _, c := range []struct{ resource, info string }{
		{"", "patchlog-key-v1\nns#3\n"},
		{"derby", "patchlog-key-v1\nns#3\nderby"},
	} {
		w, err := WrapKey(priv.PublicKey(), "ns#3", c.resource, k)
		if err != nil {
			t.Fatal(err)
		}
		if len(w.Wrapped) != WrappedKeySize {
			t.Fatalf("wrapped is %d bytes, want enc (1120) and ct (48)", len(w.Wrapped))
		}
		if got, err := hpke.Open(sk, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(c.info), w.Wrapped); err != nil || !bytes.Equal(got, k) {
			t.Fatalf("info %q: %v", c.info, err)
		}
		other, _ := hpke.Seal(pk, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(c.info), k)
		if got, err := UnwrapKey(priv, WrappedKey{Kid: "ns#3", Resource: c.resource, Wrapped: other}); err != nil || !bytes.Equal(got, k) {
			t.Fatalf("UnwrapKey with info %q: %v", c.info, err)
		}
		// The pre-v0.63 info no longer opens.
		legacy := "patchlog-keys-v1\nns#3"
		if c.resource != "" {
			legacy += "\n" + c.resource
		}
		if _, err := hpke.Open(sk, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(legacy), w.Wrapped); err == nil {
			t.Fatalf("resource %q: opened under the legacy info", c.resource)
		}
	}
}

// Keys wrapped under the pre-v0.63 info ("patchlog-keys-v1" 0x0A kid,
// then 0x0A resource for a K_r) don't open: neither UnwrapKey nor
// UnwrapRelayed tries the old info ("Reading this spec").
func TestV073UnwrapKeyLegacyRefused(t *testing.T) {
	_, priv, _ := GenerateRecipient()
	pk, _ := hpke.MLKEM768X25519().NewPublicKey(priv.PublicKey().Bytes())
	k := NewKey()
	for _, c := range []struct{ resource, info string }{
		{"", "patchlog-keys-v1\nns#3"},
		{"derby", "patchlog-keys-v1\nns#3\nderby"},
	} {
		old, err := hpke.Seal(pk, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(c.info), k)
		if err != nil {
			t.Fatal(err)
		}
		w := WrappedKey{Kid: "ns#3", Resource: c.resource, Wrapped: old}
		if _, err := UnwrapKey(priv, w); !errors.Is(err, ErrDecrypt) {
			t.Fatalf("UnwrapKey opened a legacy wrap: %v", err)
		}
		if _, err := UnwrapRelayed(priv, w, nil); !errors.Is(err, ErrDecrypt) {
			t.Fatalf("UnwrapRelayed opened a legacy wrap: %v", err)
		}
	}
}

// ---- ENC-9, ENC-18: key thumbprints and enc (§E.2.3, RFC 7638, RFC 9964, v0.93) ----

func TestV073Thumbprint(t *testing.T) {
	// RFC 8037 Appendix A.3: the RFC 7638 thumbprint of an OKP JWK.
	if got := jwkThumbprint(map[string]any{"crv": "Ed25519", "kty": "OKP", "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}); got != "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k" {
		t.Fatalf("RFC 8037 A.3 thumbprint %s", got)
	}
	// An X-Wing key: SHA-256 of {"alg":"MLKEM768-X25519","kty":"AKP",
	// "pub":…} exactly, base64url without padding.
	_, priv, _ := GenerateRecipient()
	pub := b64.EncodeToString(priv.PublicKey().Bytes())
	if len(pub) != 1622 {
		t.Fatalf("pub of %d characters", len(pub))
	}
	sum := sha256.Sum256([]byte(`{"alg":"MLKEM768-X25519","kty":"AKP","pub":"` + pub + `"}`))
	tp := Thumbprint(priv.PublicKey())
	if tp != base64.RawURLEncoding.EncodeToString(sum[:]) || len(tp) != 43 {
		t.Fatalf("thumbprint %s", tp)
	}
	// It doesn't depend on how the JWK was written.
	back, err := ParseRecipientJWK([]byte(`{ "pub": "` + pub + `", "kty": "AKP", "alg": "MLKEM768-X25519" }`))
	if err != nil || Thumbprint(back) != tp {
		t.Fatalf("parsed JWK thumbprint: %v", err)
	}
	_, other, _ := GenerateRecipient()
	if Thumbprint(other.PublicKey()) == tp {
		t.Fatal("two keys, one thumbprint")
	}
	// An enc is a JWK of only kty, alg and pub (§E.2.3): any other member,
	// alg, kty or size, and an X25519 key, are refused.
	x := RecipientJWK(priv.PublicKey())
	with := func(k string, v any) map[string]any {
		m := map[string]any{}
		for a, b := range x {
			m[a] = b
		}
		if v == nil {
			delete(m, k)
		} else {
			m[k] = v
		}
		return m
	}
	for name, v := range map[string]any{
		"private priv": with("priv", b64.EncodeToString(priv.Bytes())),
		"key_ops":      with("key_ops", []any{}),
		"ext":          with("ext", true),
		"alg":          with("alg", "ML-KEM-768"),
		"kty":          with("kty", "OKP"),
		"no alg":       with("alg", nil),
		"short pub":    with("pub", pub[:1621]),
		"padded pub":   with("pub", pub+"=="),
		"X25519":       map[string]any{"kty": "OKP", "crv": "X25519", "x": "NYBy1jZYgNGu6jKa35EhODhR7SGijjt16WXQ0s0WYlQ"},
	} {
		if _, err := ParseRecipientJWK(v); err == nil {
			t.Errorf("%s: an enc", name)
		}
	}
}

// ---- ENC-18: FIPS 203's encapsulation key check (§E.2.3, v0.93) ----

// A public key of the right form whose ML-KEM-768 key fails FIPS 203's
// check (a coefficient ≥ q) parses as an enc, but nothing wraps to it.
func TestV093BadEncapsulationKey(t *testing.T) {
	_, priv, _ := GenerateRecipient()
	raw := priv.PublicKey().Bytes()
	// The first coefficient's 12 bits all ones: 4095 ≥ q = 3329.
	raw[0], raw[1] = 0xff, raw[1]|0x0f
	pub, err := ParseRecipientJWK(map[string]any{"kty": "AKP", "alg": XWingJWKAlg, "pub": b64.EncodeToString(raw)})
	if err != nil {
		t.Fatalf("the form is an enc's: %v", err)
	}
	if err := pub.Check(); !errors.Is(err, ErrBadEncapsulationKey) {
		t.Fatalf("Check: %v", err)
	}
	if _, err := WrapKey(pub, "ns#1", "", NewKey()); !errors.Is(err, ErrBadEncapsulationKey) {
		t.Fatalf("WrapKey: %v", err)
	}
	if _, err := NewKeyringEntry(testAdmin(priv), pub, "ns#1", NewKey()); !errors.Is(err, ErrBadEncapsulationKey) {
		t.Fatalf("NewKeyringEntry: %v", err)
	}
	if _, err := NewBundleWriter(&bytes.Buffer{}, []*PublicKey{pub}); !errors.Is(err, ErrBadEncapsulationKey) {
		t.Fatalf("NewBundleWriter: %v", err)
	}
	if err := priv.PublicKey().Check(); err != nil {
		t.Fatal(err)
	}
}

// ---- Deterministic hooks: a fixed IV for sealed blobs ----

// SealBlobWithIV gives the §E.2.2 layout "PLB1" ‖ len ‖ header ‖ iv ‖
// AES-256-GCM(size ‖ bytes ‖ padding) ‖ tag, byte for byte, with the
// additional data everything before iv.
func TestV073SealBlobWithIV(t *testing.T) {
	k := key(14)
	iv := []byte("fedcba987654")
	data := []byte("blob bytes")
	for _, c := range []struct {
		kid  string
		pl   PL
		hdr  string
		pad  bool
		size int
	}{
		{"m#2", BlobPL("m", "r", "1bbbb"), `{"enc":"A256GCM","kid":"m#2","pl":{"blob":"1bbbb","name":"r","ns":"m"}}`, false, 8 + len(data)},
		{"", nil, `{"enc":"A256GCM"}`, true, MinPadded},
	} {
		got, err := SealBlobWithIV(k, c.kid, c.pl, data, c.pad, iv)
		if err != nil {
			t.Fatal(err)
		}
		again, _ := SealBlobWithIV(k, c.kid, c.pl, data, c.pad, iv)
		if !bytes.Equal(got, again) {
			t.Fatal("not deterministic")
		}
		plain := make([]byte, c.size)
		binary.BigEndian.PutUint64(plain, uint64(len(data)))
		copy(plain[8:], data)
		want := binary.BigEndian.AppendUint32([]byte("PLB1"), uint32(len(c.hdr)))
		want = append(want, c.hdr...)
		block, _ := aes.NewCipher(k)
		gcm, _ := cipher.NewGCM(block)
		want = gcm.Seal(append(append([]byte(nil), want...), iv...), iv, plain, want)
		if !bytes.Equal(got, want) {
			t.Fatalf("header %s: sealed blob %x, want %x", c.hdr, got, want)
		}
		if h, d, err := OpenBlob(got, k); err != nil || !bytes.Equal(d, data) || string(h.Raw) != c.hdr {
			t.Fatalf("open: %v", err)
		}
	}
	if _, err := SealBlobWithIV(k, "", nil, data, false, iv[:8]); err == nil {
		t.Fatal("an 8-byte IV accepted")
	}
}

// ---- ENC-11: the keyring document (§E.3.2, v0.93) ----

func TestV073KeyringV2(t *testing.T) {
	_, admin, _ := GenerateRecipient()
	_, a, _ := GenerateRecipient()
	_, b, _ := GenerateRecipient()
	_, mallory, _ := GenerateRecipient()
	k1, k2 := NewKey(), NewKey()
	kr := &KeyringV2{Nonce: NewNonce()}
	for _, c := range []struct {
		to  *PrivateKey
		kid string
		k   []byte
	}{{a, "sec#1", k1}, {b, "sec#1", k1}, {a, "sec#2", k2}, {admin, "sec#2", k2}} {
		if err := kr.Add(testAdmin(admin), c.to.PublicKey(), c.kid, c.k); err != nil {
			t.Fatal(err)
		}
	}
	// Adding again replaces: never two entries for one kid and to.
	if err := kr.Add(testAdmin(admin), a.PublicKey(), "sec#1", k1); err != nil || len(kr.Entries) != 4 {
		t.Fatalf("%d entries, %v", len(kr.Entries), err)
	}
	if err := kr.Add(testAdmin(admin), a.PublicKey(), "sec", k1); err == nil {
		t.Fatal("a kid without an epoch accepted")
	}
	doc, _ := kr.MarshalJSON()
	v := jsonv.MustParse(doc).(map[string]any)
	if len(v) != 2 || v["$nonce"] != kr.Nonce {
		t.Fatalf("document %s", doc)
	}
	for _, x := range v["keys"].([]any) {
		e := x.(map[string]any)
		if len(e) != 6 || e["from"] != testAdminPub(admin).Thumbprint() || e["alg"] != "Ed25519" || !ValidThumbprint(e["to"].(string)) ||
			len(e["sig"].(string)) != 86 || len(e["wrapped"].(string)) != b64.EncodedLen(WrappedKeySize) {
			t.Fatalf("entry %v", e)
		}
	}
	kr2, err := CheckKeyringV2(doc)
	if err != nil {
		t.Fatal(err)
	}
	if again, _ := kr2.MarshalJSON(); !bytes.Equal(again, doc) {
		t.Fatalf("round trip\n %s\n %s", again, doc)
	}
	trusted := []sig.PublicKey{testAdminPub(mallory), testAdminPub(admin)}
	if got, err := kr2.EpochKey(a, "sec#2", trusted); err != nil || !bytes.Equal(got, k2) {
		t.Fatalf("a's sec#2: %v", err)
	}
	if got, err := kr2.EpochKey(b, "sec#1", trusted); err != nil || !bytes.Equal(got, k1) {
		t.Fatalf("b's sec#1: %v", err)
	}
	if _, err := kr2.EpochKey(b, "sec#2", trusted); err == nil {
		t.Fatal("b has no sec#2")
	}
	if _, err := kr2.EpochKey(a, "sec#2", []sig.PublicKey{testAdminPub(mallory)}); !errors.Is(err, ErrKeyringSig) {
		t.Fatalf("a key from an untrusted signer: %v", err)
	}
	if got := kr2.Epochs("sec"); len(got) != 2 || got[0] != 1 || got[1] != 2 {
		t.Fatalf("epochs %v", got)
	}
	if got := kr2.Epochs("other"); len(got) != 0 {
		t.Fatalf("epochs of another namespace %v", got)
	}

	// Anyone can wrap to a thumbprint: an entry claiming the admin's from
	// but signed by another key doesn't verify, and one honest about its
	// from isn't trusted.
	forged, _ := NewKeyringEntry(testAdmin(mallory), a.PublicKey(), "sec#3", NewKey())
	claimed := forged
	claimed.From = testAdminPub(admin).Thumbprint()
	kr2.Put(claimed)
	if _, err := kr2.EpochKey(a, "sec#3", trusted); !errors.Is(err, ErrKeyringSig) {
		t.Fatalf("forged from: %v", err)
	}
	kr2.Put(forged)
	if _, err := kr2.EpochKey(a, "sec#3", []sig.PublicKey{testAdminPub(admin)}); !errors.Is(err, ErrKeyringSig) {
		t.Fatalf("an entry from an untrusted signer opened: %v", err)
	}
	// The sig binds the kid, the recipient, the alg and the wrap: an entry
	// changed in any of them doesn't verify.
	e, _ := kr2.Entry("sec#1", Thumbprint(a.PublicKey()))
	if _, err := e.Open(a, trusted); err != nil {
		t.Fatal(err)
	}
	moved := e
	moved.Kid = "sec#2"
	if _, err := moved.Open(a, trusted); !errors.Is(err, ErrKeyringSig) {
		t.Fatalf("moved entry: %v", err)
	}
	eb, _ := kr2.Entry("sec#1", Thumbprint(b.PublicKey()))
	readdressed := eb
	readdressed.To = Thumbprint(a.PublicKey())
	if _, err := readdressed.Open(a, trusted); !errors.Is(err, ErrKeyringSig) {
		t.Fatalf("an entry to b readdressed to a: %v", err)
	}
	rewrapped := e
	rewrapped.Wrapped = eb.Wrapped
	if _, err := rewrapped.Open(a, trusted); !errors.Is(err, ErrKeyringSig) {
		t.Fatalf("another wrap under the sig: %v", err)
	}
	otherAlg := e
	otherAlg.Alg = "ML-DSA-65"
	if _, err := otherAlg.Open(a, trusted); !errors.Is(err, ErrKeyringSig) {
		t.Fatalf("an entry naming another alg: %v", err)
	}
	// Open checks that to names the key given.
	if _, err := eb.Open(a, trusted); err == nil {
		t.Fatal("opened an entry to another key")
	}
	// An ML-DSA-65 admin signs entries of 4412-character sigs.
	ml, err := sig.NewPrivateKey(sig.AlgMLDSA65, NewKey())
	if err != nil {
		t.Fatal(err)
	}
	mlPub, _ := sig.PublicOf(ml)
	me, err := NewKeyringEntry(ml, a.PublicKey(), "sec#4", k2)
	if err != nil || me.Alg != "ML-DSA-65" || len(b64.EncodeToString(me.Sig)) != 4412 {
		t.Fatalf("ML-DSA-65 entry %v", err)
	}
	if got, err := me.Open(a, []sig.PublicKey{mlPub}); err != nil || !bytes.Equal(got, k2) {
		t.Fatalf("ML-DSA-65 entry opens to %x, %v", got, err)
	}
	if _, err := CheckKeyringV2(jsonv.Canonical((&KeyringV2{Entries: []KeyringEntry{me}}).Value())); err != nil {
		t.Fatal(err)
	}
}

// The document's members are exact, entries are well-formed, and no two
// entries share a kid and to (§E.3.2: 422 invalid at the gate).
func TestV073ParseKeyringV2(t *testing.T) {
	_, admin, _ := GenerateRecipient()
	_, a, _ := GenerateRecipient()
	_, b, _ := GenerateRecipient()
	e, _ := NewKeyringEntry(testAdmin(admin), a.PublicKey(), "sec#1", NewKey())
	ws, ss := b64.EncodeToString(e.Wrapped), b64.EncodeToString(e.Sig)
	ta, tb, tf := Thumbprint(a.PublicKey()), Thumbprint(b.PublicKey()), e.From
	entry := func(kid, to, from, alg, wrapped, sg string) string {
		return `{"kid":"` + kid + `","to":"` + to + `","from":"` + from + `","alg":"` + alg + `","wrapped":"` + wrapped + `","sig":"` + sg + `"}`
	}
	good := entry("sec#1", ta, tf, "Ed25519", ws, ss)
	for _, doc := range []string{
		`{"keys":[]}`,
		`{"keys":[],"$nonce":"` + NewNonce() + `"}`,
		`{"keys":[` + good + `]}`,
		`{"keys":[` + good + `,` + entry("sec#1", tb, tf, "Ed25519", ws, ss) + `,` + entry("sec#2", ta, tf, "Ed25519", ws, ss) + `]}`, // same kid or same to: fine
	} {
		if _, err := ParseKeyringV2([]byte(doc)); err != nil {
			t.Errorf("%s: %v", doc, err)
		}
	}
	legacy := `{"kid":"sec#1","to":"` + ta + `","from":"` + tf + `","wrapped":"` + b64.EncodeToString(make([]byte, 80)) + `"}`
	for name, doc := range map[string]string{
		"not an object":            `[]`,
		"no keys":                  `{}`,
		"keys not an array":        `{"keys":{}}`,
		"another member":           `{"keys":[],"ns":"sec"}`,
		"the pre-v0.63 format":     `{"keyring":1,"ns":"sec","current":1,"recipients":{},"epochs":{}}`,
		"a v0.92 entry":            `{"keys":[` + legacy + `]}`,
		"$nonce not a string":      `{"keys":[],"$nonce":1}`,
		"entry not an object":      `{"keys":["x"]}`,
		"entry with a suite":       `{"keys":[{"kid":"sec#1","to":"` + ta + `","from":"` + tf + `","alg":"Ed25519","wrapped":"` + ws + `","sig":"` + ss + `","suite":"x"}]}`,
		"entry without from":       `{"keys":[{"kid":"sec#1","to":"` + ta + `","alg":"Ed25519","wrapped":"` + ws + `","sig":"` + ss + `"}]}`,
		"entry without alg":        `{"keys":[{"kid":"sec#1","to":"` + ta + `","from":"` + tf + `","wrapped":"` + ws + `","sig":"` + ss + `"}]}`,
		"entry without sig":        `{"keys":[{"kid":"sec#1","to":"` + ta + `","from":"` + tf + `","alg":"Ed25519","wrapped":"` + ws + `"}]}`,
		"entry with a number":      `{"keys":[{"kid":"sec#1","to":"` + ta + `","from":"` + tf + `","alg":"Ed25519","wrapped":1,"sig":"` + ss + `"}]}`,
		"kid without epoch":        `{"keys":[` + entry("sec", ta, tf, "Ed25519", ws, ss) + `]}`,
		"kid epoch not decimal":    `{"keys":[` + entry("sec#01", ta, tf, "Ed25519", ws, ss) + `]}`,
		"from not a thumbprint":    `{"keys":[` + entry("sec#1", ta, "admin", "Ed25519", ws, ss) + `]}`,
		"from not base64url":       `{"keys":[` + entry("sec#1", ta, "+"+tf[1:], "Ed25519", ws, ss) + `]}`,
		"alg not of §12.10":        `{"keys":[` + entry("sec#1", ta, tf, "ES256", ws, ss) + `]}`,
		"sig of another alg":       `{"keys":[` + entry("sec#1", ta, tf, "ML-DSA-65", ws, ss) + `]}`,
		"sig not base64url":        `{"keys":[` + entry("sec#1", ta, tf, "Ed25519", ws, "+"+ss[1:]) + `]}`,
		"wrapped not base64url":    `{"keys":[` + entry("sec#1", ta, tf, "Ed25519", ws+"=", ss) + `]}`,
		"wrapped too short":        `{"keys":[` + entry("sec#1", ta, tf, "Ed25519", ws[:40], ss) + `]}`,
		"two entries kid and to":   `{"keys":[` + good + `,` + entry("sec#1", ta, Thumbprint(b.PublicKey()), "Ed25519", ws, ss) + `]}`,
		"to an X25519 thumbprint?": `{"keys":[` + entry("sec#1", "x", tf, "Ed25519", ws, ss) + `]}`,
	} {
		if _, err := ParseKeyringV2([]byte(doc)); !errors.Is(err, ErrFormat) {
			t.Errorf("%s: err = %v, want ErrFormat", name, err)
		}
	}
}
