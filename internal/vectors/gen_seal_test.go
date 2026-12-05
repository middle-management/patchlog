package vectors_test

// The encryption vectors (Addendum E, §G.5.1.1): keyring wraps in HPKE
// base and auth mode (the writer's list), /keys entries, sealed payloads
// with each pl, sealed blobs, sealed bundles, and the E3 per-resource key.

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/hpke"
	"encoding/binary"
	"io"
	"slices"
	"strings"
	"testing"
	"testing/cryptotest"

	"github.com/middle-management/patchlog/internal/bundle"
	"github.com/middle-management/patchlog/internal/grant"
	"github.com/middle-management/patchlog/internal/ids"
	"github.com/middle-management/patchlog/internal/jsonv"
	"github.com/middle-management/patchlog/internal/seal"
	"github.com/middle-management/patchlog/internal/seal/xwingtest"
	"github.com/middle-management/patchlog/internal/sig"
	"github.com/middle-management/patchlog/internal/vectors/golden"
)

// The fixed keys and the epoch key: the recipient (a reader's enc, an
// X-Wing seed), the admin's Ed25519 signing seed, the encapsulation seed
// the vectors' wraps take (xwingtest, §I.12's 60 61 … 9f), another X-Wing
// seed, and K_e, I.7's 00 01 … 1f.
var (
	recipientSeed = seq(0x20)
	senderSeed    = seq(0x40)
	encapSeed     = append(seq(0x60), seq(0x80)...)
	otherSeed     = seq(0x80)
	epochKey      = seq(0x00)
	fixedIV       = seq(0xc0)[:12]
)

// x25519 is the X-Wing key of seed b (named for the X25519 keys the
// vectors had before v0.93).
func x25519(t *testing.T, b []byte) *seal.PrivateKey {
	t.Helper()
	k, err := seal.NewPrivateKey(b)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// keyObj describes a fixed X-Wing key: its seed, its public key's sha-256
// and its RFC 7638 thumbprint, over {alg, kty, pub}.
func keyObj(t *testing.T, name string, priv *seal.PrivateKey) obj {
	return obj{{Key: "name", Value: name}, {Key: "fn", Value: "seal.RecipientJWK, seal.Thumbprint"},
		{Key: "seed", Value: golden.Hex(priv.Bytes())},
		{Key: "pub sha-256", Value: sha256Hex(priv.PublicKey().Bytes())},
		{Key: "thumbprint", Value: seal.Thumbprint(priv.PublicKey())}}
}

// ---- 2, 3. Key wraps and keyring entries (§E.2.3, §E.3.2, §12.10) ----

// TestVectorKeyWraps: a key wrapped to a reader's enc, an X-Wing key, in
// HPKE base mode (K_e, K_r and K_view, §E.2.3), and the keyring entry of
// the K_e wrap signed by an admin's Ed25519 key and by an ML-DSA-65 one
// (§E.3.2), each wrap under the fixed encapsulation seed (xwingtest), so
// it can be reproduced; a production wrap, with fresh randomness, opens to
// the same key, which the test checks too.
func TestVectorKeyWraps(t *testing.T) {
	t.Parallel()
	recipient, other := x25519(t, recipientSeed), x25519(t, otherSeed)
	edAdmin := ed25519.NewKeyFromSeed(senderSeed)
	mlAdmin, err := sig.NewPrivateKey(sig.AlgMLDSA65, seq(0xe0))
	if err != nil {
		t.Fatal(err)
	}
	wrap := xwingtest.Wrapper(encapSeed)
	kr, err := seal.ResourceKey(epochKey, "demo", "derby")
	if err != nil {
		t.Fatal(err)
	}
	kv, err := seal.ViewKey(kr, "17i2rqzsv3o2i5vlfhsklo6fu22jnqwtm")
	if err != nil {
		t.Fatal(err)
	}
	kid := seal.Kid("demo", 3)
	var vs []any

	// Base mode (§E.2.3): K_e (name empty, the info ends in LF), K_r and
	// K_view.
	for _, c := range []struct {
		name, resource string
		key            []byte
	}{{"K_e", "", epochKey}, {"K_r", "derby", kr}, {"K_view", seal.ViewWrapName("17i2rqzsv3o2i5vlfhsklo6fu22jnqwtm"), kv}} {
		w, err := seal.WrapKeyWith(wrap, recipient.PublicKey(), kid, c.resource, c.key)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := seal.UnwrapKey(recipient, w); err != nil || !bytes.Equal(got, c.key) {
			t.Fatalf("%s: UnwrapKey %x, %v", c.name, got, err)
		}
		if _, err := seal.UnwrapKey(other, w); err == nil {
			t.Fatalf("%s: opened by another key", c.name)
		}
		fresh, err := seal.WrapKey(recipient.PublicKey(), kid, c.resource, c.key)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := seal.UnwrapKey(recipient, fresh); err != nil || !bytes.Equal(got, c.key) || bytes.Equal(fresh.Wrapped, w.Wrapped) {
			t.Fatalf("%s: WrapKey (fresh randomness) opens to %x, %v", c.name, got, err)
		}
		vs = append(vs, obj{{Key: "name", Value: c.name + ", base mode"}, {Key: "fn", Value: "seal.WrapKeyWith(xwingtest.Wrapper(eseed)) (opened by seal.UnwrapKey)"},
			{Key: "suite", Value: seal.Suite},
			{Key: "recipient_seed", Value: golden.Hex(recipient.Bytes())}, {Key: "eseed", Value: golden.Hex(encapSeed)},
			{Key: "kid", Value: kid}, {Key: "name in info", Value: c.resource},
			{Key: "info", Value: seal.WrapInfoPrefix + kid + "\n" + c.resource}, {Key: "aad", Value: ""},
			{Key: "key", Value: golden.Hex(c.key)},
			{Key: "enc sha-256", Value: sha256Hex(w.Wrapped[:seal.EncSize])}, {Key: "ct", Value: golden.Hex(w.Wrapped[seal.EncSize:])},
			{Key: "wrapped sha-256", Value: sha256Hex(w.Wrapped)}})
	}

	// Keyring entries (§E.3.2): the admin signs the K_e wrap; the entry
	// opens only once its sig verifies under the key from names.
	for _, adm := range []struct {
		name   string
		signer crypto.Signer
	}{{"Ed25519, seq(0x40)", edAdmin}, {"ML-DSA-65, seq(0xe0), deterministic", mlAdmin}} {
		e, err := seal.NewKeyringEntryWith(wrap, adm.signer, recipient.PublicKey(), kid, epochKey)
		if err != nil {
			t.Fatal(err)
		}
		if err := e.SignDeterministic(adm.signer); err != nil {
			t.Fatal(err)
		}
		pub, _ := sig.PublicOf(adm.signer)
		ring := &seal.KeyringV2{Entries: []seal.KeyringEntry{e}}
		doc := jsonv.Canonical(ring.Value())
		parsed, err := seal.CheckKeyringV2(doc)
		if err != nil || len(parsed.Entries) != 1 || !bytes.Equal(jsonv.Canonical(parsed.Value()), doc) {
			t.Fatalf("CheckKeyringV2: %v", err)
		}
		if got, err := parsed.EpochKey(recipient, kid, []sig.PublicKey{pub}); err != nil || !bytes.Equal(got, epochKey) {
			t.Fatalf("EpochKey %x, %v", got, err)
		}
		if _, err := parsed.EpochKey(recipient, kid, []sig.PublicKey{xwingtest.AdminPub(other)}); err == nil {
			t.Fatal("EpochKey opened an entry whose signer isn't trusted")
		}
		relayed := parsed.Entries[0].Relayed()
		if got, err := seal.UnwrapRelayed(recipient, relayed, []sig.PublicKey{pub}); err != nil || !bytes.Equal(got, epochKey) {
			t.Fatalf("UnwrapRelayed %x, %v", got, err)
		}
		vs = append(vs, obj{{Key: "name", Value: "keyring entry of K_e, signed by " + adm.name}, {Key: "fn", Value: "seal.NewKeyringEntryWith, KeyringEntry.SignDeterministic, seal.KeyringV2.Value (opened by seal.KeyringV2.EpochKey)"},
			{Key: "admin", Value: string(jsonv.Canonical(pub.JWK()))}, {Key: "from", Value: pub.Thumbprint()},
			{Key: "signed sha-256", Value: golden.Hex(e.SignedInput())},
			{Key: "sig sha-256", Value: sha256Hex(e.Sig)},
			{Key: "keyring sha-256", Value: sha256Hex(doc)},
			{Key: "relayed by /keys, without wrapped and sig", Value: string(jsonv.Canonical(map[string]any{"alg": relayed.Alg, "from": relayed.From, "kid": relayed.Kid}))},
			{Key: "opens under another signer", Value: false}})
	}

	golden.Check(t, "keywrap", obj{
		{Key: "section", Value: "§E.2.3, §E.3.2, §12.10"},
		{Key: "about", Value: "keys wrapped to a reader's X-Wing key with HPKE base mode (" + seal.Suite + "); info \"patchlog-key-v1\" LF kid LF name, wrapped = enc ‖ ct (1168 bytes); keyring entries signed by an Ed25519 or ML-DSA-65 admin key over sha256(\"patchlog-keyring-v1\" LF c); the encapsulation seed (ML-KEM's m, then the ephemeral X25519 key) is fixed so the wrap reproduces"},
		{Key: "keys", Value: []any{keyObj(t, "recipient, seq(0x20)", recipient), keyObj(t, "other, seq(0x80)", other)}},
		{Key: "vectors", Value: vs},
	})
}

// ---- 7. /keys entries (§E.2.3) ----

// TestVectorWrappedKeys: /keys entries {kid, name?, view?, from?, alg?,
// sig?, wrapped} as the reference writes and reads them, and the entries
// it refuses.
func TestVectorWrappedKeys(t *testing.T) {
	t.Parallel()
	recipient := x25519(t, recipientSeed)
	admin := ed25519.NewKeyFromSeed(senderSeed)
	adminPub, _ := sig.PublicOf(admin)
	wrap := xwingtest.Wrapper(encapSeed)
	kid := seal.Kid("demo", 3)
	kr, _ := seal.ResourceKey(epochKey, "demo", "derby")
	ke, _ := seal.WrapKeyWith(wrap, recipient.PublicKey(), kid, "", epochKey)
	kre, _ := seal.WrapKeyWith(wrap, recipient.PublicKey(), kid, "derby", kr)
	entry, err := seal.NewKeyringEntryWith(wrap, admin, recipient.PublicKey(), kid, epochKey)
	if err != nil {
		t.Fatal(err)
	}
	relayed := entry.Relayed()
	wrapped, wrappedR := b64u.EncodeToString(ke.Wrapped), b64u.EncodeToString(kre.Wrapped)
	var vs []any
	for _, c := range []struct {
		name string
		w    seal.WrappedKey
		key  []byte
	}{
		{"K_e (E2, base mode)", ke, epochKey},
		{"K_r (E2, a grant that fixes /resource)", kre, kr},
		{"keyring entry relayed (E3, signed)", relayed, epochKey},
	} {
		entry := jsonv.Canonical(c.w.Value())
		back, err := seal.ParseWrappedKey(entry)
		if err != nil {
			t.Fatal(err)
		}
		got, err := seal.UnwrapRelayed(recipient, back, []sig.PublicKey{adminPub})
		if err != nil || !bytes.Equal(got, c.key) {
			t.Fatalf("%s: %x, %v", c.name, got, err)
		}
		vs = append(vs, obj{{Key: "name", Value: c.name}, {Key: "fn", Value: "seal.WrappedKey.MarshalJSON (read by seal.ParseWrappedKey, opened by seal.UnwrapRelayed)"},
			{Key: "entry sha-256", Value: sha256Hex(entry)}, {Key: "verdict", Value: "accept"}, {Key: "key", Value: golden.Hex(c.key)}})
	}
	sigB := b64u.EncodeToString(relayed.Sig)
	for _, c := range []struct{ name, entry string }{
		{"before v0.63: resource and suite", `{"kid":"` + kid + `","resource":"derby","suite":"` + seal.Suite + `","wrapped":"` + wrappedR + `"}`},
		{"name and resource agreeing", `{"kid":"` + kid + `","name":"derby","resource":"derby","wrapped":"` + wrappedR + `"}`},
		{"name and resource differing", `{"kid":"` + kid + `","name":"derby","resource":"cup","wrapped":"` + wrappedR + `"}`},
		{"the suite before v0.93", `{"kid":"` + kid + `","suite":"hpke-base-0x0020-0x0001-0x0002","wrapped":"` + wrapped + `"}`},
		{"from not a thumbprint", `{"alg":"Ed25519","from":"admin","kid":"` + kid + `","sig":"` + sigB + `","wrapped":"` + wrapped + `"}`},
		{"from without alg and sig, as before v0.93", `{"from":"` + relayed.From + `","kid":"` + kid + `","wrapped":"` + wrapped + `"}`},
		{"sig of another alg's length", `{"alg":"ML-DSA-65","from":"` + relayed.From + `","kid":"` + kid + `","sig":"` + sigB + `","wrapped":"` + wrapped + `"}`},
		{"wrapped of 80 bytes, as before v0.93", `{"kid":"` + kid + `","wrapped":"` + b64u.EncodeToString(make([]byte, 80)) + `"}`},
		{"no wrapped", `{"kid":"` + kid + `"}`},
		{"no kid", `{"wrapped":"` + wrapped + `"}`},
	} {
		v := obj{{Key: "name", Value: c.name}, {Key: "fn", Value: "seal.ParseWrappedKey"}, {Key: "entry sha-256", Value: sha256Hex([]byte(c.entry))}}
		w, err := seal.ParseWrappedKey([]byte(c.entry))
		if err != nil {
			v = append(v, golden.Member{Key: "verdict", Value: "reject"})
		} else {
			// An entry read is a decrypt vector like the others: it opens
			// to K_r under the name it is read with.
			got, err := seal.UnwrapRelayed(recipient, w, nil)
			if err != nil || !bytes.Equal(got, kr) {
				t.Fatalf("%s: read as %s, opens to %x, %v", c.name, jsonv.Canonical(w.Value()), got, err)
			}
			v = append(v, golden.Member{Key: "verdict", Value: "accept"}, golden.Member{Key: "key", Value: golden.Hex(got)})
		}
		vs = append(vs, v)
	}
	golden.Check(t, "wrappedkeys", obj{
		{Key: "section", Value: "§E.2.3"},
		{Key: "about", Value: "/keys entries {kid, name?, view?, from?, alg?, sig?, wrapped}: name for a K_r, from, alg and sig for a keyring entry relayed at E3; keys and wraps as in keywrap.json, the admin Ed25519 seq(0x40); entries hashed, as each is over 1.5 KB"},
		{Key: "vectors", Value: vs},
	})
}

// ---- 6. Sealed payloads and blobs (§E.2.2, §E.3.1; ENC-52) ----

// TestVectorSealedPayloads: a JWE for each row of §E.2.2's table and each
// sealed payload of §E.3.1, under a fixed IV, padded and not; the sealed
// blob layout with the E2 and the E3 header; and an E3 patch set under
// K_r with the revision id over its ciphertext.
func TestVectorSealedPayloads(t *testing.T) {
	t.Parallel()
	kr, err := seal.ResourceKey(epochKey, "demo", "derby")
	if err != nil {
		t.Fatal(err)
	}
	// K_n seals what is sealed for the namespace (§E.2.1, v0.81).
	kn, err := seal.NamespaceKey(epochKey, "demo")
	if err != nil {
		t.Fatal(err)
	}
	// v0.89: below K_r, each revision's document under its K_rev, each
	// log entry under its K_log and each blob under its K_blob (§E.2.1).
	krevG, _ := seal.RevKey(kr, idG)
	klogG, _ := seal.LogKey(kr, idG)
	klogT, _ := seal.LogKey(kr, idT)
	kid := seal.Kid("demo", 3)
	doc := []byte(`{"title":"Hello","views":0}`)
	// A genesis revision's entry, as the core seals it (LogEntry.value):
	// its parent "" (§7.1, v0.81).
	entry := []byte(`{"author":"user:bob","created":"2026-10-04T12:00:00Z","id":"` + idG + `","kind":"rev","parent":"","patches":` + patches1 + `}`)
	// A tombstone's entry, as the core seals it (LogEntry.value): author
	// and created beside id, kind and parent, as for a revision.
	tombstone := []byte(`{"author":"user:bob","created":"2026-10-04T12:10:00Z","id":"` + idT + `","kind":"tombstone","parent":"` + idC + `"}`)
	// Each plaintext is what the reference seals for that row. A range is
	// sealed as the entries GET /ns/{ns}/log serves, with id, prev, author
	// and created beside the hashed entry (§7.4, core rangeJob).
	served := jsonv.MustParse([]byte(entry2)).(map[string]any)
	served["id"], served["prev"], served["author"], served["created"] = nsID2, nsID1, "user:bob", "2026-10-04T12:05:00Z"
	if prev, err := ids.Parse(nsID1); err != nil || ids.Hash(&prev, []byte(entry2)).String() != nsID2 {
		t.Fatalf("the range's entry doesn't hash to %s", nsID2)
	}
	rangeEntries := jsonv.Canonical([]any{served})
	// A grant is sealed as GET /ns/{ns}/grants/{gid} answers it, { id, root,
	// stored } (§C.3.1, core Engine.Grant), stored that of I.4's root block
	// in the token biscuit.json fixes (internal/grant), whose next key is
	// fixed too.
	var bf struct {
		Vectors []struct {
			Name  string `json:"name"`
			Token string `json:"token"`
		} `json:"vectors"`
	}
	if !golden.Load(t, "biscuit", &bf) || len(bf.Vectors) == 0 {
		t.Fatal("testdata/biscuit.json is missing (go test ./internal/grant -run TestVectorBiscuit -update writes it)")
	}
	g, err := grant.Decode(bf.Vectors[0].Token, 0)
	if err != nil || g.ID().String() != i4GrantID || string(jsonv.Canonical(g.Blocks[0].Raw)) != i4Root {
		t.Fatalf("biscuit.json's first token isn't I.4's root block: %v", err)
	}
	grantAnswer := jsonv.Canonical(map[string]any{"id": i4GrantID, "root": jsonv.MustParse([]byte(i4Root)), "stored": b64u.EncodeToString(g.Stored())})
	// A resource purge event is the namespace entry without id and prev
	// (§7.3), as core resourceEvents gives it in resourceevents.json.
	var rf struct {
		Vectors []struct {
			Name string `json:"name"`
			Data string `json:"data"`
		} `json:"vectors"`
	}
	var purgeEvent []byte
	if golden.Load(t, "resourceevents", &rf) {
		for _, v := range rf.Vectors {
			if v.Name == "purge event" {
				purgeEvent = []byte(v.Data)
			}
		}
	}
	if purgeEvent == nil {
		t.Fatal("testdata/resourceevents.json has no purge event (go test ./internal/core -run TestVectorResourceEvents -update writes it)")
	}
	var vs []any
	for _, c := range []struct {
		name, keyName string
		key           []byte
		pl            seal.PL
		plaintext     []byte
		pad           bool
	}{
		{"/rev/{id} document", "K_rev", krevG, seal.ResourcePL("demo", "derby", idG, seal.KindDoc), doc, false},
		{"/rev/{id} document, padded", "K_rev", krevG, seal.ResourcePL("demo", "derby", idG, seal.KindDoc), doc, true},
		{"resource log entry (rev)", "K_log", klogG, seal.ResourcePL("demo", "derby", idG, seal.KindRev), entry, false},
		{"resource log entry (tombstone)", "K_log", klogT, seal.ResourcePL("demo", "derby", idT, seal.KindTombstone), tombstone, false},
		{"resource purge event", "K_r", kr, seal.ResourceEventPL("demo", "derby", seal.KindPurge), purgeEvent, false},
		{"namespace document", "K_n", kn, seal.NamespaceDocPL("demo", nsID1), []byte(`{"encryption":{"epoch":3,"level":"sealed"},"read":"public"}`), false},
		{"namespace log range", "K_n", kn, seal.RangePL("demo", nsID1, nsID2), rangeEntries, false},
		{"grant", "K_n", kn, seal.GrantPL("demo", i4GrantID), grantAnswer, false},
		{"E3 patch set", "K_r", kr, seal.PatchSetPL("demo", "derby", ""), []byte(patches1), false},
		{"E3 prune snapshot", "K_r", kr, seal.SnapshotPL("demo", "derby", idC), []byte(`{"title":"Hello","views":1}`), false},
	} {
		pt := c.plaintext
		if c.pad {
			pt = seal.Pad(pt)
		}
		jwe, err := seal.SealWithIV(c.key, kid, c.pl, pt, fixedIV)
		if err != nil {
			t.Fatal(err)
		}
		got, err := seal.OpenExpect(jwe, c.key, kid, c.pl)
		if err != nil || !bytes.Equal(got, pt) {
			t.Fatalf("%s: OpenExpect: %v", c.name, err)
		}
		h, _ := seal.ParseHeader(jwe)
		if c.pad && !seal.IsPadded(h, got) {
			t.Fatalf("%s: not padded", c.name)
		}
		parts := strings.Split(jwe, ".")
		vs = append(vs, obj{{Key: "name", Value: c.name}, {Key: "fn", Value: "seal.SealWithIV (pl from seal.*PL; opened by seal.OpenExpect)"},
			{Key: "key", Value: c.keyName}, {Key: "kid", Value: kid}, {Key: "iv", Value: golden.Hex(fixedIV)},
			{Key: "plaintext", Value: string(c.plaintext)}, {Key: "padded_length", Value: len(pt)},
			{Key: "protected", Value: string(h.Raw)}, {Key: "tag", Value: parts[4]}, {Key: "jwe", Value: jwe}})
	}

	// The E3 patch set as written: one sealed op, its blobs declared, and
	// the revision id over the ciphertext (§E.3.1, §3.3).
	pjwe, _ := seal.SealWithIV(kr, kid, seal.PatchSetPL("demo", "derby", ""), []byte(patches1), fixedIV)
	bid := ids.Blob(seal.BlobContentType, "", []byte("x")).String()
	sealedSet, err := seal.WithBlobs(jsonv.Canonical([]any{map[string]any{"op": "sealed", "value": pjwe}}), []string{bid})
	if err != nil {
		t.Fatal(err)
	}
	set := jsonv.MustParse(sealedSet)
	if j, blobs, ok := seal.SealedOp(set); !ok || j != pjwe || len(blobs) != 1 {
		t.Fatalf("SealedOp: %v %v", blobs, ok)
	}
	if p, err := seal.OpenPatchSet(set, kr, kid, "demo", "derby", ""); err != nil || string(jsonv.Canonical(p)) != patches1 {
		t.Fatalf("OpenPatchSet: %v", err)
	}
	vs = append(vs, obj{{Key: "name", Value: "E3 write: sealed op with declared blobs"}, {Key: "fn", Value: "seal.WithBlobs, ids.Revision (read by seal.SealedOp, seal.OpenPatchSet)"},
		{Key: "patches", Value: string(sealedSet)}, {Key: "revision", Value: ids.Revision(nil, sealedSet).String()}})

	// Sealed blobs (§E.2.2): E2 under K_blob with {enc, kid, pl}, padded and
	// not; E3 under the writer's own key with {enc} only (§E.3.1).
	data := []byte("hello patchlog\n")
	plainBid := ids.Blob("text/plain", "", data).String()
	blobKey := seq(0xe0)
	kblob, _ := seal.BlobKey(kr, plainBid)
	for _, c := range []struct {
		name string
		key  []byte
		kid  string
		pl   seal.PL
		pad  bool
	}{
		{"E2 sealed blob", kblob, kid, seal.BlobPL("demo", "derby", plainBid), false},
		{"E2 sealed blob, padded", kblob, kid, seal.BlobPL("demo", "derby", plainBid), true},
		{"E3 sealed blob", blobKey, "", nil, false},
	} {
		sb, err := seal.SealBlobWithIV(c.key, c.kid, c.pl, data, c.pad, fixedIV)
		if err != nil {
			t.Fatal(err)
		}
		h, got, err := seal.OpenBlob(sb, c.key)
		if err != nil || !bytes.Equal(got, data) {
			t.Fatalf("%s: OpenBlob: %v", c.name, err)
		}
		if c.kid != "" {
			if err := h.Expect(c.kid, c.pl); err != nil {
				t.Fatalf("%s: %v", c.name, err)
			}
		}
		hl := int(binary.BigEndian.Uint32(sb[4:8]))
		v := obj{{Key: "name", Value: c.name}, {Key: "fn", Value: "seal.SealBlobWithIV (opened by seal.OpenBlob)"},
			{Key: "key", Value: golden.Hex(c.key)}, {Key: "iv", Value: golden.Hex(fixedIV)}, {Key: "data", Value: string(data)}, {Key: "pad", Value: c.pad},
			{Key: "header", Value: string(h.Raw)}, {Key: "len", Value: golden.Hex(sb[4:8])},
			{Key: "aad", Value: golden.Hex(sb[:8+hl])},
			{Key: "ciphertext_and_tag", Value: golden.Hex(sb[8+hl+12:])},
			{Key: "sealed_length", Value: len(sb)}, {Key: "sealed", Value: golden.Hex(sb)}}
		if c.kid == "" {
			id := ids.Blob(seal.BlobContentType, "", sb).String()
			ref := map[string]any{"$blob": id, "type": seal.BlobContentType, "size": float64(len(sb)),
				"sealed": map[string]any{"key": b64u.EncodeToString(c.key), "type": "text/plain", "size": float64(len(data))}}
			v = append(v, golden.Member{Key: "blob id", Value: id}, golden.Member{Key: "reference", Value: string(jsonv.Canonical(ref))})
		}
		vs = append(vs, v)
	}
	golden.Check(t, "sealed", obj{
		{Key: "section", Value: "§E.2.1, §E.2.2, §E.3.1"},
		{Key: "about", Value: "sealed payloads: JWEs (alg dir, enc A256GCM, protected header {alg, enc, kid, pl}) under K_rev = HKDF(K_r, \"patchlog-e2-rev\", id), K_log = HKDF(K_r, \"patchlog-e2-log\", id) or K_blob = HKDF(K_r, \"patchlog-e2-blob\", bid) below K_r = HKDF(K_e, \"patchlog-e2\", ns LF name), K_r itself (purge events, E3) or K_n = HKDF(K_e, \"patchlog-e2\", ns LF), with K_e = 00 01 … 1f, ns demo, name derby, epoch 3 and a fixed IV; the E3 write; sealed blobs \"PLB1\" ‖ len ‖ header ‖ iv ‖ AES-256-GCM(size ‖ bytes ‖ padding) ‖ tag"},
		{Key: "K_r", Value: golden.Hex(kr)},
		{Key: "K_n", Value: golden.Hex(kn)},
		{Key: "vectors", Value: vs},
	})
}

// ---- 5. Sealed bundles (§G.5.1.1; MF-60, MF-61) ----

// The plain bundle the sealed bundles carry: a header and one history
// line, as I.9 but importable.
var plainBundle = `{"at":{"matches":"` + nsID2 + `"},"authors":false,"bundle":1,"created":"2026-10-04T12:00:00Z","docs":{"matches/derby":{"head":"` + idG + `","history":"full"}},"origin":"https://staging.example"}` + "\n" +
	`{"id":"` + idG + `","kind":"rev","ns":"matches","parent":"","patches":` + patches1 + `,"resource":"derby"}` + "\n"

// sealedBundleFile is the stored group, read back for the bundles it
// holds: the writer draws its id, content key, ephemeral keys and IVs at
// random, so the bundles are kept and the checks recomputed over them.
type sealedBundleFile struct {
	Vectors []struct {
		Name   string `json:"name"`
		Sealed string `json:"sealed"`
	} `json:"vectors"`
}

// storedBundles name the sealed bundles the writer drew, which are kept.
var storedBundles = []string{"sealed bundle", "sealed bundle, padded lines", "another sealed bundle"}

// TestVectorSealedBundles: a sealed bundle of the two-line plain bundle,
// and one with padded lines, as seal.NewBundleWriter writes them; what
// seal.OpenBundle and the bundle Reader make of each; the cases a reader
// must reject (§G.5.1.1, §G.4.1), and three the spec leaves open, built
// from the first bundle's own lines or sealed again under its content key. The bundles are written
// under a fixed seed of crypto/rand, and -update writes them; otherwise
// the stored ones are checked, since how the standard library draws its
// randomness may change between Go versions.
func TestVectorSealedBundles(t *testing.T) {
	recipient := x25519(t, recipientSeed)
	src := map[string][]byte{}
	if golden.Updating() {
		for i, name := range storedBundles {
			cryptotest.SetGlobalRandom(t, uint64(i+1))
			var buf bytes.Buffer
			w, err := seal.NewBundleWriter(&buf, []*seal.PublicKey{recipient.PublicKey()})
			if err != nil {
				t.Fatal(err)
			}
			w.Pad = strings.Contains(name, "padded")
			if _, err := io.WriteString(w, plainBundle); err != nil {
				t.Fatal(err)
			}
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
			src[name] = buf.Bytes()
		}
	} else {
		var f sealedBundleFile
		if !golden.Load(t, "sealedbundle", &f) {
			t.Fatal("testdata/sealedbundle.json is missing (run with -update to write the vectors)")
		}
		for _, v := range f.Vectors {
			if slices.Contains(storedBundles, v.Name) {
				src[v.Name] = []byte(v.Sealed)
			}
		}
	}
	// Whatever the stored bundles, the writer seals the plain bundle so it
	// opens to the same bytes.
	var fresh bytes.Buffer
	if w, err := seal.NewBundleWriter(&fresh, []*seal.PublicKey{recipient.PublicKey()}); err != nil {
		t.Fatal(err)
	} else if _, err := io.WriteString(w, plainBundle); err != nil || w.Close() != nil {
		t.Fatal(err)
	}
	if plain, _, err := openSealed(fresh.Bytes(), recipient); err != nil || plain != plainBundle {
		t.Fatalf("a fresh sealed bundle opens to %q, %v", plain, err)
	}

	for _, name := range storedBundles {
		if src[name] == nil {
			t.Fatalf("no stored %s", name)
		}
	}
	base := src["sealed bundle"]
	lines := strings.SplitAfter(strings.TrimSuffix(string(base), "\n"), "\n")
	if len(lines) != 3 {
		t.Fatalf("the sealed bundle has %d lines, want the envelope and two", len(lines))
	}
	lines[2] += "\n"
	env, _, err := seal.ParseBundleEnvelope([]byte(strings.TrimSuffix(lines[0], "\n")))
	if err != nil {
		t.Fatal(err)
	}
	kb := contentKey(t, recipient, env)
	header, entry, _ := strings.Cut(plainBundle, "\n")
	entry = strings.TrimSuffix(entry, "\n")
	// line seals a line of the bundle under its content key as a writer
	// would, with a fixed IV and the protected header hdr.
	line := func(hdr map[string]any, pt string) string {
		return sealLine(t, kb, hdr, []byte(pt)) + "\n"
	}
	pl := func(n int, last bool, extra ...string) map[string]any {
		p := map[string]any{"bundle": env.ID, "line": float64(n)}
		if last {
			p["last"] = true
		}
		h := map[string]any{"alg": "dir", "enc": "A256GCM", "pl": p}
		for i := 0; i+1 < len(extra); i += 2 {
			switch extra[i] {
			case "bundle":
				p["bundle"] = extra[i+1]
			case "top-last":
				delete(p, "last")
				h["last"] = true
			case "pl-extra":
				p["x"] = extra[i+1]
			}
		}
		return h
	}
	otherLines := strings.SplitAfter(string(src["another sealed bundle"]), "\n")

	// Each case a reader must reject names the rule of §G.5.1.1 (or of
	// §G.4.1, which the decrypted bundle is checked by) that it breaks,
	// and why is a fragment of the reference's error, checked here only:
	// error text isn't vector content. Since v0.74 no case is left open:
	// the framing, the envelope's and protected headers' canonical form and
	// last beside pl, informative before, are rejection rules.
	const (
		inOrder   = "line numbers are 0, 1, 2… in order (§G.5.1.1)"
		saysLast  = "a line says last (§G.5.1.1)"
		decrypts  = "every line decrypts under K_b (§G.5.1.1)"
		canonical = "the decrypted bundle is checked as in §G.4.1: every line is canonical JSON"
		framed    = "each line is followed by one 0x0A, and no other line, a blank one included (§G.5.1.1)"
		members   = "the protected header, pl included, has no other members (§G.5.1.1)"
	)
	// A line whose protected header is the canonical one with pl's members
	// reordered: the same members, not canonical JSON.
	reordered := func() string {
		raw := `{"alg":"dir","enc":"A256GCM","pl":{"line":1,"last":true,"bundle":"` + env.ID + `"}}`
		return sealLineRaw(t, kb, raw, []byte(entry)) + "\n"
	}()
	vs := []any{}
	for _, c := range []struct {
		name, sealed string
		stored       bool   // the bundle is stored, not computed
		rule, why    string // the rule a rejected case breaks; a fragment of the reference's error
	}{
		{name: "sealed bundle", sealed: string(base), stored: true},
		{name: "sealed bundle, padded lines", sealed: string(src["sealed bundle, padded lines"]), stored: true},
		{name: "another sealed bundle", sealed: string(src["another sealed bundle"]), stored: true},
		{name: "lines out of order", sealed: lines[0] + lines[2] + lines[1], rule: inOrder, why: "out of order"},
		{name: "last line missing (truncated)", sealed: lines[0] + lines[1], rule: saysLast, why: "no line says last"},
		{name: "a line after the last", sealed: lines[0] + lines[1] + lines[2] + lines[2], rule: "no line follows the last (§G.5.1.1)", why: "follows the last"},
		{name: "a line of another bundle", sealed: lines[0] + lines[1] + otherLines[2], rule: decrypts, why: "fails to decrypt"},
		{name: "pl.line wrong", sealed: lines[0] + lines[1] + line(pl(2, true), entry), rule: inOrder, why: "out of order"},
		{name: "pl.bundle another id", sealed: lines[0] + lines[1] + line(pl(1, true, "bundle", "AAAAAAAAAAAAAAAAAAAAAA"), entry), rule: "pl.bundle is the envelope's id (§G.5.1.1)", why: "pl.bundle"},
		{name: "no line says last", sealed: lines[0] + lines[1] + line(pl(1, false), entry), rule: saysLast, why: "no line says last"},
		{name: "plaintext line not canonical", sealed: lines[0] + lines[1] + line(pl(1, true), strings.Replace(entry, `"views":0`, `"views":0.0`, 1)), rule: canonical, why: "not canonical"},
		{name: "plaintext line blank", sealed: lines[0] + lines[1] + line(pl(1, false), "") + line(pl(2, true), entry), rule: canonical, why: "blank line"},
		{name: "last beside pl (as written before v0.73)", sealed: lines[0] + line(pl(0, false), header) + line(pl(1, false, "top-last", ""), entry), rule: members, why: "unsupported header member"},
		{name: "an extra pl member", sealed: lines[0] + lines[1] + line(pl(1, true, "pl-extra", "1"), entry), rule: members, why: "pl must be"},
		{name: "protected header not canonical", sealed: lines[0] + lines[1] + reordered, rule: "the protected header is canonical JSON (§G.5.1.1)", why: "not canonical"},
		{name: "a blank line between sealed lines", sealed: lines[0] + lines[1] + "\n" + lines[2], rule: framed, why: "blank line"},
		{name: "CRLF line ends", sealed: strings.ReplaceAll(string(base), "\n", "\r\n"), rule: framed, why: "0x0D"},
		{name: "no 0x0A after the last line", sealed: strings.TrimSuffix(string(base), "\n"), rule: framed, why: "doesn't end in 0x0A"},
		{name: "envelope not canonical", sealed: strings.Replace(lines[0], `{"id":`, `{ "id":`, 1) + lines[1] + lines[2], rule: "the envelope is canonical JSON (§G.5.1.1)", why: "not canonical"},
	} {
		v := obj{{Key: "name", Value: c.name}}
		if c.stored {
			v = append(v, golden.Member{Key: "fn", Value: "seal.NewBundleWriter (opened by seal.OpenBundle, read by bundle.NewReader)"})
		} else {
			v = append(v, golden.Member{Key: "fn", Value: "built from the sealed bundle's lines (opened by seal.OpenBundle, read by bundle.NewReader)"})
		}
		v = append(v, golden.Member{Key: "sealed", Value: c.sealed})
		if c.rule != "" {
			v = append(v, golden.Member{Key: "rule", Value: c.rule})
		}
		plain, digest, err := openSealed([]byte(c.sealed), recipient)
		if err != nil {
			v = append(v, golden.Member{Key: "verdict", Value: "reject"})
		} else {
			v = append(v, golden.Member{Key: "verdict", Value: "accept"}, golden.Member{Key: "plain", Value: plain}, golden.Member{Key: "digest", Value: digest})
		}
		// What §G.5.1.1 requires, whatever the stored file says: the
		// writer's bundles open, and each case breaking a rule is
		// rejected for that rule.
		switch {
		case c.stored && err != nil:
			t.Errorf("%s: rejected: %v", c.name, err)
		case c.rule != "" && err == nil:
			t.Errorf("%s: accepted, though it breaks %q", c.name, c.rule)
		case c.rule != "" && !strings.Contains(err.Error(), c.why):
			t.Errorf("%s: rejected for another reason than %q: %v", c.name, c.rule, err)
		}
		vs = append(vs, v)
	}
	if d := ids.Of([]byte(plainBundle)).String(); !strings.Contains(string(golden.Encode(t, vs[0])), d) {
		t.Errorf("the sealed bundle's digest isn't the plain bundle's, %s", d)
	}
	golden.Check(t, "sealedbundle", obj{
		{Key: "section", Value: "§G.5.1.1"},
		{Key: "about", Value: "sealed bundles to the recipient seq(0x20) (keywrap.json): the envelope line, then each bundle line as a JWE under K_b with pl {bundle, line, last?}; the digest is the plain bundle's (§G.4.1). The stored bundles were drawn under a fixed seed and are decrypt vectors; the rejection cases reuse their envelope and lines, or seal a line under the same K_b with the IV seq(0xc0)[:12]; each rejected case names the rule it breaks"},
		{Key: "recipient_private", Value: golden.Hex(recipient.Bytes())},
		{Key: "K_b", Value: golden.Hex(kb)},
		{Key: "vectors", Value: vs},
	})
}

// openSealed opens a sealed bundle as an importer does: seal.OpenBundle,
// then the bundle Reader over the plain bundle (§G.5.1.1, §G.4.1). It
// returns the plain bundle and its digest.
func openSealed(sealed []byte, identity *seal.PrivateKey) (string, string, error) {
	r, err := seal.OpenBundle(bytes.NewReader(sealed), identity)
	if err != nil {
		return "", "", err
	}
	plain, err := io.ReadAll(r)
	if err != nil {
		return "", "", err
	}
	d, err := readBundle(string(plain))
	if err != nil {
		return "", "", err
	}
	return string(plain), d, nil
}

// contentKey unwraps a sealed bundle's content key K_b for identity, as
// §G.5.1.1 defines its wrap: HPKE base mode, info "patchlog-bundle-v1" LF
// id. The reference keeps K_b inside seal; the test needs it to seal the
// lines of the rejection cases.
func contentKey(t *testing.T, identity *seal.PrivateKey, env *seal.BundleEnvelope) []byte {
	t.Helper()
	sk, err := hpke.MLKEM768X25519().NewPrivateKey(identity.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	k, err := hpke.Open(sk, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte("patchlog-bundle-v1\n"+env.ID), env.Recipients[seal.Thumbprint(identity.PublicKey())])
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// sealLine seals pt as one line of a sealed bundle: a JWE compact under
// K_b with the canonical protected header hdr and the fixed IV.
func sealLine(t *testing.T, kb []byte, hdr map[string]any, pt []byte) string {
	t.Helper()
	block, err := aes.NewCipher(kb)
	if err != nil {
		t.Fatal(err)
	}
	gcm, _ := cipher.NewGCM(block)
	protected := b64u.EncodeToString(jsonv.Canonical(hdr))
	ct := gcm.Seal(nil, fixedIV, pt, []byte(protected))
	n := len(ct) - gcm.Overhead()
	return protected + ".." + b64u.EncodeToString(fixedIV) + "." + b64u.EncodeToString(ct[:n]) + "." + b64u.EncodeToString(ct[n:])
}

// sealLineRaw is sealLine with the protected header given as its bytes,
// canonical or not.
func sealLineRaw(t *testing.T, kb []byte, raw string, pt []byte) string {
	t.Helper()
	block, err := aes.NewCipher(kb)
	if err != nil {
		t.Fatal(err)
	}
	gcm, _ := cipher.NewGCM(block)
	protected := b64u.EncodeToString([]byte(raw))
	ct := gcm.Seal(nil, fixedIV, pt, []byte(protected))
	n := len(ct) - gcm.Overhead()
	return protected + ".." + b64u.EncodeToString(fixedIV) + "." + b64u.EncodeToString(ct[:n]) + "." + b64u.EncodeToString(ct[n:])
}

// ---- Carry-over: a history line with via (§G.4.1, §7.1; MF-44) ----

// TestVectorBundleVia: a history line with via, which a bundle carries
// only with "authors": true, like the other attribution members; a bundle
// without authors that carries it is rejected.
func TestVectorBundleVia(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	w, err := bundle.NewWriter(&buf, bundle.Header{Origin: "https://staging.example", Created: "2026-10-04T12:00:00Z", Authors: true,
		At: map[string]string{"matches": nsID2}, Docs: map[string]bundle.DocInfo{"matches/derby": {History: bundle.Full, Head: idG}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Line(bundle.Line{NS: "matches", Resource: "derby", ID: idG, Kind: "rev", Patches: jsonv.MustParse([]byte(patches1)),
		Author: "user:anna", Created: "2026-10-04T12:00:00Z", Via: []string{"svc:merge", "svc:import"}}); err != nil {
		t.Fatal(err)
	}
	d, err := w.Close()
	if err != nil {
		t.Fatal(err)
	}
	r, err := bundle.NewReader(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	l, err := r.Next()
	if err != nil || strings.Join(l.Via, ",") != "svc:merge,svc:import" {
		t.Fatalf("read back: %+v, %v", l, err)
	}
	withVia := buf.String()
	noAuthors := strings.Replace(withVia, `"authors":true`, `"authors":false`, 1)
	var vs []any
	for _, c := range []struct{ name, b string }{
		{"history line with via, authors true", withVia},
		{"the same line in a bundle without authors", noAuthors},
		{"via empty", strings.Replace(withVia, `"via":["svc:merge","svc:import"]`, `"via":[]`, 1)},
		{"via with an empty delegatee", strings.Replace(withVia, `"via":["svc:merge","svc:import"]`, `"via":["svc:merge",""]`, 1)},
	} {
		v := obj{{Key: "name", Value: c.name}, {Key: "fn", Value: "bundle.Writer (read by bundle.NewReader)"}, {Key: "bundle", Value: c.b}}
		if got, err := readBundle(c.b); err != nil {
			v = append(v, golden.Member{Key: "verdict", Value: "reject"})
		} else {
			v = append(v, golden.Member{Key: "verdict", Value: "accept"}, golden.Member{Key: "digest", Value: got})
			if got != d && c.b == withVia {
				t.Errorf("digest %s, the Writer's %s", got, d)
			}
		}
		vs = append(vs, v)
	}
	golden.Check(t, "bundlevia", obj{
		{Key: "section", Value: "§G.4.1, §7.1"},
		{Key: "about", Value: "history lines carry via, the delegatees of the grant a revision was written under, only with \"authors\": true; it isn't hashed into the id"},
		{Key: "vectors", Value: vs},
	})
}
