package xwingtest

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"github.com/middle-management/patchlog/internal/seal"
)

func seq(start byte, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = start + byte(i)
	}
	return b
}

// Every derandomized wrap opens with crypto/hpke (seal.Unwrap), and a
// production wrap's encapsulation is the same size: the two agree on the
// KEM, the combiner and RFC 9180's key schedule.
func TestSealOpensWithCryptoHPKE(t *testing.T) {
	t.Parallel()
	for i := 0; i < 8; i++ {
		priv, err := seal.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		eseed := make([]byte, ESeedSize)
		rand.Read(eseed)
		info := []byte("patchlog-key-v1\ndemo#3\n")
		pt := seq(byte(i), 32)
		w, err := Seal(priv.PublicKey(), eseed, info, pt)
		if err != nil {
			t.Fatal(err)
		}
		if len(w) != seal.WrappedKeySize {
			t.Fatalf("wrap of %d bytes", len(w))
		}
		got, err := seal.Unwrap(priv, info, w)
		if err != nil || !bytes.Equal(got, pt) {
			t.Fatalf("crypto/hpke opens it to %x, %v", got, err)
		}
		if _, err := seal.Unwrap(priv, []byte("other"), w); err == nil {
			t.Fatal("opened under another info")
		}
		again, _ := Seal(priv.PublicKey(), eseed, info, pt)
		if !bytes.Equal(again, w) {
			t.Fatal("not deterministic")
		}
	}
}

// §I.12's encapsulation (the values the spec prints): the recipient of
// seed 20 21 … 3f, eseed 60 61 … 9f.
func TestI12Encapsulation(t *testing.T) {
	t.Parallel()
	priv, err := seal.NewPrivateKey(seq(0x20, 32))
	if err != nil {
		t.Fatal(err)
	}
	pk := priv.PublicKey()
	if s := sha256.Sum256(pk.Bytes()); hex.EncodeToString(s[:]) != "a1f324bc0701f1234fbba7b11901023b3644f3bb8c6eb4ee4368d7e859eb6228" {
		t.Errorf("pub sha-256 %x", s)
	}
	if tp := seal.Thumbprint(pk); tp != "Y9DXiNG2SUvmblSMOCoX01QbQGRDhRBL2Eh_oy0euD0" {
		t.Errorf("thumbprint %s", tp)
	}
	ss, enc, err := Encapsulate(pk, seq(0x60, 64))
	if err != nil {
		t.Fatal(err)
	}
	if s := sha256.Sum256(enc); len(enc) != 1120 || hex.EncodeToString(s[:]) != "5dbfdca15841e360beb93e4cfc5fa9ea55cfced56ccbe0bdd7784dee6f7aaa2e" {
		t.Errorf("enc %d bytes, sha-256 %x", len(enc), s)
	}
	if got := hex.EncodeToString(enc[1088:]); got != "493e82fc74464a59268817623d2053c5eb8e2cc4a988b4fee179ec6b010d531d" {
		t.Errorf("ct_X %s", got)
	}
	if got := hex.EncodeToString(ss); got != "6a1ad02b1952c1851b95ff6ae0644ac70737bf0f5527b43bf5f5638866284a24" {
		t.Errorf("shared secret %s", got)
	}
}
