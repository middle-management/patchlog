package seal

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

// v0.93, §G.5.1.1, §12.10 (CONFORMANCE 88): a reader opens no recipient of
// another suite. A sealed bundle whose only recipient names the suite
// before v0.93 opens nothing for the holder of the matching thumbprint and
// reads no line.
func TestV093OtherSuiteRecipientNotOpened(t *testing.T) {
	t.Parallel()
	_, priv, _ := GenerateRecipient()
	var buf bytes.Buffer
	w, err := NewBundleWriter(&buf, []*PublicKey{priv.PublicKey()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte(`{"authors":false,"bundle":1,"origin":"https://cms.example"}` + "\n")); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	old := strings.Replace(buf.String(), Suite, "hpke-base-0x0020-0x0001-0x0002", 1)
	if old == buf.String() {
		t.Fatal("no suite to replace")
	}
	r, err := OpenBundle(strings.NewReader(old), priv)
	if !errors.Is(err, ErrNotRecipient) || r != nil {
		t.Fatalf("a recipient of the suite before v0.93: %v", err)
	}
	if _, err := OpenBundle(&buf, priv); err != nil {
		t.Fatal(err)
	}
}
