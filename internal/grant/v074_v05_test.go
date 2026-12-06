package grant

import (
	"crypto/ed25519"
	"strings"
	"testing"
)

// GRANTS-1 (§C.8, CONFORMANCE Grant scope 52): only Biscuit's version 1
// payload verifies. A block correctly signed over the version 0 payload,
// which doesn't bind the previous signature, makes the token invalid.
func TestV074BearerVersion0Refused(t *testing.T) {
	f := newFixture(t, nil)
	m := mustMint(t, f, nil)
	n, err := m.Narrow(map[string]any{"can": []string{"read"}, "via": "svc:x"})
	if err != nil {
		t.Fatal(err)
	}
	// The v1 token verifies.
	if _, err := Verify(decodeOK(t, n.Encode()), f.env()); err != nil {
		t.Fatal(err)
	}

	// The narrowing block re-signed over the version 0 payload by the
	// authority block's next key: a valid signature for that payload.
	b0 := n.c.blocks[0]
	sb := n.c.blocks[1]
	sb.sig = ed25519.Sign(m.proof, v0Payload(sb))
	_, err = Decode(b64tok(p38Container([][]byte{b0.encode(), encodeV0(sb)}, n.c.nextSecret)), 0)
	wantStatus(t, err, 401)
	if !strings.Contains(err.Error(), "version 1 payload") {
		t.Fatalf("refused for another reason: %v", err)
	}

	// The authority block signed over the version 0 payload by the
	// namespace key.
	a := m.c.blocks[0]
	a.sig = ed25519.Sign(f.priv, v0Payload(a))
	_, err = Decode(b64tok(p38Container([][]byte{encodeV0(a)}, m.c.nextSecret)), 0)
	wantStatus(t, err, 401)

	// The same authority block as a stored form (§C.3) doesn't parse.
	if _, err := ParseStoredBlock(encodeV0(a)); err == nil {
		t.Fatal("a stored v0 authority block parsed")
	}
}
