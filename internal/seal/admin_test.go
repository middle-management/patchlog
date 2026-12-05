package seal

import (
	"crypto"
	"crypto/ed25519"
	"crypto/sha256"

	"github.com/middle-management/patchlog/internal/sig"
)

// testAdmin is a keyring admin's signing key for these tests, derived from
// priv's seed as xwingtest.Admin derives it (which these tests can't
// import).
func testAdmin(priv *PrivateKey) crypto.Signer {
	s := sha256.Sum256(append([]byte("patchlog-test-admin\n"), priv.Bytes()...))
	return ed25519.NewKeyFromSeed(s[:])
}

// testAdminPub is testAdmin(priv)'s public key.
func testAdminPub(priv *PrivateKey) sig.PublicKey {
	pub, err := sig.PublicOf(testAdmin(priv))
	if err != nil {
		panic(err)
	}
	return pub
}
