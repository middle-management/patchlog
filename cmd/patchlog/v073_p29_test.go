package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/middle-management/patchlog/internal/client"
	"github.com/middle-management/patchlog/internal/client/clienttest"
	"github.com/middle-management/patchlog/internal/jsonv"
	"github.com/middle-management/patchlog/internal/keystore"
	"github.com/middle-management/patchlog/internal/seal"
	"github.com/middle-management/patchlog/internal/seal/xwingtest"
)

// P29, ENC-12 (§E.3.2, v0.93): the tools' -trusted-signer flags name the
// keyring admins, by their public signing keys, trusted to distribute
// keys, for one namespace (NS=FILE) or every namespace of the deployment.
// A tool opens and seals only under an entry signed by one of them: an
// entry signed by another key gives it nothing to read or write with.
func TestV073P29TrustedSignerFlags(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	ks, err := keystore.New(keystore.Generate())
	if err != nil {
		t.Fatal(err)
	}
	s := clienttest.New(t, clienttest.Options{KeyStore: ks})
	c := s.Client(t, client.WithAuthor("admin"))
	if _, err := c.CreateNamespace(ctx, "e", map[string]any{"encryption": map[string]any{"level": "e2e"}}); err != nil {
		t.Fatal(err)
	}
	_, admin, _ := seal.GenerateRecipient()
	_, evil, _ := seal.GenerateRecipient()
	_, w, _ := seal.GenerateRecipient()
	ax := c.E2E(admin).WithAdmin(xwingtest.Admin(admin))
	if _, err := ax.InitKeyring(ctx, "e"); err != nil {
		t.Fatal(err)
	}
	kr, head, err := ax.Keyring(ctx, "e")
	if err != nil {
		t.Fatal(err)
	}
	if err := kr.Add(xwingtest.Admin(evil), w.PublicKey(), "e#1", seal.NewKey()); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Append(ctx, "e", client.KeyringName, head, []any{map[string]any{"op": "replace", "path": "", "value": kr.Value()}}); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	write := func(name string, jwk map[string]any) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, jsonv.Canonical(jwk), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	af, ef := write("admin.jwk", xwingtest.AdminPub(admin).JWK()), write("evil.jwk", xwingtest.AdminPub(evil).JWK())
	tool := func(args ...string) *client.E2E {
		t.Helper()
		tf := &toolArgs{}
		parseArgs(t, tf, append([]string{"--api", s.URL, "--author", "w"}, args...)...)
		return tf.client().E2E(w)
	}
	strict := tool("-trusted-signer", af)
	if _, err := strict.Key(ctx, "e#1"); !errors.Is(err, client.ErrUntrustedKey) {
		t.Fatalf("an entry signed by a key not trusted opens: %v", err)
	}
	if _, err := strict.CreateDocSealed(ctx, "e", "a", map[string]any{"n": 1.0}); !errors.Is(err, client.ErrUntrustedKey) {
		t.Fatalf("sealing under an entry signed by a key not trusted: %v", err)
	}
	if _, err := tool().CreateDocSealed(ctx, "e", "b", map[string]any{"n": 1.0}); err == nil {
		t.Fatal("sealed with no -trusted-signer")
	}
	if _, err := tool("-trusted-signer", ef).CreateDocSealed(ctx, "e", "c", map[string]any{"n": 1.0}); err != nil {
		t.Fatalf("with the signer trusted: %v", err)
	}
	if _, err := tool("-trusted-signer", "e="+ef).CreateDocSealed(ctx, "e", "d", map[string]any{"n": 1.0}); err != nil {
		t.Fatalf("with the signer trusted for e: %v", err)
	}
	if _, err := tool("-trusted-signer", "other="+ef).Key(ctx, "e#1"); !errors.Is(err, client.ErrUntrustedKey) {
		t.Fatalf("a signer trusted for another namespace: %v", err)
	}
	kf := &keyringArgs{TrustedSigner: []string{filepath.Join(dir, "missing")}}
	if _, err := kf.options(); err == nil {
		t.Fatal("a missing -trusted-signer file")
	}
	kf = &keyringArgs{TrustedSigner: []string{write("x.jwk", seal.RecipientJWK(w.PublicKey()))}}
	if _, err := kf.options(); err == nil {
		t.Fatal("an X-Wing key taken as a signing key")
	}
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}
