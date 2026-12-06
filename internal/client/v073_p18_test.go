package client_test

import (
	"context"
	"testing"

	"github.com/middle-management/patchlog/internal/client"
	"github.com/middle-management/patchlog/internal/client/clienttest"
	"github.com/middle-management/patchlog/internal/seal"
	"github.com/middle-management/patchlog/internal/seal/xwingtest"
)

// e2eAdminEnv is an e2e namespace "e" whose * key signs the grants, an
// admin view (its recipient key wraps the keyring) and a reader grant.
type e2eAdminEnv struct {
	s           *clienttest.Server
	k           clienttest.Key
	admin       *client.Client
	ax          *client.E2E
	adminPriv   *seal.PrivateKey
	readerJWK   map[string]any
	readerPriv  *seal.PrivateKey
	readerGrant string
	writerJWK   map[string]any
	writerPriv  *seal.PrivateKey
}

func newE2EAdminEnv(t *testing.T) *e2eAdminEnv {
	t.Helper()
	ctx := context.Background()
	s := clienttest.New(t, clienttest.Options{Auth: true, KeyStore: keyStore(t)})
	k := clienttest.NewKey("k")
	must(s.Client(t, client.WithBearer(s.OperatorGrant(t, "e"))).CreateNamespace(ctx, "e",
		map[string]any{"read": "grant", "keys": []any{k.Entry("*")}, "encryption": map[string]any{"level": "e2e"}}))
	v := &e2eAdminEnv{s: s, k: k}
	var aJWK map[string]any
	aJWK, v.adminPriv, _ = seal.GenerateRecipient()
	v.readerJWK, v.readerPriv, _ = seal.GenerateRecipient()
	v.writerJWK, v.writerPriv, _ = seal.GenerateRecipient()
	v.admin = s.Client(t, client.WithBearer(k.Grant(t, s.Now(), "user:a", []string{"e"}, []string{"read", "create", "append", "config"}, map[string]any{"enc": aJWK})))
	v.ax = v.admin.E2E(v.adminPriv).WithAdmin(xwingtest.Admin(v.adminPriv))
	v.readerGrant = k.Grant(t, s.Now(), "user:r", []string{"e"}, []string{"read"}, map[string]any{"enc": v.readerJWK})
	return v
}

// P18, ENC-11 (§E.3.2): the admin functions write the keyring document,
// each entry wrapped in HPKE auth mode under the view's own recipient
// key, which from names; a reader opens an entry only with that key's
// public key, given with WithSenders or WithKeyringSenders.
func TestV073E2EKeyringAdmin(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	v := newE2EAdminEnv(t)
	must(v.ax.InitKeyring(ctx, "e", v.readerPriv.PublicKey()))
	w := must(v.ax.CreateDocSealed(ctx, "e", "p", map[string]any{"n": 1.0}))
	kr, _ := must2(v.ax.Keyring(ctx, "e"))
	admin := xwingtest.AdminPub(v.adminPriv).Thumbprint()
	if len(kr.Entries) != 2 || kr.Current("e") != 1 {
		t.Fatalf("keyring %+v", kr)
	}
	for _, e := range kr.Entries {
		if e.From != admin || e.Kid != "e#1" {
			t.Fatalf("entry %+v", e)
		}
	}
	// The stored document is exactly the §E.3.2 form.
	_, d, err := v.admin.Load(ctx, "e", client.KeyringName)
	if err != nil {
		t.Fatal(err)
	}
	if m := d.Value.(map[string]any); len(m) != 1 || m["keys"] == nil {
		t.Fatalf("keyring document %v", m)
	}

	// A reader that doesn't know the admin's key can't open its entry.
	rc := v.s.Client(t, client.WithBearer(v.readerGrant))
	if _, err := rc.E2E(v.readerPriv).WithAdmin(xwingtest.Admin(v.readerPriv)).DocE2E(ctx, "e", "p", w.ID); err == nil {
		t.Fatal("an entry from an unknown sender opened")
	}
	if _, err := rc.E2E(v.readerPriv).WithAdmin(xwingtest.Admin(v.readerPriv)).WithTrusted("", xwingtest.AdminPub(v.adminPriv)).DocE2E(ctx, "e", "p", w.ID); err != nil {
		t.Fatalf("WithSenders: %v", err)
	}
	rc2 := v.s.Client(t, client.WithBearer(v.readerGrant), client.WithTrustedKeyringSigners("", xwingtest.AdminPub(v.adminPriv)))
	if _, err := rc2.E2E(v.readerPriv).WithAdmin(xwingtest.Admin(v.readerPriv)).DocE2E(ctx, "e", "p", w.ID); err != nil {
		t.Fatalf("WithKeyringSenders: %v", err)
	}
	// A relayed entry carries the admin's thumbprint as from.
	got := must(rc.FetchKeys(ctx, "e", nil, nil))
	if len(got) != 1 || got[0].From != admin || got[0].Wrapped.From != admin {
		t.Fatalf("relayed %+v", got)
	}

	// Adding a reader and rotating write the same form.
	must(v.ax.AddReader(ctx, "e", v.writerPriv.PublicKey(), false))
	e2 := must(v.ax.RotateEpoch(ctx, "e", v.writerPriv.PublicKey()))
	kr, _ = must2(v.ax.Keyring(ctx, "e"))
	if e2 != 2 || len(kr.Recipients("e#1")) != 3 || len(kr.Recipients("e#2")) != 2 {
		t.Fatalf("after rotation %v %v", kr.Recipients("e#1"), kr.Recipients("e#2"))
	}
	for _, e := range kr.Entries {
		if e.From != admin {
			t.Fatalf("entry %+v", e)
		}
	}
	// KeyringReaders: the keys the view knows that hold the newest epoch.
	readers := v.ax.WithReaders(v.writerPriv.PublicKey(), v.readerPriv.PublicKey()).KeyringReaders(kr)
	if len(readers) != 2 {
		t.Fatalf("readers of e#2: %d", len(readers))
	}
	// Administration needs the view's own recipient key.
	if _, err := v.admin.E2EKeys(nil).InitKeyring(ctx, "e"); err == nil {
		t.Fatal("InitKeyring without a recipient key")
	}
}
