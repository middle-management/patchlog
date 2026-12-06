package client_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"testing"

	"github.com/middle-management/patchlog/internal/client"
	"github.com/middle-management/patchlog/internal/client/clienttest"
	"github.com/middle-management/patchlog/internal/seal"
	"github.com/middle-management/patchlog/internal/seal/xwingtest"
)

// rewriteKeys returns a transport that passes the keys of every 200 answer
// of POST /ns/{ns}/keys through edit.
func rewriteKeys(t *testing.T, ns string, edit func(m map[string]any)) http.RoundTripper {
	base := http.DefaultTransport.(*http.Transport).Clone()
	return roundTrip(func(req *http.Request) (*http.Response, error) {
		res, err := base.RoundTrip(req)
		if err != nil || req.URL.Path != "/ns/"+ns+"/keys" || res.StatusCode != 200 {
			return res, err
		}
		b, _ := io.ReadAll(res.Body)
		res.Body.Close()
		var a map[string]any
		if err := json.Unmarshal(b, &a); err != nil {
			t.Errorf("keys answer: %v", err)
		}
		for _, x := range a["keys"].([]any) {
			edit(x.(map[string]any))
		}
		b, _ = json.Marshal(a)
		res.Body = io.NopCloser(bytes.NewReader(b))
		res.ContentLength = int64(len(b))
		res.Header.Del("Content-Length")
		return res, nil
	})
}

// W1X (§E.2.3, §E.3.2): a relayed entry the reader can't open is no
// reason to stop before the keyring. The relay is played by the transport.
func TestW1XRelayedEntryThatDoesntOpen(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := clienttest.New(t, clienttest.Options{Auth: true, KeyStore: keyStore(t)})
	k := clienttest.NewKey("k")
	must(s.Client(t, client.WithBearer(s.OperatorGrant(t, "secret"))).CreateNamespace(ctx, "secret",
		map[string]any{"read": "grant", "keys": []any{k.Entry("*")}, "encryption": map[string]any{"level": "e2e"}}))
	aJWK, aPriv, _ := seal.GenerateRecipient()
	rJWK, rPriv, _ := seal.GenerateRecipient()
	admin := s.Client(t, client.WithBearer(k.Grant(t, s.Now(), "user:a", []string{"secret"}, []string{"read", "create", "append", "config"}, map[string]any{"enc": aJWK})))
	ax := admin.E2E(aPriv).WithAdmin(xwingtest.Admin(aPriv))
	must(ax.InitKeyring(ctx, "secret", rPriv.PublicKey()))
	must(ax.CreateDocSealed(ctx, "secret", "p", map[string]any{"n": 1.0}))
	kr, _, err := ax.Keyring(ctx, "secret")
	if err != nil {
		t.Fatal(err)
	}
	kid := seal.Kid("secret", kr.Current("secret"))
	ke, err := ax.Key(ctx, kid)
	if err != nil {
		t.Fatal(err)
	}
	readerGrant := k.Grant(t, s.Now(), "user:r", []string{"secret"}, []string{"read"}, map[string]any{"enc": rJWK})

	// A relayed entry that doesn't open: the keyring, which this reader may
	// read, still gives the key, from an admin it knows.
	broken := rewriteKeys(t, "secret", func(m map[string]any) {
		w, _ := base64.RawURLEncoding.DecodeString(m["wrapped"].(string))
		w[len(w)-1] ^= 1
		m["wrapped"] = base64.RawURLEncoding.EncodeToString(w)
	})
	bad := s.Client(t, client.WithBearer(readerGrant), client.WithHTTPClient(&http.Client{Transport: broken}))
	if k, err := bad.E2E(rPriv).WithAdmin(xwingtest.Admin(rPriv)).WithTrusted("", xwingtest.AdminPub(aPriv)).Key(ctx, kid); err != nil || !bytes.Equal(k, ke) {
		t.Fatalf("relayed entry that doesn't open, keyring readable: %v", err)
	}
}
