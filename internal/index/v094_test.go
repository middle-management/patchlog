package index_test

import (
	"context"
	"net/url"
	"path/filepath"
	"testing"
	"time"

	"github.com/middle-management/patchlog/internal/client"
	"github.com/middle-management/patchlog/internal/client/clienttest"
)

// Spec v0.94 §6.2, §7, SERVICES §A.4 (Grant scope scenario 131): a query
// of a public namespace ignores the grant, so a bearer for another
// deployment, one that doesn't decode and one over rulesPerGrant get the
// public answer, at a query and at /_refs alike, none of the grant's shape
// errors.
func TestV094PublicIgnoresGrantShape(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := clienttest.New(t, clienttest.Options{Auth: true, LongPoll: 150 * time.Millisecond})
	admin := clienttest.NewKey("admin")
	must(s.Client(t, client.WithBearer(s.OperatorGrant(t, "pub"))).CreateNamespace(ctx, "pub",
		map[string]any{"read": "public", "keys": []any{admin.Entry("*")}}))
	root := s.Client(t, client.WithBearer(admin.Grant(t, s.Now(), "user:root", []string{"pub"}, []string{"read", "create"})))
	must(root.CreateDoc(ctx, "pub", "a", map[string]any{"title": "x"}))
	x := startSvc(t, s.Client(t), svcOpts{db: filepath.Join(t.TempDir(), "i.db"), ns: []string{"pub"}, untyped: true, now: s.Now})
	x.caughtUp("pub")
	var many []any
	for i := 0; i < 40; i++ {
		many = append(many, map[string]any{"op": "test", "path": "/resource", "schema": map[string]any{"type": "string"}})
	}
	refs := "/_refs?to=" + url.QueryEscape("/r/pub/a")
	want, wantRefs := x.raw("/pub?q=x", "").status, x.raw(refs, "").status
	if want == 401 || want == 413 {
		t.Fatalf("without a grant: %d", want)
	}
	for name, tok := range map[string]string{
		"another deployment": admin.Grant(t, s.Now(), "user:bob", []string{"pub"}, []string{"read"}, map[string]any{"aud": "https://other.example"}),
		"over rulesPerGrant": admin.Grant(t, s.Now(), "user:bob", []string{"pub"}, []string{"read"}, map[string]any{"rules": many}),
		"not a grant":        "garbage",
	} {
		if r := x.raw("/pub?q=x", tok); r.status != want {
			t.Errorf("query, %s: %d %v, want %d as without one", name, r.status, r.body, want)
		}
		if r := x.raw(refs, tok); r.status != wantRefs {
			t.Errorf("/_refs, %s: %d %v, want %d as without one", name, r.status, r.body, wantRefs)
		}
	}
}
