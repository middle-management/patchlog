package client_test

import (
	"context"
	"testing"

	"github.com/middle-management/patchlog/internal/client"
	"github.com/middle-management/patchlog/internal/client/clienttest"
)

// Spec v0.93 TOOLS §11: the revision found before rebasing must be
// written by the client's own principal as §7.2's lookup judges it. Under
// grants, an entry without a grant (written while authentication was
// disabled) is no one's, though its author names the grant's sub: the
// client rebases and writes its set.
func TestV093LandedUnderGrantsNeedsGrant(t *testing.T) {
	t.Parallel()
	s := clienttest.New(t, clienttest.Options{})
	ctx := context.Background()
	dev := s.Client(t, client.WithAuthor("alice"))
	if _, err := dev.CreateNamespace(ctx, "hot", map[string]any{"read": "public"}); err != nil {
		t.Fatal(err)
	}
	g, err := dev.CreateDoc(ctx, "hot", "n", map[string]any{"items": []any{}})
	if err != nil {
		t.Fatal(err)
	}
	add := []any{map[string]any{"op": "add", "path": "/items/-", "value": "x"}}
	r, err := dev.Append(ctx, "hot", "n", g.ID, add)
	if err != nil {
		t.Fatal(err)
	}
	k := clienttest.NewKey("k")
	// The dev server behind takes the write as X-Author bob's.
	c, err := client.New(s.AuthProxy(t, "grants"), client.WithAuthor("bob"), client.WithBearer(k.Grant(t, s.Now(), "alice", []string{"hot"}, []string{"append"})))
	if err != nil {
		t.Fatal(err)
	}
	got, err := c.AppendLatest(ctx, "hot", "n", g.ID, client.Backoff{}, func(string) (any, error) { return add, nil })
	if err != nil {
		t.Fatal(err)
	}
	if got.ID == r.ID || got.Status != 201 {
		t.Fatalf("%+v: took the grantless entry %s for its own", got, r.ID)
	}
}
