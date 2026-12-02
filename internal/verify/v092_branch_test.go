package verify_test

import (
	"context"
	"testing"

	"github.com/middle-management/patchlog/internal/client"
	"github.com/middle-management/patchlog/internal/client/clienttest"
	"github.com/middle-management/patchlog/internal/verify"
)

// Spec v0.92 §5, §7.4 (STO-3, scenario 109): a purged branch's branch
// entry in its base is the base's, its name, at and target included, and
// kept while the base is: the base's log still serves it, and its chain
// verifies.
func TestV092PurgedBranchEntryStaysTheBase(t *testing.T) {
	t.Parallel()
	s := clienttest.New(t, clienttest.Options{})
	ctx := context.Background()
	c := s.Client(t, client.WithAuthor("ed"))
	if _, err := c.CreateNamespace(ctx, "docs", map[string]any{"read": "public"}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.CreateDoc(ctx, "docs", "a", map[string]any{"v": 1}); err != nil {
		t.Fatal(err)
	}
	br, err := c.CreateBranch(ctx, "docs", client.BranchRequest{Name: "d-1"})
	if err != nil {
		t.Fatal(err)
	}
	bh, err := c.NSHead(ctx, "d-1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.PatchConfig(ctx, "d-1", bh.Config, []any{map[string]any{"op": "add", "path": "/frozen", "value": true}}); err != nil {
		t.Fatal(err)
	}
	if bh, err = c.NSHead(ctx, "d-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.PurgeNamespace(ctx, "d-1", bh.ID); err != nil {
		t.Fatal(err)
	}
	h, err := c.NSHead(ctx, "docs")
	if err != nil {
		t.Fatal(err)
	}
	entries, _, err := c.NSLog(ctx, "docs", h.ID, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verify.VerifyNSChain(entries, ""); err != nil {
		t.Fatalf("docs' chain: %v", err)
	}
	for _, e := range entries {
		if e.Kind == "branch" && e.Name == "d-1" && e.Target == br.Config && e.At != "" {
			return
		}
	}
	t.Fatalf("no branch entry for d-1 with target %s in %+v", br.Config, entries)
}
