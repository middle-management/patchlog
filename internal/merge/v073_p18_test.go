package merge_test

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/middle-management/patchlog/internal/client"
	"github.com/middle-management/patchlog/internal/merge"
	"github.com/middle-management/patchlog/internal/seal"
	"github.com/middle-management/patchlog/internal/seal/xwingtest"
	"github.com/middle-management/patchlog/internal/sig"
)

// P18 review: a reader of the old e2e branch's newest epoch whose public
// key the rebasing view doesn't know isn't dropped silently (§F.8.1,
// §E.3.2). Rebase reports it in DroppedReaders; with Switch it stops
// before replaying (ErrReadersDropped), so the old branch stays in use.
// Run again with the reader as a SuccessorReader (not a sender), the
// rebase resumes, wraps the successor's key for it, and switches.
func TestV073RebaseKeepsOldBranchReaders(t *testing.T) {
	t.Parallel()
	e := newE3(t, map[string]any{"encryption": map[string]any{"level": "e2e"}})
	_, reader, err := seal.GenerateRecipient()
	noErr(t, err)
	tp := seal.Thumbprint(reader.PublicKey())
	must(e.c.CreateBranch(ctx, "m", client.BranchRequest{Name: "r7"}))
	must(e.x.InitKeyring(ctx, "r7", reader.PublicKey()))
	e.append("r7", "derby", op("replace", "/score", "1-0"))

	// Without Switch: reported, nothing refused.
	res, err := merge.Rebase(ctx, e.c, merge.RebaseOptions{Branch: "r7", New: "r7a", Plan: merge.Options{E2E: e.x}})
	noErr(t, err)
	if len(res.DroppedReaders) != 1 || res.DroppedReaders[0] != tp || res.FirstResult == nil {
		t.Fatalf("rebase without switch: %+v", res)
	}

	// With Switch: refused before the replay, the old branch not frozen.
	res, err = merge.Rebase(ctx, e.c, merge.RebaseOptions{Branch: "r7", New: "r7b", Switch: true, Plan: merge.Options{E2E: e.x}})
	if !errors.Is(err, merge.ErrReadersDropped) || res == nil || res.Switched || res.First != nil ||
		len(res.DroppedReaders) != 1 || res.DroppedReaders[0] != tp || !strings.Contains(err.Error(), tp) {
		t.Fatalf("switch dropping a reader: %+v, %v", res, err)
	}
	if p := must(e.c.NSDoc(ctx, "r7", must(e.c.NSHead(ctx, "r7")).ID)); p.Value["frozen"] != nil {
		t.Fatalf("the old branch was frozen: %v", p.Value)
	}

	// Resumed with the reader named: its key is added, and the switch goes on.
	res, err = merge.Rebase(ctx, e.c, merge.RebaseOptions{Branch: "r7", New: "r7b", Switch: true, Plan: merge.Options{E2E: e.x},
		SuccessorReaders: []*seal.PublicKey{reader.PublicKey()}})
	noErr(t, err)
	if !res.Switched || res.Created || len(res.DroppedReaders) != 0 {
		t.Fatalf("resumed rebase: %+v", res)
	}
	kr, _ := must2(e.x.Keyring(ctx, "r7b"))
	key := must(kr.EpochKey(reader, seal.Kid("r7b", kr.Current("r7b")), []sig.PublicKey{xwingtest.AdminPub(e.priv)}))
	if !bytes.Equal(key, must(e.x.Key(ctx, seal.Kid("r7b", kr.Current("r7b"))))) {
		t.Fatal("the reader's entry holds another key")
	}
	sameDoc(t, e.doc("r7b", "derby"), map[string]any{"title": "Derby", "score": "1-0"})

	// Named from the start, a new successor gets the reader at once.
	res, err = merge.Rebase(ctx, e.c, merge.RebaseOptions{Branch: "r7b", New: "r7c", Switch: true, Plan: merge.Options{E2E: e.x},
		SuccessorReaders: []*seal.PublicKey{reader.PublicKey()}})
	noErr(t, err)
	if !res.Switched || len(res.DroppedReaders) != 0 {
		t.Fatalf("rebase naming the reader: %+v", res)
	}
}
