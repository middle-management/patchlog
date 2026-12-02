package client_test

import (
	"context"
	"net/http"
	"sync/atomic"
	"testing"

	"github.com/middle-management/patchlog/internal/client"
	"github.com/middle-management/patchlog/internal/client/clienttest"
)

// Spec v0.92 §7.2, TOOLS §11 (scenario 115): past the retry window, a
// retry the server's lookup no longer reaches is a 412 naming the head the
// lost write made. Before rebasing, AppendLatest checks whether the log
// holds the id its patches produce on the head it sent: it does, so the
// write landed and isn't applied again. A 412 for a set that didn't land
// still rebases.
func TestV092AppendLatestLandedBefore412(t *testing.T) {
	t.Parallel()
	var stub atomic.Int32 // PATCHes still answered with stubHead's 412
	var stubHead atomic.Value
	var patches atomic.Int32 // PATCHes that reached the server
	s := clienttest.New(t, clienttest.Options{Wrap: func(h http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == "PATCH" && r.URL.Path == "/r/hot/n" {
				if stub.Add(-1) >= 0 {
					w.Header().Set("Content-Type", "application/json")
					w.Header().Set("Cache-Control", "no-store")
					w.WriteHeader(412)
					w.Write([]byte(`{"code":"stale","head":"` + stubHead.Load().(string) + `"}`))
					return
				}
				patches.Add(1)
			}
			h.ServeHTTP(w, r)
		})
	}})
	ctx := context.Background()
	c := s.Client(t, client.WithAuthor("alice"))
	if _, err := c.CreateNamespace(ctx, "hot", map[string]any{"read": "public"}); err != nil {
		t.Fatal(err)
	}
	g, err := c.CreateDoc(ctx, "hot", "n", map[string]any{"items": []any{}})
	if err != nil {
		t.Fatal(err)
	}
	add := []any{map[string]any{"op": "add", "path": "/items/-", "value": "x"}}
	// The write that landed, its answer lost.
	r, err := c.Append(ctx, "hot", "n", g.ID, add)
	if err != nil {
		t.Fatal(err)
	}
	// Its resend, past the lookup's reach: 412 { head: r }.
	stubHead.Store(r.ID)
	stub.Store(1)
	before := patches.Load()
	got, err := c.AppendLatest(ctx, "hot", "n", g.ID, client.Backoff{}, func(string) (any, error) { return add, nil })
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != r.ID || !got.Replayed() || patches.Load() != before {
		t.Fatalf("got %+v after %d more PATCHes, want %s found, none sent", got, patches.Load()-before, r.ID)
	}
	_, d, err := c.Load(ctx, "hot", "n")
	if err != nil {
		t.Fatal(err)
	}
	if items := d.Value.(map[string]any)["items"].([]any); len(items) != 1 {
		t.Fatalf("items %v, want the item once", items)
	}
	// Further back: the head moved on past r, which the log still holds.
	r2, err := c.Append(ctx, "hot", "n", r.ID, []any{map[string]any{"op": "add", "path": "/items/-", "value": "y"}})
	if err != nil {
		t.Fatal(err)
	}
	stubHead.Store(r2.ID)
	stub.Store(1)
	got, err = c.AppendLatest(ctx, "hot", "n", g.ID, client.Backoff{}, func(string) (any, error) { return add, nil })
	if err != nil || got.ID != r.ID {
		t.Fatalf("%+v %v, want %s found behind the head", got, err, r.ID)
	}
	// A set that didn't land rebases on the head the 412 names.
	stubHead.Store(r2.ID)
	stub.Store(1)
	z := []any{map[string]any{"op": "add", "path": "/items/-", "value": "z"}}
	got, err = c.AppendLatest(ctx, "hot", "n", g.ID, client.Backoff{}, func(string) (any, error) { return z, nil })
	if err != nil {
		t.Fatal(err)
	}
	if want, _ := client.ExpectedRevision(r2.ID, z); got.ID != want || got.Status != 201 {
		t.Fatalf("rebased: %+v, want %s written", got, want)
	}
}

// HeadAt reads a name's head as of a namespace revision (§7.4, v0.92).
func TestV092HeadAt(t *testing.T) {
	t.Parallel()
	s := clienttest.New(t, clienttest.Options{})
	ctx := context.Background()
	c := s.Client(t, client.WithAuthor("alice"))
	if _, err := c.CreateNamespace(ctx, "hot", map[string]any{"read": "public"}); err != nil {
		t.Fatal(err)
	}
	g, err := c.CreateDoc(ctx, "hot", "n", map[string]any{"v": 1})
	if err != nil {
		t.Fatal(err)
	}
	at := g.NSID
	d, err := c.Delete(ctx, "hot", "n", g.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		nsID, name string
		state      client.State
		id         string
	}{
		{at, "n", client.Live, g.ID},
		{d.NSID, "n", client.Tombstoned, d.ID},
		{at, "other", client.NotFound, ""},
	} {
		h, err := c.HeadAt(ctx, "hot", tc.nsID, tc.name)
		if err != nil || h.State != tc.state || h.ID != tc.id {
			t.Fatalf("%s at %s: %+v %v, want %s %s", tc.name, tc.nsID, h, err, tc.state, tc.id)
		}
	}
}

// Another writer's identical set on the same head has the same id: a
// 412 naming it isn't this client's write, which still goes in.
func TestV092AppendLatestOthersIdenticalSet(t *testing.T) {
	t.Parallel()
	s := clienttest.New(t, clienttest.Options{})
	ctx := context.Background()
	alice := s.Client(t, client.WithAuthor("alice"))
	bob := s.Client(t, client.WithAuthor("bob"))
	if _, err := alice.CreateNamespace(ctx, "hot", map[string]any{"read": "public"}); err != nil {
		t.Fatal(err)
	}
	g, err := alice.CreateDoc(ctx, "hot", "n", map[string]any{"items": []any{}})
	if err != nil {
		t.Fatal(err)
	}
	add := []any{map[string]any{"op": "add", "path": "/items/-", "value": "x"}}
	r, err := alice.Append(ctx, "hot", "n", g.ID, add)
	if err != nil {
		t.Fatal(err)
	}
	got, err := bob.AppendLatest(ctx, "hot", "n", g.ID, client.Backoff{}, func(string) (any, error) { return add, nil })
	if err != nil {
		t.Fatal(err)
	}
	if got.ID == r.ID || got.Status != 201 {
		t.Fatalf("bob's set: %+v, want written after alice's %s", got, r.ID)
	}
	_, d, err := bob.Load(ctx, "hot", "n")
	if err != nil {
		t.Fatal(err)
	}
	if items := d.Value.(map[string]any)["items"].([]any); len(items) != 2 {
		t.Fatalf("items %v, want both writers' x", items)
	}
}
