package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/middle-management/patchlog/internal/client"
	"github.com/middle-management/patchlog/internal/client/clienttest"
)

// schema import mints its own grant from a key file (--grant-key-file and
// --grant-block), as an init container holding only a seed does, against
// a server that checks grants.
func TestSchemaImportGrantKeyFile(t *testing.T) {
	t.Parallel()
	s := clienttest.New(t, clienttest.Options{Auth: true, RealClock: true})
	ctx := context.Background()
	k := clienttest.NewKey("deploy")
	if _, err := s.Client(t, client.WithBearer(s.OperatorGrant(t, "schemas"))).CreateNamespace(ctx, "schemas", map[string]any{"keys": []any{k.Entry("*")}}); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	keyFile := filepath.Join(dir, "seed.hex")
	if err := os.WriteFile(keyFile, []byte(hex.EncodeToString(k.Priv.Seed())+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(dir, "layout.schema.json")
	if err := os.WriteFile(src, []byte(`{"type":"object","properties":{"title":{"type":"string"}}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	block := `{"kid":"deploy","sub":"svc:deploy","ns":["schemas"],"can":["read","create","append"]}`
	run := func(args ...string) (int, string, string) {
		var out, errb bytes.Buffer
		code := command(t, append([]string{"schema", "import", "--api", s.URL, "--ns", "schemas", "--json"}, args...)...).(*schemaImportCmd).importSchemas(ctx, &out, &errb)
		return code, out.String(), errb.String()
	}

	code, out, errs := run("--grant-key-file", keyFile, "--grant-block", block, "--name", "layout-v1", src)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errs)
	}
	var res struct{ Written bool }
	if err := json.Unmarshal([]byte(out), &res); err != nil || !res.Written {
		t.Fatalf("not written: %v %s", err, out)
	}
	if h, err := s.Client(t, client.WithBearer(k.Grant(t, s.Now(), "u", []string{"schemas"}, []string{"read"}))).Head(ctx, "schemas", "layout-v1"); err != nil || h.State != client.Live {
		t.Fatalf("schemas/layout-v1: %+v %v", h, err)
	}

	// Without a key file the server refuses the write; with --bearer as
	// well, the flags are exclusive.
	if code, _, errs := run("--name", "layout-v2", src); code == 0 || !strings.Contains(errs, "401") {
		t.Errorf("no grant: exit %d: %s", code, errs)
	}
	if code, _, errs := run("--bearer", "x", "--grant-key-file", keyFile, "--grant-block", block, src); code != 2 || !strings.Contains(errs, "exclusive") {
		t.Errorf("--bearer with --grant-key-file: exit %d: %s", code, errs)
	}
}
