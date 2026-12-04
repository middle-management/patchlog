package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// --names keys that are relative paths resolve against the map file's
// directory, to the URLs the import fetches the documents by.
func TestSchemaImportNamesFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "schemas", "defs"), 0o755)
	os.MkdirAll(filepath.Join(dir, "maps"), 0o755)
	os.WriteFile(filepath.Join(dir, "schemas", "root.json"), []byte(`{"properties":{"n":{"$ref":"defs/num.json#/$defs/n"}}}`), 0o644)
	os.WriteFile(filepath.Join(dir, "schemas", "defs", "num.json"), []byte(`{"$defs":{"n":{"type":"number"}}}`), 0o644)
	names := filepath.Join(dir, "maps", "names.json")
	os.WriteFile(names, []byte(`{"../schemas/defs/num.json": "numbers", "`+filepath.ToSlash(filepath.Join(dir, "schemas", "root.json"))+`": "top"}`), 0o644)

	run := func(args ...string) (int, string, string) {
		var out, errb bytes.Buffer
		code := command(t, append([]string{"schema", "import", "--ns", "schemas", "--dry-run", "--json"}, args...)...).(*schemaImportCmd).importSchemas(context.Background(), &out, &errb)
		return code, out.String(), errb.String()
	}
	code, out, errs := run("--names", names, "--strict-names", filepath.Join(dir, "schemas", "root.json"))
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errs)
	}
	var res struct {
		Entries  []struct{ Source, Resource string }
		Warnings []string
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if len(res.Entries) != 2 || res.Entries[0].Resource != "numbers" || res.Entries[1].Resource != "top" || len(res.Warnings) != 0 {
		t.Errorf("%s", out)
	}

	// Unmapped with --strict-names.
	partial := filepath.Join(dir, "maps", "partial.json")
	os.WriteFile(partial, []byte(`{"../schemas/root.json": "top"}`), 0o644)
	if code, _, errs := run("--names", partial, "--strict-names", filepath.Join(dir, "schemas", "root.json")); code != 1 || !strings.Contains(errs, "num.json") {
		t.Errorf("--strict-names: exit %d: %s", code, errs)
	}
	// A bad map file.
	bad := filepath.Join(dir, "maps", "bad.json")
	os.WriteFile(bad, []byte(`{"a.json": 1}`), 0o644)
	if code, _, errs := run("--names", bad, filepath.Join(dir, "schemas", "root.json")); code != 2 || !strings.Contains(errs, "not a string") {
		t.Errorf("bad map: exit %d: %s", code, errs)
	}
}
