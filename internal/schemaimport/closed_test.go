package schemaimport_test

import (
	"context"
	"strings"
	"testing"

	"github.com/middle-management/patchlog/internal/client"
	"github.com/middle-management/patchlog/internal/client/clienttest"
	"github.com/middle-management/patchlog/internal/jsonv"
	"github.com/middle-management/patchlog/internal/pointer"
	"github.com/middle-management/patchlog/internal/schemaimport"
)

func planFiles(t *testing.T, files map[string]string, root string, opt schemaimport.Options) *schemaimport.Result {
	t.Helper()
	opt.NS = "schemas"
	opt.Files = map[string][]byte{}
	for n, b := range files {
		opt.Files[n] = []byte(b)
	}
	res, err := schemaimport.Plan(context.Background(), nil, []string{schemaimport.FileURL(root).String()}, opt)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func has(v any, ptr string) bool {
	_, ok := pointer.Get(v, pointer.MustParse(ptr))
	return ok
}

func warned(res *schemaimport.Result, sub string) bool {
	for _, w := range res.Warnings {
		if strings.Contains(w, sub) {
			return true
		}
	}
	return false
}

func TestSourceKept(t *testing.T) {
	t.Parallel()
	res := planFiles(t, map[string]string{
		"blueprints/door.json": `{"$id":"https://doors.example/blueprints/door","type":"object"}`,
		"plain.json":           `{"$id":"file:///upload/plain.json","type":"object"}`,
		"d4.json":              `{"$schema":"http://json-schema.org/draft-04/schema#","id":"http://old.example/d4#"}`,
	}, "blueprints/door.json", schemaimport.Options{})
	c := res.Resources[0].Content
	if get(t, c, "/x-source") != "blueprints/door.json" || get(t, c, "/x-source-id") != "https://doors.example/blueprints/door" {
		t.Errorf("%s", jsonv.Canonical(c))
	}
	if _, ok := pointer.Get(c, pointer.MustParse("/$id")); ok {
		t.Error("$id kept")
	}
	res = planFiles(t, map[string]string{
		"plain.json": `{"$id":"file:///upload/plain.json","type":"object"}`,
	}, "plain.json", schemaimport.Options{})
	if c := res.Resources[0].Content; get(t, c, "/x-source") != "plain.json" || has(c, "/x-source-id") {
		t.Errorf("%s", jsonv.Canonical(c))
	}
	// A draft-04 id counts too; and the source of an imported dependency is kept.
	res = planFiles(t, map[string]string{
		"main.json": `{"properties":{"o":{"$ref":"d4.json"}}}`,
		"d4.json":   `{"$schema":"http://json-schema.org/draft-04/schema#","id":"http://old.example/d4#"}`,
	}, "main.json", schemaimport.Options{})
	d4 := byName(t, res, "d4").Content
	if get(t, d4, "/x-source") != "d4.json" || get(t, d4, "/x-source-id") != "http://old.example/d4#" {
		t.Errorf("%s", jsonv.Canonical(d4))
	}
}

// A closed blueprint imported with the tool can type documents as it is,
// since validation leaves out $schema and a fresh $nonce (§6.2 step 5, spec
// v0.36); an invalid one still fails; re-running is a no-op.
func TestImportClosedBlueprintEndToEnd(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := clienttest.New(t, clienttest.Options{})
	c := s.Client(t, client.WithAuthor("importer"))
	for _, ns := range []string{"schemas", "docs"} {
		if _, err := c.CreateNamespace(ctx, ns, map[string]any{"read": "public"}); err != nil {
			t.Fatal(err)
		}
	}
	files := map[string][]byte{
		"door.json": []byte(`{
		  "$schema": "http://json-schema.org/draft-07/schema#",
		  "$id": "https://doors.example/blueprints/door.json",
		  "$ref": "#/definitions/Door",
		  "definitions": { "Door": { "type": "object", "required": ["height"],
		    "properties": { "height": { "type": "integer", "minimum": 1 } },
		    "additionalProperties": false } }
		}`),
	}
	src := []string{schemaimport.FileURL("door.json").String()}
	opt := schemaimport.Options{NS: "schemas", Files: files, NoDisk: true}
	res, err := schemaimport.Plan(ctx, c, src, opt)
	if err != nil {
		t.Fatal(err)
	}
	if err := res.Write(ctx, c); err != nil {
		t.Fatal(err)
	}
	r := res.Resources[0]
	if get(t, r.Content, "/x-source") != "door.json" || get(t, r.Content, "/x-source-id") != "https://doors.example/blueprints/door.json" {
		t.Errorf("%s", jsonv.Canonical(r.Content))
	}
	path := r.Path("schemas")
	if _, err := c.CreateDoc(ctx, "docs", "front", map[string]any{"$schema": path, "height": 200, "$nonce": "abcdefghijklmnopqrstuvwxyz"}); err != nil {
		t.Fatalf("typed document: %v", err)
	}
	_, err = c.CreateDoc(ctx, "docs", "bad", map[string]any{"$schema": path, "height": 0})
	if ae, ok := client.AsAPIError(err); !ok || ae.Status != 422 || ae.Code != "invalid" {
		t.Fatalf("invalid document: %v", err)
	}
	_, err = c.CreateDoc(ctx, "docs", "extra", map[string]any{"$schema": path, "height": 2, "color": "red"})
	if ae, ok := client.AsAPIError(err); !ok || ae.Status != 422 {
		t.Fatalf("closedness lost: %v", err)
	}
	again, err := schemaimport.Plan(ctx, c, src, opt)
	if err != nil {
		t.Fatal(err)
	}
	if again.Changed() || again.Resources[0].ID != r.ID {
		t.Fatalf("re-run: changed=%v id %s want %s", again.Changed(), again.Resources[0].ID, r.ID)
	}

	// A $nonce not of the fresh-nonce form is data, and the closed schema
	// refuses it.
	_, err = c.CreateDoc(ctx, "docs", "nonce", map[string]any{"$schema": path, "height": 2, "$nonce": "x"})
	if ae, ok := client.AsAPIError(err); !ok || ae.Status != 422 {
		t.Fatalf("$nonce of another form: %v", err)
	}
}
