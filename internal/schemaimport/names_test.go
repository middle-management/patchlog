package schemaimport_test

import (
	"context"
	"reflect"
	"strings"
	"testing"

	"github.com/middle-management/patchlog/internal/client"
	"github.com/middle-management/patchlog/internal/client/clienttest"
	"github.com/middle-management/patchlog/internal/jsonv"
	"github.com/middle-management/patchlog/internal/schemaimport"
)

func fileKey(name string) string { return schemaimport.FileURL(name).String() }

// planFilesErr is planFiles returning the error.
func planFilesErr(files map[string]string, root string, opt schemaimport.Options) (*schemaimport.Result, error) {
	opt.NS = "schemas"
	opt.Files = map[string][]byte{}
	for n, b := range files {
		opt.Files[n] = []byte(b)
	}
	return schemaimport.Plan(context.Background(), nil, []string{fileKey(root)}, opt)
}

var chain = map[string]string{
	"root.json": `{"properties":{"d":{"$ref":"dep.json#/$defs/x"}}}`,
	"dep.json":  `{"$defs":{"x":{"type":"string"}}}`,
}

var cycle = map[string]string{
	"a.json": `{"properties":{"b":{"$ref":"b.json"}}}`,
	"b.json": `{"properties":{"a":{"$ref":"a.json"}}}`,
}

// A document reached only through $ref takes the name mapped for it, and
// the root's reference names that resource.
func TestNamesDependency(t *testing.T) {
	t.Parallel()
	res := planFiles(t, chain, "root.json", schemaimport.Options{Names: map[string]string{fileKey("dep.json"): "strings"}})
	dep, root := res.Resources[0], res.Resources[1]
	if dep.Name != "strings" || root.Name != "root" {
		t.Fatalf("names %s, %s", dep.Name, root.Name)
	}
	if got := get(t, root.Content, "/properties/d/$ref"); got != dep.Path("schemas")+"#/$defs/x" {
		t.Errorf("ref %v", got)
	}
	if len(res.Warnings) != 0 {
		t.Errorf("warnings %q", res.Warnings)
	}
}

// A cycle takes its primary's name; another member's mapped name is unused
// and reported.
func TestNamesCycle(t *testing.T) {
	t.Parallel()
	res := planFiles(t, cycle, "a.json", schemaimport.Options{Names: map[string]string{fileKey("a.json"): "alpha", fileKey("b.json"): "beta"}})
	if len(res.Resources) != 1 || res.Resources[0].Name != "alpha" {
		t.Fatalf("%+v", res.Entries)
	}
	if !warned(res, `name "beta" for `+fileKey("b.json")+" is unused") {
		t.Errorf("warnings %q", res.Warnings)
	}
}

// A derived name that collides with a mapped one gets a hash suffix.
func TestNamesDerivedCollision(t *testing.T) {
	t.Parallel()
	res := planFiles(t, chain, "root.json", schemaimport.Options{Names: map[string]string{fileKey("root.json"): "dep"}})
	dep, root := res.Resources[0], res.Resources[1]
	if root.Name != "dep" || !strings.HasPrefix(dep.Name, "dep-") || len(dep.Name) != len("dep-")+8 {
		t.Errorf("names %s, %s", root.Name, dep.Name)
	}
}

func TestNamesUnmatched(t *testing.T) {
	t.Parallel()
	res := planFiles(t, chain, "root.json", schemaimport.Options{Names: map[string]string{fileKey("dpe.json"): "typo"}})
	if !warned(res, `name "typo" for `+fileKey("dpe.json")+" is unused: the import fetched no such document") {
		t.Errorf("warnings %q", res.Warnings)
	}
}

func TestNamesErrors(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		opt  schemaimport.Options
		want []string
	}{
		{"collision", schemaimport.Options{Names: map[string]string{fileKey("root.json"): "same", fileKey("dep.json"): "same"}},
			[]string{fileKey("root.json"), fileKey("dep.json"), `both named "same"`}},
		{"collision with -name", schemaimport.Options{Name: "same", Names: map[string]string{fileKey("dep.json"): "same"}},
			[]string{fileKey("root.json"), fileKey("dep.json"), `both named "same"`}},
		{"invalid", schemaimport.Options{Names: map[string]string{fileKey("dep.json"): "Bad Name"}}, []string{`invalid resource name "Bad Name"`}},
		{"-name differs", schemaimport.Options{Name: "one", Names: map[string]string{fileKey("root.json"): "two"}}, []string{"differently"}},
		{"strict", schemaimport.Options{StrictNames: true, Names: map[string]string{fileKey("root.json"): "r"}}, []string{"strict names", fileKey("dep.json")}},
		{"strict, nothing mapped", schemaimport.Options{StrictNames: true}, []string{fileKey("dep.json") + ", " + fileKey("root.json")}},
	} {
		_, err := planFilesErr(chain, "root.json", tc.opt)
		for _, w := range tc.want {
			if err == nil || !strings.Contains(err.Error(), w) {
				t.Errorf("%s: %v, want %q", tc.name, err, w)
			}
		}
	}
	// -name and names agreeing on the root, and strict names satisfied.
	opt := schemaimport.Options{Name: "r", StrictNames: true, Names: map[string]string{fileKey("root.json"): "r", fileKey("dep.json"): "d"}}
	if _, err := planFilesErr(chain, "root.json", opt); err != nil {
		t.Errorf("agreeing names: %v", err)
	}
	// In a cycle, only the primary needs a name.
	opt = schemaimport.Options{StrictNames: true, Names: map[string]string{fileKey("a.json"): "a"}}
	if _, err := planFilesErr(cycle, "a.json", opt); err != nil {
		t.Errorf("strict cycle: %v", err)
	}
}

// Names are all a names map changes: mapping every resource to the name it
// would have got gives the same plan, and renaming changes a resource's
// name and the references to it, nothing else.
func TestNamesInvariant(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	fs := newFixtureServer(t)
	src := []string{fs.URL + "/a/root.json"}
	base, err := schemaimport.Plan(ctx, nil, src, schemaimport.Options{NS: "schemas"})
	if err != nil {
		t.Fatal(err)
	}
	if len(base.Bundled) == 0 {
		t.Fatal("the fixtures have no cycle")
	}
	same := map[string]string{}
	for _, r := range base.Resources {
		same[r.Sources[0]] = r.Name
	}
	mapped, err := schemaimport.Plan(ctx, nil, src, schemaimport.Options{NS: "schemas", Names: same, StrictNames: true})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(base, mapped) {
		t.Errorf("a names map of the derived names changed the plan:\n%+v\n%+v", base.Entries, mapped.Entries)
	}
	for i, r := range base.Resources {
		if !reflect.DeepEqual(r.WireItem(), mapped.Resources[i].WireItem()) {
			t.Errorf("%s: batch item differs", r.Name)
		}
	}

	// Renaming the root changes only its name.
	rootSrc := base.Resources[len(base.Resources)-1].Sources[0]
	renamed, err := schemaimport.Plan(ctx, nil, src, schemaimport.Options{NS: "schemas", Names: map[string]string{rootSrc: "person"}})
	if err != nil {
		t.Fatal(err)
	}
	for i, r := range base.Resources {
		got := renamed.Resources[i]
		want := r.Name
		if i == len(base.Resources)-1 {
			want = "person"
		}
		if got.Name != want || got.ID != r.ID || !jsonv.Equal(got.Content, r.Content) {
			t.Errorf("%s: renaming the root changed %s (%s, %s)", r.Name, got.Name, got.ID, r.ID)
		}
	}

	// Renaming a leaf keeps its id and content; its dependents' $refs name
	// the new resource.
	leaf := planFiles(t, chain, "root.json", schemaimport.Options{})
	ren := planFiles(t, chain, "root.json", schemaimport.Options{Names: map[string]string{fileKey("dep.json"): "leaf"}})
	if ren.Resources[0].ID != leaf.Resources[0].ID || !jsonv.Equal(ren.Resources[0].Content, leaf.Resources[0].Content) {
		t.Errorf("renaming the leaf changed it")
	}
	if got := get(t, ren.Resources[1].Content, "/properties/d/$ref"); got != "/r/schemas/leaf/rev/"+leaf.Resources[0].ID+"#/$defs/x" {
		t.Errorf("ref %v", got)
	}
}

// A format draft 2020-12 doesn't define becomes an x-format annotation; one
// it defines is kept; an existing x-format wins and format is dropped.
func TestCustomFormat(t *testing.T) {
	t.Parallel()
	res := planFiles(t, map[string]string{"x.json": `{
	  "$schema": "http://json-schema.org/draft-07/schema#",
	  "properties": {
	    "c": { "type": "string", "format": "color" },
	    "c2": { "type": "string", "format": "color" },
	    "d": { "type": "string", "format": "date-time" },
	    "e": { "type": "string", "format": "hex", "x-format": "keep" },
	    "format": { "type": "string" }
	  },
	  "required": ["format"]
	}`}, "x.json", schemaimport.Options{})
	// A property named format is a name, not the keyword.
	if !has(res.Resources[0].Content, "/properties/format/type") || has(res.Resources[0].Content, "/properties/x-format") {
		t.Errorf("property named format: %s", jsonv.Canonical(res.Resources[0].Content))
	}
	sch := res.Resources[0].Content
	if get(t, sch, "/properties/c/x-format") != "color" || has(sch, "/properties/c/format") {
		t.Errorf("custom format: %s", jsonv.Canonical(sch))
	}
	if get(t, sch, "/properties/d/format") != "date-time" || has(sch, "/properties/d/x-format") {
		t.Errorf("2020-12 format: %s", jsonv.Canonical(sch))
	}
	if get(t, sch, "/properties/e/x-format") != "keep" || has(sch, "/properties/e/format") {
		t.Errorf("x-format present: %s", jsonv.Canonical(sch))
	}
	if !warned(res, `renamed custom format "color" to "x-format" (draft 2020-12 doesn't define it) (at `+fileKey("x.json")+"#/properties/c and 1 more)") {
		t.Errorf("warnings %q", res.Warnings)
	}
	if !warned(res, `dropped custom format "hex" (x-format already present)`) {
		t.Errorf("warnings %q", res.Warnings)
	}
	if warned(res, "date-time") {
		t.Errorf("warnings %q", res.Warnings)
	}
}

// A schema with custom formats imports, and the server takes it.
func TestCustomFormatEndToEnd(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := clienttest.New(t, clienttest.Options{})
	c := s.Client(t, client.WithAuthor("importer"))
	for _, ns := range []string{"schemas", "docs"} {
		if _, err := c.CreateNamespace(ctx, ns, map[string]any{"read": "public"}); err != nil {
			t.Fatal(err)
		}
	}
	files := map[string][]byte{"paint.json": []byte(`{
	  "$schema": "http://json-schema.org/draft-07/schema#",
	  "type": "object",
	  "properties": { "color": { "type": "string", "format": "color" }, "at": { "type": "string", "format": "date" } }
	}`)}
	res, err := schemaimport.Plan(ctx, c, []string{fileKey("paint.json")}, schemaimport.Options{NS: "schemas", Files: files, NoDisk: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := res.Write(ctx, c); err != nil {
		t.Fatal(err)
	}
	path := res.Resources[0].Path("schemas")
	if _, err := c.CreateDoc(ctx, "docs", "wall", map[string]any{"$schema": path, "color": "not a color", "at": "2026-12-04"}); err != nil {
		t.Fatalf("typed document: %v", err)
	}
	_, err = c.CreateDoc(ctx, "docs", "bad", map[string]any{"$schema": path, "at": "yesterday"})
	if ae, ok := client.AsAPIError(err); !ok || ae.Status != 422 {
		t.Fatalf("a 2020-12 format is no longer asserted: %v", err)
	}
}
