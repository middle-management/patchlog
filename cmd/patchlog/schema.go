package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/middle-management/patchlog/internal/client"
	"github.com/middle-management/patchlog/internal/files"
	"github.com/middle-management/patchlog/internal/jsonv"
	"github.com/middle-management/patchlog/internal/schemaimport"
)

// schemaCmd is patchlog schema import and patchlog schema file.
type schemaCmd struct {
	Import *schemaImportCmd `arg:"subcommand:import" help:"import external JSON Schemas into a namespace as schema resources"`
	File   *schemaFileCmd   `arg:"subcommand:file" help:"print the file schema of file trees (TOOLS §H.2), or create it in the deployment"`
}

// schemaFileCmd prints the file schema of file trees (TOOLS §H.2: a file
// or folder is { $schema, folder, name, content? }, /folder and /name
// facets, /name a sort key), or, with --create, writes it at --resource,
// where gateways and the index look for it (§H.3).
type schemaFileCmd struct {
	toolArgs
	Create   bool   `arg:"--create" help:"create it at --resource (or set it there, where another document is), rather than print it"`
	Resource string `arg:"--resource" default:"/r/schemas/file" placeholder:"/r/NS/NAME" help:"where the file schema is kept (patchlog dav --file-schema)"`
}

func (a *schemaFileCmd) run(string) { runClient(a) }

func (a *schemaFileCmd) exec(ctx context.Context, out, errw io.Writer) error {
	if !a.Create {
		_, err := out.Write(files.SchemaJSON())
		return err
	}
	ns, name, err := resourceArg(strings.TrimPrefix(a.Resource, "/r/"))
	if err != nil {
		return fmt.Errorf("--resource: %w", err)
	}
	c := a.writer()
	sch := files.Schema()
	h, err := c.Head(ctx, ns, name)
	if err != nil {
		return err
	}
	var id string
	switch h.State {
	case client.NotFound:
		res, err := c.CreateDoc(ctx, ns, name, sch)
		if err != nil {
			return err
		}
		id = res.ID
	case client.Live:
		d, err := c.Doc(ctx, ns, name, h.ID)
		if err != nil {
			return err
		}
		id = h.ID
		if !jsonv.Equal(d.Value, sch) {
			res, err := c.Append(ctx, ns, name, h.ID, []any{map[string]any{"op": "replace", "path": "", "value": sch}})
			if err != nil {
				return err
			}
			id = res.ID
		}
	default:
		return fmt.Errorf("%s/%s is %s: it can't hold the file schema", ns, name, h.State)
	}
	fmt.Fprintf(out, "/r/%s/%s/rev/%s\n", ns, name, id)
	return nil
}

// schemaImportCmd imports external JSON Schemas into a namespace as schema
// resources, references pinned to revision paths (§6.1).
type schemaImportCmd struct {
	API           string        `arg:"--api,env:PATCHLOG_API" placeholder:"URL" help:"base URL of the deployment (optional with --dry-run: then every resource is planned as a create)"`
	NS            string        `arg:"--ns,required" help:"target namespace (not a branch)"`
	Bearer        string        `arg:"--bearer,env:PATCHLOG_BEARER" placeholder:"GRANT" help:"grant (Authorization: Bearer)"`
	BearerFile    string        `arg:"--bearer-file,env:PATCHLOG_BEARER_FILE" placeholder:"FILE" help:"file holding --bearer (exclusive with it)"`
	Author        string        `arg:"--author,env:PATCHLOG_AUTHOR" placeholder:"NAME" help:"X-Author (development mode)"`
	Name          string        `arg:"--name" help:"resource name of the root schema (default: from its URL)"`
	Names         string        `arg:"--names" placeholder:"FILE" help:"JSON object mapping sources to resource names, {\"path or URL\": \"name\"}, for any document fetched, those reached through $ref too; relative paths are against FILE's directory; a cycle takes its primary's name"`
	StrictNames   bool          `arg:"--strict-names" help:"refuse the import if a resource would get a name not given by --names or --name"`
	DryRun        bool          `arg:"--dry-run" help:"fetch, convert, compile and print the plan; write nothing"`
	JSON          bool          `arg:"--json" help:"print the result as JSON"`
	MaxDocs       int           `arg:"--max-docs" default:"100" placeholder:"N" help:"most documents to fetch"`
	MaxBytes      int64         `arg:"--max-bytes" default:"33554432" placeholder:"N" help:"most bytes to fetch, in total"`
	Timeout       time.Duration `arg:"--timeout" default:"30s" placeholder:"DURATION" help:"timeout of each fetch"`
	DeclareSchema bool          `arg:"--declare-schema" help:"add a $schema property to schemas that are closed at the document root, for servers before spec v0.36 (patchlog before v0.7.0), which validated it"`
	Sources       []string      `arg:"positional,required" placeholder:"URL|FILE" help:"the schemas to import"`
	mintArgs
	credTransportArgs
}

func (a *schemaImportCmd) run(string) {
	if code := a.importSchemas(context.Background(), os.Stdout, os.Stderr); code != 0 {
		os.Exit(code)
	}
}

// importTimeout bounds a whole import; a grant minted for it expires then.
const importTimeout = 10 * time.Minute

func (a *schemaImportCmd) importSchemas(ctx context.Context, stdout, stderr io.Writer) int {
	if a.API == "" && !a.DryRun {
		fmt.Fprintln(stderr, "schema import: --api is required without --dry-run")
		return 2
	}
	var origin func() (string, error)
	if a.API != "" {
		// GET / without credentials: the grant is minted for whatever
		// deployment answers there (§7, §C.1).
		origin = func() (string, error) {
			c, err := client.New(a.API)
			if err != nil {
				return "", err
			}
			return c.Origin(ctx)
		}
	}
	minted, err := a.mintArgs.bearer(a.Bearer, time.Now().Add(importTimeout), origin, stderr)
	if err != nil {
		fmt.Fprintln(stderr, "schema import:", err)
		return 2
	}
	if minted != "" {
		a.Bearer = minted
	}
	var c *client.Client
	if a.API != "" {
		opts := a.credTransportArgs.Options()
		if a.Bearer != "" {
			opts = append(opts, client.WithBearer(a.Bearer))
		}
		if a.Author != "" {
			opts = append(opts, client.WithAuthor(a.Author))
		}
		var err error
		if c, err = client.New(a.API, opts...); err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
	}
	names, err := readNamesFile(a.Names)
	if err != nil {
		fmt.Fprintln(stderr, "schema import: --names:", err)
		return 2
	}
	ctx, cancel := context.WithTimeout(ctx, importTimeout)
	defer cancel()
	res, err := schemaimport.Plan(ctx, c, a.Sources, schemaimport.Options{
		NS: a.NS, Name: a.Name, Names: names, StrictNames: a.StrictNames,
		MaxDocs: a.MaxDocs, MaxBytes: a.MaxBytes, Timeout: a.Timeout, DeclareSchema: a.DeclareSchema,
	})
	if err != nil {
		fmt.Fprintln(stderr, "schema import:", err)
		return 1
	}
	written := false
	if !a.DryRun && res.Changed() {
		if err := res.Write(ctx, c); err != nil {
			fmt.Fprintln(stderr, "schema import:", err)
			return 1
		}
		written = true
	}
	if a.JSON {
		out := map[string]any{"ns": res.NS, "dryRun": a.DryRun, "written": written, "entries": res.Entries}
		if len(res.Bundled) > 0 {
			out["bundled"] = res.Bundled
		}
		if len(res.Warnings) > 0 {
			out["warnings"] = res.Warnings
		}
		if len(res.NSIDs) > 0 {
			out["ns_ids"] = res.NSIDs
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		enc.SetEscapeHTML(false)
		enc.Encode(out)
		return 0
	}
	for _, w := range res.Warnings {
		fmt.Fprintln(stderr, "warning:", w)
	}
	for _, b := range res.Bundled {
		fmt.Fprintf(stderr, "note: these documents reference each other in a cycle and were merged into one resource (the others under $defs): %v\n", b)
	}
	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "SOURCE\tRESOURCE\tACTION\tPATH")
	for _, e := range res.Entries {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", e.Source, e.Resource, e.Action, e.Path)
	}
	tw.Flush()
	switch {
	case a.DryRun:
		fmt.Fprintln(stderr, "dry run: nothing written")
	case !written:
		fmt.Fprintln(stderr, "nothing to write: every schema is unchanged")
	}
	return 0
}
