package vectors_test

// Addendum I, §I.15–§I.21 (v0.82; the candidates P.1–P.7 of v0.81's
// VECTORS-PROPOSED.md, which the reference confirmed; §I.17 as v0.85
// recomputed it, over I.20's accepted bundle), each computed here
// through the reference's production code and compared with the spec's
// value. testdata/addendum_i.json holds the values as docs/SPEC.md prints
// them (extracted, never computed, and never rewritten by -update); a
// value the reference computes otherwise is a failure here, reported to
// the writer, never a vector overwritten with ours.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/middle-management/patchlog/internal/bundle"
	"github.com/middle-management/patchlog/internal/client"
	"github.com/middle-management/patchlog/internal/client/clienttest"
	"github.com/middle-management/patchlog/internal/files"
	"github.com/middle-management/patchlog/internal/grant"
	"github.com/middle-management/patchlog/internal/ids"
	"github.com/middle-management/patchlog/internal/jsonv"
	"github.com/middle-management/patchlog/internal/jsv"
	"github.com/middle-management/patchlog/internal/keystore"
	"github.com/middle-management/patchlog/internal/merge"
	"github.com/middle-management/patchlog/internal/schema"
	"github.com/middle-management/patchlog/internal/seal"
	"github.com/middle-management/patchlog/internal/vectors/golden"
	"github.com/middle-management/patchlog/internal/verify"
)

// addendumI is testdata/addendum_i.json.
type addendumI struct {
	I15 struct {
		ReleaseDoc, ReleaseGenesis, Plan1, Digest1, Plan2, Digest2 string
		Digest2KeepingFreshNonces, FreshNonce1, FreshNonce2        string
		Restore                                                    string
	} `json:"I.15"`
	I16 struct {
		Renderings []struct {
			Doc, Note, SHA256 string
			Bytes             int
		}
		Numbers       [][2]string
		LastRendering string // the last rendering's bytes, printed since v0.85
	} `json:"I.16"`
	I17 struct {
		EnvelopeSHA256, SHA256, SealedDigest string // the envelope is I.12's, whose wrapped the spec elides
		KB, PlainDigest                      string // K_b in hex; I.20's accepted bundle's digest
		Headers, Lines                       []string
		Bytes                                int
		Padded                               struct {
			Buckets []int
			Tags    []string
			Bytes   int
			SHA256  string
		}
		Rejected []struct{ Change, SHA256, Rule string }
	} `json:"I.17"`
	I18 []struct {
		Instances     []string
		Hostname, Why string
		IDNHostname   string `json:"idn-hostname"`
	} `json:"I.18"`
	I19 struct {
		Plaintexts  map[string]string
		Rows        []struct{ Key, PL, Plaintext, Tag, PaddedTag string }
		First       string
		LogRange    int    `json:"logRangeBytes"`
		LogRangeSum string `json:"logRangeSHA256"`
	} `json:"I.19"`
	I20 struct {
		Bundle, Digest, WithoutGrantLineSHA256, AuthorsFalseSHA256 string
		PlainDigest, PlainWithViaSHA256                            string
		Bytes, PlainBytes                                          int
	} `json:"I.20"`
	I21 []struct{ Change, Token string } `json:"I.21"`
	// §I.22–§I.24 (v0.85): addendum_i22_test.go.
	I22 struct {
		Plaintexts      map[string]string
		Rows            []struct{ Payload, Key, PL, Plaintext, Tag, PaddedTag string }
		NamespaceEvent  string
		RejectedRangePL string
	} `json:"I.22"`
	I23 struct {
		Q, Sort, CanonicalQuery, View string
		ViewKeyKrevC                  string
		Item                          struct{ Header, Plaintext, JWE, PaddedTag string }
		Served, Rejected              string
	} `json:"I.23"`
	I24 struct {
		Grant string // the id of I.21's ops-2027 root block, which §I.21 states
		Rows  []struct{ Change, SHA256, Rule string }
	} `json:"I.24"`
}

// loadAddendumI reads testdata/addendum_i.json. It only reads: the file is
// the spec's text, and no run of the reference writes it.
func loadAddendumI(t *testing.T) addendumI {
	t.Helper()
	var f addendumI
	if !golden.Load(t, "addendum_i", &f) {
		t.Fatal("testdata/addendum_i.json is missing")
	}
	return f
}

func sha256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// I.15 (TOOLS §F.9): plan digests. The release path is the release
// document's revision, its genesis id computed as the client computes a
// write's (§3.3). Plan 1 goes through merge.PlanObject, as a release's
// digest is built (one content batch, step 2), and merge.PlanDigest. Plan
// 2 is two batches into one namespace from one branch, both with source,
// as a branch holding schemas and content merges in steps 1 and 2 (v0.87,
// the vector unchanged since v0.86). Its batches carry config, which no
// release batch of the reference does (PlanObject builds none, questions
// Q30): its items go through PlanObject, the second batch's precondition
// on the first batch's result included, and the config members are added
// by hand. The fresh-nonce stripping (merge's
// digestSteps) is unexported and not reachable from here; the spec's
// account of which ops it strips is checked through PlanDigest instead:
// keeping them gives the digest the spec calls wrong.
func TestI15PlanDigests(t *testing.T) {
	t.Parallel()
	p := loadAddendumI(t).I15
	ops := func(s string) []any { return jsonv.MustParse([]byte(s)).([]any) }
	gen, err := client.ExpectedRevision("", []byte(`[{"op":"add","path":"","value":`+p.ReleaseDoc+`}]`))
	if err != nil || gen != p.ReleaseGenesis {
		t.Fatalf("release genesis %s %v, want %s", gen, err, p.ReleaseGenesis)
	}
	release := "/r/releases/release-7/rev/" + gen

	st := &merge.ReleaseStep{Step: merge.StepContent, Key: "matches", Resources: []string{"derby"}}
	plan, err := merge.PlanObject(release, []*merge.ReleaseBranch{{Key: "matches", NS: "matches-r7", Target: "matches", At: nsID2}},
		[]*merge.ReleaseStep{st}, map[*merge.ReleaseStep][]any{st: {
			map[string]any{"resource": "derby", "ifMatch": idG, "steps": []any{ops(patches2)}},
		}})
	if err != nil {
		t.Fatal(err)
	}
	if got := string(jsonv.Canonical(plan)); got != p.Plan1 {
		t.Errorf("Plan 1 is\n%s\nwant\n%s", got, p.Plan1)
	}
	if d := merge.PlanDigest(plan); d != p.Digest1 {
		t.Errorf("Plan 1 digest %s, want %s", d, p.Digest1)
	}

	plan2 := func(fresh bool) map[string]any {
		derby0 := []any{ops(patches2), "delete"}
		final := map[string]any{"title": "Final"}
		var derby1 any = []any{}
		if fresh {
			derby0[0] = append([]any{map[string]any{"op": "add", "path": "/$nonce", "value": p.FreshNonce1}}, ops(patches2)...)
			final["$nonce"] = p.FreshNonce2
			derby1 = ops(p.Restore)
		}
		b := &merge.ReleaseBranch{Key: "cat", NS: "cat-season-r7", Target: "cat-season", At: "1vmctae4vewju6nvxi374rkrkmyzpdrif"}
		s2 := &merge.ReleaseStep{Step: merge.StepSchemas, Key: "cat", Resources: []string{"derby", "final"}}
		s4 := &merge.ReleaseStep{Step: merge.StepContent, Key: "cat", Resources: []string{"derby", "semi"}}
		plan, err := merge.PlanObject(release, []*merge.ReleaseBranch{b}, []*merge.ReleaseStep{s2, s4}, map[*merge.ReleaseStep][]any{
			s2: {
				map[string]any{"resource": "derby", "ifMatch": idG, "steps": derby0},
				map[string]any{"resource": "final", "ifNoneMatch": "*", "steps": []any{[]any{map[string]any{"op": "add", "path": "", "value": final}}}},
			},
			s4: {
				map[string]any{"resource": "derby", "after": map[string]any{"step": float64(merge.StepSchemas), "key": "cat", "item": "derby"}, "steps": []any{derby1}},
				map[string]any{"resource": "semi", "ifMatch": idC, "steps": []any{[]any{map[string]any{"op": "add", "path": "/$nonce", "value": "not-a-fresh-nonce"}}}},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		batches := plan["batches"].([]any)
		batches[0].(map[string]any)["config"] = map[string]any{"ifMatch": idG, "patches": ops(`[{"op":"add","path":"/x-release","value":"release-7"}]`)}
		batches[1].(map[string]any)["config"] = map[string]any{"ifMatch": map[string]any{"batch": 0.0}, "patches": ops(`[{"op":"remove","path":"/x-release"}]`)}
		return plan
	}
	if got := string(jsonv.Canonical(plan2(false))); got != p.Plan2 {
		t.Errorf("Plan 2 is\n%s\nwant\n%s", got, p.Plan2)
	}
	if d := merge.PlanDigest(plan2(false)); d != p.Digest2 {
		t.Errorf("Plan 2 digest %s, want %s", d, p.Digest2)
	}
	if d := merge.PlanDigest(plan2(true)); d != p.Digest2KeepingFreshNonces {
		t.Errorf("Plan 2 keeping its fresh nonces: digest %s, the spec's wrong one %s", d, p.Digest2KeepingFreshNonces)
	}
	if want := `[{"op":"replace","path":"/$nonce","value":"` + p.FreshNonce2 + `"}]`; p.Restore != want {
		t.Errorf("the restore of derby as submitted is %s, want %s", p.Restore, want)
	}
}

// I.16 (TOOLS §H.1): file renderings, through jsonv.ParseInput (a write's
// parser) and files.Rendering, each by its length and sha-256, as the spec
// gives them; the exponents through jsonv.FormatNumber, and in the last
// rendering's own bytes.
func TestI16Renderings(t *testing.T) {
	t.Parallel()
	p := loadAddendumI(t).I16
	if len(p.Renderings) != 7 || len(p.Numbers) != 6 {
		t.Fatalf("%d renderings and %d numbers in addendum_i.json, want 7 and 6", len(p.Renderings), len(p.Numbers))
	}
	var last []byte
	for _, r := range p.Renderings {
		doc, err := jsonv.ParseInput([]byte(r.Doc))
		if err != nil {
			t.Errorf("%s: %v", r.Doc, err)
			continue
		}
		got := files.Rendering(doc)
		if len(got) != r.Bytes || sha256Hex(got) != r.SHA256 {
			t.Errorf("%s renders as %d bytes (sha-256 %s):\n%s\nwant %d bytes (%s; %s)", r.Doc, len(got), sha256Hex(got), got, r.Bytes, r.SHA256, r.Note)
		}
		last = got
	}
	for _, n := range p.Numbers {
		f, err := strconv.ParseFloat(n[0], 64)
		if err != nil {
			t.Fatal(err)
		}
		if got := jsonv.FormatNumber(f); got != n[1] {
			t.Errorf("FormatNumber(%s) = %s, want %s", n[0], got, n[1])
		}
		if !bytes.Contains(last, []byte(": "+n[1])) {
			t.Errorf("the last rendering has no number %s:\n%s", n[1], last)
		}
	} // The last rendering's bytes, which §I.16 prints since v0.85.
	if string(last) != p.LastRendering {
		t.Errorf("the last rendering is\n%s\nwant\n%s", last, p.LastRendering)
	}
}

// I.18 (§6.2 step 5): hostname and idn-hostname under the format
// assertions of the reference's schema dialect (schema.V073, which a
// write's validation compiles with).
func TestI18Hostnames(t *testing.T) {
	t.Parallel()
	rows := loadAddendumI(t).I18
	if len(rows) != 4 {
		t.Fatalf("%d rows in addendum_i.json, want 4", len(rows))
	}
	compile := func(format string) *jsv.Schema {
		s, err := jsv.Compile(map[string]any{"format": format}, "", schema.V073.Options())
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	host, idn := compile("hostname"), compile("idn-hostname")
	verdict := func(s *jsv.Schema, v any) string {
		if s.Validate(v, jsv.ValidateOptions{}) != nil {
			return "422"
		}
		return "accept"
	}
	n := 0
	for _, r := range rows {
		for _, inst := range r.Instances {
			n++
			v, err := jsonv.ParseInput([]byte(inst))
			if err != nil {
				t.Fatal(err)
			}
			if got := verdict(host, v); got != r.Hostname {
				t.Errorf("hostname %s: %s, want %s", inst, got, r.Hostname)
			}
			if got := verdict(idn, v); got != r.IDNHostname {
				t.Errorf("idn-hostname %s: %s, want %s (%s)", inst, got, r.IDNHostname, r.Why)
			}
		}
	}
	if n != 5 {
		t.Fatalf("%d instances in addendum_i.json, want 5", n)
	}
}

// I.17 (§G.5.1.1), as v0.85 recomputed it: I.12's envelope, which wraps
// K_b to the recipient 20 21 … 3f, over the three lines of I.20's accepted
// bundle ("authors": false), opened by seal.OpenBundle; its plaintext read
// by the bundle Reader, with I.20's digest, and the sealed file's own
// digest through ids.Of. Its lines are reproduced under the envelope's K_b
// with the IV c0 … cb by sealLineRaw (seal.SealWithIV needs a kid, which
// bundle lines have none of), unpadded and padded through seal.Pad; the
// padded file opens to the same bundle, and seal.BundleWriter with Pad
// pads each line to the same bucket. Every rejection row is rebuilt, its
// file hash compared, and refused by OpenBundle read to its end.
func TestI17SealedBundle(t *testing.T) {
	t.Parallel()
	ai := loadAddendumI(t)
	p := ai.I17
	const n = 3
	if len(p.Lines) != n || len(p.Headers) != n || len(p.Padded.Tags) != n || len(p.Padded.Buckets) != n {
		t.Fatalf("%d lines, %d headers, %d padded tags and %d buckets in addendum_i.json, want %d of each", len(p.Lines), len(p.Headers), len(p.Padded.Tags), len(p.Padded.Buckets), n)
	}
	// The envelope line, I.12's (v0.93: X-Wing, under I.12's eseed, which
	// the writer takes through NewBundleWriterWith), and the three lines,
	// each followed by 0a.
	kbFixed, err := hex.DecodeString(p.KB)
	if err != nil {
		t.Fatal(err)
	}
	envelope := i12Envelope(t, kbFixed)
	if got := sha256Hex([]byte(envelope)); got != p.EnvelopeSHA256 {
		t.Errorf("the envelope line's sha-256 %s, want %s", got, p.EnvelopeSHA256)
	}
	sealed := []byte(envelope + "\n" + strings.Join(p.Lines, "\n") + "\n")
	if len(sealed) != p.Bytes || sha256Hex(sealed) != p.SHA256 {
		t.Errorf("the sealed bundle: %d bytes, sha-256 %s; want %d, %s", len(sealed), sha256Hex(sealed), p.Bytes, p.SHA256)
	}
	recipient := x25519(t, seq(0x20))
	open := func(b []byte) (string, error) {
		r, err := seal.OpenBundle(bytes.NewReader(b), recipient)
		if err != nil {
			return "", err
		}
		pt, err := io.ReadAll(r)
		return string(pt), err
	}
	// Decrypted, it is I.20's accepted bundle, which §G.4.1 accepts.
	plain, err := open(sealed)
	if err != nil || len(plain) != ai.I20.PlainBytes {
		t.Fatalf("opens to %q, %v; want I.20's accepted bundle, %d bytes", plain, err, ai.I20.PlainBytes)
	}
	if p.PlainDigest != ai.I20.PlainDigest {
		t.Fatalf("§I.17 gives the bundle's digest as %s, §I.20 as %s", p.PlainDigest, ai.I20.PlainDigest)
	}
	if d := ids.Of([]byte(plain)).String(); d != p.PlainDigest {
		t.Errorf("source.bundle %s, want I.20's %s", d, p.PlainDigest)
	}
	if d, err := readBundle(plain); err != nil || d != p.PlainDigest {
		t.Errorf("the bundle Reader: %s %v, want %s", d, err, p.PlainDigest)
	}
	if d := ids.Of(sealed).String(); d != p.SealedDigest || d == p.PlainDigest {
		t.Errorf("the sealed bytes' digest %s, want %s", d, p.SealedDigest)
	}

	lines := strings.SplitAfter(string(sealed), "\n")
	lines = lines[:len(lines)-1] // after the last 0x0A
	if len(lines) != n+1 {
		t.Fatalf("%d lines", len(lines))
	}
	env, _, err := seal.ParseBundleEnvelope([]byte(strings.TrimSuffix(lines[0], "\n")))
	if err != nil {
		t.Fatal(err)
	}
	kb := contentKey(t, recipient, env)
	if hex.EncodeToString(kb) != p.KB {
		t.Errorf("the envelope wraps K_b %x, want %s", kb, p.KB)
	}
	if kid := seal.Thumbprint(recipient.PublicKey()); !strings.Contains(envelope, `"kid":"`+kid+`"`) {
		t.Errorf("the envelope names no recipient %s", kid)
	}
	pts := strings.SplitAfter(strings.TrimSuffix(plain, "\n"), "\n")
	for i := range pts {
		pts[i] = strings.TrimSuffix(pts[i], "\n")
	}
	if len(pts) != n {
		t.Fatalf("the bundle has %d lines, want %d", len(pts), n)
	}
	tag := func(jwe string) string { return jwe[strings.LastIndexByte(jwe, '.')+1:] }
	padded := envelope + "\n"
	for i, h := range p.Headers {
		if got := sealLineRaw(t, kb, h, []byte(pts[i])) + "\n"; got != lines[i+1] {
			t.Errorf("line %d under %s is\n%s\nwant\n%s", i, h, got, lines[i+1])
		}
		// Padded (§E.2.2): the plaintext, then spaces to its bucket.
		pp := seal.Pad([]byte(pts[i]))
		if len(pp) != p.Padded.Buckets[i] || !bytes.HasPrefix(pp, []byte(pts[i])) || strings.Trim(string(pp[len(pts[i]):]), " ") != "" {
			t.Errorf("line %d padded is %d bytes, want %d: the plaintext and spaces", i, len(pp), p.Padded.Buckets[i])
		}
		l := sealLineRaw(t, kb, h, pp)
		if tag(l) != p.Padded.Tags[i] {
			t.Errorf("line %d padded has tag %s, want %s", i, tag(l), p.Padded.Tags[i])
		}
		padded += l + "\n"
	}
	if len(padded) != p.Padded.Bytes || sha256Hex([]byte(padded)) != p.Padded.SHA256 {
		t.Errorf("the padded file: %d bytes, sha-256 %s; want %d, %s", len(padded), sha256Hex([]byte(padded)), p.Padded.Bytes, p.Padded.SHA256)
	}
	if got, err := open([]byte(padded)); err != nil || got != plain {
		t.Errorf("the padded file opens to %q, %v; want the same bundle", got, err)
	}
	// The reference's writer pads each line to the same bucket and marks
	// the same lines (its envelope, K_b and IVs are its own).
	var own bytes.Buffer
	w, err := seal.NewBundleWriter(&own, []*seal.PublicKey{recipient.PublicKey()})
	if err != nil {
		t.Fatal(err)
	}
	w.Pad = true
	if _, err := io.WriteString(w, plain); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	ownLines := strings.Split(strings.TrimSuffix(own.String(), "\n"), "\n")
	wantLines := strings.Split(strings.TrimSuffix(padded, "\n"), "\n")
	if len(ownLines) != n+1 {
		t.Fatalf("the writer wrote %d lines, want %d", len(ownLines), n+1)
	}
	for i := 1; i <= n; i++ {
		if len(ownLines[i]) != len(wantLines[i]) {
			t.Errorf("the writer's padded line %d is %d characters, §I.17's %d", i-1, len(ownLines[i]), len(wantLines[i]))
		}
	}
	if got, err := open(own.Bytes()); err != nil || got != plain {
		t.Errorf("the writer's padded file opens to %q, %v", got, err)
	}

	hdr := func(ln int, last bool, extra map[string]any) map[string]any {
		pl := map[string]any{"bundle": env.ID, "line": float64(ln)}
		if last {
			pl["last"] = true
		}
		for k, v := range extra {
			pl[k] = v
		}
		return map[string]any{"alg": "dir", "enc": "A256GCM", "pl": pl}
	}
	// The changes are to the last line, 2, but one to line 0.
	const last = n - 1
	front := lines[0] + lines[1] + lines[2]
	file := func(l string) []byte { return []byte(front + l) }
	line := func(h map[string]any, i int) string { return sealLine(t, kb, h, []byte(pts[i])) + "\n" }
	head := `{"alg":"dir","enc":"A256GCM","pl":{"bundle":"` + env.ID + `","last":true,"line":2}}`
	if head != p.Headers[last] {
		t.Fatalf("the last header is %s", p.Headers[last])
	}
	const (
		notCanonical = "a line's protected header isn't canonical JSON"
		noLast       = "no line says `last`, or a line follows it"
		oneLF        = "each line is followed by one `0x0A`"
	)
	cases := []struct {
		rule string // the row's rule, in §G.5.1.1's words, which keeps the rows in step
		b    []byte
	}{
		{notCanonical, file(sealLineRaw(t, kb, `{"alg":"dir","enc":"A256GCM","pl":{"bundle":"`+env.ID+`","line":2,"last":true}}`, []byte(pts[last])) + "\n")},
		{notCanonical, file(sealLineRaw(t, kb, strings.Replace(head, `"pl":`, `"pl": `, 1), []byte(pts[last])) + "\n")},
		{"`pl` included, has other members", file(line(hdr(last, true, map[string]any{"ns": "matches"}), last))},
		{"`pl.bundle` differs from `id`", file(line(hdr(last, true, map[string]any{"bundle": "AAAAAAAAAAAAAAAAAAAAAA"}), last))},
		{"line numbers are not 0, 1, 2… in order", file(line(hdr(last+1, true, nil), last))},
		{noLast, file(line(hdr(last, false, nil), last))},
		{noLast, []byte(lines[0] + line(hdr(0, true, nil), 0) + lines[2] + lines[3])},
		{oneLF, []byte(strings.TrimSuffix(lines[0], "\n") + "\r\n" + lines[1] + lines[2] + lines[3])},
		{oneLF, []byte(front + strings.TrimSuffix(lines[3], "\n") + "\r\n")},
		{oneLF, []byte(front + strings.TrimSuffix(lines[3], "\n"))},
		{"a blank one included", file(lines[3] + "\n")},
		// v0.86: `Q` made `A`, which keeps the tag canonical base64url (a
		// 16-byte tag's last character carries 4 bits: A, Q, g or w), so
		// the line is refused by decryption, not as a malformed JWE.
		{"any line fails to decrypt", file(strings.TrimSuffix(lines[3], "Q\n") + "A\n")},
	}
	if len(cases) != len(p.Rejected) {
		t.Fatalf("%d rejection rows in addendum_i.json, %d built", len(p.Rejected), len(cases))
	}
	for i, c := range cases {
		row := p.Rejected[i]
		if row.Rule != c.rule {
			t.Fatalf("row %d (%s) is no %q row", i, row.Rule, c.rule)
		}
		if got := sha256Hex(c.b); got != row.SHA256 {
			t.Errorf("%s: the file is sha-256 %s, want %s", row.Change, got, row.SHA256)
		}
		pt, err := open(c.b)
		if err == nil {
			t.Errorf("%s: opened to %q, want refused (%s)", row.Change, pt, row.Rule)
		}
		if i == len(cases)-1 && err != nil && !strings.Contains(err.Error(), "the line fails to decrypt") {
			t.Errorf("%s: refused with %q, want by decryption: the altered tag is still canonical base64url", row.Change, err)
		}
	}
}

// I.20 (§G.4.1): full-history lines with via in a bundle with "authors":
// true, written by bundle.Writer with I.4's grant line (I.14's authority
// block as stored, the root key as key), and read back by the bundle
// Reader, which recomputes the line ids and holds the grant line to its
// root (v0.82; the candidates built on it are C.3's,
// TestV082C3BundleRejections); and the rejected and accepted variants.
func TestI20BundleVia(t *testing.T) {
	t.Parallel()
	p := loadAddendumI(t).I20
	created := map[string]string{idG: "2026-10-04T12:00:00.000Z", idC: "2026-10-04T12:05:00.000Z"}
	write := func(authors bool) (string, string) {
		var buf bytes.Buffer
		h := bundle.Header{Origin: "https://staging.example", Created: "2026-10-04T14:00:00Z", Authors: authors,
			At: map[string]string{"matches": nsID2}, Docs: map[string]bundle.DocInfo{"matches/derby": {History: bundle.Full, Head: idC}},
			Access: map[string]string{"matches": bundle.AccessPrivate}}
		w, err := bundle.NewWriter(&buf, h)
		if err != nil {
			t.Fatal(err)
		}
		if authors {
			stored := i14Authority(t)
			if err := w.Line(bundle.Line{NS: "matches", GrantLine: &bundle.GrantLine{ID: i4GrantID, Root: jsonv.MustParse([]byte(i4Root)).(map[string]any),
				Stored: stored, Key: bundle.KeyEntry{Kid: "ops-2026", Alg: "Ed25519", Pub: "A6EHv_POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg"}}}); err != nil {
				t.Fatal(err)
			}
		}
		for _, l := range []bundle.Line{
			{NS: "matches", Resource: "derby", ID: idG, Kind: "rev", Parent: "", Patches: jsonv.MustParse([]byte(patches1))},
			{NS: "matches", Resource: "derby", ID: idC, Kind: "rev", Parent: idG, Patches: jsonv.MustParse([]byte(patches2)), Via: []string{"svc:translator"}},
		} {
			if authors {
				l.Author, l.Created, l.Grant = "user:bob", created[l.ID], i4GrantID
			} else {
				l.Via = nil
			}
			if err := w.Line(l); err != nil {
				t.Fatal(err)
			}
		}
		d, err := w.Close()
		if err != nil {
			t.Fatal(err)
		}
		return buf.String(), d
	}
	b, d := write(true)
	if b != p.Bundle || len(b) != p.Bytes || d != p.Digest {
		t.Errorf("the Writer wrote %d bytes, digest %s:\n%s\nwant %d bytes, %s:\n%s", len(b), d, b, p.Bytes, p.Digest, p.Bundle)
	}
	if got, err := readBundle(p.Bundle); err != nil || got != p.Digest {
		t.Errorf("the Reader: %s %v, want %s", got, err, p.Digest)
	}
	ls := strings.SplitAfter(p.Bundle, "\n")
	// Without authorship: "authors":false, no grant line, the history
	// lines without author, via, grant and created; accepted, and
	// rejected if c's line keeps its via.
	plain, pd := write(false)
	plainWithVia := strings.TrimSuffix(plain, "}\n") + `,"via":["svc:translator"]}` + "\n"
	for _, c := range []struct {
		what, b, sum string
	}{
		{"without the grant line", ls[0] + ls[2] + ls[3], p.WithoutGrantLineSHA256},
		{"authors false", strings.Replace(p.Bundle, `"authors":true`, `"authors":false`, 1), p.AuthorsFalseSHA256},
		{"without authorship, c keeping via", plainWithVia, p.PlainWithViaSHA256},
	} {
		if got := sha256Hex([]byte(c.b)); got != c.sum {
			t.Errorf("%s: sha-256 %s, want %s", c.what, got, c.sum)
		}
		if got, err := readBundle(c.b); err == nil {
			t.Errorf("%s: read with digest %s, want rejected", c.what, got)
		}
	}
	// The Reader recomputes the line ids. The grant line's own claims: the
	// grant id over root and stored's grant_block canonical(root) are the
	// Reader's too since v0.82 (§G.4.1); its signature under key.pub is a
	// verifier's to check (§C.3.1). Here through grant.ParseStoredBlock,
	// ID and SignedBy.
	if got, err := readBundle(strings.Replace(p.Bundle, `"id":"`+idC+`"`, `"id":"`+idT+`"`, 1)); err == nil {
		t.Errorf("c's id changed: read with digest %s, want rejected", got)
	}
	var gl struct {
		Grant  string         `json:"grant"`
		Root   map[string]any `json:"root"`
		Stored string         `json:"stored"`
		Key    struct{ Pub string }
	}
	if err := json.Unmarshal([]byte(ls[1]), &gl); err != nil {
		t.Fatal(err)
	}
	raw, err := base64.RawURLEncoding.DecodeString(gl.Stored)
	if err != nil {
		t.Fatal(err)
	}
	sg, err := grant.ParseStoredBlock(raw)
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := base64.RawURLEncoding.DecodeString(gl.Key.Pub)
	if sg.ID().String() != gl.Grant || ids.Of(jsonv.Canonical(jsonv.FromGo(gl.Root))).String() != gl.Grant ||
		string(jsonv.Canonical(sg.Blocks[0].Raw)) != string(jsonv.Canonical(jsonv.FromGo(gl.Root))) || !sg.SignedBy(ed25519.PublicKey(pub)) {
		t.Errorf("the grant line: stored's id %s, root's %s, signed by key.pub %v; want %s", sg.ID(), ids.Of(jsonv.Canonical(jsonv.FromGo(gl.Root))), sg.SignedBy(ed25519.PublicKey(pub)), gl.Grant)
	}
	if len(plain) != p.PlainBytes || pd != p.PlainDigest {
		t.Errorf("without authorship the Writer wrote %d bytes, digest %s:\n%s\nwant %d bytes, %s", len(plain), pd, plain, p.PlainBytes, p.PlainDigest)
	}
	if got, err := readBundle(plain); err != nil || got != p.PlainDigest {
		t.Errorf("without authorship the Reader: %s %v, want %s", got, err, p.PlainDigest)
	}
}

// i14Authority is the authority block of I.14's token in base64url without
// padding, the stored form of §C.3.1, as the grant package encodes it.
func i14Authority(t *testing.T) string {
	t.Helper()
	tok := strings.Join(strings.Fields(i14Token), "")
	g, err := grant.Decode(tok, 0)
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(g.Stored())
}

// i14Token is I.14's token (SPEC §I.14), as printed.
const i14Token = `
ErMCCsYBCgtncmFudF9ibG9jawqoAXsiYXVkIjoiaHR0cHM6Ly9jbXMuZXhhbXBsZSIsImNhbiI6WyJyZWFkIiwiYXBwZW5kIl0sImV4cCI6
IjIwMjYtMTAtMDVUMDA6MDA6MDBaIiwiZ3JvdXBzIjpbIm1hdGNoLWRlc2siXSwia2lkIjoib3BzLTIwMjYiLCJucyI6WyJtYXRjaGVzIl0s
InJ1bGVzIjpbXSwic3ViIjoidXNlcjpib2IifRgDIgoKCAiACBIDGIEIEiQIABIgJUO5L_EJVRFHatyDadtt3JM2ZaEZeN2hQE7hBmypVZ0a
QHpVvjzO3Pv6Z-W7zULml44xKj_OGUBbiYtnOtL5idGfDm0ijnTumb2KD1exhdEnOUcOQ9e5O0Yxl_l30cGHKQIoARqfAQozCiN7ImNhbiI6
WyJyZWFkIl0sInZpYSI6InN2YzpyZWFkZXIifRgDIgoKCAiACBIDGIIIEiQIABIgF0VTtFbd38aQjsqxwQH-arIeK6oGF3lbfUOmNIKZP9Ua
QAD8n9XnadRAQgqFfnd9EBtXkK9TK3aSlADOFexo4qFDIv63pM2GAB1tweZmY5GQN7KB4UQgU3ZnvG1JarhXbQsoASIiCiBgYWJjZGVmZ2hp
amtsbW5vcHFyc3R1dnd4eXp7fH1-fw
`

// I.21 (§C.8): Biscuit tokens each breaking one acceptance rule, refused
// 401 by the reference's decoder (grant.DecodeLimited under a
// deployment's default bounds, at the canonical origin
// https://cms.example) or, where they decode, by grant.Verify in a
// namespace whose keys are ops-2026 (I.14's root key) and ops-2027 (seed
// 20 21 … 3f), at a time within I.4's window. I.14's token is the control,
// accepted there, so a token that fails for an unrelated reason (a line
// joined wrongly) doesn't pass for a refusal. stage pins where each is
// refused.
func TestI21BiscuitRefusals(t *testing.T) {
	t.Parallel()
	toks := loadAddendumI(t).I21
	stage := map[string]string{ // by how each sentence of §I.21 starts
		"The authority block has a second fact": "decode",
		"It has a rule":                         "decode",
		"It has a check":                        "decode",
		"It has a scope":                        "decode",
		"It has a public key":                   "decode",
		"It has the context":                    "decode",
		"It adds a symbol it doesn't use":       "decode",
		"It adds the narrowing block's string as a third symbol":   "decode",
		"The narrowing block is a third-party block":               "decode",
		"The authority block is signed over the version 0 payload": "decode",
		"So is the narrowing block":                                "decode",
		"The root block's string isn't canonical":                  "decode",
		"It isn't I-JSON": "decode",
		"The narrowing block's string isn't canonical":        "decode",
		"The narrowing block is signed with P-256":            "decode",
		"The authority signature has `S + L` in place of `S`": "verify",
		"The root block names `kid` `ops-2027`":               "verify",
		// v0.93: at a deployment whose canonical origin is
		// https://cms.example (§C.1, §C.2 item 1).
		"The root block has no `aud`":           "decode",
		"Its `aud` is `https://other.example`.": "decode",
	}
	keys, err := grant.ParseKeys(jsonv.MustParse([]byte(`[{"kid":"ops-2026","alg":"Ed25519","pub":"A6EHv_POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg","can":["*"]},` +
		`{"kid":"ops-2027","alg":"Ed25519","pub":"Kay64UG8yvCyLhqU000LxzYeUm0L_hLIl5S8kyKWbdc","can":["*"]}]`)))
	if err != nil {
		t.Fatal(err)
	}
	env := grant.Env{Now: time.Date(2026, 10, 4, 12, 0, 0, 0, time.UTC), NS: "matches", Keys: keys}
	lim := grant.Limits{Size: 8192, Rules: 256, Aud: "https://cms.example"}
	judge := func(tok string) (string, error) {
		g, err := grant.DecodeLimited(tok, lim)
		if err != nil {
			return "decode", err
		}
		if _, err := grant.Verify(g, env); err != nil {
			return "verify", err
		}
		return "", nil
	}
	if st, err := judge(strings.Join(strings.Fields(i14Token), "")); err != nil {
		t.Fatalf("I.14's token, the control: refused at %s: %v", st, err)
	}
	if len(toks) != len(stage) {
		t.Fatalf("%d tokens in addendum_i.json, %d pinned", len(toks), len(stage))
	}
	// I.14's token and v0.93's two aud tokens are the reference's own, as
	// internal/grant mints them with I.14's fixed keys (biscuit.json),
	// byte for byte.
	var bf struct {
		Vectors []struct{ Name, Token string } `json:"vectors"`
	}
	if !golden.Load(t, "biscuit", &bf) {
		t.Fatal("testdata/biscuit.json is missing")
	}
	ref := map[string]string{}
	for _, v := range bf.Vectors {
		ref[v.Name] = strings.TrimRight(v.Token, "=")
	}
	if ref["valid: root block and one narrowing block"] != strings.Join(strings.Fields(i14Token), "") {
		t.Error("I.14's token isn't the one the reference mints")
	}
	// Its revocation ids (§C.4, §I.14): the grant id, and the narrowing
	// block's.
	if g14, err := grant.Decode(strings.Join(strings.Fields(i14Token), ""), 0); err != nil {
		t.Error(err)
	} else if r := g14.RevocationIDs(); len(r) != 2 || r[0] != i4GrantID || r[1] != "1zzz5eznxbb3ubat2ikg2cjowml37lpzw" {
		t.Errorf("I.14's revocation ids %v", r)
	}
	for prefix, name := range map[string]string{
		"The root block has no `aud`":           "a root block without aud (v0.92's token)",
		"Its `aud` is `https://other.example`.": "aud https://other.example",
	} {
		found := false
		for _, tk := range toks {
			if strings.HasPrefix(tk.Change, prefix) {
				found = true
				if tk.Token != ref[name] {
					t.Errorf("%s: §I.21's token isn't the reference's", prefix)
				}
			}
		}
		if !found {
			t.Errorf("no token of §I.21 starts %q", prefix)
		}
	}
	for _, tk := range toks {
		want := ""
		for prefix, st := range stage {
			if strings.HasPrefix(tk.Change, prefix) {
				want = st
			}
		}
		if want == "" {
			t.Errorf("%s: no stage pinned", tk.Change)
			continue
		}
		st, err := judge(tk.Token)
		var ae *grant.AuthError
		switch {
		case err == nil:
			t.Errorf("%s: accepted, want 401", tk.Change)
		case !errors.As(err, &ae) || ae.Status != 401:
			t.Errorf("%s: %v, want 401", tk.Change, err)
		case st != want:
			t.Errorf("%s: refused at %s (%v), pinned at %s", tk.Change, st, err, want)
		}
	}
}

// sealedPlaintext is the plaintext a sealed row names: one of the entries
// in pts, or a range of them.
func sealedPlaintext(t *testing.T, pts map[string]string, name string) string {
	t.Helper()
	switch name {
	case "[nsentry₁,nsentry₂]":
		return "[" + pts["nsentry₁"] + "," + pts["nsentry₂"] + "]"
	case "[]":
		return "[]"
	}
	if pt, ok := pts[name]; ok {
		return pt
	}
	t.Fatalf("no plaintext %q", name)
	return ""
}

// sealedTags seals pt with I.7's K_e under key (I.13's keys, kid and IV),
// through seal.SealWithIV, unpadded and padded (seal.Pad, as SealPadded
// pads), and returns the unpadded JWE and both tags.
func sealedTags(t *testing.T, key []byte, pl seal.PL, pt []byte) (jwe, tag, paddedTag string) {
	t.Helper()
	if !bytes.Equal(jsonv.Canonical(jsonv.MustParse(pt)), pt) {
		t.Errorf("%s: the plaintext isn't canonical JSON", jsonv.Canonical(jsonv.FromGo(map[string]any(pl))))
	}
	jwe, err := seal.SealWithIV(key, "demo#3", pl, pt, fixedIV)
	if err != nil {
		t.Fatal(err)
	}
	padded, err := seal.SealWithIV(key, "demo#3", pl, seal.Pad(pt), fixedIV)
	if err != nil {
		t.Fatal(err)
	}
	last := func(jwe string) string { return jwe[strings.LastIndexByte(jwe, '.')+1:] }
	return jwe, last(jwe), last(padded)
}

// I.19 (§E.2.2), keys and bytes: each row's plaintext sealed with I.7's
// K_e under the K_log or K_n the reference derives (seal.LogKey of
// seal.ResourceKey, v0.89; seal.NamespaceKey), with the pl its production constructor gives
// (seal.ResourcePL, NamespaceDocPL, RangePL), kid demo#3 and the IV
// c0 … cb, through seal.SealWithIV, unpadded and padded; entry_g's JWE in
// full; and the resource log range's array. The plaintexts are
// illustrative: no deployment writes them as given (TestI19SealedServed).
// The purge, prune and namespace-event rows v0.81's candidate had are
// VECTORS-PROPOSED C.1's (TestV082C1Events).
func TestI19SealedPayloads(t *testing.T) {
	t.Parallel()
	p := loadAddendumI(t).I19
	kr, err := seal.ResourceKey(seq(0x00), "demo", "derby")
	if err != nil {
		t.Fatal(err)
	}
	kn, err := seal.NamespaceKey(seq(0x00), "demo")
	if err != nil {
		t.Fatal(err)
	}
	// The ids the plaintexts carry recompute (§3.3, §3.5).
	for _, c := range []struct{ name, parent, id string }{{"nsentry₁", "", nsID1}, {"nsentry₂", nsID1, nsID2}} {
		e, err := client.ParseNSEntry(jsonv.MustParse([]byte(p.Plaintexts[c.name])))
		if err != nil {
			t.Fatal(err)
		}
		if got, err := verify.NSEntryID(c.parent, e); err != nil || got != c.id || e.ID != c.id || e.Prev != c.parent {
			t.Errorf("%s rehashes to %s %v, want %s", c.name, got, err, c.id)
		}
	}
	pls := []seal.PL{
		seal.ResourcePL("demo", "derby", idG, "rev"),
		seal.ResourcePL("demo", "derby", idC, "rev"),
		seal.ResourcePL("demo", "derby", idT, "tombstone"),
		seal.NamespaceDocPL("demo", nsID1),
		seal.RangePL("demo", "", nsID2),
		seal.RangePL("demo", nsID2, nsID2),
	}
	if len(p.Rows) != len(pls) {
		t.Fatalf("%d rows in addendum_i.json, want %d", len(p.Rows), len(pls))
	}
	jwes := make([]string, len(pls))
	for i, r := range p.Rows {
		if got := string(jsonv.Canonical(jsonv.FromGo(map[string]any(pls[i])))); got != r.PL {
			t.Errorf("row %d: pl %s, want %s", i, got, r.PL)
		}
		// v0.89: each resource entry under its own K_log (§E.2.1).
		logKey := func(id string) []byte {
			k, err := seal.LogKey(kr, id)
			if err != nil {
				t.Fatal(err)
			}
			return k
		}
		key := map[string][]byte{"K_log(g)": logKey(idG), "K_log(c)": logKey(idC), "K_log(t)": logKey(idT), "K_n": kn}[r.Key]
		if key == nil {
			t.Fatalf("row %d: key %q", i, r.Key)
		}
		jwe, tag, padded := sealedTags(t, key, pls[i], []byte(sealedPlaintext(t, p.Plaintexts, r.Plaintext)))
		jwes[i] = jwe
		if tag != r.Tag || padded != r.PaddedTag {
			t.Errorf("%s: tags %s and %s padded, want %s and %s", r.PL, tag, padded, r.Tag, r.PaddedTag)
		}
	}
	if jwes[0] != p.First {
		t.Errorf("entry_g seals as\n%s\nwant\n%s", jwes[0], p.First)
	}
	arr := jsonv.Canonical([]any{jwes[0], jwes[1]})
	if len(arr) != p.LogRange || sha256Hex(arr) != p.LogRangeSum {
		t.Errorf("the resource log range: %d bytes, sha-256 %s; want %d, %s", len(arr), sha256Hex(arr), p.LogRange, p.LogRangeSum)
	}
}

// sealedDemo is a sealed deployment's demo at epoch 3, with ops-2026 the
// root key of I.14 (I.19's nsdoc as the namespace document), where
// user:bob wrote g, c under a grant delegated to svc:translator, and the
// tombstone: what §I.19's and C.1's forms are checked against, since their
// plaintexts can't be written as given. ke, kr and kn are the epoch key
// /keys gives and the K_r of derby and K_n derived from it.
type sealedDemo struct {
	s          *clienttest.Server
	bob        string
	bc         *client.Client
	g, c, tomb string
	ke, kr, kn []byte
	plaintexts map[string]string // the vector's, for like
}

func newSealedDemo(t *testing.T, nsdoc string, plaintexts map[string]string) *sealedDemo {
	t.Helper()
	ks, err := keystore.New(keystore.Generate())
	if err != nil {
		t.Fatal(err)
	}
	s := clienttest.New(t, clienttest.Options{Auth: true, KeyStore: ks})
	root := clienttest.Key{Kid: "ops-2026", Pub: "A6EHv_POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg", Priv: ed25519.NewKeyFromSeed(seq(0x00))}
	if _, err := s.Client(t, client.WithBearer(s.OperatorGrant(t, "demo"))).CreateNamespace(ctx, "demo", jsonv.MustParse([]byte(nsdoc))); err != nil {
		t.Fatal(err)
	}
	d := &sealedDemo{s: s, plaintexts: plaintexts}
	d.bob = root.Grant(t, s.Now(), "user:bob", []string{"demo"}, []string{"read", "create", "append", "delete", "prune", "purge"},
		map[string]any{"exp": "2026-10-05T00:00:00Z"})
	d.bc = s.Client(t, client.WithBearer(d.bob), client.WithKeys(client.NewKeys(nil)))
	// A grant with I.4's can, read and append, creates no resource.
	i4can := root.Grant(t, s.Now(), "user:bob", []string{"demo"}, []string{"read", "append"}, map[string]any{"exp": "2026-10-05T00:00:00Z"})
	if _, err := s.Client(t, client.WithBearer(i4can), client.WithKeys(client.NewKeys(nil))).Create(ctx, "demo", "derby",
		[]byte(`[{"op":"add","path":"","value":{"title":"Hello","views":0}},{"op":"add","path":"/$nonce","value":"`+seal.NewNonce()+`"}]`)); !isStatus(err, 403) {
		t.Fatalf("a genesis under a grant that can read and append: %v, want 403", err)
	}
	g, err := d.bc.Create(ctx, "demo", "derby", []byte(`[{"op":"add","path":"","value":{"title":"Hello","views":0}},{"op":"add","path":"/$nonce","value":"`+seal.NewNonce()+`"}]`))
	if err != nil {
		t.Fatal(err)
	}
	dg, err := grant.Decode(d.bob, 0)
	if err != nil {
		t.Fatal(err)
	}
	via, err := dg.Narrow(map[string]any{"via": "svc:translator"})
	if err != nil {
		t.Fatal(err)
	}
	s.Clock.Advance(5 * time.Minute)
	c, err := s.Client(t, client.WithBearer(via.Encode()), client.WithKeys(client.NewKeys(nil))).Append(ctx, "demo", "derby", g.ID,
		[]byte(`[{"op":"replace","path":"/views","value":1},{"op":"add","path":"/$nonce","value":"`+seal.NewNonce()+`"}]`))
	if err != nil {
		t.Fatal(err)
	}
	s.Clock.Advance(5 * time.Minute)
	tomb, err := d.bc.Delete(ctx, "demo", "derby", c.ID)
	if err != nil {
		t.Fatal(err)
	}
	d.g, d.c, d.tomb = g.ID, c.ID, tomb.ID

	got, err := d.bc.FetchKeys(ctx, "demo", []int{3}, nil)
	if err != nil || len(got) != 1 || got[0].Key == nil {
		t.Fatalf("demo#3: %+v %v", got, err)
	}
	d.ke = got[0].Key
	d.kr, _ = seal.ResourceKey(d.ke, "demo", "derby")
	d.kn, _ = seal.NamespaceKey(d.ke, "demo")
	return d
}

// get is the body of a 200 at path under bob's grant.
func (d *sealedDemo) get(t *testing.T, path string) []byte {
	t.Helper()
	rq, _ := http.NewRequestWithContext(ctx, "GET", d.s.URL+path, nil)
	rq.Header.Set("Authorization", "Bearer "+d.bob)
	r, err := http.DefaultClient.Do(rq)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	b, _ := io.ReadAll(r.Body)
	if r.StatusCode != 200 {
		t.Fatalf("GET %s: %d %s", path, r.StatusCode, b)
	}
	return b
}

// stream opens the SSE stream at path after since; next reads its events
// in turn.
func (d *sealedDemo) stream(t *testing.T, path, since string) (next func() (id, data string)) {
	t.Helper()
	ectx, cancel := context.WithTimeout(ctx, 10*time.Second)
	t.Cleanup(cancel)
	rq, _ := http.NewRequestWithContext(ectx, "GET", d.s.URL+path+"?since="+since, nil)
	rq.Header.Set("Authorization", "Bearer "+d.bob)
	rq.Header.Set("Accept", "text/event-stream")
	r, err := http.DefaultClient.Do(rq)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Body.Close() })
	if r.StatusCode != 200 {
		b, _ := io.ReadAll(r.Body)
		t.Fatalf("GET %s: %d %s", path, r.StatusCode, b)
	}
	var acc string
	return func() (id, data string) {
		t.Helper()
		var buf [1 << 16]byte
		for {
			if i := strings.Index(acc, "\n\n"); i >= 0 {
				ev := acc[:i]
				acc = acc[i+2:]
				for _, l := range strings.Split(ev, "\n") {
					if v, ok := strings.CutPrefix(l, "id: "); ok {
						id = v
					} else if v, ok := strings.CutPrefix(l, "data: "); ok {
						data += v
					}
				}
				if data != "" {
					return id, data
				}
				continue
			}
			n, err := r.Body.Read(buf[:])
			acc += string(buf[:n])
			if err != nil && n == 0 {
				t.Fatalf("GET %s: %v", path, err)
			}
		}
	}
}

// logKey is K_log of revision or tombstone id of derby (§E.2.1, v0.89).
func (d *sealedDemo) logKey(t *testing.T, id string) []byte {
	t.Helper()
	k, err := seal.LogKey(d.kr, id)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// open opens jwe under want and checks it opens under no other of the
// keys; it returns the plaintext, which must be canonical JSON.
func (d *sealedDemo) open(t *testing.T, what, jwe string, want []byte, pl seal.PL) []byte {
	t.Helper()
	pt, err := seal.OpenExpect(jwe, want, "demo#3", pl)
	if err != nil {
		t.Fatalf("%s: %v", what, err)
	}
	for _, k := range [][]byte{d.ke, d.kr, d.kn} {
		if !bytes.Equal(k, want) {
			if _, err := seal.OpenExpect(jwe, k, "demo#3", pl); err == nil {
				t.Errorf("%s opens under another key", what)
			}
		}
	}
	if !bytes.Equal(jsonv.Canonical(jsonv.MustParse(pt)), pt) {
		t.Errorf("%s: the plaintext isn't canonical JSON: %s", what, pt)
	}
	return pt
}

// like compares the served entry with the vector's plaintext want: the
// same members, with the values the vector fixes that the deployment
// shares: by user:bob, under a grant of ops-2026, unless the operator
// wrote it (op).
func (d *sealedDemo) like(t *testing.T, what string, served []byte, want string, op bool) map[string]any {
	t.Helper()
	members := func(v any) string {
		var ks []string
		for k := range v.(map[string]any) {
			ks = append(ks, k)
		}
		slices.Sort(ks)
		return strings.Join(ks, ",")
	}
	sv := jsonv.MustParse(served).(map[string]any)
	wv := jsonv.MustParse([]byte(d.plaintexts[want])).(map[string]any)
	if members(sv) != members(wv) {
		t.Errorf("%s has members %s, the vector's %s %s", what, members(sv), want, members(wv))
	}
	for _, k := range []string{"author", "kind", "resource", "via"} {
		if !jsonv.Equal(sv[k], wv[k]) && !(op && k == "author") {
			t.Errorf("%s: %s %v, the vector's %v", what, k, sv[k], wv[k])
		}
	}
	if gr, ok := sv["grant"].(map[string]any); !ok || members(gr) != "id,kid,sub" || !op && (gr["kid"] != "ops-2026" || gr["sub"] != "user:bob") {
		t.Errorf("%s: grant %v", what, sv["grant"])
	}
	if cr, _ := sv["created"].(string); len(cr) != len("2026-10-04T12:00:00.000Z") || !strings.HasSuffix(cr, "Z") {
		t.Errorf("%s: created %q", what, cr)
	}
	return sv
}

// TestI19SealedServed (I.19, §E.2.2, §7.1, §7.4), forms: in sealedDemo,
// each JWE served is opened with seal directly under the K_r or K_n
// derived from the epoch key /keys gives, and its plaintext compared with
// I.19's: the namespace document byte for byte; entries member for member,
// canonical, with parent "" at genesis, prev "" first, via on c, and
// ranges the arrays of their entries ([] for an empty page). Ids, grant
// ids and times are the deployment's: I.19's entries can't be written as
// given. Their grant is I.4's, whose ns is ["matches"], not demo, and
// whose can lacks create (checked in newSealedDemo); a sealed namespace's
// patch sets carry a fresh $nonce (§C.7, §E.2.5), which I.19's don't; and
// nsentry₁'s target is I.2's g, not the revision of the namespace
// document. Events are C.1's (TestV082C1EventsServed).
func TestI19SealedServed(t *testing.T) {
	t.Parallel()
	p := loadAddendumI(t).I19
	d := newSealedDemo(t, p.Plaintexts["nsdoc"], p.Plaintexts)

	// The resource log from genesis to the tombstone: entries each under
	// its K_log (v0.89).
	var log []string
	if err := json.Unmarshal(d.get(t, "/r/demo/derby/rev/"+d.tomb+"/log"), &log); err != nil || len(log) != 3 {
		t.Fatalf("the resource log: %v %v", log, err)
	}
	for i, c := range []struct {
		want, id, kind, parent string
	}{{"entry_g", d.g, "rev", ""}, {"entry_c", d.c, "rev", d.g}, {"entry_t", d.tomb, "tombstone", d.c}} {
		sv := d.like(t, c.want, d.open(t, c.want, log[i], d.logKey(t, c.id), seal.ResourcePL("demo", "derby", c.id, c.kind)), c.want, false)
		if sv["id"] != c.id || sv["parent"] != c.parent {
			t.Errorf("%s: id %v parent %v, want %s %q", c.want, sv["id"], sv["parent"], c.id, c.parent)
		}
		// A sealed namespace's patch sets carry a fresh $nonce (§C.7,
		// §E.2.5), which I.19's don't: the rest is I.19's.
		if ps, _ := sv["patches"].([]any); c.want == "entry_g" && (len(ps) != 2 || !jsonv.Equal(ps[:1], jsonv.MustParse([]byte(patches1)))) {
			t.Errorf("entry_g: patches %s", jsonv.Canonical(sv["patches"]))
		}
	}

	// The namespace document under K_n, byte for byte.
	h, err := d.bc.NSHead(ctx, "demo")
	if err != nil {
		t.Fatal(err)
	}
	ns, _, err := d.bc.NSLog(ctx, "demo", h.ID, "")
	if err != nil || len(ns) == 0 || ns[0].Kind != "config" {
		t.Fatalf("the namespace log: %+v %v", ns, err)
	}
	if pt := d.open(t, "nsdoc", string(d.get(t, "/ns/demo/rev/"+ns[0].ID)), d.kn, seal.NamespaceDocPL("demo", ns[0].ID)); string(pt) != p.Plaintexts["nsdoc"] {
		t.Errorf("the namespace document is\n%s\nI.19's\n%s", pt, p.Plaintexts["nsdoc"])
	}

	// The whole namespace log, a range from the start, under K_n.
	pt := d.open(t, "the range from the start", string(d.get(t, "/ns/demo/rev/"+h.ID+"/log")), d.kn, seal.RangePL("demo", "", h.ID))
	entries, _ := jsonv.MustParse(pt).([]any)
	if len(entries) < 2 {
		t.Fatalf("the range from the start: %s", pt)
	}
	first := entries[0].(map[string]any)
	if first["prev"] != "" || first["kind"] != "config" {
		t.Errorf("the first namespace entry: prev %v kind %v, want \"\" config", first["prev"], first["kind"])
	}
	d.like(t, "the first namespace entry", jsonv.Canonical(first), "nsentry₁", true) // the operator created demo
	t.Logf("the config entry's target, I.19's nsdoc's revision here: %v", first["target"])
	var heads map[string]any
	for _, e := range entries {
		if m := e.(map[string]any); m["kind"] == "head" && heads == nil {
			heads = m
		}
	}
	if heads == nil {
		t.Fatalf("the namespace log lacks a head entry: %s", pt)
	}
	d.like(t, "a head entry", jsonv.Canonical(heads), "nsentry₂", false)
	// An empty page under K_n: [].
	if pt := d.open(t, "the empty page", string(d.get(t, "/ns/demo/rev/"+h.ID+"/log?since="+h.ID)), d.kn, seal.RangePL("demo", h.ID, h.ID)); string(pt) != "[]" {
		t.Errorf("the empty page: %s, want []", pt)
	}
}

// isStatus reports an API error with status code.
func isStatus(err error, code int) bool {
	var ae *client.APIError
	return errors.As(err, &ae) && ae.Status == code
}
