package server

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/middle-management/patchlog/internal/core"
	"github.com/middle-management/patchlog/internal/ids"
	"github.com/middle-management/patchlog/internal/pgtest"
	"github.com/middle-management/patchlog/internal/seal"
	"github.com/middle-management/patchlog/internal/seal/xwingtest"
)

// fileSum is the sha-256 of a SQLite database's files, "" on Postgres.
func fileSum(t *testing.T, path string) string {
	t.Helper()
	if pgtest.Enabled() {
		return ""
	}
	h := sha256.New()
	for _, f := range []string{path, path + "-wal"} {
		b, err := os.ReadFile(f)
		if err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		h.Write(b)
		h.Write([]byte{0})
	}
	return string(h.Sum(nil))
}

// A namespace whose stored document an earlier draft wrote, with a rule
// this version's parser refuses: its reads answer 500, check-upgrade
// names it without writing anything, retention skips it with one log
// line, and an operator's forced purge purges it, though it can't be
// frozen first.
func TestUnreadableNamespaceDocument(t *testing.T) {
	buf := captureLog(t)
	var path string
	e := newAuthEnv(t, withFileDB(t), func(o *core.Options) { path = o.Path }, withoutRetentionLoop)
	admin := newKey("admin")
	e.mkNS("old", map[string]any{"read": "grant", "keys": []any{admin.entry("*")}, "retention": []any{map[string]any{"keep": map[string]any{"revisions": 3.0}}}})
	g := e.grant(admin, "user:admin", []string{"old"}, allVerbs)
	e.create("old", "x", map[string]any{"v": 1.0}, g)
	// A namespace whose documents are typed by a schema revision an
	// earlier draft stored, which this version doesn't compile.
	e.mkNS("typed", map[string]any{"read": "grant", "keys": []any{admin.entry("*")}})
	tg := e.grant(admin, "user:admin", []string{"typed"}, allVerbs)
	sid := e.create("typed", "s", map[string]any{"$schema": dialect, "type": "object"}, tg)
	e.create("typed", "d", map[string]any{"$schema": "/r/typed/s/rev/" + sid}, tg)
	head := e.nsHead("old", g)
	db, pg := v0261DB(t, path)
	q := `UPDATE ns_config SET doc = ? WHERE seq = (SELECT config_seq FROM namespaces WHERE name = 'old')`
	if pg {
		q = strings.Replace(q, "?", "$1", 1)
	}
	broken := `{"keys":[` + string(mustJSON(t, admin.entry("*"))) + `],"read":"grant","rules":[{"op":"an-earlier-drafts-op","path":"/x"}]}`
	if _, err := db.Exec(q, broken); err != nil {
		t.Fatal(err)
	}
	stale := `{"$schema":"` + dialect + `","type":"object","properties":{"v":{"type":"string","format":"an-earlier-drafts-format"}}}`
	for _, q := range []string{
		`UPDATE heads SET doc = ? WHERE res = (SELECT res FROM resources WHERE name = 's')`,
		`UPDATE revisions SET patches = ? WHERE res = (SELECT res FROM resources WHERE name = 's')`,
	} {
		v := stale
		if strings.HasPrefix(q, "UPDATE revisions") {
			v = `[{"op":"add","path":"","value":` + stale + `}]`
		}
		if pg {
			q = strings.Replace(q, "?", "$1", 1)
		}
		if _, err := db.Exec(q, v); err != nil {
			t.Fatal(err)
		}
	}
	e.e.FlushCaches()
	if r := e.get("/r/old/x", g); r.Code != 500 {
		t.Fatalf("a read: %d %s", r.Code, r.Body)
	}

	ctx := context.Background()
	before := fileSum(t, path)
	rep, err := core.CheckUpgrade(ctx, core.Options{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	if !rep.Unreadable() || len(rep.Documents) != 2 || rep.Documents[0].Namespace != "old" || rep.Documents[1].Namespace != "typed" ||
		!strings.Contains(rep.Documents[1].What[0], "doesn't compile") || len(rep.Pending) != 0 || len(rep.NotChecked) != 0 {
		t.Fatalf("check-upgrade: %+v", rep)
	}
	if fileSum(t, path) != before {
		t.Error("check-upgrade wrote to the database")
	}

	for range 2 {
		if rep, err := e.e.ApplyRetention(ctx); err != nil {
			t.Fatalf("retention: %v", err)
		} else if len(rep.Errors) > 0 {
			t.Fatalf("retention: %v", rep.Errors)
		}
	}
	if n := strings.Count(buf.String(), "retention: skipping namespace old"); n != 1 {
		t.Errorf("retention logged the namespace %d times:\n%s", n, buf.String())
	}

	// Not forced, or not by an operator: the 500 stands.
	if r := e.do(req{method: "POST", path: "/ns/old/purge", ifMatch: head, bearer: g}); r.Code != 500 {
		t.Fatalf("a purge: %d %s", r.Code, r.Body)
	}
	opg := mint(t, e.opPriv, map[string]any{"kid": "operator", "sub": "op:root", "ns": []any{"old"}, "can": []any{"purge-ns"},
		"exp": e.clock.Now().Add(time.Hour).Format(time.RFC3339)})
	// An operator grant that doesn't allow purge-ns: 403.
	expectCode(t, e.do(req{method: "POST", path: "/ns/old/purge?force=1", ifMatch: head, bearer: e.operatorGrant("old")}), 403, "forbidden")
	expect(t, e.do(req{method: "POST", path: "/ns/old/purge?force=1", bearer: opg}), 428)
	// Its head can't be read (500), but a stale If-Match's 412 names it,
	// as patchlog ns purge --force --yes takes it.
	if r := e.do(req{method: "POST", path: "/ns/old/purge?force=1", ifMatch: ids.ID{}.String(), bearer: opg}); r.Code != 412 || r.Str("head") != head {
		t.Fatalf("a stale purge: %d %s", r.Code, r.Body)
	}
	expect(t, e.do(req{method: "POST", path: "/ns/old/purge?force=1", ifMatch: head, bearer: opg}), 204)
	expectCode(t, e.get("/r/old/x", g), 410, "purged")
	if rep, err := core.CheckUpgrade(ctx, core.Options{Path: path}); err != nil || len(rep.Documents) != 1 || rep.Documents[0].Namespace != "typed" {
		t.Fatalf("check-upgrade after the purge: %+v %v", rep, err)
	}
}

// What this version writes encrypted (a sealed namespace's sealings, an
// e2e namespace's keyring and prune snapshot) is never taken for an
// earlier draft's: check-upgrade names nothing, and the database opens
// again.
func TestCheckUpgradeThisVersionsData(t *testing.T) {
	dir := t.TempDir()
	f := newE2E(t, withArchive(t, dir))
	e := f.tenv
	_, adminPriv, _ := seal.GenerateRecipient()
	f.k1 = seal.NewKey()
	kr, err := seal.BuildKeyringV2(xwingtest.Admin(adminPriv), "e", 1, f.k1, []*seal.PublicKey{adminPriv.PublicKey()})
	if err != nil {
		t.Fatal(err)
	}
	e.create("e", "keyring", kr.Value(), f.adminG)
	ids := []string{etagOf(e.writeRaw("e", "p", "", sealed(t, f.k1, "e#1", "e", "p", "", addRoot(map[string]any{"n": 0.0})), f.writerG))}
	for i := 1; i < 4; i++ {
		ids = append(ids, etagOf(e.writeRaw("e", "p", ids[i-1], sealed(t, f.k1, "e#1", "e", "p", ids[i-1], ops(op("replace", "/n", float64(i)))), f.writerG)))
	}
	e.clock.Advance(10 * time.Minute)
	snap, err := seal.SealSnapshot(f.k1, "e#1", "e", "p", ids[2], map[string]any{"n": 2.0})
	if err != nil {
		t.Fatal(err)
	}
	expect(t, e.prune("e", "p", map[string]any{"horizon": ids[2], "snapshot": snap}, f.adminG), 200)
	e.mkNS("s", map[string]any{"read": "grant", "keys": []any{f.admin.entry("*")}, "encryption": map[string]any{"level": "sealed"}})
	sg := e.grant(f.admin, "user:admin", []string{"s"}, allVerbs)
	expect(t, e.write("PATCH", "s", "d", "", withNonce(addRoot(map[string]any{"v": 1.0})), sg), 201)
	if r := e.get("/r/s/d", sg); r.Code != 302 {
		t.Fatalf("sealed read: %d", r.Code)
	}
	expect(t, e.get(e.get("/r/s/d", sg).H.Get("Location"), sg), 200)

	rep, err := core.CheckUpgrade(context.Background(), core.Options{Path: f.path})
	if err != nil || rep.Unreadable() || len(rep.Pending) != 0 {
		t.Fatalf("check-upgrade: %+v %v", rep, err)
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
