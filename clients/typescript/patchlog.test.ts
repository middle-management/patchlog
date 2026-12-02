// Tests for patchlog.ts. Pure tests run anywhere; the integration tests start a real server in
// development mode (`patchlog serve --dev`), from $PATCHLOG_BIN or built from this repository.
//
//   bun install && bun check && bun test   # typecheck, then the tests
//   PATCHLOG_BIN=/path/to/patchlog bun test
//   npm run test:node                      # the same tests under node --test

import { after, before, describe, test } from "node:test";
import assert from "node:assert/strict";
import { spawn, execFileSync, type ChildProcess } from "node:child_process";
import { mkdtempSync, rmSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { createServer } from "node:net";
import { isDeepStrictEqual } from "node:util";
import { readFileSync } from "node:fs";

import {
  PatchlogClient, PatchlogError, PatchError, InputError, ProtocolError, VERSION, SPEC,
  applyPatch, compareVersions, blobId, canonicalize, collect, compactPatches, hashId, isId, isStale, newGesture,
  revisionId, tombstoneId, reprDigest, type Json, type PatchSet, type SessionEvent, type NSEntry, type LogEntry,
} from "./patchlog.ts";

// ─── pure ────────────────────────────────────────────────────────────────────────────────────

describe("versions", () => {
  test("compareVersions compares component by component", () => {
    assert.equal(compareVersions("0.9", "0.10"), -1);
    assert.equal(compareVersions("0.91", "0.91"), 0);
    assert.equal(compareVersions("0.91", "0.91.0"), 0);
    assert.equal(compareVersions("1.0", "0.99"), 1);
    for (const bad of ["", "1..2", " 1", "v1", "1.-2", "1.x"]) {
      assert.throws(() => compareVersions(bad, "1"), InputError, bad);
    }
  });

  test("VERSION is the line the release workflow stamps", () => {
    // .github/workflows/release.yml rewrites exactly this line; a release fails if it can't.
    const src = readFileSync(new URL("./patchlog.ts", import.meta.url), "utf8");
    assert.match(src, /^export const VERSION: string = "dev";$/m);
    assert.equal(VERSION, "dev");
  });
});

describe("ids (vectors from internal/ids/ids_test.go)", () => {
  test("revision and tombstone ids", async () => {
    const g = await revisionId("", [{ op: "add", path: "", value: { title: "Hello", views: 0 } }]);
    assert.equal(g, "1l2gi2hhm3vt72ls2oufqpkqpsh6uvmll");
    const c = await revisionId(g, [{ op: "replace", path: "/views", value: 1 }]);
    assert.equal(c, "1sywh54kpo3c4ezn2znktvl3avge4zl5d");
    assert.equal(await tombstoneId(c), "1idx6u2b3z42obqmwsgmlzvrfuutks2bq");
  });

  test("namespace chain", async () => {
    const n1 = await hashId("", canonicalize({ kind: "config", target: "1l2gi2hhm3vt72ls2oufqpkqpsh6uvmll" }));
    const n2 = await hashId(n1, canonicalize({ kind: "head", resource: "derby", target: "1l2gi2hhm3vt72ls2oufqpkqpsh6uvmll" }));
    assert.equal(n1, "1vmctae4vewju6nvxi374rkrkmyzpdrif");
    assert.equal(n2, "1pa2nh6iw2yd2djqfy2wrszd5kglfpxvm");
  });

  test("blob ids", async () => {
    const data = new TextEncoder().encode("hello patchlog\n");
    assert.equal(await blobId(data, "text/plain"), "1m5jj344d7tz7cicfmq53ayhmwuubpmyt");
    assert.equal(await blobId(data, "Text/Plain; charset=utf-8"), "1m5jj344d7tz7cicfmq53ayhmwuubpmyt");
    assert.equal(await blobId(data, "text/plain", "aaaaaaaaaaaaaaaaaaaaaaaaaa"), "1hdwkfub2zymqzgc75snybxosfk67633s");
  });

  test("id validation", () => {
    assert.ok(isId("1l2gi2hhm3vt72ls2oufqpkqpsh6uvmll"));
    for (const bad of ["1L2GI2HHM3VT72LS2OUFQPKQPSH6UVMLL", "1l2gi2hhm3vt72ls2oufqpkqpsh6uvml", "2l2gi2hhm3vt72ls2oufqpkqpsh6uvmll", "1l2gi2hhm3vt72ls2oufqpkqpsh6uvml1", ""]) {
      assert.ok(!isId(bad), bad);
    }
    assert.match(newGesture(), /^[a-z2-7]{26}$/);
  });

  test("repr digest", async () => {
    assert.equal(await reprDigest(""), "sha-256=:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:");
  });
});

describe("canonicalize (RFC 8785)", () => {
  test("orders keys by UTF-16 code units and formats numbers as ECMAScript does", () => {
    assert.equal(
      canonicalize({ b: 1, a: [true, null, "x"], "€": 1, "😀": 2, "\u0080": 3 }),
      '{"a":[true,null,"x"],"b":1,"\u0080":3,"\u20ac":1,"\ud83d\ude00":2}', // U+20AC sorts before U+D83D
    );
    assert.equal(canonicalize([1e21, 1e-7, -0, 0.1, 100, 1.5e300]), "[1e+21,1e-7,0,0.1,100,1.5e+300]");
    assert.equal(canonicalize(" \u0007\"\\/"), '" \\u0007\\"\\\\/"');
    assert.equal(canonicalize({ a: undefined, b: 1 }), '{"b":1}');
  });

  test("refuses what the server refuses", () => {
    for (const bad of [2 ** 53, -(2 ** 53), NaN, Infinity, "\ud800", "x\udc00", "﷐", "￿", "🿾", [undefined], new Date(0), () => 1, 1n]) {
      assert.throws(() => canonicalize(bad), InputError, String(bad));
    }
    assert.equal(canonicalize(2 ** 53 - 1), "9007199254740991");
    assert.equal(canonicalize(1e21), "1e+21"); // an exponent form is fine
    const cyclic: Record<string, unknown> = {};
    cyclic.self = cyclic;
    assert.throws(() => canonicalize(cyclic), InputError);
  });
});

describe("applyPatch (RFC 6902)", () => {
  const doc: Json = { foo: "bar", list: [1, 2, 3], nested: { a: { b: 1 } } };

  test("each op, without touching the input", () => {
    const before = JSON.stringify(doc);
    const out = applyPatch(doc, [
      { op: "add", path: "/baz", value: "qux" },
      { op: "add", path: "/list/1", value: 9 },
      { op: "add", path: "/list/-", value: 4 },
      { op: "remove", path: "/list/0" },
      { op: "replace", path: "/foo", value: { x: 1 } },
      { op: "move", from: "/nested/a", path: "/moved" },
      { op: "copy", from: "/moved", path: "/copied" },
      { op: "test", path: "/copied/b", value: 1 },
      { op: "add", path: "/a~1b~0c", value: true },
    ]);
    assert.deepEqual(out, { foo: { x: 1 }, list: [9, 2, 3, 4], nested: {}, baz: "qux", moved: { b: 1 }, copied: { b: 1 }, "a/b~c": true });
    assert.equal(JSON.stringify(doc), before);
  });

  test("fails where the RFC says the whole patch fails", () => {
    const cases: [PatchSet, boolean][] = [
      [[{ op: "test", path: "/foo", value: "nope" }], true],
      [[{ op: "replace", path: "/missing", value: 1 }], false],
      [[{ op: "remove", path: "/list/3" }], false],
      [[{ op: "add", path: "/list/4", value: 1 }], false],
      [[{ op: "add", path: "/list/01", value: 1 }], false],
      [[{ op: "add", path: "/missing/child", value: 1 }], false],
      [[{ op: "move", from: "/nested", path: "/nested/a/x" }], false],
      [[{ op: "add", path: "foo", value: 1 }], false],
      [[{ op: "nope", path: "/foo" } as unknown as PatchSet[number]], false],
      [[{ op: "add", path: "/x" } as unknown as PatchSet[number]], false],
    ];
    for (const [p, testFailed] of cases) {
      assert.throws(() => applyPatch(doc, p), (e: unknown) => e instanceof PatchError && e.testFailed === testFailed, JSON.stringify(p));
    }
  });

  test("root operations and absent documents", () => {
    assert.deepEqual(applyPatch(undefined, [{ op: "add", path: "", value: { a: 1 } }]), { a: 1 });
    assert.deepEqual(applyPatch(doc, [{ op: "replace", path: "", value: [1] }]), [1]);
    assert.throws(() => applyPatch(undefined, [{ op: "replace", path: "/a", value: 1 }]), PatchError);
  });

  test("__proto__ is an ordinary member", () => {
    const out = applyPatch({}, [{ op: "add", path: "/__proto__", value: { polluted: true } }]) as Record<string, unknown>;
    assert.equal(({} as Record<string, unknown>).polluted, undefined);
    assert.equal(Object.getPrototypeOf(out), Object.prototype);
    assert.deepEqual(Object.keys(out), ["__proto__"]);
  });

  test("test compares JSON values structurally", () => {
    applyPatch({ a: { x: [1, { y: null }] } }, [{ op: "test", path: "/a", value: { x: [1, { y: null }] } }]);
    assert.throws(() => applyPatch({ a: [1, 2] }, [{ op: "test", path: "/a", value: [2, 1] }]), PatchError);
  });
});

test("compactPatches merges consecutive writes to one path only", () => {
  assert.deepEqual(
    compactPatches([
      { op: "replace", path: "/t", value: "a" },
      { op: "replace", path: "/t", value: "ab" },
      { op: "replace", path: "/t", value: "abc" },
      { op: "test", path: "/n", value: 1 },
      { op: "add", path: "/k", value: 1 },
      { op: "replace", path: "/k", value: 2 },
      { op: "add", path: "/l/-", value: 1 },
      { op: "replace", path: "/l/-", value: 2 },
    ]),
    [
      { op: "replace", path: "/t", value: "abc" },
      { op: "test", path: "/n", value: 1 },
      { op: "add", path: "/k", value: 2 },
      { op: "add", path: "/l/-", value: 1 },
      { op: "replace", path: "/l/-", value: 2 },
    ],
  );
});

// ─── integration ─────────────────────────────────────────────────────────────────────────────

const here = dirname(fileURLToPath(import.meta.url));
let server: ChildProcess | undefined;
let base = "";
let dir = "";

async function freePort(): Promise<number> {
  return new Promise((res, rej) => {
    const s = createServer();
    s.listen(0, "127.0.0.1", () => {
      const port = (s.address() as { port: number }).port;
      s.close(() => res(port));
    });
    s.on("error", rej);
  });
}

function binary(): string {
  if (process.env.PATCHLOG_BIN) return process.env.PATCHLOG_BIN;
  const out = join(dir, "patchlog");
  execFileSync("go", ["build", "-o", out, "./cmd/patchlog"], { cwd: resolve(here, "../.."), stdio: "inherit" });
  return out;
}

before(async () => {
  dir = mkdtempSync(join(tmpdir(), "patchlog-ts-"));
  const bin = binary();
  const port = await freePort();
  base = `http://127.0.0.1:${port}`;
  server = spawn(bin, ["serve", "--dev", "--addr", `127.0.0.1:${port}`, "--db", join(dir, "test.db"), "--origin", base, "--log-page-size", "3"], {
    stdio: ["ignore", "ignore", "inherit"],
  });
  for (let i = 0; i < 200; i++) {
    try {
      if ((await fetch(base + "/")).ok) return;
    } catch { /* starting */ }
    await new Promise((r) => setTimeout(r, 50));
  }
  throw new Error("server didn't start");
});

after(() => {
  server?.kill();
  if (dir && existsSync(dir)) rmSync(dir, { recursive: true, force: true });
});

const client = (author = "alice", extra: Partial<ConstructorParameters<typeof PatchlogClient>[0]> = {}) =>
  new PatchlogClient({ baseUrl: base, author, retry: { baseDelayMs: 10, maxDelayMs: 50 }, ...extra });

let nsCounter = 0;
async function namespace(doc: Record<string, Json> = { read: "public" }): Promise<string> {
  const ns = `t${process.pid}x${nsCounter++}`;
  await client().createNamespace(ns, doc);
  return ns;
}

describe("against a dev server", () => {
  test("root", async () => {
    const r = await client().root();
    assert.equal(r.auth, "disabled");
    assert.equal(r.origin, base);
    // A spec bump lands here first: check the client against the spec's changes, then move SPEC.
    assert.equal(r.spec, SPEC, `the server implements spec ${r.spec}, this client ${SPEC}`);
  });

  test("create, read, append, delete, restore, purge", async () => {
    const pl = client();
    const ns = await namespace();
    assert.deepEqual(await pl.head(ns, "doc"), { state: "absent" });

    const c = await pl.createDoc(ns, "doc", { title: "Hello", views: 0 }, { nonce: "never" });
    assert.equal(c.status, 201);
    assert.equal(c.id, "1l2gi2hhm3vt72ls2oufqpkqpsh6uvmll"); // ids are content hashes
    assert.ok(c.nsId && isId(c.nsId));

    const { head, doc } = await pl.load(ns, "doc");
    assert.equal(head.id, c.id);
    assert.deepEqual(doc!.value, { title: "Hello", views: 0 });
    assert.ok(doc!.digest?.startsWith("sha-256=:"));

    const a = await pl.append(ns, "doc", c.id, [{ op: "replace", path: "/views", value: 1 }], { nonce: "never" });
    assert.equal(a.id, "1sywh54kpo3c4ezn2znktvl3avge4zl5d");

    // An identical retry is answered with the original write.
    const again = await pl.append(ns, "doc", c.id, [{ op: "replace", path: "/views", value: 1 }], { nonce: "never" });
    assert.equal(again.status, 200);
    assert.equal(again.id, a.id);

    // A stale append is a 412 naming the head.
    await assert.rejects(pl.append(ns, "doc", c.id, [{ op: "replace", path: "/views", value: 2 }]), (e: unknown) => isStale(e) && e.head === a.id);

    const del = await pl.delete(ns, "doc", a.id);
    assert.equal(del.id, "1idx6u2b3z42obqmwsgmlzvrfuutks2bq");
    const h = await pl.head(ns, "doc");
    assert.equal(h.state, "tombstoned");
    assert.equal(h.last, a.id);

    const r = await pl.restore(ns, "doc", del.id, [{ op: "replace", path: "/title", value: "Back" }]);
    assert.equal(r.status, 201);
    assert.deepEqual((await pl.load(ns, "doc")).doc!.value, { title: "Back", views: 1 });
    assert.deepEqual(await pl.replay(ns, "doc"), (await pl.load(ns, "doc")).doc!.value);

    await pl.purge(ns, "doc", r.id);
    assert.equal((await pl.head(ns, "doc")).state, "purged");
  });

  test("logs page and verify (page size 3)", async () => {
    const pl = client();
    const ns = await namespace();
    await pl.createDoc(ns, "n", { n: 0 });
    for (let i = 1; i <= 7; i++) await pl.patch(ns, "n", [{ op: "replace", path: "/n", value: i }]);
    const entries = await collect(pl.log(ns, "n"));
    assert.equal(entries.length, 8);
    assert.equal(entries[0]!.parent, "");
    for (let i = 1; i < entries.length; i++) assert.equal(entries[i]!.parent, entries[i - 1]!.id);
    const tail = await collect(pl.log(ns, "n", { since: entries[4]!.id }));
    assert.deepEqual(tail.map((e) => e.id), entries.slice(5).map((e) => e.id));
    assert.deepEqual(await pl.replay(ns, "n"), { n: 7 });

    const nsEntries = await collect(pl.nsLog(ns));
    assert.equal(nsEntries.filter((e) => e.kind === "head").length, 8);
    for (let i = 1; i < nsEntries.length; i++) assert.equal(nsEntries[i]!.prev, nsEntries[i - 1]!.id);
  });

  test("a server that lies about ids is caught", async () => {
    const lying: typeof fetch = async (input, init) => {
      const res = await fetch(input, init);
      if (init?.method !== "PATCH") return res;
      const h = new Headers(res.headers);
      h.set("ETag", '"1aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"');
      h.delete("X-Revision");
      return new Response(await res.arrayBuffer(), { status: res.status, headers: h });
    };
    const ns = await namespace();
    await assert.rejects(client("alice", { fetch: lying }).createDoc(ns, "x", { a: 1 }), ProtocolError);
  });

  test("patch resends the same patches on 412; appendLatest shares a contended document", async () => {
    const ns = await namespace();
    const alice = client("alice"), bob = client("bob");
    const { id } = await alice.createDoc(ns, "score", { home: 0, away: 0, log: [] });
    await bob.append(ns, "score", id, [{ op: "replace", path: "/away", value: 1 }]);
    // Alice still thinks the head is `id`; her change doesn't depend on away.
    const w = await alice.patch(ns, "score", [{ op: "replace", path: "/home", value: 1 }], { ifMatch: id });
    assert.equal(w.status, 201);
    const doc = (await alice.load(ns, "score")).doc!.value as Record<string, Json>;
    assert.equal(doc.home, 1);
    assert.equal(doc.away, 1);

    // Four writers appending to one array: every append lands exactly once.
    const writers = ["w1", "w2", "w3", "w4"].map((a) => client(a));
    await Promise.all(writers.flatMap((pl, i) => [0, 1, 2].map((j) =>
      pl.appendLatest(ns, "score", () => [{ op: "add", path: "/log/-", value: `${i}.${j}` }]),
    )));
    const log = ((await alice.load(ns, "score")).doc!.value as { log: string[] }).log;
    assert.equal(log.length, 12);
    assert.equal(new Set(log).size, 12);
  });

  test("headAt reads a resource as of a namespace revision (v0.92)", async () => {
    const pl = client();
    const ns = await namespace();
    const g = await pl.createDoc(ns, "n", { v: 1 });
    const d = await pl.delete(ns, "n", g.id);
    assert.deepEqual(await pl.headAt(ns, g.nsId!, "n"), { state: "live", id: g.id });
    assert.deepEqual(await pl.headAt(ns, d.nsId!, "n"), { state: "tombstoned", id: d.id, last: g.id });
    assert.deepEqual(await pl.headAt(ns, g.nsId!, "other"), { state: "absent" });
    await assert.rejects(pl.headAt(ns, "nope", "n"), InputError);
  });

  // Past the retry window, a resend the server's retry lookup no longer reaches is a 412 naming
  // the head the lost write made (§7.2, TOOLS §11). A stub answers the next PATCHes so.
  async function stubbed412(ns: string, author: string) {
    const s = { left: 0, head: "", forwarded: 0 };
    const f: typeof fetch = async (input, init) => {
      if (init?.method === "PATCH" && String(input).endsWith(`/r/${ns}/n`)) {
        if (s.left-- > 0) {
          return new Response(JSON.stringify({ code: "stale", head: s.head }), {
            status: 412, headers: { "Content-Type": "application/json", "Cache-Control": "no-store" },
          });
        }
        s.forwarded++;
      }
      return fetch(input, init);
    };
    return { s, pl: client(author, { fetch: f }) };
  }

  test("a 412 to a write that landed returns it; one that didn't rebases (v0.92)", async () => {
    const ns = await namespace();
    const { s, pl } = await stubbed412(ns, "alice");
    const g = await client("alice").createDoc(ns, "n", { items: [] });
    const add: PatchSet = [{ op: "add", path: "/items/-", value: "x" }];
    // The write that landed, its answer lost.
    const r = await client("alice").append(ns, "n", g.id, add);
    // Its resend: 412 { head: r }. Found, so nothing more is sent.
    Object.assign(s, { left: 1, head: r.id, forwarded: 0 });
    let got = await pl.appendLatest(ns, "n", () => add, { head: g.id });
    assert.equal(got.id, r.id);
    assert.equal(got.status, 200);
    assert.equal(s.forwarded, 0);
    s.left = 1;
    got = await pl.patch(ns, "n", add, { ifMatch: g.id, maxAttempts: 2 });
    assert.equal(got.id, r.id);
    assert.equal(s.forwarded, 0);
    assert.deepEqual((await pl.load(ns, "n")).doc!.value, { items: ["x"] });

    // Further back: the head moved on past r, which the log still holds.
    const r2 = await pl.append(ns, "n", r.id, [{ op: "add", path: "/items/-", value: "y" }]);
    Object.assign(s, { left: 1, head: r2.id, forwarded: 0 });
    got = await pl.appendLatest(ns, "n", () => add, { head: g.id });
    assert.equal(got.id, r.id);
    assert.equal(s.forwarded, 0);

    // A set that didn't land rebases on the head the 412 names.
    const z: PatchSet = [{ op: "add", path: "/items/-", value: "z" }];
    Object.assign(s, { left: 1, head: r2.id, forwarded: 0 });
    got = await pl.appendLatest(ns, "n", () => z, { head: g.id });
    assert.equal(got.id, await revisionId(r2.id, z));
    assert.equal(got.status, 201);
    assert.equal(s.forwarded, 1);
    assert.deepEqual((await pl.load(ns, "n")).doc!.value, { items: ["x", "y", "z"] });
  });

  test("another writer's identical set on the same head isn't taken as ours (v0.92)", async () => {
    const ns = await namespace();
    const alice = client("alice"), bob = client("bob");
    const g = await alice.createDoc(ns, "n", { items: [] });
    const add: PatchSet = [{ op: "add", path: "/items/-", value: "x" }];
    const r = await alice.append(ns, "n", g.id, add);
    const got = await bob.appendLatest(ns, "n", () => add, { head: g.id });
    assert.notEqual(got.id, r.id);
    assert.equal(got.status, 201);
    const viaPatch = await bob.patch(ns, "n", add, { ifMatch: g.id });
    assert.equal(viaPatch.status, 201);
    assert.deepEqual((await bob.load(ns, "n")).doc!.value, { items: ["x", "x", "x"] });
  });

  test("lost answers are retried and answered with the original write", async () => {
    let dropped = 0;
    const flaky: typeof fetch = async (input, init) => {
      const res = await fetch(input, init);
      if ((init?.method === "PATCH" || init?.method === "POST") && dropped++ % 2 === 0) {
        await res.arrayBuffer();
        throw new TypeError("connection reset"); // the write happened; its answer was lost
      }
      return res;
    };
    const ns = await namespace();
    const retries: number[] = [];
    const pl = client("alice", { fetch: flaky, onRetry: (i) => retries.push(i.attempt) });
    const c = await pl.createDoc(ns, "x", { a: 1 });
    assert.equal(c.status, 200);
    const b = await pl.batch(ns, { items: [{ resource: "y", ifNoneMatch: "*", steps: [[{ op: "add", path: "", value: { b: 1 } }]] }] });
    assert.equal(b.status, 200);
    assert.equal(retries.length, 2);
    assert.equal(b.items[0]!.ids.length, 1);
  });

  test("batches: dry run, submit, verified ids, failures", async () => {
    const pl = client();
    const ns = await namespace();
    const a = await pl.createDoc(ns, "a", { v: 1 });
    const g = newGesture();
    const req = {
      gesture: g,
      items: [
        { resource: "a", ifMatch: a.id, steps: [[{ op: "replace" as const, path: "/v", value: 2 }], [{ op: "replace" as const, path: "/v", value: 3 }]] },
        { resource: "b", ifNoneMatch: "*" as const, steps: [[{ op: "add" as const, path: "", value: { v: 0 } }], "delete" as const] },
      ],
    };
    const dry = await pl.batch(ns, req, { dryRun: true, nonce: "never" });
    assert.equal(dry.status, 200);
    assert.equal(dry.items.length, 2);
    const res = await pl.batch(ns, req, { nonce: "never" });
    assert.equal(res.status, 201);
    assert.deepEqual(res.items.map((i) => i.ids), dry.items.map((i) => i.ids));
    assert.equal((await pl.head(ns, "b")).state, "tombstoned");
    const touched = await collect(pl.gestures(ns, g));
    assert.equal(touched.length, 4);

    await assert.rejects(
      pl.batch(ns, { items: [{ resource: "a", ifMatch: a.id, steps: [[{ op: "replace", path: "/v", value: 9 }]] }] }),
      (e: unknown) => e instanceof PatchlogError && e.code === "batch" && e.items.length === 1,
    );
  });

  test("heads, namespaces, branches, principal", async () => {
    const pl = client();
    const ns = await namespace();
    for (const n of ["doc-a", "doc-b", "doc-c", "doc-d", "other"]) await pl.createDoc(ns, n, { n });
    const all = await collect(pl.heads(ns));
    assert.deepEqual(all.map((h) => h.resource), ["doc-a", "doc-b", "doc-c", "doc-d", "other"]);
    assert.ok(all.every((h) => h.kind === "head" && isId(h.target)));
    assert.equal((await collect(pl.heads(ns, { prefix: "doc-" }))).length, 4);

    const listed = await collect(pl.namespaces({ prefix: ns }));
    assert.ok(listed.some((r) => r.name === ns));

    const br = await pl.createBranch(ns, `${ns}-br`, { patches: [{ op: "add", path: "/cleanup", value: { merged: "P7D", superseded: "P30D", abandoned: "P30D" } }] });
    assert.equal(br.name, `${ns}-br`);
    // A branch reads through to its base.
    assert.deepEqual((await pl.load(`${ns}-br`, "doc-a")).doc!.value, { n: "doc-a" });
    assert.deepEqual((await collect(pl.branches(ns))).map((b) => b.name), [`${ns}-br`]);

    const p = await pl.principal(ns);
    assert.ok(Array.isArray(p.can));
    assert.ok(p.writer.limits);
  });

  test("nonces where the namespace requires them", async () => {
    const ns = await namespace({ read: "public", nonce: "required" });
    const pl = client();
    const c = await pl.createDoc(ns, "x", { a: 1 });
    const w = await pl.patch(ns, "x", [{ op: "replace", path: "/a", value: 2 }]);
    assert.equal(w.status, 201);
    const doc = (await pl.load(ns, "x")).doc!.value as Record<string, Json>;
    assert.match(String(doc.$nonce), /^[a-z2-7]{26}$/);
    await assert.rejects(pl.append(ns, "x", w.id, [{ op: "replace", path: "/a", value: 3 }], { nonce: "never" }),
      (e: unknown) => e instanceof PatchlogError && e.code === "nonce");
    assert.ok(c.id);
    const b = await pl.batch(ns, { items: [{ resource: "x", ifMatch: w.id, steps: [[{ op: "replace", path: "/a", value: 4 }]] }] });
    assert.equal(b.status, 201);
  });

  test("blobs: upload, reference, verified download, copy, range", async () => {
    const pl = client();
    const ns = await namespace();
    await pl.createDoc(ns, "post", { title: "t" });
    const bytes = new TextEncoder().encode("hello patchlog\n");
    const { ref } = await pl.putBlobAt(ns, "post", "/file", bytes, "text/plain; charset=utf-8");
    assert.equal(ref.$blob, "1m5jj344d7tz7cicfmq53ayhmwuubpmyt");
    assert.deepEqual(((await pl.load(ns, "post")).doc!.value as Record<string, Json>).file, ref as unknown as Json);
    const got = await pl.getBlob(ns, "post", ref);
    assert.deepEqual(got.data, bytes);
    assert.equal(got.type, "text/plain");
    assert.deepEqual(await pl.getBlobRange(ns, "post", ref.$blob, 0, 4), new TextEncoder().encode("hello"));

    const secret = await pl.putBlobAt(ns, "post", "/secret", bytes, "text/plain", { blobNonce: true });
    assert.ok(secret.ref.nonce);
    assert.notEqual(secret.ref.$blob, ref.$blob);
    assert.deepEqual((await pl.getBlob(ns, "post", secret.ref)).data, bytes);

    await pl.createDoc(ns, "copy", { title: "c" });
    const copied = await pl.copyBlob(ns, "copy", { ns, name: "post", ref });
    await pl.patch(ns, "copy", [{ op: "add", path: "/file", value: copied as unknown as Json }]);
    assert.deepEqual((await pl.getBlob(ns, "copy", copied)).data, bytes);
  });

  test("long-poll followers and SSE streams see new writes", async () => {
    const pl = client();
    const ns = await namespace();
    const c = await pl.createDoc(ns, "live", { n: 0 });
    const { id: nsId } = await pl.nsHead(ns);

    const ctl = new AbortController();
    const seenNS: NSEntry[] = [], seenRes: LogEntry[] = [], seenSSE: string[] = [], seenNSSSE: NSEntry[] = [];
    const followers = [
      (async () => { for await (const e of pl.followNamespace(ns, { since: nsId, signal: ctl.signal })) seenNS.push(e); })(),
      (async () => { for await (const e of pl.followResource(ns, "live", { since: c.id, signal: ctl.signal })) seenRes.push(e); })(),
      (async () => { for await (const e of pl.resourceEvents(ns, "live", { since: c.id, signal: ctl.signal })) seenSSE.push(`${e.type}:${e.id}`); })(),
      (async () => { for await (const e of pl.nsEvents(ns, { since: nsId, signal: ctl.signal })) seenNSSSE.push(e); })(),
    ];
    await new Promise((r) => setTimeout(r, 300));
    const w1 = await pl.patch(ns, "live", [{ op: "replace", path: "/n", value: 1 }]);
    const w2 = await pl.patch(ns, "live", [{ op: "replace", path: "/n", value: 2 }]);
    const deadline = Date.now() + 10_000;
    while ((seenNS.length < 2 || seenRes.length < 2 || seenSSE.length < 2 || seenNSSSE.length < 2) && Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, 50));
    }
    ctl.abort();
    await Promise.all(followers);
    assert.deepEqual(seenRes.map((e) => e.id), [w1.id, w2.id]);
    assert.deepEqual(seenNS.map((e) => e.target), [w1.id, w2.id]);
    assert.deepEqual(seenSSE, [`revision:${w1.id}`, `revision:${w2.id}`]);
    assert.deepEqual(seenNSSSE.map((e) => e.target), [w1.id, w2.id]);
  });

  test("sessions: local edits coalesce, concurrent editors converge, conflicts are reported", async () => {
    const ns = await namespace();
    const alice = await client("alice").session<Record<string, Json>>(ns, "doc");
    assert.equal(alice.state, "absent");
    alice.create({ title: "", tags: [] });
    const typing = newGesture();
    for (const ch of "hello") alice.edit([{ op: "replace", path: "/title", value: (alice.value!.title as string) + ch }], { gesture: typing });
    assert.equal(alice.value!.title, "hello");
    const saved: string[] = [];
    alice.subscribe((e) => { if (e.type === "saved") saved.push(e.id); });
    await alice.flush();
    assert.equal(alice.dirty, false);
    // The create, then one write for the whole typing gesture.
    const entries = await collect(client().log(ns, "doc"));
    assert.equal(entries.length, 2);
    assert.deepEqual(entries[1]!.patches!.filter((p) => p.path !== "/$nonce"), [{ op: "replace", path: "/title", value: "hello" }]);

    const bob = await client("bob").session<Record<string, Json>>(ns, "doc", { live: true });
    assert.equal(bob.value!.title, "hello");
    // Both edit from the same head: the second to save rebases on the first.
    alice.edit([{ op: "add", path: "/tags/-", value: "a" }]);
    bob.edit([{ op: "add", path: "/owner", value: "bob" }]);
    await Promise.all([alice.flush(), bob.flush()]);
    await alice.reload();
    const deadline = Date.now() + 5000;
    while (!isDeepStrictEqual(stripNonce(bob.value), stripNonce(alice.value)) && Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, 50));
    }
    assert.deepEqual(stripNonce(alice.value), { title: "hello", tags: ["a"], owner: "bob" });
    assert.deepEqual(stripNonce(bob.value), stripNonce(alice.value));
    assert.equal(alice.head, bob.head);

    // A guarded edit whose guard no longer holds is dropped and reported.
    const events: SessionEvent<Record<string, Json>>[] = [];
    alice.subscribe((e) => events.push(e));
    await client("carol").patch(ns, "doc", [{ op: "replace", path: "/title", value: "carol's" }]);
    alice.edit([{ op: "test", path: "/title", value: "hello" }, { op: "replace", path: "/title", value: "hello!" }]);
    await alice.flush();
    assert.ok(events.some((e) => e.type === "conflict"));
    assert.equal(alice.value!.title, "carol's");
    bob.close();
  });

  test("sessions stop on a frozen namespace", async () => {
    const ns = await namespace();
    const pl = client();
    await pl.createDoc(ns, "doc", { a: 1 });
    const s = await pl.session<Record<string, Json>>(ns, "doc");
    await pl.freeze(ns);
    s.edit([{ op: "replace", path: "/a", value: 2 }]);
    await assert.rejects(s.flush(), (e: unknown) => e instanceof PatchlogError && e.code === "frozen");
    assert.equal(s.state, "frozen");
  });

  test("canonical form matches the server's on awkward values (ids are checked on every write)", async () => {
    const pl = client();
    const ns = await namespace();
    const awkward: Json = {
      "€": 1, "😀": [1e21, 1e-7, 0.1, -0, 123456789.123, 5e-324, 1.7976931348623157e308, 9007199254740991],
      "\u0080": "  \u0000\u001f\u007f\"\\/😀", nested: { z: { y: [{}, [], null, false] } }, "": "empty key",
    };
    const c = await pl.createDoc(ns, "awkward", awkward, { nonce: "never" });
    assert.equal(c.id, await revisionId("", [{ op: "add", path: "", value: awkward }]));
    const { doc } = await pl.load(ns, "awkward");
    assert.equal(doc!.raw, canonicalize(doc!.value));
    await pl.patch(ns, "awkward", [{ op: "add", path: "/été~1x", value: 1e300 }], { nonce: "never" });
    await collect(pl.log(ns, "awkward"));
  });

  test("browsers, where fetch hides 302s, read head pointers by following them", async () => {
    const methods: string[] = [];
    const browserish: typeof fetch = async (input, init) => {
      methods.push(`${init?.method} ${init?.redirect}`);
      const res = await fetch(input, init);
      if (init?.redirect === "manual" && res.status === 302) {
        return Object.defineProperty(new Response(null, { status: 200 }), "type", { value: "opaqueredirect" });
      }
      return res;
    };
    const ns = await namespace();
    const c = await client().createDoc(ns, "doc", { a: 1 });
    const pl = client("alice", { fetch: browserish });
    assert.deepEqual(await pl.head(ns, "doc"), { state: "live", id: c.id });
    assert.deepEqual(await pl.headAt(ns, c.nsId!, "doc"), { state: "live", id: c.id });
    assert.equal((await pl.nsHead(ns)).id, (await client().nsHead(ns)).id);
    assert.ok(methods.includes("HEAD follow"));
    assert.equal((await pl.head(ns, "missing")).state, "absent");
  });

  test("sessions split large pending sets and keep gestures apart", async () => {
    const ns = await namespace();
    const pl = client();
    await pl.createDoc(ns, "doc", { items: [] });
    const s = await pl.session<{ items: number[] }>(ns, "doc", { maxOps: 3, debounceMs: 20 });
    const g1 = newGesture(), g2 = newGesture();
    for (let i = 0; i < 7; i++) s.edit([{ op: "add", path: "/items/-", value: i }], { gesture: g1 });
    s.edit([{ op: "add", path: "/items/-", value: 99 }], { gesture: g2 });
    await s.flush();
    const entries = (await collect(pl.log(ns, "doc"))).slice(1);
    assert.deepEqual(entries.map((e) => e.patches!.filter((p) => p.path !== "/$nonce").length), [3, 3, 1, 1]);
    assert.deepEqual(entries.map((e) => e.gesture), [g1, g1, g1, g2]);
    assert.deepEqual((await pl.load(ns, "doc")).doc!.value, { items: [0, 1, 2, 3, 4, 5, 6, 99] });
    assert.deepEqual(s.value, { items: [0, 1, 2, 3, 4, 5, 6, 99] });
  });

  // ── session regressions (each a reproduced bug) ──

  // A fetch that loses the answer of the next `drop` PATCHes after the server has written them.
  function losing() {
    const ctl = { drop: 0, patches: 0 };
    const f: typeof fetch = async (u, init) => {
      const r = await fetch(u, init);
      if (init?.method === "PATCH") {
        ctl.patches++;
        if (ctl.drop > 0) {
          ctl.drop--;
          await r.arrayBuffer();
          throw new TypeError("answer lost");
        }
      }
      return r;
    };
    return { ctl, f };
  }

  for (const variant of ["nonce", "edit during backoff", "live"] as const) {
    test(`session: a lost answer never applies an edit twice (${variant})`, async () => {
      const ns = await namespace();
      const { ctl, f } = losing();
      const pl = client("alice", { fetch: f, nonce: variant === "nonce" ? "always" : "never", retry: { attempts: 1 } });
      await pl.createDoc(ns, "d", { list: [] });
      const s = await pl.session<{ list: string[]; other?: number }>(ns, "d", { live: variant === "live" });
      if (variant === "edit during backoff") {
        s.subscribe((ev) => { if (ev.type === "error" && s.value!.other === undefined) s.edit([{ op: "add", path: "/other", value: 1 }]); });
      }
      if (variant === "live") await new Promise((r) => setTimeout(r, 100));
      ctl.drop = 1;
      s.edit([{ op: "add", path: "/list/-", value: "x" }]);
      await s.flush();
      s.close();
      const doc = (await client().load(ns, "d")).doc!.value as { list: string[] };
      assert.deepEqual(doc.list, ["x"]);
      assert.deepEqual(stripNonce(s.value), stripNonce(doc));
      assert.deepEqual(s.value, s.saved);
    });
  }

  test("session: a failing catch-up neither hangs flush() nor stops later saves", async () => {
    const ns = await namespace();
    await client().createDoc(ns, "d", { n: 0 });
    // The first 412 takes the network down for reads, until the test brings it back.
    let netDown = false, armed = true;
    const f: typeof fetch = async (u, init) => {
      if (netDown && (init?.method ?? "GET") !== "PATCH") throw new TypeError("network down");
      const r = await fetch(u, init);
      if (init?.method === "PATCH" && r.status === 412 && armed) {
        armed = false;
        netDown = true;
      }
      return r;
    };
    const pl = client("alice", { fetch: f, retry: { attempts: 2, baseDelayMs: 1, maxDelayMs: 2 } });
    const s = await pl.session<Record<string, Json>>(ns, "d", { maxSaveAttempts: 2 });
    await client("bob").patch(ns, "d", [{ op: "replace", path: "/n", value: 1 }]);
    s.edit([{ op: "add", path: "/m", value: 2 }]);
    const timeout = (ms: number) => new Promise((r) => setTimeout(() => r("hung"), ms));
    const first = await Promise.race([s.flush().then(() => "resolved", () => "rejected"), timeout(5000)]);
    assert.equal(first, "rejected");
    netDown = false;
    s.edit([{ op: "add", path: "/z", value: 3 }]);
    assert.equal(await Promise.race([s.flush().then(() => "resolved"), timeout(5000)]), "resolved");
    assert.deepEqual(stripNonce((await client().load(ns, "d")).doc!.value), { n: 1, m: 2, z: 3 });
  });

  test("session: close() is final, even with a save in flight", async () => {
    const ns = await namespace();
    await client().createDoc(ns, "d", { n: 0 });
    let release: () => void = () => {};
    const f: typeof fetch = async (u, init) => {
      if (init?.method === "PATCH") await new Promise<void>((r) => (release = r));
      return fetch(u, init);
    };
    const s = await client("alice", { fetch: f }).session<Record<string, Json>>(ns, "d");
    s.edit([{ op: "replace", path: "/n", value: 1 }]);
    await new Promise((r) => setTimeout(r, 50));
    s.edit([{ op: "add", path: "/k", value: 1 }], { gesture: newGesture() });
    s.close();
    release();
    await new Promise((r) => setTimeout(r, 200));
    release();
    assert.equal(s.state, "closed");
    assert.deepEqual(stripNonce((await client().load(ns, "d")).doc!.value), { n: 1 }); // the edit queued at close wasn't sent
    await assert.rejects(s.flush());
    assert.throws(() => s.edit([{ op: "replace", path: "/n", value: 5 }]));
  });

  test("session: discard() during a save keeps later edits", async () => {
    const ns = await namespace();
    await client().createDoc(ns, "d", { n: 0 });
    let release: () => void = () => {};
    let hold = true;
    const f: typeof fetch = async (u, init) => {
      if (init?.method === "PATCH" && hold) {
        hold = false;
        await new Promise<void>((r) => (release = r));
      }
      return fetch(u, init);
    };
    const s = await client("alice", { fetch: f }).session<Record<string, Json>>(ns, "d");
    s.edit([{ op: "replace", path: "/n", value: 1 }]);
    await new Promise((r) => setTimeout(r, 50));
    s.discard(); // the first edit is already sent: kept
    s.edit([{ op: "add", path: "/b", value: "B" }]);
    release();
    await s.flush();
    const server = (await client().load(ns, "d")).doc!.value;
    assert.deepEqual(stripNonce(server), { n: 1, b: "B" });
    assert.deepEqual(s.value, server);
    assert.equal(s.pending.length, 0);
  });

  test("raw documents, also where fetch hides redirects", async () => {
    const ns = await namespace();
    const pl = client();
    const ref = await pl.uploadBlob(ns, "file", new TextEncoder().encode("raw bytes"), "text/plain");
    await pl.createDoc(ns, "file", ref as unknown as Json);
    assert.equal(await pl.raw(ns, "file"), ref.$blob);
    const browserish: typeof fetch = async (input, init) => {
      const res = await fetch(input, init);
      if (init?.redirect === "manual" && res.status === 302) {
        return Object.defineProperty(new Response(null, { status: 200 }), "type", { value: "opaqueredirect" });
      }
      return res;
    };
    assert.equal(await client("alice", { fetch: browserish }).raw(ns, "file"), ref.$blob);
  });

  test("blobs get a nonce where the namespace requires one", async () => {
    const ns = await namespace({ read: "public", nonce: "required" });
    const pl = client();
    await pl.createDoc(ns, "d", { a: 1 });
    const { ref } = await pl.putBlobAt(ns, "d", "/f", new TextEncoder().encode("x"), "text/plain");
    assert.match(ref.nonce ?? "", /^[a-z2-7]{26}$/);
    assert.deepEqual((await pl.getBlob(ns, "d", ref)).data, new TextEncoder().encode("x"));
  });

  test("replay keeps a null document", async () => {
    const ns = await namespace();
    const pl = client();
    await pl.createDoc(ns, "d", null);
    await pl.patch(ns, "d", [{ op: "replace", path: "", value: { a: 1 } }]);
    await pl.patch(ns, "d", [{ op: "replace", path: "", value: null }]);
    assert.equal(await pl.replay(ns, "d"), null);
  });

  test("input is checked before sending", async () => {
    // eslint-disable-next-line no-sparse-arrays
    assert.throws(() => canonicalize([1, , 3]), InputError);
    const pl = client();
    await assert.rejects(pl.head("Bad NS", "x"), InputError);
    await assert.rejects(pl.append("ns", "x", "not-an-id", []), InputError);
    await assert.rejects(pl.createDoc("ns", "x", { big: 2 ** 60 }), InputError);
    await assert.rejects(pl.append("ns", "x", "1l2gi2hhm3vt72ls2oufqpkqpsh6uvmll", [], { gesture: "nope" }), InputError);
  });
});

function stripNonce(v: Json | undefined): Json | undefined {
  if (!v || typeof v !== "object" || Array.isArray(v)) return v;
  const { $nonce: _, ...rest } = v as Record<string, Json>;
  return rest;
}
