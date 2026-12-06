/**
 * patchlog.ts — a single-file, dependency-free TypeScript client for the Patch Log HTTP API.
 *
 * Runs unchanged in browsers, Node 20+, Deno and Bun: it uses only `fetch`, `crypto.subtle`,
 * `crypto.getRandomValues`, `TextEncoder`/`TextDecoder` and `AbortSignal`. The file uses only
 * erasable TypeScript syntax, so Node 22.18+ runs it directly with type stripping.
 *
 * What it covers (section numbers refer to docs/SPEC.md):
 *
 *  - Ids (§3): JCS canonical JSON with the server's I-JSON checks, revision, tombstone and blob
 *    ids computed exactly as the server does, gesture and nonce ids.
 *  - Reads (§7.1): head pointers, documents (with `Repr-Digest` checked), paged logs whose ids
 *    and chain are verified as they arrive.
 *  - Writes (§7.2): create, append, restore, delete, purge, prune. Every write is conditional,
 *    is retried unchanged when the answer is lost (the server answers an identical retry with
 *    the original result), and has the id the server returns checked against the id the patch
 *    set must produce.
 *  - The save loop: `patch` (resend the same patches on 412), `appendLatest` (contended writes
 *    with jittered backoff) and `DocumentSession` (local edits applied at once, coalesced, one
 *    save in flight, rebased on remote changes, optionally live). Before rebasing after a 412,
 *    each first looks in the log for the revision its patches make on the head it sent, so a
 *    write whose answer was lost isn't applied twice (§3.3, TOOLS §11).
 *  - Reads at a namespace revision: `headAt`, one resource as of an `ns_id` (§7.4).
 *  - Batches (§7.5), namespaces, config, heads, branches, gestures, principal (§7.4, §7.6).
 *  - Blobs (§7.8): ids, uploads, copies, verified downloads, ranges, raw documents.
 *  - Live reads: long-poll followers with cursors (§7.7) and SSE streams that reconnect (§7.3).
 *  - Nonces (§C.7): a fresh `$nonce` added to every patch set where the namespace requires one.
 *  - Grants (§C.8): `narrowGrant` and `sealGrant` on a Biscuit token, with WebCrypto's Ed25519;
 *    `inspectGrant` reads the blocks. Minting needs a namespace or operator key and isn't here.
 *  - Typed errors for every §12.1 code, transient-failure retries honouring `Retry-After`.
 *
 * Not covered: sealed (E2) and end-to-end (E3) namespaces, which need key handling; answers in
 * `application/jose` raise `UnsupportedError`. Filtered reads for partial readers (§7.9) raise
 * `FilteredReadError`. Merges and rebases are client procedures best left to
 * `patchlog merge plan --json`, whose `batch` this client can submit with `batch()`.
 *
 * Quick start:
 *
 *   const pl = new PatchlogClient({ baseUrl: "https://pl.example", token: grant });
 *   await pl.createDoc("matches", "derby", { score: "0-0" });
 *   await pl.patch("matches", "derby", [{ op: "replace", path: "/score", value: "1-0" }]);
 *   const { doc } = await pl.load("matches", "derby");
 *
 *   const s = await pl.session("matches", "derby", { live: true });
 *   s.subscribe((ev) => render(s.value));
 *   s.edit([{ op: "replace", path: "/score", value: "2-0" }], { gesture });
 *   await s.flush();
 *
 * Versions: `VERSION` is the patchlog release this file comes from ("dev" outside one): each
 * GitHub release carries this file with it stamped. `SPEC` is the spec version it implements;
 * `GET /` (`root()`) gives the server's, and `compareVersions` compares the two.
 *
 * Using it well (for people and coding agents): how to cut patch sets, when to use a session,
 * a batch or a branch, and what to do with each error are in the patchlog-client skill:
 * https://github.com/middle-management/patchlog/tree/main/.claude/skills/patchlog-client
 * (SKILL.md for the rules, typescript.md for the call that follows each rule).
 */

// ─── Versions ─────────────────────────────────────────────────────────────────────────────────

/**
 * The patchlog release this file comes from, e.g. "v0.36.0"; "dev" outside a release. The
 * release workflow rewrites this line, so keep it exactly as it is.
 */
export const VERSION: string = "dev";

/** The version of docs/SPEC.md this client implements: what `GET /` gives as `spec`. */
export const SPEC = "0.95";

/**
 * Compares two dotted versions component by component, as the spec compares them ("0.9" <
 * "0.10" < "0.91"; a missing component counts as 0): negative if a is older, 0 if equal,
 * positive if newer. Don't refuse a server on its version alone (§7): what it offers shows in
 * its endpoints.
 */
export function compareVersions(a: string, b: string): number {
  for (const v of [a, b]) {
    if (!/^\d{1,15}(\.\d{1,15})*$/.test(v)) throw new InputError(`not a dotted version: ${JSON.stringify(v)}`);
  }
  const pa = a.split(".").map(Number);
  const pb = b.split(".").map(Number);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const d = (pa[i] ?? 0) - (pb[i] ?? 0);
    if (d !== 0) return Math.sign(d);
  }
  return 0;
}

// ─── JSON model ──────────────────────────────────────────────────────────────────────────────

export type Json = null | boolean | number | string | Json[] | { [key: string]: Json };
export type JsonObject = { [key: string]: Json };

/** One RFC 6902 operation. */
export type PatchOp =
  | { op: "add"; path: string; value: Json }
  | { op: "remove"; path: string }
  | { op: "replace"; path: string; value: Json }
  | { op: "move"; from: string; path: string }
  | { op: "copy"; from: string; path: string }
  | { op: "test"; path: string; value: Json };

/** A patch set: one revision's worth of operations. */
export type PatchSet = PatchOp[];

/** A text id: "1" + 32 base32 characters (§3.2). */
export type Id = string;

// ─── Errors ──────────────────────────────────────────────────────────────────────────────────

/** The §12.1 error codes. */
export type ErrorCode =
  | "bad_input" | "unauthenticated" | "forbidden" | "not_found" | "in_use" | "frozen" | "not_frozen"
  | "batch" | "gone" | "purged" | "stale" | "limit" | "unsupported_type" | "invalid" | "schema_ref"
  | "schema_unavailable" | "rule" | "precondition_required" | "behind" | "unavailable" | "upstream"
  | "rate" | "pruned" | "blob" | "blob_mismatch" | "signature" | "nonce" | "not_offered" | "source"
  | (string & {});

/** A non-success answer of the API, with the §12.1 error body. */
export class PatchlogError extends Error {
  readonly status: number;
  readonly code: ErrorCode;
  readonly body: JsonObject;
  readonly method: string;
  readonly path: string;
  /** How long the server asked us to wait (429, 503), in milliseconds; 0 if it didn't say. */
  readonly retryAfterMs: number;
  readonly headers: Headers | undefined;

  constructor(init: { status: number; body?: JsonObject; method: string; path: string; headers?: Headers }) {
    const body = init.body ?? {};
    const code = typeof body.code === "string" ? body.code : statusCode(init.status);
    super(describeError(init.method, init.path, init.status, code, body));
    this.name = "PatchlogError";
    this.status = init.status;
    this.code = code;
    this.body = body;
    this.method = init.method;
    this.path = init.path;
    this.headers = init.headers;
    this.retryAfterMs = parseRetryAfter(init.status, body, init.headers);
  }

  /** The current head a `412 stale` names, or a tombstone a `410 gone` write names. */
  get head(): Id | undefined { return str(this.body.head); }
  /** The current config id a stale config write names. */
  get config(): Id | undefined { return str(this.body.config); }
  /** The tombstone a `410` names. */
  get tombstone(): Id | undefined { return this.status === 410 ? str(this.body.tombstone) : undefined; }
  /** The last live revision a tombstone's `410` names. */
  get last(): Id | undefined { return str(this.body.last); }
  /** The pruning horizon of a `410 pruned`. */
  get horizon(): Id | undefined { return str(this.body.horizon); }
  /** The archive URL of a `410 pruned`, if the server has one. */
  get archive(): string | undefined { return str(this.body.archive); }
  /** Where a frozen namespace (409) or moved resource (410) went. */
  get successor(): string | undefined { return str(this.body.successor); }
  /** A `422 invalid` validation failure list. */
  get validationErrors(): { pointer: string; message: string }[] {
    const a = Array.isArray(this.body.errors) ? this.body.errors : [];
    return a.map((x) => {
      const o = isObject(x) ? x : {};
      return { pointer: str(o.pointer) ?? "", message: str(o.message) ?? "" };
    });
  }
  /** A failed batch's per-item failures: `{ index, status, code, … }`. */
  get items(): JsonObject[] {
    return Array.isArray(this.body.items) ? this.body.items.filter(isObject) : [];
  }
  /** For a limit refusal (413, 422 limit, or a batch item refused by one): which and how much. */
  get limit(): { key: string; measured?: number; max?: number } | undefined {
    let m: JsonObject | undefined = this.code === "limit" ? this.body : undefined;
    if (this.code === "batch") m = this.items.find((i) => i.code === "limit");
    const key = m && str(m.limit);
    if (!m || !key) return undefined;
    return { key, measured: num(m.measured), max: num(m.max) };
  }
  /** The dependents or referencing namespaces of a `409 in_use`. */
  get dependents(): string[] { return strList(this.body.dependents).concat(strList(this.body.referencing)); }
}

/** No answer: the network failed, or the request timed out. */
export class TransportError extends Error {
  readonly method: string;
  readonly path: string;
  readonly timedOut: boolean;
  constructor(method: string, path: string, cause: unknown, timedOut: boolean) {
    super(`patchlog: ${method} ${path}: ${timedOut ? "timed out" : errorMessage(cause)}`, { cause });
    this.name = "TransportError";
    this.method = method;
    this.path = path;
    this.timedOut = timedOut;
  }
}

/** The server answered in a way the protocol doesn't allow (a broken page chain, a wrong id). */
export class ProtocolError extends Error {
  constructor(message: string) {
    super(`patchlog: ${message}`);
    this.name = "ProtocolError";
  }
}

/** A JSON Patch that doesn't apply locally (RFC 6902 semantics, as the server applies them). */
export class PatchError extends Error {
  readonly index: number;
  readonly op: unknown;
  /** True when a `test` op failed, as opposed to a malformed or inapplicable op. */
  readonly testFailed: boolean;
  constructor(index: number, op: unknown, reason: string, testFailed = false) {
    super(`patch op ${index}: ${reason}`);
    this.name = "PatchError";
    this.index = index;
    this.op = op;
    this.testFailed = testFailed;
  }
}

/** A value the API wouldn't accept (not I-JSON), caught before sending. */
export class InputError extends Error {
  constructor(message: string) {
    super(`patchlog: ${message}`);
    this.name = "InputError";
  }
}

/**
 * Whether a URL may carry a credential whatever the client is configured for (§7 Transport, TOOLS
 * §11): over https, or over plain http to loopback only (127.0.0.0/8, ::1, localhost). An origin
 * in `plainHttpOrigins` may too, at an address in its declared network.
 */
export function secureURL(url: string | URL): boolean {
  const u = typeof url === "string" ? new URL(url) : url;
  if (u.protocol === "https:") return true;
  if (u.protocol !== "http:") return false;
  const host = u.hostname.replace(/^\[|\]$/g, "").toLowerCase();
  if (host === "localhost" || host === "::1") return true;
  return /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(host);
}

/** An origin credentials may go to over plain http, with its declared network's ranges (§7 Transport). */
export interface PlainHttpOrigin {
  /** An http origin in canonical form, e.g. "http://patchlog:8080". */
  origin: string;
  /** Its declared network's ranges, CIDR (e.g. "10.244.0.0/16", "fd00::/8") or bare addresses. */
  ranges: string[];
}

/** An IP address as bytes (4 or 16), or undefined if `s` isn't one. */
function parseIP(s: string): Uint8Array | undefined {
  const v4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s);
  if (v4) {
    const b = v4.slice(1).map(Number);
    if (b.some((x, i) => x > 255 || String(x) !== v4[i + 1])) return undefined;
    return new Uint8Array(b);
  }
  if (!s.includes(":") || s.includes("%")) return undefined;
  let str = s;
  const dot = /:(\d{1,3}(?:\.\d{1,3}){3})$/.exec(s);
  if (dot) {
    const b = parseIP(dot[1]!);
    if (!b || b.length !== 4) return undefined;
    str = s.slice(0, -dot[1]!.length) + ((b[0]! << 8) | b[1]!).toString(16) + ":" + ((b[2]! << 8) | b[3]!).toString(16);
  }
  const halves = str.split("::");
  if (halves.length > 2) return undefined;
  const words = (h: string) => (h === "" ? [] : h.split(":").map((w) => (/^[0-9a-fA-F]{1,4}$/.test(w) ? parseInt(w, 16) : NaN)));
  const head = words(halves[0]!);
  const rest = halves.length === 2 ? words(halves[1]!) : [];
  if (halves.length === 2 && head.length + rest.length > 7) return undefined;
  const all = halves.length === 2 ? [...head, ...new Array(8 - head.length - rest.length).fill(0), ...rest] : head;
  if (all.length !== 8 || all.some((w) => Number.isNaN(w))) return undefined;
  const out = new Uint8Array(16);
  all.forEach((w, i) => { out[2 * i] = w >> 8; out[2 * i + 1] = w & 0xff; });
  return out;
}

/** A parsed range: its address bytes and prefix length. */
interface Range { ip: Uint8Array; bits: number }

function parseRange(s: string): Range {
  const [a, b, extra] = s.split("/");
  const ip = parseIP(a ?? "");
  if (!ip || extra !== undefined) throw new InputError(`plainHttpOrigins: ${JSON.stringify(s)} is not a CIDR range or an IP address`);
  const bits = b === undefined ? ip.length * 8 : /^\d{1,3}$/.test(b) ? Number(b) : NaN;
  if (!(bits >= 0 && bits <= ip.length * 8)) throw new InputError(`plainHttpOrigins: ${JSON.stringify(s)} has a bad prefix length`);
  for (let i = 0; i < ip.length * 8; i++) {
    if (i >= bits && (ip[i >> 3]! >> (7 - (i & 7))) & 1) throw new InputError(`plainHttpOrigins: ${JSON.stringify(s)} has host bits set`);
  }
  return { ip, bits };
}

function inRange(ip: Uint8Array, r: Range): boolean {
  if (ip.length === 16 && r.ip.length === 4 && ip.slice(0, 12).every((x, i) => x === (i < 10 ? 0 : 0xff))) ip = ip.slice(12); // IPv4-mapped
  if (ip.length !== r.ip.length) return false;
  for (let i = 0; i < r.bits; i++) {
    if (((ip[i >> 3]! >> (7 - (i & 7))) & 1) !== ((r.ip[i >> 3]! >> (7 - (i & 7))) & 1)) return false;
  }
  return true;
}

/** Resolves a host name to its addresses, where the runtime can (Node, Bun); undefined elsewhere. */
async function defaultLookup(host: string): Promise<string[] | undefined> {
  const p = (globalThis as { process?: { getBuiltinModule?: (m: string) => unknown } }).process;
  const dns = p?.getBuiltinModule?.("node:dns") as { promises?: { lookup(h: string, o: { all: true }): Promise<{ address: string }[]> } } | undefined;
  if (!dns?.promises) return undefined;
  return (await dns.promises.lookup(host, { all: true })).map((a) => a.address);
}

/** The parts of node:http a pinned request uses (Node, Bun). */
interface NodeHttp {
  request(opts: Record<string, unknown>, cb: (res: NodeIncoming) => void): NodeOutgoing;
  Agent: new (opts: Record<string, unknown>) => unknown;
}
interface NodeIncoming {
  statusCode?: number;
  headers: Record<string, string | string[] | undefined>;
  on(event: string, f: (x: never) => void): unknown;
  resume(): unknown;
  destroy(e?: Error): unknown;
}
interface NodeOutgoing {
  on(event: "error", f: (e: Error) => void): unknown;
  end(body?: string | Uint8Array): unknown;
}

/** node:http, where the runtime has it (Node, Bun); undefined elsewhere (a browser). */
function nodeHttp(): NodeHttp | undefined {
  const p = (globalThis as { process?: { getBuiltinModule?: (m: string) => unknown } }).process;
  const h = p?.getBuiltinModule?.("node:http") as NodeHttp | undefined;
  return typeof h?.request === "function" ? h : undefined;
}

/**
 * Sends a request to `url`, plain http, over a connection made directly to `address`, the address
 * the client checked (§7 Transport, TOOLS §11): no proxy (`HTTP_PROXY` included), no resolution of
 * the host but the one already made, and no redirect followed. `Host` names the URL's host.
 */
function pinnedRequest(http: NodeHttp, agent: unknown, url: URL, address: string, init: { method: string; headers: Headers; body?: string | Uint8Array; signal: AbortSignal }): Promise<Response> {
  return new Promise((resolve, reject) => {
    const headers: Record<string, string> = {};
    init.headers.forEach((v, k) => { headers[k] = v; });
    headers["host"] = url.host;
    if (init.body !== undefined) headers["content-length"] = String(typeof init.body === "string" ? new TextEncoder().encode(init.body).length : init.body.length);
    const req = http.request({ host: address, port: Number(url.port || 80), path: url.pathname + url.search, method: init.method, headers, signal: init.signal, agent }, (res) => {
      const status = res.statusCode ?? 0;
      const h = new Headers();
      for (const [k, v] of Object.entries(res.headers)) {
        if (Array.isArray(v)) for (const x of v) h.append(k, x);
        else if (v !== undefined) h.set(k, v);
      }
      if (init.method === "HEAD" || status === 204 || status === 205 || status === 304) {
        res.resume();
        resolve(new Response(null, { status, headers: h }));
        return;
      }
      const body = new ReadableStream<Uint8Array>({
        start(ctl) {
          res.on("data", (c: Uint8Array) => ctl.enqueue(new Uint8Array(c)));
          res.on("end", () => ctl.close());
          res.on("error", (e: Error) => ctl.error(e));
        },
        cancel() {
          res.destroy();
        },
      });
      resolve(new Response(body, { status, headers: h }));
    });
    req.on("error", reject);
    req.end(init.body);
  });
}

/**
 * A sealed or end-to-end answer this client can't open (Addendum E), or a grant to narrow or seal
 * where WebCrypto has no Ed25519.
 */
export class UnsupportedError extends Error {
  constructor(message: string) {
    super(`patchlog: ${message}`);
    this.name = "UnsupportedError";
  }
}

/**
 * The 302 by which the origin sends a partial reader to its filtered view (§7.9). `location` is
 * empty where the runtime hides redirects (browsers).
 */
export class FilteredReadError extends PatchlogError {
  readonly location: string;
  constructor(method: string, path: string, location: string, headers?: Headers) {
    super({ status: 302, body: { code: "filtered" }, method, path, headers });
    this.name = "FilteredReadError";
    this.location = location;
    this.message = `patchlog: ${method} ${path}: this grant reads a filtered view of the namespace (§7.9)` +
      (location ? ` at ${location}` : "");
  }
}

const isErr = (e: unknown, status: number, ...codes: string[]): boolean =>
  e instanceof PatchlogError && e.status === status && (codes.length === 0 || codes.includes(e.code));

/** 412: someone wrote first. `err.head` is the new head. */
export const isStale = (e: unknown): e is PatchlogError => isErr(e, 412);
/** 410 for a tombstoned or purged resource or namespace (not a pruned revision). */
export const isGone = (e: unknown): e is PatchlogError => isErr(e, 410) && (e as PatchlogError).code !== "pruned";
export const isPruned = (e: unknown): e is PatchlogError => isErr(e, 410, "pruned");
export const isPurged = (e: unknown): e is PatchlogError => isErr(e, 410, "purged");
export const isNotFound = (e: unknown): e is PatchlogError => isErr(e, 404);
export const isFrozen = (e: unknown): e is PatchlogError => isErr(e, 409, "frozen");
export const isInUse = (e: unknown): e is PatchlogError => isErr(e, 409, "in_use");
export const isInvalid = (e: unknown): e is PatchlogError => isErr(e, 422, "invalid");
export const isRateLimited = (e: unknown): e is PatchlogError => isErr(e, 429);
export const isAuth = (e: unknown): e is PatchlogError => isErr(e, 401) || isErr(e, 403);
export const isBadInput = (e: unknown): e is PatchlogError => isErr(e, 400);
export const isLimit = (e: unknown): e is PatchlogError => e instanceof PatchlogError && e.limit !== undefined;
/** Worth retrying unchanged: no answer, or 408, 429, 5xx. */
export const isTransient = (e: unknown): boolean =>
  e instanceof TransportError ||
  (e instanceof PatchlogError && !(e instanceof FilteredReadError) &&
    (e.status === 408 || e.status === 429 || e.status >= 500));

// ─── Ids, canonical JSON, hashing ────────────────────────────────────────────────────────────

const B32 = "abcdefghijklmnopqrstuvwxyz234567";
const ID_RE = /^1[a-z2-7]{32}$/;
const GESTURE_RE = /^[a-z2-7]{26}$/;
const NS_RE = /^[a-z0-9][a-z0-9_-]{0,63}$/;
const RES_RE = /^[a-z0-9][a-z0-9._-]{0,127}$/;
const MAX_SAFE = 9007199254740991;
const enc = new TextEncoder();

export const isId = (s: unknown): s is Id => typeof s === "string" && ID_RE.test(s) && base32Roundtrips(s);
export const isGesture = (s: unknown): s is string => typeof s === "string" && GESTURE_RE.test(s);
export const isNamespaceName = (s: unknown): s is string => typeof s === "string" && NS_RE.test(s);
export const isResourceName = (s: unknown): s is string => typeof s === "string" && RES_RE.test(s);

function base32(bytes: Uint8Array): string {
  let out = "", bits = 0, acc = 0;
  for (const b of bytes) {
    acc = (acc << 8) | b;
    bits += 8;
    while (bits >= 5) {
      out += B32[(acc >>> (bits - 5)) & 31];
      bits -= 5;
    }
    acc &= (1 << bits) - 1;
  }
  if (bits > 0) out += B32[(acc << (5 - bits)) & 31];
  return out;
}

function unbase32(s: string): Uint8Array {
  const out = new Uint8Array(Math.floor((s.length * 5) / 8));
  let bits = 0, acc = 0, i = 0;
  for (const c of s) {
    const v = B32.indexOf(c);
    if (v < 0) throw new InputError(`invalid base32 character ${JSON.stringify(c)}`);
    acc = (acc << 5) | v;
    bits += 5;
    if (bits >= 8) {
      out[i++] = (acc >>> (bits - 8)) & 0xff;
      bits -= 8;
    }
    acc &= (1 << bits) - 1;
  }
  return out;
}

// An id's last character carries 0 spare bits for 160 bits (32 × 5), so every [a-z2-7]{32}
// decodes; the check stays for symmetry with the server's Parse.
function base32Roundtrips(id: string): boolean {
  return base32(unbase32(id.slice(1))) === id.slice(1);
}

function idBytes(id: Id): Uint8Array {
  if (!isId(id)) throw new InputError(`invalid id ${JSON.stringify(id)}`);
  return unbase32(id.slice(1));
}

function randomBase32(bytes: number): string {
  const b = new Uint8Array(bytes);
  crypto.getRandomValues(b);
  return base32(b);
}

/** A fresh gesture id: 128 random bits as 26 base32 characters (§7.2). One per user action. */
export const newGesture = (): string => randomBase32(16);
/** A fresh `$nonce` / `Blob-Nonce` value (§C.7). */
export const newNonce = (): string => randomBase32(16);

const NONCHAR_OR_SURROGATE = /[\uD800-\uDFFF﷐-﷯￾￿]/;

function checkString(s: string, where: string): void {
  if (!NONCHAR_OR_SURROGATE.test(s)) return;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c >= 0xfdd0 && c <= 0xfdef) throw new InputError(`${where}: Unicode noncharacter U+${hex4(c)}`);
    if ((c & 0xfffe) === 0xfffe) throw new InputError(`${where}: Unicode noncharacter U+${hex4(c)}`);
    if (c >= 0xdc00 && c <= 0xdfff) throw new InputError(`${where}: lone surrogate`);
    if (c >= 0xd800 && c <= 0xdbff) {
      const d = s.charCodeAt(i + 1);
      if (!(d >= 0xdc00 && d <= 0xdfff)) throw new InputError(`${where}: lone surrogate`);
      if ((c & 0x3f) === 0x3f && d >= 0xdffe) throw new InputError(`${where}: Unicode noncharacter`);
      i++;
    }
  }
}

const hex4 = (c: number) => c.toString(16).toUpperCase().padStart(4, "0");

/**
 * The RFC 8785 (JCS) canonical form of `v`, as the server stores and hashes it (§3.1). Throws
 * `InputError` for anything the server would refuse: non-finite numbers, integers beyond
 * ±(2⁵³−1), lone surrogates, noncharacters, and values that aren't JSON (undefined in arrays,
 * functions, class instances, cycles). Object members whose value is `undefined` are left out.
 */
export function canonicalize(v: unknown): string {
  const out: string[] = [];
  const stack = new Set<object>();
  const walk = (x: unknown, path: string): void => {
    switch (typeof x) {
      case "string":
        checkString(x, path || "/");
        out.push(JSON.stringify(x));
        return;
      case "number": {
        if (!Number.isFinite(x)) throw new InputError(`${path || "/"}: non-finite number`);
        const a = Math.abs(x);
        if (a > MAX_SAFE && a < 1e21 && Number.isInteger(x)) {
          throw new InputError(`${path || "/"}: integer ${x} is outside ±(2^53−1) (I-JSON)`);
        }
        out.push(Object.is(x, -0) ? "0" : JSON.stringify(x));
        return;
      }
      case "boolean":
        out.push(x ? "true" : "false");
        return;
      case "object": {
        if (x === null) {
          out.push("null");
          return;
        }
        if (stack.has(x)) throw new InputError(`${path || "/"}: cyclic value`);
        stack.add(x);
        if (Array.isArray(x)) {
          out.push("[");
          // An index loop, so holes (`[1, , 3]`) are seen and refused, not skipped.
          for (let i = 0; i < x.length; i++) {
            const e: unknown = x[i];
            if (i > 0) out.push(",");
            if (e === undefined) throw new InputError(`${path}/${i}: undefined is not JSON`);
            walk(e, `${path}/${i}`);
          }
          out.push("]");
        } else {
          const proto = Object.getPrototypeOf(x);
          if (proto !== Object.prototype && proto !== null) {
            throw new InputError(`${path || "/"}: ${proto?.constructor?.name ?? "object"} is not a plain JSON object`);
          }
          const keys = Object.keys(x).filter((k) => (x as Record<string, unknown>)[k] !== undefined).sort();
          out.push("{");
          keys.forEach((k, i) => {
            checkString(k, `${path}/${k}`);
            if (i > 0) out.push(",");
            out.push(JSON.stringify(k), ":");
            walk((x as Record<string, unknown>)[k], `${path}/${escapeToken(k)}`);
          });
          out.push("}");
        }
        stack.delete(x);
        return;
      }
      default:
        throw new InputError(`${path || "/"}: ${typeof x} is not JSON`);
    }
  };
  walk(v, "");
  return out.join("");
}

async function sha256(...parts: Uint8Array[]): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", concatBytes(...parts)));
}

const LF = new Uint8Array([0x0a]);
const toId = (digest: Uint8Array): Id => "1" + base32(digest.subarray(0, 20));

/** `trunc160(sha256(bytes(parent) ‖ 0x0A ‖ body))` in text form (§3.3–§3.5). */
export async function hashId(parent: Id | "" | null | undefined, body: string | Uint8Array): Promise<Id> {
  const p = parent ? idBytes(parent) : new Uint8Array(0);
  return toId(await sha256(p, LF, typeof body === "string" ? enc.encode(body) : body));
}

/** The revision id appending `patches` on `parent` produces ("" for a create) (§3.3). */
export const revisionId = (parent: Id | "", patches: PatchSet | Json): Promise<Id> =>
  hashId(parent, canonicalize(patches));

/** The tombstone id deleting `head` produces (§3.4). */
export const tombstoneId = (head: Id): Promise<Id> => hashId(head, "tombstone");

/** A media type lowercased and without parameters, as blob ids hash it (§3.7). */
export function blobType(contentType: string): string {
  return contentType.split(";")[0]!.trim().toLowerCase();
}

/** A blob's id: sha256("patchlog-blob-v1\n" type "\n" nonce "\n" bytes), truncated (§3.7). */
export async function blobId(data: Uint8Array, type: string, nonce = ""): Promise<Id> {
  if (nonce !== "" && !isGesture(nonce)) throw new InputError(`invalid blob nonce ${JSON.stringify(nonce)}`);
  return toId(await sha256(enc.encode(`patchlog-blob-v1\n${blobType(type)}\n${nonce}\n`), data));
}

/** The RFC 9530 `sha-256=:…:` form of bytes' digest, as `Repr-Digest` and `/heads` give it. */
export async function reprDigest(data: Uint8Array | string): Promise<string> {
  const d = await sha256(typeof data === "string" ? enc.encode(data) : data);
  let s = "";
  for (const b of d) s += String.fromCharCode(b);
  return `sha-256=:${btoa(s)}:`;
}

/** A blob reference as documents hold it (§7.8). */
export interface BlobRef {
  $blob: Id;
  type: string;
  size: number;
  nonce?: string;
}

/** Whether `v` has the shape of a blob reference. */
export function isBlobRef(v: unknown): v is BlobRef {
  return isObject(v) && isId(v.$blob) && typeof v.type === "string" && typeof v.size === "number" &&
    (v.nonce === undefined || typeof v.nonce === "string");
}

// ─── JSON Pointer and JSON Patch (RFC 6901, RFC 6902) ────────────────────────────────────────

/** Escape one reference token (RFC 6901). */
export const escapeToken = (t: string): string => t.replace(/~/g, "~0").replace(/\//g, "~1");

/** Build a pointer from tokens: `pointer("a", 0, "b/c")` → `/a/0/b~1c`. */
export const pointer = (...tokens: (string | number)[]): string =>
  tokens.map((t) => "/" + escapeToken(String(t))).join("");

/** Parse a JSON Pointer into tokens. Throws on malformed pointers. */
export function parsePointer(p: string): string[] {
  if (p === "") return [];
  if (p[0] !== "/") throw new Error(`pointer ${JSON.stringify(p)} doesn't start with "/"`);
  return p.slice(1).split("/").map((t) => {
    if (/~[^01]|~$/.test(t)) throw new Error(`pointer ${JSON.stringify(p)} has a bad ~ escape`);
    return t.replace(/~1/g, "/").replace(/~0/g, "~");
  });
}

const hasOwn = (o: object, k: string) => Object.prototype.hasOwnProperty.call(o, k);

// Members are set with defineProperty so "__proto__" is an ordinary key, as JSON.parse makes it.
function setMember(o: JsonObject, k: string, v: Json): void {
  Object.defineProperty(o, k, { value: v, writable: true, enumerable: true, configurable: true });
}

/** A deep copy of a JSON value. */
export function cloneJson<T extends Json>(v: T): T {
  if (v === null || typeof v !== "object") return v;
  if (Array.isArray(v)) return v.map((x) => cloneJson(x)) as T;
  const o: JsonObject = {};
  for (const k of Object.keys(v)) setMember(o, k, cloneJson((v as JsonObject)[k]!));
  return o as T;
}

/** Structural JSON equality (as `test` uses it). */
export function jsonEqual(a: Json | undefined, b: Json | undefined): boolean {
  if (a === b) return true;
  if (a === null || b === null || typeof a !== "object" || typeof b !== "object") return false;
  if (Array.isArray(a) !== Array.isArray(b)) return false;
  if (Array.isArray(a)) {
    const bb = b as Json[];
    return a.length === bb.length && a.every((x, i) => jsonEqual(x, bb[i]));
  }
  const ak = Object.keys(a), bo = b as JsonObject;
  if (ak.length !== Object.keys(bo).length) return false;
  return ak.every((k) => hasOwn(bo, k) && jsonEqual((a as JsonObject)[k], bo[k]));
}

const INDEX_RE = /^(0|[1-9][0-9]*)$/;

/**
 * Apply a patch set to `doc` and return the result; `doc` itself is never changed. Throws
 * `PatchError` exactly where RFC 6902 says the whole patch fails. `doc` is `undefined` for a
 * resource that doesn't exist yet (only an `add` at "" can apply to it).
 */
export function applyPatch(doc: Json | undefined, patches: readonly PatchOp[]): Json {
  if (!Array.isArray(patches)) throw new PatchError(-1, patches, "a patch set is an array");
  let root: Json | undefined = doc === undefined ? undefined : cloneJson(doc);
  patches.forEach((op, i) => {
    root = applyOp(root, op, i);
  });
  if (root === undefined) throw new PatchError(patches.length - 1, undefined, "the patch leaves no document");
  return root;
}

function applyOp(root: Json | undefined, raw: PatchOp, i: number): Json | undefined {
  const fail = (why: string, test = false): never => {
    throw new PatchError(i, raw, why, test);
  };
  if (!isObject(raw as unknown)) fail("not an object");
  const op = raw as unknown as Record<string, unknown>;
  if (typeof op.path !== "string") fail("missing path");
  let path: string[] = [];
  try {
    path = parsePointer(op.path as string);
  } catch (e) {
    fail(errorMessage(e));
  }
  const needValue = () => {
    if (!hasOwn(op, "value")) fail(`${op.op} needs a value`);
    return cloneJson(op.value as Json);
  };
  const fromPath = (): string[] => {
    if (typeof op.from !== "string") fail(`${op.op} needs from`);
    try {
      return parsePointer(op.from as string);
    } catch (e) {
      return fail(errorMessage(e));
    }
  };
  // Resolve the parent container of tokens and the last token.
  const locate = (doc: Json | undefined, tokens: string[]): { parent: Json; key: string } => {
    let cur = doc;
    for (let j = 0; j < tokens.length - 1; j++) {
      cur = child(cur, tokens[j]!);
      if (cur === undefined) fail(`path ${pointer(...tokens.slice(0, j + 1))} doesn't exist`);
    }
    if (cur === null || typeof cur !== "object") fail(`the parent of ${pointer(...tokens)} isn't a container`);
    return { parent: cur as Json, key: tokens[tokens.length - 1]! };
  };
  const get = (doc: Json | undefined, tokens: string[]): Json => {
    let cur = doc;
    for (const t of tokens) {
      cur = child(cur, t);
      if (cur === undefined) break;
    }
    if (cur === undefined) fail(`path ${pointer(...tokens)} doesn't exist`);
    return cur as Json;
  };
  const add = (doc: Json | undefined, tokens: string[], value: Json): Json => {
    if (tokens.length === 0) return value;
    const { parent, key } = locate(doc, tokens);
    if (Array.isArray(parent)) {
      if (key === "-") parent.push(value);
      else {
        if (!INDEX_RE.test(key) || Number(key) > parent.length) fail(`array index ${key} out of range`);
        parent.splice(Number(key), 0, value);
      }
    } else setMember(parent as JsonObject, key, value);
    return doc as Json;
  };
  const remove = (doc: Json | undefined, tokens: string[]): Json | undefined => {
    if (tokens.length === 0) return undefined;
    const { parent, key } = locate(doc, tokens);
    if (Array.isArray(parent)) {
      if (!INDEX_RE.test(key) || Number(key) >= parent.length) fail(`array index ${key} out of range`);
      parent.splice(Number(key), 1);
    } else {
      if (!hasOwn(parent as JsonObject, key)) fail(`path ${pointer(...tokens)} doesn't exist`);
      delete (parent as JsonObject)[key];
    }
    return doc;
  };
  switch (op.op) {
    case "add":
      return add(root, path, needValue());
    case "remove":
      if (root === undefined) fail("no document");
      return remove(root, path);
    case "replace": {
      const v = needValue();
      get(root, path);
      if (path.length === 0) return v;
      const { parent, key } = locate(root, path);
      if (Array.isArray(parent)) parent[Number(key)] = v;
      else setMember(parent as JsonObject, key, v);
      return root;
    }
    case "move": {
      const from = fromPath();
      if (path.length > from.length && from.every((t, j) => t === path[j])) {
        fail("can't move a value into one of its children");
      }
      const v = get(root, from);
      return add(remove(root, from), path, v);
    }
    case "copy":
      return add(root, path, cloneJson(get(root, fromPath())));
    case "test": {
      const v = needValue();
      let cur: Json | undefined = root;
      for (const t of path) if ((cur = child(cur, t)) === undefined) break;
      if (cur === undefined || !jsonEqual(cur, v)) fail(`test at ${op.path as string} failed`, true);
      return root;
    }
    default:
      return fail(`unknown op ${JSON.stringify(op.op)}`);
  }
}

function child(cur: Json | undefined, t: string): Json | undefined {
  if (Array.isArray(cur)) return INDEX_RE.test(t) ? cur[Number(t)] : undefined;
  if (isObject(cur)) return hasOwn(cur, t) ? cur[t] : undefined;
  return undefined;
}

/**
 * Merge consecutive writes to the same path: `replace /x` after `add|replace /x` keeps one op.
 * Typing in a field produces exactly this pattern. Nothing else is touched, so `test` guards and
 * the order of other ops survive.
 */
export function compactPatches(patches: readonly PatchOp[]): PatchSet {
  const out: PatchSet = [];
  for (const op of patches) {
    const prev = out[out.length - 1];
    if (op.op === "replace" && prev && (prev.op === "add" || prev.op === "replace") && prev.path === op.path &&
      !(prev.op === "add" && prev.path.endsWith("/-"))) {
      out[out.length - 1] = { ...prev, value: op.value };
      continue;
    }
    out.push(op);
  }
  return out;
}

// ─── Grants (§C.8) ───────────────────────────────────────────────────────────────────────────
//
// Grants are Biscuit v3 tokens, in the subset internal/grant/biscuit.go reads and writes: every
// block holds the single fact grant_block("<canonical JSON>"), keys and signatures are Ed25519,
// there are no third-party blocks and no context, and every block is signed over Biscuit's
// version 1 payload, which binds the previous block's signature. This client narrows and seals
// them; minting needs a namespace or operator key, and verifying is the server's.

const GRANT_FACT = "grant_block";
const GRANT_MAX_BLOCKS = 64;
const BLOCK_VERSION = 3; // Biscuit 3.0 datalog, written; 3–6 are read
const SIG_VERSION = 1;
const SYMBOL_OFFSET = 1024;
// Biscuit's default symbol table (indexes 0…27); a token's own symbols start at SYMBOL_OFFSET.
const DEFAULT_SYMBOLS = ["read", "write", "resource", "operation", "right", "time", "role", "owner",
  "tenant", "namespace", "user", "team", "service", "admin", "email", "group", "member", "ip_address",
  "client", "client_ip", "domain", "path", "version", "cluster", "node", "hostname", "nonce", "query"];
// PKCS#8 PrivateKeyInfo for an Ed25519 seed (RFC 8410), the 32 seed bytes follow: WebCrypto
// can't import a raw private key.
const PKCS8_ED25519 = new Uint8Array([0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20]);
const utf8 = new TextDecoder("utf-8", { fatal: true });

/** A grant's blocks as `inspectGrant` reads them. */
export interface GrantInfo {
  /** Each block's JSON object, the root block first, then the narrowing blocks in order. */
  blocks: JsonObject[];
  /** Sealed (§C.8): the token carries a final signature, so nobody can narrow it further. */
  sealed: boolean;
}

/**
 * Reads a grant's blocks offline: the token's structure is checked as the server checks it
 * (§C.8), but no signature is verified, so the blocks say what the token claims, not what a
 * server will accept. Throws `InputError` for a token that isn't a grant.
 */
export function inspectGrant(token: string): GrantInfo {
  const g = parseGrant(token);
  const blocks = g.json.map((s, i) => {
    const v: unknown = JSON.parse(s);
    if (!isObject(v)) throw new InputError(`grant: block ${i} is not a JSON object`);
    return v;
  });
  return { blocks, sealed: g.finalSig !== undefined };
}

/**
 * Narrows a grant with one more block (§C.1, §C.8), e.g. `{ can: ["read"] }`, or `{ via:
 * "svc:x", rules: [...] }`, so a backend can hand a browser a grant and the browser pass a
 * narrower one to a less trusted part. The block is canonicalized (`canonicalize`) and signed
 * with the token's proof; the result carries a fresh proof, so it can be narrowed again. A
 * narrowing block only restricts, and the server refuses (401) one with fields a narrowing
 * block can't have. Throws `InputError` for a sealed token or one that isn't a grant, and
 * `UnsupportedError` where WebCrypto has no Ed25519.
 */
export async function narrowGrant(token: string, block: object): Promise<string> {
  if (!isObject(block)) throw new InputError("grant: a block must be a JSON object");
  const json = canonicalize(block);
  const g = parseGrant(token);
  if (!g.nextSecret) throw new InputError("grant: the grant is sealed, so it can't be narrowed");
  if (g.blocks.length >= GRANT_MAX_BLOCKS) throw new InputError("grant: too many blocks");
  await requireEd25519();
  const last = g.blocks[g.blocks.length - 1]!;
  const key = await importSeed(g.nextSecret, last.nextKey);
  const next = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]) as CryptoKeyPair;
  const nextKey = new Uint8Array(await crypto.subtle.exportKey("raw", next.publicKey));
  const d = (await crypto.subtle.exportKey("jwk", next.privateKey)).d;
  const nextSecret = d ? b64urlDecode(d) : new Uint8Array(0);
  if (nextKey.length !== 32 || nextSecret.length !== 32) throw new UnsupportedError("grant: this runtime's Ed25519 keys don't export as expected");
  const sb: SignedBlock = { data: encodeBlockData(json, g.symbols), nextKey, sig: new Uint8Array(0), version: SIG_VERSION };
  sb.sig = await ed25519Sign(key, blockPayload(sb, last.sig));
  return b64urlEncode(encodeGrant([...g.blocks, sb], { nextSecret }));
}

/**
 * Seals a grant (§C.8): its proof becomes a final signature, so nobody can narrow it further.
 * Throws `InputError` for a token already sealed or that isn't a grant, and `UnsupportedError`
 * where WebCrypto has no Ed25519.
 */
export async function sealGrant(token: string): Promise<string> {
  const g = parseGrant(token);
  if (!g.nextSecret) throw new InputError("grant: the grant is already sealed");
  await requireEd25519();
  const last = g.blocks[g.blocks.length - 1]!;
  const key = await importSeed(g.nextSecret, last.nextKey);
  const finalSig = await ed25519Sign(key, concatBytes(last.data, le32(0), last.nextKey, last.sig));
  return b64urlEncode(encodeGrant(g.blocks, { finalSig }));
}

interface SignedBlock {
  data: Uint8Array; // the serialized Block, kept byte for byte: the signatures cover it
  nextKey: Uint8Array;
  sig: Uint8Array;
  version: number;
}

interface ParsedGrant {
  blocks: SignedBlock[];
  json: string[]; // each block's grant_block string
  symbols: string[]; // the token's own symbols, in order, for the next block
  nextSecret?: Uint8Array;
  finalSig?: Uint8Array;
}

let ed25519Support: Promise<void> | undefined;

/** Resolves where WebCrypto signs with Ed25519, else rejects with `UnsupportedError`. */
function requireEd25519(): Promise<void> {
  ed25519Support ??= (async () => {
    try {
      await crypto.subtle.generateKey({ name: "Ed25519" }, false, ["sign", "verify"]);
    } catch (e) {
      throw new UnsupportedError(`narrowing or sealing a grant needs Ed25519 in WebCrypto (crypto.subtle), which this runtime lacks: ${errorMessage(e)}`);
    }
  })();
  return ed25519Support;
}

/** The signing key of a 32-byte seed, checked against the public key it must have. */
async function importSeed(seed: Uint8Array, pub: Uint8Array): Promise<CryptoKey> {
  const key = await crypto.subtle.importKey("pkcs8", concatBytes(PKCS8_ED25519, seed), { name: "Ed25519" }, true, ["sign"]);
  const x = (await crypto.subtle.exportKey("jwk", key)).x;
  if (!x || !bytesEqual(b64urlDecode(x), pub)) throw new InputError("grant: the proof does not match the last block");
  return key;
}

async function ed25519Sign(key: CryptoKey, data: BufferSource): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, key, data));
}

const le32 = (v: number): Uint8Array => new Uint8Array([v & 0xff, (v >>> 8) & 0xff, (v >>> 16) & 0xff, (v >>> 24) & 0xff]);

/** The version 1 signature payload of a narrowing block, binding the previous signature. */
function blockPayload(sb: SignedBlock, prevSig: Uint8Array) {
  return concatBytes(enc.encode("\0BLOCK\0\0VERSION\0"), le32(sb.version), enc.encode("\0PAYLOAD\0"), sb.data,
    enc.encode("\0ALGORITHM\0"), le32(0), enc.encode("\0NEXTKEY\0"), sb.nextKey, enc.encode("\0PREVSIG\0"), prevSig);
}

function concatBytes(...parts: Uint8Array[]) {
  let n = 0;
  for (const p of parts) n += p.length;
  const out = new Uint8Array(n);
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((x, i) => x === b[i]);
}

/** URL-safe base64 with padding, as Biscuit tokens are written. */
function b64urlEncode(b: Uint8Array): string {
  let s = "";
  for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode(...b.subarray(i, i + 0x8000));
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_");
}

/** URL-safe base64, padded or not. */
function b64urlDecode(s: string): Uint8Array {
  const raw = s.replace(/=+$/, "");
  if (!/^[A-Za-z0-9_-]*$/.test(raw) || raw.length % 4 === 1 || (raw !== s && s.length % 4 !== 0)) {
    throw new InputError("grant: not URL-safe base64");
  }
  const bin = atob(raw.replace(/-/g, "+").replace(/_/g, "/") + "==".slice(0, (4 - (raw.length % 4)) % 4));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

// Protobuf, only the varint and length-delimited fields Biscuit's messages use.

function pbVarint(out: number[], v: number): void {
  while (v >= 128) {
    out.push((v % 128) | 128);
    v = Math.floor(v / 128);
  }
  out.push(v);
}

function pbUint(out: number[], field: number, v: number): number[] {
  pbVarint(out, field * 8);
  pbVarint(out, v);
  return out;
}

function pbBytes(out: number[], field: number, v: Uint8Array | number[]): number[] {
  pbVarint(out, field * 8 + 2);
  pbVarint(out, v.length);
  for (const b of v) out.push(b);
  return out;
}

function encodeSignedBlock(sb: SignedBlock): number[] {
  const b = pbBytes([], 1, sb.data);
  pbBytes(b, 2, pbBytes(pbUint([], 1, 0), 2, sb.nextKey)); // PublicKey { Ed25519, key }
  pbBytes(b, 3, sb.sig);
  if (sb.version > 0) pbUint(b, 5, sb.version);
  return b;
}

function encodeGrant(blocks: SignedBlock[], proof: { nextSecret: Uint8Array } | { finalSig: Uint8Array }): Uint8Array {
  const b = pbBytes([], 2, encodeSignedBlock(blocks[0]!));
  for (const sb of blocks.slice(1)) pbBytes(b, 3, encodeSignedBlock(sb));
  pbBytes(b, 4, "nextSecret" in proof ? pbBytes([], 1, proof.nextSecret) : pbBytes([], 2, proof.finalSig));
  return new Uint8Array(b);
}

/**
 * The Block holding grant_block(json), given the symbols the token defined so far: a symbol is
 * the default table's index, else the token's, else added by this block (as biscuit.go's
 * encodeBlockData, so the indexes match every Biscuit implementation's).
 */
function encodeBlockData(json: string, symbols: readonly string[]): Uint8Array {
  const added: string[] = [];
  const index = (s: string): number => {
    let i = DEFAULT_SYMBOLS.indexOf(s);
    if (i >= 0) return i;
    i = symbols.indexOf(s);
    if (i >= 0) return SYMBOL_OFFSET + i;
    i = added.indexOf(s);
    if (i < 0) i = added.push(s) - 1;
    return SYMBOL_OFFSET + symbols.length + i;
  };
  const name = index(GRANT_FACT);
  const str = index(json);
  const fact = pbBytes([], 1, pbBytes(pbUint([], 1, name), 2, pbUint([], 3, str)));
  const b: number[] = [];
  for (const s of added) pbBytes(b, 1, enc.encode(s));
  pbUint(b, 3, BLOCK_VERSION);
  pbBytes(b, 4, fact);
  return new Uint8Array(b);
}

interface PbField { num: number; wt: number; v: number; b: Uint8Array }

function pbParse(msg: string, data: Uint8Array): PbField[] {
  const out: PbField[] = [];
  let pos = 0;
  const varint = (): number => {
    let v = 0, mul = 1;
    for (let i = 0; i < 10; i++) {
      if (pos >= data.length) break;
      const c = data[pos++]!;
      v += (c & 0x7f) * mul;
      if (c < 0x80) {
        if (v > MAX_SAFE) break;
        return v;
      }
      mul *= 128;
    }
    throw new InputError(`grant: ${msg}: malformed protobuf`);
  };
  while (pos < data.length) {
    const k = varint();
    const f: PbField = { num: Math.floor(k / 8), wt: k % 8, v: 0, b: new Uint8Array(0) };
    if (f.num === 0 || f.num > 2 ** 29) throw new InputError(`grant: ${msg}: malformed protobuf`);
    if (f.wt === 0) {
      f.v = varint();
    } else if (f.wt === 2) {
      const l = varint();
      if (l > data.length - pos) throw new InputError(`grant: ${msg}: malformed protobuf`);
      f.b = data.subarray(pos, pos + l);
      pos += l;
    } else {
      throw new InputError(`grant: ${msg}: unexpected protobuf wire type ${f.wt}`);
    }
    out.push(f);
  }
  return out;
}

// A message's fields: number → [wire type, repeated]. Unknown and repeated singular fields are
// refused.
type PbSchema = Record<number, [number, boolean]>;

function pbMessage(msg: string, data: Uint8Array, schema: PbSchema): (num: number) => PbField[] {
  const out = new Map<number, PbField[]>();
  for (const f of pbParse(msg, data)) {
    const d = schema[f.num];
    if (!d) throw new InputError(`grant: ${msg}: unexpected field ${f.num}`);
    if (f.wt !== d[0]) throw new InputError(`grant: ${msg}: field ${f.num} has the wrong wire type`);
    const fs = out.get(f.num) ?? [];
    if (!d[1] && fs.length > 0) throw new InputError(`grant: ${msg}: field ${f.num} repeated`);
    fs.push(f);
    out.set(f.num, fs);
  }
  return (num) => out.get(num) ?? [];
}

const SCHEMA_BISCUIT: PbSchema = { 1: [0, false], 2: [2, false], 3: [2, true], 4: [2, false] };
const SCHEMA_SIGNED_BLOCK: PbSchema = { 1: [2, false], 2: [2, false], 3: [2, false], 4: [2, false], 5: [0, false] };
const SCHEMA_PUBLIC_KEY: PbSchema = { 1: [0, false], 2: [2, false] };
const SCHEMA_PROOF: PbSchema = { 1: [2, false], 2: [2, false] };
const SCHEMA_BLOCK: PbSchema = { 1: [2, true], 2: [2, false], 3: [0, false], 4: [2, true], 5: [2, true], 6: [2, true], 7: [2, true], 8: [2, true] };
const SCHEMA_FACT: PbSchema = { 1: [2, false] };
const SCHEMA_PREDICATE: PbSchema = { 1: [0, false], 2: [2, true] };

/** Parses a bearer grant as the server does (biscuit.go parseContainer), checking no signature. */
function parseGrant(token: string): ParsedGrant {
  if (typeof token !== "string") throw new InputError("grant: a token must be a string");
  const data = b64urlDecode(token.startsWith("biscuit:") ? token.slice(8) : token);
  if (data.length === 0) throw new InputError("grant: empty token");
  const top = pbMessage("Biscuit", data, SCHEMA_BISCUIT); // rootKeyId (1) is ignored, as the server does
  if (top(2).length === 0) throw new InputError("grant: no authority block");
  if (top(3).length + 1 > GRANT_MAX_BLOCKS) throw new InputError("grant: too many blocks");
  const blocks = [...top(2), ...top(3)].map((f, i) => {
    try {
      return parseSignedBlock(f.b);
    } catch (e) {
      throw new InputError(`grant: block ${i}: ${errorMessage(e).replace(/^patchlog: grant: /, "")}`);
    }
  });
  blocks.forEach((sb, i) => {
    if (sb.version !== SIG_VERSION) throw new InputError(`grant: block ${i}: signature not over Biscuit's version 1 payload`);
  });
  const g: ParsedGrant = { blocks, json: [], symbols: [] };
  blocks.forEach((sb, i) => {
    try {
      const { json, added } = parseBlockData(sb.data, g.symbols);
      g.json.push(json);
      g.symbols.push(...added);
    } catch (e) {
      throw new InputError(`grant: block ${i}: ${errorMessage(e).replace(/^patchlog: grant: /, "")}`);
    }
  });
  const proof = top(4)[0];
  if (!proof) throw new InputError("grant: no proof");
  const pf = pbMessage("Proof", proof.b, SCHEMA_PROOF);
  const [secret] = pf(1), [final] = pf(2);
  if (secret && !final) {
    if (secret.b.length !== 32) throw new InputError("grant: invalid next secret");
    g.nextSecret = secret.b;
  } else if (final && !secret) {
    if (final.b.length !== 64) throw new InputError("grant: invalid final signature");
    g.finalSig = final.b;
  } else {
    throw new InputError("grant: the proof needs a next secret or a final signature");
  }
  return g;
}

function parseSignedBlock(data: Uint8Array): SignedBlock {
  const m = pbMessage("SignedBlock", data, SCHEMA_SIGNED_BLOCK);
  if (m(4).length > 0) throw new InputError("grant: third-party blocks are not allowed");
  const [blk] = m(1), [pkf] = m(2), [sig] = m(3), [ver] = m(5);
  if (!blk || !pkf || !sig) throw new InputError("grant: incomplete signed block");
  if (ver && ver.v > 1) throw new InputError(`grant: unsupported signature version ${ver.v}`);
  const pk = pbMessage("PublicKey", pkf.b, SCHEMA_PUBLIC_KEY);
  const [alg] = pk(1), [key] = pk(2);
  if (!alg || !key) throw new InputError("grant: incomplete public key");
  if (alg.v !== 0) throw new InputError("grant: only Ed25519 keys are allowed");
  if (key.b.length !== 32) throw new InputError("grant: invalid Ed25519 public key");
  if (sig.b.length !== 64) throw new InputError("grant: invalid Ed25519 signature");
  return { data: blk.b, nextKey: key.b, sig: sig.b, version: ver ? ver.v : 0 };
}

/** A Block's grant_block string and the symbols it adds (biscuit.go parseBlockData). */
function parseBlockData(data: Uint8Array, symbols: readonly string[]): { json: string; added: string[] } {
  const m = pbMessage("Block", data, SCHEMA_BLOCK);
  const version = m(3)[0]?.v ?? 0;
  if ((m(2)[0]?.b.length ?? 0) > 0) throw new InputError("grant: a block must not have a context");
  if (m(5).length > 0) throw new InputError("grant: a block must not have rules");
  if (m(6).length > 0) throw new InputError("grant: a block must not have checks");
  if (m(7).length > 0) throw new InputError("grant: a block must not have scopes");
  if (m(8).length > 0) throw new InputError("grant: a block must not have public keys");
  if (m(4).length !== 1) throw new InputError("grant: a block must have exactly one fact");
  if (version < 3 || version > 6) throw new InputError("grant: unsupported block version");
  const added: string[] = [];
  for (const f of m(1)) {
    let s: string;
    try {
      s = utf8.decode(f.b);
    } catch {
      throw new InputError("grant: a symbol is not UTF-8");
    }
    if (DEFAULT_SYMBOLS.includes(s) || symbols.includes(s) || added.includes(s)) throw new InputError("grant: symbol defined twice");
    added.push(s);
  }
  const lookup = (i: number): string | undefined => {
    if (i < DEFAULT_SYMBOLS.length) return DEFAULT_SYMBOLS[i];
    const j = i - SYMBOL_OFFSET;
    if (j < 0) return undefined;
    return j < symbols.length ? symbols[j] : added[j - symbols.length];
  };
  const notGrant = () => new InputError("grant: the fact must be grant_block(<string>)");
  const [pf] = pbMessage("Fact", m(4)[0]!.b, SCHEMA_FACT)(1);
  if (!pf) throw new InputError("grant: fact without predicate");
  const pred = pbMessage("Predicate", pf.b, SCHEMA_PREDICATE);
  const [name] = pred(1), terms = pred(2);
  if (!name || terms.length !== 1 || lookup(name.v) !== GRANT_FACT) throw notGrant();
  let term: PbField[];
  try {
    term = pbParse("Term", terms[0]!.b);
  } catch {
    throw notGrant();
  }
  if (term.length !== 1 || term[0]!.num !== 3 || term[0]!.wt !== 0) throw notGrant();
  const json = lookup(term[0]!.v);
  if (json === undefined) throw new InputError("grant: unknown symbol");
  // Symbols a block defines but doesn't use would carry data outside its one fact.
  for (const a of added) {
    if (a !== GRANT_FACT && a !== json) throw new InputError("grant: unused symbol");
  }
  return { json, added };
}

// ─── Wire types ──────────────────────────────────────────────────────────────────────────────

/** GET / (§7). */
export interface Root {
  origin: string;
  /** Dotted spec version, e.g. "0.92". */
  spec: string;
  /** "grants" or "disabled". */
  auth: string;
  jwks_uri?: string;
}

export type HeadState = "live" | "absent" | "tombstoned" | "purged";

/** A resource's head pointer (§7.1). */
export interface Head {
  state: HeadState;
  /** The head revision (live) or the tombstone (tombstoned). */
  id?: Id;
  /** Tombstoned: the last live revision. */
  last?: Id;
  /** Tombstoned: where the document moved, a bare name or /r/{ns}/{name} (§8.1). */
  successor?: string;
  /** Purged with its namespace: the purge-ns entry. */
  purgedNamespace?: Id;
}

/** A document at a revision (§7.1). */
export interface Doc<T extends Json = Json> {
  id: Id;
  value: T;
  /** The canonical bytes as served, decoded. */
  raw: string;
  /** Last-Modified, where the server sent one. */
  modified?: Date;
  /** Repr-Digest's sha-256 member, where the server sent one (already checked). */
  digest?: string;
}

export interface GrantRef { id: string; sub: string; kid: string }

/** One entry of a resource log (§7.1). */
export interface LogEntry {
  id: Id;
  parent: Id | "";
  kind: "rev" | "tombstone";
  /** Absent for tombstones and for pruned patch sets. */
  patches?: PatchSet;
  author: string;
  created: string;
  via?: string[];
  grant?: GrantRef;
  signature?: string;
  gesture?: string;
  undoes?: string;
}

export type NSEntryKind = "head" | "tombstone" | "purge" | "config" | "batch" | "branch" | "purge-ns" | "prune";

/** One entry of a namespace log (§3.5, §7.4). Batch sub-entries carry only resource/kind/target. */
export interface NSEntry {
  id: Id;
  prev: Id | "";
  kind: NSEntryKind | (string & {});
  resource?: string;
  name?: string;
  at?: Id;
  target?: Id;
  schema?: string;
  entries?: NSEntry[];
  source?: JsonObject;
  forced?: boolean;
  author?: string;
  via?: string[];
  grant?: GrantRef | null;
  gesture?: string;
  undoes?: string;
  gestures?: Record<string, { gesture?: string; undoes?: string }[]>;
  created?: string;
}

/** The outcome of a resource write. */
export interface WriteResult {
  /**
   * 201, or 200 when the server answered an identical retry with the original write, or when a
   * 412 hid that the write had landed and the log showed it (then without `nsId`).
   */
  status: 200 | 201;
  /** The new revision or tombstone id. */
  id: Id;
  /** X-Namespace-Revision: the namespace entry the write recorded. */
  nsId?: Id;
  /** The log entry, where the server returns it. */
  entry?: LogEntry;
  /** The patch set as sent, `$nonce` included: applying it to the parent gives the new document. */
  patches?: PatchSet;
  gesture?: string;
  undoes?: string;
}

export interface NSHead { id: Id; config: Id }

export interface NSDoc { id: Id; config: Id; value: JsonObject; raw: string }

export interface HeadItem {
  resource: string;
  kind: "head" | "tombstone" | "purge";
  target: Id;
  created?: string;
  size?: number;
  digest?: string;
}

export interface NamespaceRow {
  name: string;
  created?: string;
  base?: { ns: string; at: Id };
  frozen: boolean;
  purged: boolean;
}

export interface BranchRow {
  name: string;
  at: Id;
  frozen: boolean;
  purged: boolean;
  successor?: string;
  drafts?: unknown;
}

export interface GestureEntry {
  resource: string;
  id: Id;
  kind: "rev" | "tombstone";
  gesture?: string;
  undoes?: string;
  author: string;
  ns_id: Id;
}

/** GET /ns/{ns}/principal (§7.4). */
export interface PrincipalInfo {
  principal?: JsonObject & { id?: string };
  kid?: string;
  key?: string;
  operator?: boolean;
  can: string[];
  roles: (string | { name: string; can?: string[]; rules?: Json[] })[];
  writer: {
    frozen?: boolean;
    successor?: string;
    nonce?: "required" | "optional";
    signatures?: "required" | "optional";
    level?: "at-rest" | "sealed" | "e2e";
    limits?: JsonObject;
  };
  /** X-Config-Revision. */
  config?: Id;
}

export interface ConfigResult { status: 200 | 201; config: Id; nsId?: Id }

export interface BranchResult { status: 200 | 201; name: string; config?: Id; nsId?: Id }

/** One step of a batch item (§7.5). */
export type BatchStep =
  | PatchSet
  | "delete"
  | { patches: PatchSet; gesture?: string; undoes?: string; signature?: string }
  | { delete: true; gesture?: string; undoes?: string; signature?: string };

export interface BatchItem {
  resource: string;
  /** The head to append on. Exactly one of ifMatch and ifNoneMatch. */
  ifMatch?: Id;
  ifNoneMatch?: "*";
  steps: BatchStep[];
  gesture?: string;
  undoes?: string;
}

export interface BatchRequest {
  items?: BatchItem[];
  config?: { ifMatch: Id; patches: PatchSet };
  /** Provenance, e.g. `{ ns, at }` of a branch being merged (§3.5, §7.5). */
  source?: JsonObject;
  gesture?: string;
  undoes?: string;
}

export interface BatchResult {
  /** 201; 200 for a dry run or an idempotent retry. */
  status: 200 | 201;
  nsId?: Id;
  /** The new config id, if the batch changed the config. */
  config?: Id;
  /** A dry run's per-item report. */
  items: { resource: string; ids: Id[]; status?: number; code?: string; raw: JsonObject }[];
  /** A dry run's config report. */
  configReport?: JsonObject;
  body: JsonObject;
}

export interface LongPollResult<E> {
  entries: E[];
  /** The next `since`. */
  since: Id | "";
  /** The next `cursor`. */
  cursor: string;
  /** 204: nothing arrived within the interval. */
  timeout: boolean;
}

export interface ResourceEvent {
  type: "revision" | "tombstone" | "purge" | "prune" | (string & {});
  /** The entry id for revision and tombstone events. */
  id?: Id;
  data: JsonObject;
}

// ─── Client ──────────────────────────────────────────────────────────────────────────────────

export type TokenSource = string | (() => string | undefined | Promise<string | undefined>);

export interface RetryPolicy {
  /** Total attempts per request, the first included. Default 5. 1 disables retries. */
  attempts: number;
  /** Ceiling of the first backoff (full jitter), doubled per attempt. Default 200 ms. */
  baseDelayMs: number;
  /** Largest backoff. Default 5 s. */
  maxDelayMs: number;
  /** A Retry-After longer than this is returned as the error instead of waited out. Default 30 s. */
  maxRetryAfterMs: number;
}

export type NonceMode =
  /** Ask GET /ns/{ns}/principal once per namespace; add a nonce where required, or where it can't tell. */
  | "auto"
  | "always"
  | "never";

export interface ClientOptions {
  /** The deployment origin, e.g. "https://pl.example". */
  baseUrl: string;
  /** A grant, sent as `Authorization: Bearer`; or a function returning the current one. */
  token?: TokenSource;
  /** `X-Author` for servers running with authentication disabled (`serve --dev`). */
  author?: string;
  /** Grants sent as `Source-Authorization` on every write (§6.1, §7.8). */
  sourceAuthorization?: string[];
  /** A fetch implementation. Defaults to globalThis.fetch. */
  fetch?: typeof fetch;
  /** Per-request timeout. Default 30 s. */
  timeoutMs?: number;
  /** Long-poll request timeout; must exceed the server's interval (default 20 s). Default 90 s. */
  longPollTimeoutMs?: number;
  retry?: Partial<RetryPolicy>;
  /** Add `$nonce` to patch sets (§C.7). Default "auto". */
  nonce?: NonceMode;
  /** Check returned ids, log chains and Repr-Digest. Default true. */
  verify?: boolean;
  /** Extra headers on every request. */
  headers?: Record<string, string>;
  /** Called for each retried request, for logging. */
  onRetry?: (info: { method: string; path: string; attempt: number; delayMs: number; error: unknown }) => void;
  /**
   * Origins credentials (`Authorization`, `Source-Authorization`, cookies) may go to over plain
   * http, each with its declared network's ranges (§7 Transport, TOOLS §11), for a network the
   * operator protects by other means, such as a cluster network between pods. The address checked
   * is the one the connection uses (v0.95): in Node and Bun, such a request goes through
   * `node:http`, not `fetch`, connected directly (never through a proxy, `HTTP_PROXY` included) to
   * the address the client resolved once with `lookup` and found, with every other address the name
   * resolves to, in the ranges (or to the host itself, an IP address in them); no redirect is
   * followed. Where the connection can't be pinned so (a browser, or a client given its own
   * `fetch`), it goes only to a host that is an IP address in the ranges. Never a default for every
   * host: without it, such a request is refused (`InputError`).
   */
  plainHttpOrigins?: PlainHttpOrigin[];
  /** Resolves a host name for `plainHttpOrigins`, once per request, the connection then made to the address it gives. Default: Node's or Bun's `dns.lookup`. */
  lookup?: (host: string) => Promise<string[]>;
}

interface RequestSpec {
  method: string;
  path: string;
  query?: Record<string, string | undefined>;
  headers?: Record<string, string | undefined>;
  body?: string | Uint8Array;
  contentType?: string;
  sourceAuthorization?: string[];
  signal?: AbortSignal;
  timeoutMs?: number;
  /** Statuses that are answers here rather than errors. */
  ok: number[];
  /** Follow redirects (only for head-pointer fallbacks in browsers). */
  follow?: boolean;
  /** Don't read the body (SSE). */
  stream?: boolean;
  /** Override the retry policy's attempts. */
  attempts?: number;
  /** A query string appended as is, after `query` (repeated parameters). */
  rawQuery?: string;
  /** Send no grant (requests that ignore it). */
  noAuth?: boolean;
  /** fetch's `credentials`, for a request whose cookies matter (`DELETE /edge-grants`). */
  credentials?: RequestCredentials;
}

interface Answer {
  status: number;
  headers: Headers;
  bytes: Uint8Array;
  text: string;
  json: Json | undefined;
  url: string;
  response: Response;
}

export interface CallOptions {
  signal?: AbortSignal;
}

export interface WriteOptions extends CallOptions {
  /** The user action this write belongs to (§7.2). */
  gesture?: string;
  /** The gesture this write undoes (§7.2, §11.2). */
  undoes?: string;
  /** An author signature, "alg:kid:sig" (§C.3.1). */
  signature?: string;
  /** Extra Source-Authorization grants for this write. */
  sourceAuthorization?: string[];
  /** Override the client's nonce mode for this write. */
  nonce?: NonceMode;
}

export interface BackoffOptions {
  /** Ceiling of the wait after the first lost race; doubles per loss up to maxMs. Default 2 ms. */
  baseMs?: number;
  /** Default 16 ms: fair among writers that never pause (docs/CAPACITY.md). */
  maxMs?: number;
  /** Appends tried in all. Default 50. */
  maxAttempts?: number;
  onRetry?: (err: PatchlogError) => void;
}

const DEFAULT_RETRY: RetryPolicy = { attempts: 5, baseDelayMs: 200, maxDelayMs: 5000, maxRetryAfterMs: 30_000 };

/** A client for one deployment. Safe to share; holds no per-resource state. */
export class PatchlogClient {
  readonly baseUrl: string;
  readonly #fetch: typeof fetch;
  readonly #token: TokenSource | undefined;
  readonly #author: string | undefined;
  readonly #sourceAuth: string[];
  readonly #timeoutMs: number;
  readonly #longPollTimeoutMs: number;
  readonly #retry: RetryPolicy;
  readonly #nonce: NonceMode;
  readonly #verify: boolean;
  readonly #headers: Record<string, string>;
  readonly #onRetry: ClientOptions["onRetry"];
  readonly #plainOrigins = new Map<string, Range[]>();
  readonly #lookup: (host: string) => Promise<string[] | undefined>;
  /** node:http for pinned requests to `plainHttpOrigins` (Node, Bun, the default fetch only). */
  readonly #http: NodeHttp | undefined;
  #agent: unknown;
  #root: Promise<Root> | undefined;
  /** The token last sent: when it changes, what was cached under the old one is forgotten. */
  #lastToken: string | undefined;
  readonly #nonceRequired = new Map<string, { at: number; p: Promise<boolean> }>();
  /** Set once the runtime hides 302s (browsers): head pointers are then read by following them. */
  #hiddenRedirects = false;

  constructor(opts: ClientOptions) {
    let u: URL;
    try {
      u = new URL(opts.baseUrl);
    } catch {
      throw new InputError(`invalid base URL ${JSON.stringify(opts.baseUrl)}`);
    }
    if (u.protocol !== "https:" && u.protocol !== "http:") throw new InputError(`invalid base URL ${opts.baseUrl}`);
    this.baseUrl = opts.baseUrl.replace(/\/+$/, "");
    const f = opts.fetch ?? globalThis.fetch;
    if (typeof f !== "function") throw new InputError("no fetch implementation available");
    this.#fetch = f.bind(globalThis);
    this.#http = opts.fetch ? undefined : nodeHttp();
    this.#token = opts.token;
    this.#author = opts.author;
    this.#sourceAuth = opts.sourceAuthorization ?? [];
    this.#timeoutMs = opts.timeoutMs ?? 30_000;
    this.#longPollTimeoutMs = opts.longPollTimeoutMs ?? 90_000;
    this.#retry = { ...DEFAULT_RETRY, ...opts.retry };
    this.#nonce = opts.nonce ?? "auto";
    this.#verify = opts.verify ?? true;
    this.#headers = opts.headers ?? {};
    this.#onRetry = opts.onRetry;
    for (const p of opts.plainHttpOrigins ?? []) {
      let o: URL | undefined;
      try {
        o = new URL(p.origin);
      } catch { /* refused below */ }
      if (!o || o.protocol !== "http:" || o.origin !== p.origin || p.origin.toLowerCase() !== p.origin) {
        throw new InputError(`plainHttpOrigins: ${JSON.stringify(p.origin)} is not an http origin in canonical form (§C.3)`);
      }
      if (!p.ranges?.length) throw new InputError(`plainHttpOrigins: ${p.origin} needs its declared network's ranges (§7 Transport)`);
      this.#plainOrigins.set(p.origin, [...(this.#plainOrigins.get(p.origin) ?? []), ...p.ranges.map(parseRange)]);
    }
    this.#lookup = opts.lookup ?? defaultLookup;
  }

  /**
   * The address a credential may go to `url` at over plain http (§7 Transport, TOOLS §11, v0.95):
   * for an origin of `plainHttpOrigins`, its host if an IP address in its ranges; else, where the
   * connection can be pinned (node:http), the first address `lookup` gives once every one it gives
   * is in them. Undefined: refused.
   */
  async #plainAddress(url: string): Promise<string | undefined> {
    const u = new URL(url);
    const ranges = u.protocol === "http:" ? this.#plainOrigins.get(u.origin) : undefined;
    if (!ranges) return undefined;
    const inRanges = (a: string) => {
      const ip = parseIP(a);
      return ip !== undefined && ranges.some((r) => inRange(ip, r));
    };
    const host = u.hostname.replace(/^\[|\]$/g, "");
    if (parseIP(host)) return inRanges(host) ? host : undefined;
    // A name: only where the connection is made to the address checked, never resolved again.
    if (!this.#http) return undefined;
    let addrs: string[] | undefined;
    try {
      addrs = await this.#lookup(host);
    } catch {
      return undefined;
    }
    if (!addrs?.length || !addrs.every(inRanges)) return undefined;
    return addrs[0];
  }

  /**
   * Sign-out or account switch (TOOLS §11): withdraws the edge grants of `edgeGrantPrefixes` at this
   * origin (`DELETE /edge-grants`, best effort: its `Clear-Site-Data` may not apply when called
   * from another origin), and clears this client's own caches anyway. Give the client no token
   * afterwards, or the next user's. A token source that returns another token also clears them.
   */
  async signOut(opts: { edgeGrantPrefixes?: string[]; signal?: AbortSignal } = {}): Promise<void> {
    if (opts.edgeGrantPrefixes?.length) {
      const prefix = opts.edgeGrantPrefixes;
      await this.#request({ method: "DELETE", path: "/edge-grants", query: {}, rawQuery: prefix.map((p) => "prefix=" + encodeURIComponent(p)).join("&"), ok: [204], attempts: 1, signal: opts.signal, noAuth: true, credentials: "include" }).catch(() => undefined);
    }
    this.clearCaches();
  }

  /** Forgets what this client cached under its grant: which namespaces need a `$nonce`, and `GET /`. */
  clearCaches(): void {
    this.#nonceRequired.clear();
    this.#root = undefined;
  }

  // ── transport ──────────────────────────────────────────────────────────────

  async #request(spec: RequestSpec): Promise<Answer> {
    const attempts = Math.max(1, spec.attempts ?? this.#retry.attempts);
    for (let attempt = 1; ; attempt++) {
      try {
        return await this.#once(spec);
      } catch (err) {
        if (spec.signal?.aborted) throw err;
        if (attempt >= attempts || !isTransient(err)) throw err;
        let delay = backoff(attempt, this.#retry.baseDelayMs, this.#retry.maxDelayMs);
        if (err instanceof PatchlogError && err.retryAfterMs > 0) {
          if (err.retryAfterMs > this.#retry.maxRetryAfterMs) throw err;
          delay = err.retryAfterMs;
        }
        this.#onRetry?.({ method: spec.method, path: spec.path, attempt, delayMs: delay, error: err });
        await sleep(delay, spec.signal);
      }
    }
  }

  async #once(spec: RequestSpec): Promise<Answer> {
    let url = this.baseUrl + spec.path;
    const q = Object.entries(spec.query ?? {}).filter((e): e is [string, string] => e[1] !== undefined && e[1] !== "");
    if (q.length) url += "?" + new URLSearchParams(q).toString();
    if (spec.rawQuery) url += (q.length ? "&" : "?") + spec.rawQuery;
    const headers = new Headers(this.#headers);
    const token = spec.noAuth ? undefined : typeof this.#token === "function" ? await this.#token() : this.#token;
    if (!spec.noAuth && token !== this.#lastToken) {
      // Another user's, or none: nothing cached under the old grant carries over (TOOLS §11).
      if (this.#lastToken !== undefined) this.clearCaches();
      this.#lastToken = token;
    }
    if (token) headers.set("Authorization", `Bearer ${token}`);
    if (this.#author) headers.set("X-Author", this.#author);
    if (spec.contentType) headers.set("Content-Type", spec.contentType);
    for (const [k, v] of Object.entries(spec.headers ?? {})) if (v !== undefined) headers.set(k, v);
    if (spec.method !== "GET" && spec.method !== "HEAD") {
      for (const g of [...this.#sourceAuth, ...(spec.sourceAuthorization ?? [])]) {
        if (g) headers.append("Source-Authorization", `Bearer ${g}`);
      }
    }
    let pinned: string | undefined;
    if ((headers.has("Authorization") || headers.has("Source-Authorization") || headers.has("Cookie")) && !secureURL(url)) {
      // A grant goes only over https, to loopback, or to an origin of plainHttpOrigins at an
      // address in its declared network, the one the connection uses (§7 Transport, TOOLS §11).
      pinned = await this.#plainAddress(url);
      if (pinned === undefined) {
        throw new InputError(`refusing to send a credential over plain http to ${new URL(url).host}: credentials go only over https, to loopback, or to an origin of plainHttpOrigins at an address in its ranges that the connection is made to (§7 Transport)`);
      }
    }
    const timeout = spec.timeoutMs ?? this.#timeoutMs;
    const ctl = new AbortController();
    let timedOut = false;
    const timer = timeout > 0 ? setTimeout(() => { timedOut = true; ctl.abort(); }, timeout) : undefined;
    const onAbort = () => ctl.abort(spec.signal?.reason);
    if (spec.signal?.aborted) throw spec.signal.reason ?? new DOMException("aborted", "AbortError");
    spec.signal?.addEventListener("abort", onAbort, { once: true });
    try {
      let res: Response;
      try {
        if (pinned !== undefined && this.#http) {
          this.#agent ??= new this.#http.Agent({ keepAlive: true });
          res = await pinnedRequest(this.#http, this.#agent, new URL(url), pinned, { method: spec.method, headers, body: spec.body, signal: ctl.signal });
        } else res = await this.#fetch(url, {
          method: spec.method,
          headers,
          body: spec.body as BodyInit | undefined,
          redirect: spec.follow ? "follow" : "manual",
          signal: ctl.signal,
          cache: "no-store",
          ...(spec.credentials ? { credentials: spec.credentials } : {}),
        });
      } catch (e) {
        if (spec.signal?.aborted) throw spec.signal.reason ?? e;
        throw new TransportError(spec.method, spec.path, e, timedOut);
      }
      if (res.type === "opaqueredirect") {
        // A browser hides 302s from fetch(redirect: "manual"); the caller re-reads by following.
        if (!spec.ok.includes(302)) throw new FilteredReadError(spec.method, spec.path, "");
        this.#hiddenRedirects = true;
        return { status: 302, headers: res.headers, bytes: new Uint8Array(0), text: "", json: undefined, url: "", response: res };
      }
      if (spec.stream && res.status === 200) {
        return { status: 200, headers: res.headers, bytes: new Uint8Array(0), text: "", json: undefined, url: res.url || url, response: res };
      }
      let bytes: Uint8Array;
      try {
        bytes = new Uint8Array(await res.arrayBuffer());
      } catch (e) {
        if (spec.signal?.aborted) throw spec.signal.reason ?? e;
        throw new TransportError(spec.method, spec.path, e, timedOut);
      }
      const ct = res.headers.get("Content-Type") ?? "";
      const text = /^(application\/(json|jose|json-patch\+json)|text\/)/i.test(ct) || ct === "" ? new TextDecoder().decode(bytes) : "";
      let json: Json | undefined;
      if (text && (/json/i.test(ct) || (ct === "" && /^\s*[{[]/.test(text)))) {
        try {
          json = JSON.parse(text) as Json;
        } catch {
          json = undefined;
        }
      }
      const answer: Answer = { status: res.status, headers: res.headers, bytes, text, json, url: res.url || url, response: res };
      if (!spec.ok.includes(res.status)) {
        if (res.status === 302) throw new FilteredReadError(spec.method, spec.path, res.headers.get("Location") ?? "", res.headers);
        throw new PatchlogError({
          status: res.status,
          body: isObject(json) ? json : undefined,
          method: spec.method,
          path: spec.path,
          headers: res.headers,
        });
      }
      if (/^application\/jose/i.test(ct)) {
        throw new UnsupportedError(`${spec.method} ${spec.path} is sealed (Addendum E); use a client that holds the keys`);
      }
      return answer;
    } finally {
      if (timer !== undefined) clearTimeout(timer);
      spec.signal?.removeEventListener("abort", onAbort);
    }
  }

  // ── deployment ─────────────────────────────────────────────────────────────

  /** GET / (cached). */
  async root(opts: CallOptions = {}): Promise<Root> {
    if (!this.#root) {
      this.#root = this.#request({ method: "GET", path: "/", ok: [200], signal: opts.signal }).then((a) => {
        const o = isObject(a.json) ? a.json : {};
        return { origin: str(o.origin) ?? "", spec: str(o.spec) ?? "", auth: str(o.auth) ?? "", jwks_uri: str(o.jwks_uri) };
      });
      this.#root.catch(() => { this.#root = undefined; });
    }
    return this.#root;
  }

  // ── resources: reads ───────────────────────────────────────────────────────

  /** A resource's head pointer (§7.1). Absent and purged are states, not errors. */
  async head(ns: string, name: string, opts: CallOptions = {}): Promise<Head> {
    const path = resPath(ns, name);
    const a = await this.#request({ method: "GET", path, ok: [302, 404, 410], signal: opts.signal });
    switch (a.status) {
      case 302:
        if (this.#hiddenRedirects && !a.headers.get("ETag")) return this.#headFollowed(path, opts.signal);
        return { state: "live", id: this.#etag(a, path) };
      case 404:
        return { state: "absent" };
      default: {
        const o = isObject(a.json) ? a.json : {};
        const t = str(o.tombstone);
        if (t) {
          return { state: "tombstoned", id: t, last: str(o.last), successor: str(o.successor) };
        }
        return { state: "purged", purgedNamespace: o.code === "purged" ? str(o.head) : undefined };
      }
    }
  }

  // Browsers: HEAD the pointer and let fetch follow it to /rev/{head}, whose headers name it.
  async #headFollowed(path: string, signal?: AbortSignal): Promise<Head> {
    const a = await this.#request({ method: "HEAD", path, ok: [200, 404, 410], follow: true, signal });
    if (a.status === 404) return { state: "absent" };
    if (a.status === 410) return this.head(path.split("/")[2]!, path.split("/")[3]!, { signal }); // a 410 isn't redirected
    const id = a.headers.get("X-Revision") ?? this.#etag(a, path);
    return { state: "live", id };
  }

  #etag(a: Answer, path: string): Id {
    const raw = a.headers.get("ETag") ?? "";
    const id = raw.replace(/^W\//, "").replace(/^"|"$/g, "").replace(/\.\d+$/, "");
    if (!isId(id)) throw new ProtocolError(`${path}: answer carries no id in its ETag (${JSON.stringify(raw)})`);
    return id;
  }

  /**
   * A resource's head as of namespace revision `nsId`, as that revision's `/heads` row gives it
   * (`GET /ns/{ns}/rev/{ns_id}/r/{name}`, §7.4), without following the redirect: live with the
   * head then, tombstoned with its tombstone and last, purged, or absent where the name had no
   * row, the grant may not read the revision it names, or `nsId` isn't in the namespace's own
   * chain. It is one of the resource's URLs: a grant that reads only that resource reads it.
   */
  async headAt(ns: string, nsId: Id, name: string, opts: CallOptions = {}): Promise<Head> {
    resPath(ns, name);
    checkId("namespace revision", nsId);
    const path = `${nsPath(ns)}/rev/${nsId}/r/${name}`;
    const a = await this.#request({ method: "GET", path, ok: [302, 404, 410], signal: opts.signal });
    switch (a.status) {
      case 302:
        if (this.#hiddenRedirects && !a.headers.get("ETag")) {
          // Browsers: HEAD it and let fetch follow to /rev/{id}, whose headers name it.
          const f = await this.#request({ method: "HEAD", path, ok: [200, 404, 410], follow: true, signal: opts.signal });
          if (f.status === 200) return { state: "live", id: f.headers.get("X-Revision") ?? this.#etag(f, path) };
          if (f.status === 404) return { state: "absent" };
          // A 410 at the target (pruned, or purged since) hides the id the 302 named.
          throw new PatchlogError({ status: f.status, method: "HEAD", path, headers: f.headers });
        }
        return { state: "live", id: this.#etag(a, path) };
      case 404:
        return { state: "absent" };
      default: {
        const o = isObject(a.json) ? a.json : {};
        const t = str(o.tombstone);
        if (t) return { state: "tombstoned", id: t, last: str(o.last) };
        return { state: "purged", purgedNamespace: o.code === "purged" ? str(o.head) : undefined };
      }
    }
  }

  /** The document at revision `id` (immutable). A tombstone or purge is a 410, a pruned one 410 pruned. */
  async doc<T extends Json = Json>(ns: string, name: string, id: Id, opts: CallOptions = {}): Promise<Doc<T>> {
    checkId("revision", id);
    const path = `${resPath(ns, name)}/rev/${id}`;
    const a = await this.#request({ method: "GET", path, ok: [200], signal: opts.signal });
    if (a.json === undefined) throw new ProtocolError(`${path}: the document isn't JSON`);
    const d: Doc<T> = { id, value: a.json as T, raw: a.text };
    const lm = a.headers.get("Last-Modified");
    if (lm && !Number.isNaN(Date.parse(lm))) d.modified = new Date(lm);
    const digest = reprSha256(a.headers.get("Repr-Digest"));
    if (digest) {
      if (this.#verify && (await reprDigest(a.bytes)) !== digest) {
        throw new ProtocolError(`${path}: the body doesn't match its Repr-Digest`);
      }
      d.digest = digest;
    }
    return d;
  }

  /** The head and, if live, the document at it. */
  async load<T extends Json = Json>(ns: string, name: string, opts: CallOptions = {}): Promise<{ head: Head; doc?: Doc<T> }> {
    for (let i = 0; ; i++) {
      const head = await this.head(ns, name, opts);
      if (head.state !== "live") return { head };
      try {
        return { head, doc: await this.doc<T>(ns, name, head.id!, opts) };
      } catch (e) {
        // Pruned between the two reads, or purged: read the head again, once.
        if (i < 1 && (isGone(e) || isPruned(e))) continue;
        throw e;
      }
    }
  }

  /**
   * One page of the log after `since` (exclusive, "" = genesis) up to `to` (inclusive) (§7.1).
   * `next` is the `since` of the following page, or undefined at the end.
   */
  async logPage(ns: string, name: string, to: Id, since: Id | "" = "", opts: CallOptions = {}): Promise<{ entries: LogEntry[]; next?: Id }> {
    checkId("revision", to);
    if (since) checkId("since", since);
    const path = `${resPath(ns, name)}/rev/${to}/log`;
    const a = await this.#request({ method: "GET", path, query: { since }, ok: [200], signal: opts.signal });
    if (!Array.isArray(a.json)) throw new ProtocolError(`${path}: the log isn't an array`);
    const entries = a.json.map((x) => parseLogEntry(x, path));
    if (this.#verify) await verifyChain(entries, since, path);
    const next = pageNext(a, entries.length ? entries[entries.length - 1]!.id : since, since, to, path);
    return { entries, next };
  }

  /**
   * The log after `since` up to `to` (default: the current head), oldest first, following pages.
   * With `verify` (the default) every entry's id is recomputed and the chain checked.
   */
  async *log(ns: string, name: string, opts: CallOptions & { since?: Id | ""; to?: Id } = {}): AsyncGenerator<LogEntry> {
    let to = opts.to;
    if (!to) {
      const h = await this.head(ns, name, opts);
      if (h.state === "absent") throw new PatchlogError({ status: 404, body: { code: "not_found" }, method: "GET", path: resPath(ns, name) });
      if (h.state === "purged") throw new PatchlogError({ status: 410, body: { code: "gone" }, method: "GET", path: resPath(ns, name) });
      to = h.id!;
    }
    let since = opts.since ?? "";
    for (;;) {
      const page = await this.logPage(ns, name, to, since, opts);
      yield* page.entries;
      if (!page.next) return;
      since = page.next;
    }
  }

  /** Rebuild the document at `to` (default: head) from its log. Fails if history was pruned. */
  async replay(ns: string, name: string, opts: CallOptions & { to?: Id } = {}): Promise<Json | undefined> {
    // `live` is tracked apart from `doc`, since null is a document.
    let doc: Json | undefined;
    let live = false;
    for await (const e of this.log(ns, name, opts)) {
      if (e.kind === "tombstone") {
        live = false;
        continue;
      }
      if (!e.patches) throw new ProtocolError(`${resPath(ns, name)}: entry ${e.id} has no patches (pruned)`);
      // A genesis applies to nothing; a restore to the last live document (§8.2).
      doc = applyPatch(e.parent === "" ? undefined : doc, e.patches);
      live = true;
    }
    return live ? doc : undefined;
  }

  // ── resources: writes ──────────────────────────────────────────────────────

  /** Create a resource with its genesis patch set (If-None-Match: *). */
  async create(ns: string, name: string, patches: PatchSet, opts: WriteOptions = {}): Promise<WriteResult> {
    return this.#write(ns, name, "", patches, opts);
  }

  /** Create a resource whose genesis is `[{op:"add", path:"", value: doc}]`. */
  async createDoc(ns: string, name: string, doc: Json, opts: WriteOptions = {}): Promise<WriteResult> {
    return this.create(ns, name, genesis(doc), opts);
  }

  /** Append a patch set on `parent` (If-Match). A 412's `err.head` names the current head. */
  async append(ns: string, name: string, parent: Id, patches: PatchSet, opts: WriteOptions = {}): Promise<WriteResult> {
    checkId("parent", parent);
    return this.#write(ns, name, parent, patches, opts);
  }

  /** Restore a tombstoned resource: `patches` apply to the last live document (§8.2). */
  async restore(ns: string, name: string, tombstone: Id, patches: PatchSet = [], opts: WriteOptions = {}): Promise<WriteResult> {
    return this.append(ns, name, tombstone, patches, opts);
  }

  async #write(ns: string, name: string, parent: Id | "", patches: PatchSet, opts: WriteOptions): Promise<WriteResult> {
    const path = resPath(ns, name);
    checkGestures(opts);
    const sent = (await this.needsNonce(ns, opts.nonce)) ? withNonce(patches) : patches;
    const body = canonicalize(sent);
    const a = await this.#request({
      method: "PATCH",
      path,
      headers: {
        ...(parent ? { "If-Match": `"${parent}"` } : { "If-None-Match": "*" }),
        Gesture: opts.gesture,
        Undoes: opts.undoes,
        Signature: opts.signature,
      },
      body,
      contentType: "application/json-patch+json",
      sourceAuthorization: opts.sourceAuthorization,
      ok: [200, 201],
      signal: opts.signal,
    });
    const id = a.headers.get("X-Revision") ?? this.#etag(a, path);
    if (this.#verify) {
      const want = await hashId(parent, body);
      if (id !== want) throw new ProtocolError(`${path}: the server answered revision ${id}, but the patch set makes ${want}`);
    }
    return {
      status: a.status as 200 | 201,
      id,
      nsId: a.headers.get("X-Namespace-Revision") ?? undefined,
      entry: isObject(a.json) && a.json.id ? parseLogEntry(a.json, path) : undefined,
      patches: sent,
      gesture: a.headers.get("Gesture") ?? undefined,
      undoes: a.headers.get("Undoes") ?? undefined,
    };
  }

  /** Tombstone a resource whose head is `head`. Returns the tombstone id. */
  async delete(ns: string, name: string, head: Id, opts: WriteOptions = {}): Promise<WriteResult> {
    checkId("head", head);
    checkGestures(opts);
    const path = resPath(ns, name);
    const a = await this.#request({
      method: "DELETE",
      path,
      headers: { "If-Match": `"${head}"`, Gesture: opts.gesture, Undoes: opts.undoes, Signature: opts.signature },
      ok: [200],
      signal: opts.signal,
    });
    const o = isObject(a.json) ? a.json : {};
    const id = str(o.tombstone) ?? this.#etag(a, path);
    if (this.#verify && id !== (await tombstoneId(head))) {
      throw new ProtocolError(`${path}: the server answered tombstone ${id}, not the one deleting ${head}`);
    }
    return {
      status: 200, id, nsId: a.headers.get("X-Namespace-Revision") ?? undefined,
      gesture: a.headers.get("Gesture") ?? undefined, undoes: a.headers.get("Undoes") ?? undefined,
    };
  }

  /** Purge a resource (destroys it; §8.3). `head` is its head or tombstone. Returns the purge's ns_id. */
  async purge(ns: string, name: string, head: Id, opts: CallOptions & { force?: boolean } = {}): Promise<Id | undefined> {
    checkId("head", head);
    const a = await this.#request({
      method: "POST",
      path: `${resPath(ns, name)}/purge`,
      query: { force: opts.force ? "1" : undefined },
      headers: { "If-Match": `"${head}"` },
      ok: [204],
      // Purges have no idempotent retry (§7.2): after a lost 204 a resend is a 410. Not retried.
      attempts: 1,
      signal: opts.signal,
    });
    return a.headers.get("X-Namespace-Revision") ?? undefined;
  }

  /** Prune history below `horizon` (destroys it; §8.6). `keep` replaces the kept set when given. */
  async prune(ns: string, name: string, horizon: Id, opts: CallOptions & { keep?: Id[] } = {}): Promise<{ horizon: Id; nsId?: Id }> {
    checkId("horizon", horizon);
    const a = await this.#request({
      method: "POST",
      path: `${resPath(ns, name)}/prune`,
      body: canonicalize({ horizon, keep: opts.keep }),
      contentType: "application/json",
      ok: [200],
      signal: opts.signal,
    });
    const o = isObject(a.json) ? a.json : {};
    return { horizon: str(o.horizon) ?? horizon, nsId: a.headers.get("X-Namespace-Revision") ?? undefined };
  }

  /**
   * Append `patches` to the current head, and on 412 resend the same patches on the head the
   * refusal names (the skill's rule 4), up to `maxAttempts`. Put `test` ops in `patches` when
   * the change depends on values you read; pass `ifMatch` to start from the head you read.
   * Creates the resource when it doesn't exist and `patches` is a genesis set. On a 412 to the
   * first send, a log that holds the revision `patches` make on that head, written by this
   * client's principal, is this write (TOOLS §11): it is returned, status 200, not resent. So
   * without a nonce, two identical calls on one head from one principal make one write.
   */
  async patch(ns: string, name: string, patches: PatchSet, opts: WriteOptions & { ifMatch?: Id; maxAttempts?: number } = {}): Promise<WriteResult> {
    let head = opts.ifMatch;
    if (!head) {
      const h = await this.head(ns, name, opts);
      if (h.state === "absent") return this.create(ns, name, patches, opts);
      if (h.state !== "live") throw goneError(ns, name, h);
      head = h.id!;
    }
    const max = opts.maxAttempts ?? 10;
    // The bytes sent, nonce included, are the ones whose id #landed looks for.
    const sent = (await this.needsNonce(ns, opts.nonce)) ? withNonce(patches) : patches;
    for (let attempt = 1; ; attempt++) {
      try {
        return await this.append(ns, name, head, sent, { ...opts, nonce: "never" });
      } catch (e) {
        if (isStale(e) && attempt === 1) {
          const w = await this.#landed(ns, name, head, sent, e.head, opts.signal);
          if (w) return w;
        }
        if (!isStale(e) || attempt >= max) throw e;
        head = e.head ?? (await this.head(ns, name, opts)).id;
        if (!head) throw e;
      }
    }
  }

  /**
   * Append the patch set `build(head)` returns, retrying on 412 after a short jittered wait that
   * grows with each loss in a row, without reading the head again. For contended documents
   * (counters, shared lists). `build` gets the head the attempt is made on; it may read the
   * document there, or return the same patches every time for changes that don't depend on it.
   * As with `patch`, a 412 to the first send whose revision the log already holds, written by
   * this client's principal, returns it (status 200): without a nonce, identical calls on one
   * head from one principal make one write, so give each a distinct value where they must count.
   */
  async appendLatest(
    ns: string,
    name: string,
    build: (head: Id) => PatchSet | Promise<PatchSet>,
    opts: WriteOptions & BackoffOptions & { head?: Id } = {},
  ): Promise<WriteResult> {
    const base = opts.baseMs ?? 2, max = opts.maxMs ?? 16, attempts = opts.maxAttempts ?? 50;
    let head = opts.head;
    if (!head) {
      const h = await this.head(ns, name, opts);
      if (h.state !== "live") throw goneError(ns, name, h);
      head = h.id!;
    }
    let losses = 0;
    for (let attempt = 1; ; attempt++) {
      const patches = await build(head);
      // The bytes sent, nonce included, are the ones whose id #landed looks for.
      const sent = (await this.needsNonce(ns, opts.nonce)) ? withNonce(patches) : patches;
      try {
        return await this.append(ns, name, head, sent, { ...opts, nonce: "never" });
      } catch (e) {
        if (isStale(e) && attempt === 1) {
          // Only the first send can have been written already, by an earlier call whose answer
          // was lost: past the retry lookup's reach, its retry is a 412 (§7.2). Every later
          // attempt's answer was read.
          const w = await this.#landed(ns, name, head, sent, e.head, opts.signal);
          if (w) return w;
        }
        if (!(e instanceof PatchlogError) || attempt >= attempts || (e.status !== 412 && e.status !== 429)) throw e;
        opts.onRetry?.(e);
        if (e.status === 412) {
          losses++;
          head = e.head ?? (await this.head(ns, name, opts)).id ?? head;
          const ceiling = Math.min(max, base * 2 ** Math.min(losses - 1, 20));
          await sleep(Math.random() * ceiling, opts.signal);
        } else {
          await sleep(e.retryAfterMs || 100, opts.signal);
          head = (await this.head(ns, name, opts)).id ?? head;
        }
      }
    }
  }

  /**
   * Whether `sent`, appended on `parent`, was written by this client though the server answered
   * 412 naming `head` (§3.3, §7.2, TOOLS §11): whether the entry right after `parent` on head's
   * log is the id `sent` makes there, written by this client's principal. A retry the retry
   * lookup no longer reaches is answered as a new write, a 412 once the write moved the head on,
   * so a client checks this before it rebases, or it applies the same change twice. The
   * principal is checked too: another writer's identical set on the same head has the same id,
   * and ours is then still to be written. The result stands for the write: status 200, as an
   * idempotent retry's, with no `nsId` (the server didn't name it). A head the 412 doesn't name
   * is read. Only a 404, `parent` not on head's log, means not written; any other refusal of the
   * read is thrown.
   */
  async #landed(ns: string, name: string, parent: Id, sent: PatchSet, head: Id | undefined, signal?: AbortSignal): Promise<WriteResult | undefined> {
    const want = await hashId(parent, canonicalize(sent));
    if (!head) {
      const h = await this.head(ns, name, { signal });
      if (h.state !== "live" && h.state !== "tombstoned") return undefined;
      head = h.id!;
    }
    let entries: LogEntry[];
    try {
      // One page of the range after parent up to head: its first entry is the one written on
      // parent (§7.1).
      ({ entries } = await this.logPage(ns, name, head, parent, { signal }));
    } catch (e) {
      if (e instanceof PatchlogError && e.status === 404) return undefined;
      throw e;
    }
    const first = entries[0];
    if (!first || first.id !== want) return undefined;
    if (!(await this.#wroteEntry(ns, first, signal))) return undefined;
    return { status: 200, id: want, entry: first, patches: sent };
  }

  /**
   * Whether `e` was written by this client's principal, as §7.2's retry lookup judges it
   * (TOOLS §11, v0.93): the root sub and kid of the grant it records (as
   * `GET /ns/{ns}/principal` names them for the client's grant), or, while authentication is
   * disabled, its author. Under grants an entry without a grant is no one's. An entry that
   * names neither, as one served sealed, counts as the client's.
   */
  async #wroteEntry(ns: string, e: LogEntry, signal?: AbortSignal): Promise<boolean> {
    if (!e.grant && !e.author) return true;
    let sub = "", kid = "";
    if ((await this.root({ signal })).auth === "disabled") {
      sub = this.#author || "anonymous";
      if (!e.grant) return e.author === sub;
    } else if (!e.grant) {
      return false;
    } else if (typeof this.#token === "function" ? await this.#token() : this.#token) {
      const p = await this.principal(ns, { signal });
      sub = p.principal?.id ?? "";
      kid = p.kid ?? "";
    }
    if (e.grant) return e.grant.sub === sub && e.grant.kid === kid;
    return e.author === sub;
  }

  // ── nonces ─────────────────────────────────────────────────────────────────

  /**
   * Whether writes to `ns` add a fresh `$nonce` (§C.7) under `mode` (default: the client's):
   * in "auto", what `GET /ns/{ns}/principal` says, learnt once an hour.
   */
  async needsNonce(ns: string, mode?: NonceMode): Promise<boolean> {
    const m = mode ?? this.#nonce;
    if (m !== "auto") return m === "always";
    const cached = this.#nonceRequired.get(ns);
    if (cached && Date.now() - cached.at < 3_600_000) return cached.p;
    const p = this.principal(ns).then(
      (pi) => pi.writer.nonce === "required" || pi.writer.level === "sealed",
      (e) => {
        // A transient failure isn't an answer: ask again next time.
        if (isTransient(e)) this.#nonceRequired.delete(ns);
        // A namespace that doesn't exist yet requires nothing; a writer that can't read the
        // setting adds a nonce, as §C.7 asks of it.
        return !isNotFound(e);
      },
    );
    this.#nonceRequired.set(ns, { at: Date.now(), p });
    return p;
  }

  /** Forget what the client learned about a namespace's nonce setting. */
  forgetNamespace(ns: string): void {
    this.#nonceRequired.delete(ns);
  }

  // ── namespaces ─────────────────────────────────────────────────────────────

  /** The namespace head pointer: its current ns_id and config id. */
  async nsHead(ns: string, opts: CallOptions = {}): Promise<NSHead> {
    const path = nsPath(ns);
    const a = await this.#request({ method: "GET", path, ok: [302], signal: opts.signal });
    if (this.#hiddenRedirects && !a.headers.get("ETag")) {
      const f = await this.#request({ method: "HEAD", path, ok: [200], follow: true, signal: opts.signal });
      return { id: this.#etag(f, path), config: f.headers.get("X-Config-Revision") ?? "" };
    }
    return { id: this.#etag(a, path), config: a.headers.get("X-Config-Revision") ?? "" };
  }

  /** The namespace document in force at `nsId` (default: now). */
  async nsDoc(ns: string, nsId?: Id, opts: CallOptions = {}): Promise<NSDoc> {
    const id = nsId ?? (await this.nsHead(ns, opts)).id;
    checkId("namespace revision", id);
    const path = `${nsPath(ns)}/rev/${id}`;
    const a = await this.#request({ method: "GET", path, ok: [200], signal: opts.signal });
    if (!isObject(a.json)) throw new ProtocolError(`${path}: the namespace document isn't an object`);
    return { id, config: a.headers.get("X-Config-Revision") ?? "", value: a.json, raw: a.text };
  }

  /** What the grant in use is in `ns`, and what a writer needs to know (§7.4). */
  async principal(ns: string, opts: CallOptions = {}): Promise<PrincipalInfo> {
    const a = await this.#request({ method: "GET", path: `${nsPath(ns)}/principal`, ok: [200], signal: opts.signal });
    const o = isObject(a.json) ? a.json : {};
    const w = isObject(o.writer) ? o.writer : {};
    return {
      principal: isObject(o.principal) ? (o.principal as PrincipalInfo["principal"]) : undefined,
      kid: str(o.kid),
      key: str(o.key),
      operator: o.operator === true,
      can: strList(o.can),
      roles: Array.isArray(o.roles) ? (o.roles as PrincipalInfo["roles"]) : [],
      writer: w as PrincipalInfo["writer"],
      config: a.headers.get("X-Config-Revision") ?? undefined,
    };
  }

  /** One page of the namespace log after `since` up to `to`. */
  async nsLogPage(ns: string, to: Id, since: Id | "" = "", opts: CallOptions = {}): Promise<{ entries: NSEntry[]; next?: Id }> {
    checkId("namespace revision", to);
    if (since) checkId("since", since);
    const path = `${nsPath(ns)}/rev/${to}/log`;
    const a = await this.#request({ method: "GET", path, query: { since }, ok: [200], signal: opts.signal });
    if (!Array.isArray(a.json)) throw new ProtocolError(`${path}: the log isn't an array`);
    const entries = a.json.map((x) => parseNSEntry(x, path));
    let prev = since;
    for (const e of entries) {
      if (this.#verify && e.prev !== prev && !(prev === "" && since === "")) {
        throw new ProtocolError(`${path}: entry ${e.id} follows ${e.prev || "nothing"}, not ${prev || "nothing"}`);
      }
      prev = e.id;
    }
    const next = pageNext(a, entries.length ? entries[entries.length - 1]!.id : since, since, to, path);
    return { entries, next };
  }

  /** The namespace log after `since` up to `to` (default: now), following pages. */
  async *nsLog(ns: string, opts: CallOptions & { since?: Id | ""; to?: Id } = {}): AsyncGenerator<NSEntry> {
    const to = opts.to ?? (await this.nsHead(ns, opts)).id;
    let since = opts.since ?? "";
    for (;;) {
      const page = await this.nsLogPage(ns, to, since, opts);
      yield* page.entries;
      if (!page.next) return;
      since = page.next;
    }
  }

  /** One page of /heads at `nsId` after resource name `after`, with an optional name prefix. */
  async headsPage(ns: string, nsId: Id, opts: CallOptions & { after?: string; prefix?: string } = {}): Promise<{ heads: HeadItem[]; next?: string }> {
    checkId("namespace revision", nsId);
    if (opts.prefix && !isResourceName(opts.prefix)) throw new InputError(`invalid prefix ${JSON.stringify(opts.prefix)}`);
    const path = `${nsPath(ns)}/rev/${nsId}/heads`;
    const a = await this.#request({ method: "GET", path, query: { after: opts.after, prefix: opts.prefix }, ok: [200], signal: opts.signal });
    const o = isObject(a.json) ? a.json : {};
    const rows = Array.isArray(o.heads) ? o.heads : Array.isArray(o.items) ? o.items : [];
    const heads = rows.filter(isObject).map((r): HeadItem => ({
      resource: str(r.resource) ?? "",
      kind: (str(r.kind) ?? "head") as HeadItem["kind"],
      target: str(r.target) ?? "",
      created: str(r.created),
      size: num(r.size),
      digest: str(r.digest),
    }));
    for (const h of heads) {
      if (opts.prefix && !h.resource.startsWith(opts.prefix)) throw new ProtocolError(`${path}: row ${h.resource} outside prefix ${opts.prefix}`);
    }
    return { heads, next: str(o.next) };
  }

  /** Every resource of the namespace as of `nsId` (default: now), following pages. */
  async *heads(ns: string, opts: CallOptions & { nsId?: Id; prefix?: string } = {}): AsyncGenerator<HeadItem> {
    const nsId = opts.nsId ?? (await this.nsHead(ns, opts)).id;
    let after: string | undefined;
    for (;;) {
      const page = await this.headsPage(ns, nsId, { ...opts, after });
      yield* page.heads;
      if (!page.next) return;
      if (after !== undefined && page.next <= after) throw new ProtocolError(`/heads: next ${page.next} doesn't follow ${after}`);
      after = page.next;
    }
  }

  /** The deployment's namespaces (operators only, or anyone under `serve --dev`). */
  async *namespaces(opts: CallOptions & { prefix?: string } = {}): AsyncGenerator<NamespaceRow> {
    if (opts.prefix && !isNamespaceName(opts.prefix)) throw new InputError(`invalid prefix ${JSON.stringify(opts.prefix)}`);
    let after: string | undefined;
    for (;;) {
      const a = await this.#request({ method: "GET", path: "/ns", query: { after, prefix: opts.prefix }, ok: [200], signal: opts.signal });
      const o = isObject(a.json) ? a.json : {};
      if (!Array.isArray(o.namespaces)) throw new ProtocolError("/ns: no namespaces in the answer");
      for (const r of o.namespaces.filter(isObject)) {
        yield {
          name: str(r.name) ?? "",
          created: str(r.created),
          base: isObject(r.base) ? (r.base as NamespaceRow["base"]) : undefined,
          frozen: r.frozen === true,
          purged: r.purged === true,
        };
      }
      const next = str(o.next);
      if (!next) return;
      if (after !== undefined && next <= after) throw new ProtocolError(`/ns: next ${next} doesn't follow ${after}`);
      after = next;
    }
  }

  /** Create a namespace (needs an operator grant with authentication on; §7.4). */
  async createNamespace(ns: string, doc: JsonObject, opts: CallOptions = {}): Promise<ConfigResult> {
    return this.#patchNS(ns, { "If-None-Match": "*" }, genesis(doc), opts);
  }

  /** Change the namespace document. `configId` is X-Config-Revision, not the ns_id. */
  async patchConfig(ns: string, configId: Id, patches: PatchSet, opts: CallOptions & { gesture?: string; undoes?: string } = {}): Promise<ConfigResult> {
    checkId("config", configId);
    checkGestures(opts);
    return this.#patchNS(ns, { "If-Match": `"${configId}"`, Gesture: opts.gesture, Undoes: opts.undoes }, patches, opts);
  }

  /** Change the namespace document, resending `patches` on a stale config id (bounded). */
  async updateConfig(ns: string, patches: PatchSet, opts: CallOptions & { maxAttempts?: number } = {}): Promise<ConfigResult> {
    let config = (await this.nsHead(ns, opts)).config;
    for (let attempt = 1; ; attempt++) {
      try {
        const r = await this.patchConfig(ns, config, patches, opts);
        this.forgetNamespace(ns);
        return r;
      } catch (e) {
        if (!isStale(e) || attempt >= (opts.maxAttempts ?? 5)) throw e;
        config = e.config ?? (await this.nsHead(ns, opts)).config;
      }
    }
  }

  /** Freeze a namespace (§8.4), optionally naming a successor. */
  async freeze(ns: string, opts: CallOptions & { successor?: string } = {}): Promise<ConfigResult> {
    const p: PatchSet = [{ op: "add", path: "/frozen", value: true }];
    if (opts.successor) p.push({ op: "add", path: "/successor", value: opts.successor });
    return this.updateConfig(ns, p, opts);
  }

  async #patchNS(ns: string, headers: Record<string, string | undefined>, patches: PatchSet, opts: CallOptions): Promise<ConfigResult> {
    const a = await this.#request({
      method: "PATCH",
      path: nsPath(ns),
      headers,
      body: canonicalize(patches),
      contentType: "application/json-patch+json",
      ok: [200, 201],
      signal: opts.signal,
    });
    const o = isObject(a.json) ? a.json : {};
    return {
      status: a.status as 200 | 201,
      config: a.headers.get("X-Config-Revision") ?? str(o.config) ?? "",
      nsId: a.headers.get("X-Namespace-Revision") ?? str(o.ns_id),
    };
  }

  /** Purge a frozen namespace (§8.5). `head` is its current ns_id. */
  async purgeNamespace(ns: string, head: Id, opts: CallOptions & { force?: boolean } = {}): Promise<Id | undefined> {
    checkId("namespace head", head);
    const a = await this.#request({
      method: "POST",
      path: `${nsPath(ns)}/purge`,
      query: { force: opts.force ? "1" : undefined },
      headers: { "If-Match": `"${head}"` },
      ok: [204],
      attempts: 1,
      signal: opts.signal,
    });
    return a.headers.get("X-Namespace-Revision") ?? undefined;
  }

  // ── branches ───────────────────────────────────────────────────────────────

  /**
   * Create a local branch of `base` (§7.6). Set `cleanup` in `patches` so the janitor can purge
   * it later, and `read: "grant"` for drafts.
   */
  async createBranch(base: string, name: string, opts: CallOptions & { at?: Id; patches?: PatchSet } = {}): Promise<BranchResult> {
    if (!isNamespaceName(name)) throw new InputError(`invalid branch name ${JSON.stringify(name)}`);
    if (opts.at) checkId("at", opts.at);
    const a = await this.#request({
      method: "POST",
      path: `${nsPath(base)}/branches`,
      headers: { "If-None-Match": "*" },
      body: canonicalize({ name, at: opts.at, patches: opts.patches }),
      contentType: "application/json",
      ok: [200, 201],
      signal: opts.signal,
    });
    const o = isObject(a.json) ? a.json : {};
    return {
      status: a.status as 200 | 201,
      name: str(o.name) ?? name,
      config: str(o.config),
      nsId: a.headers.get("X-Namespace-Revision") ?? str(o.ns_id),
    };
  }

  /** A namespace's direct branches, following pages. */
  async *branches(ns: string, opts: CallOptions = {}): AsyncGenerator<BranchRow> {
    let after: string | undefined;
    for (;;) {
      const a = await this.#request({ method: "GET", path: `${nsPath(ns)}/branches`, query: { after }, ok: [200], signal: opts.signal });
      const o = isObject(a.json) ? a.json : {};
      if (!Array.isArray(o.branches)) throw new ProtocolError(`${nsPath(ns)}/branches: no branches in the answer`);
      for (const r of o.branches.filter(isObject)) {
        yield {
          name: str(r.name) ?? "", at: str(r.at) ?? "", frozen: r.frozen === true, purged: r.purged === true,
          successor: str(r.successor), drafts: r.drafts,
        };
      }
      const next = str(o.next);
      if (!next) return;
      if (after !== undefined && next <= after) throw new ProtocolError(`branches: next ${next} doesn't follow ${after}`);
      after = next;
    }
  }

  // ── batches ────────────────────────────────────────────────────────────────

  /**
   * Apply writes to several resources of one namespace, all or nothing (§7.5). A failure is a
   * `PatchlogError` with code "batch" whose `items` name the failing ones. With `dryRun`, nothing
   * is written and each item reports the ids a submit would produce. Nonces are added to every
   * patch step where the namespace requires them, once, so internal retries stay identical.
   */
  async batch(ns: string, req: BatchRequest, opts: CallOptions & { dryRun?: boolean; sourceAuthorization?: string[]; nonce?: NonceMode } = {}): Promise<BatchResult> {
    checkGestures(req);
    const nonce = await this.needsNonce(ns, opts.nonce);
    const items = req.items?.map((it) => {
      if (!isResourceName(it.resource)) throw new InputError(`invalid resource name ${JSON.stringify(it.resource)}`);
      if (!!it.ifMatch === !!it.ifNoneMatch) throw new InputError(`batch item ${it.resource}: exactly one of ifMatch and ifNoneMatch`);
      if (it.ifMatch) checkId("ifMatch", it.ifMatch);
      checkGestures(it);
      return { ...it, steps: it.steps.map((s) => (nonce ? stepWithNonce(s) : s)) };
    });
    const body = canonicalize({ ...req, items });
    const path = `${nsPath(ns)}/batch`;
    const a = await this.#request({
      method: "POST",
      path,
      query: { "dry-run": opts.dryRun ? "1" : undefined },
      body,
      contentType: "application/json",
      sourceAuthorization: opts.sourceAuthorization,
      ok: [200, 201],
      signal: opts.signal,
    });
    const o = isObject(a.json) ? a.json : {};
    const res: BatchResult = {
      status: a.status as 200 | 201,
      nsId: a.headers.get("X-Namespace-Revision") ?? str(o.ns_id),
      items: (Array.isArray(o.items) ? o.items.filter(isObject) : []).map((r) => ({
        resource: str(r.resource) ?? "", ids: strList(r.ids), status: num(r.status), code: str(r.code), raw: r,
      })),
      body: o,
    };
    if (typeof o.config === "string") res.config = o.config;
    else if (isObject(o.config)) res.configReport = o.config;
    if (this.#verify && !opts.dryRun && items && res.items.length === items.length) {
      // Each item's ids must chain from its precondition through its steps (§3.3, §3.4).
      const sent = (JSON.parse(body) as { items: BatchItem[] }).items;
      for (let i = 0; i < sent.length; i++) {
        let parent: Id | "" = sent[i]!.ifMatch ?? "";
        const ids = res.items[i]!.ids;
        if (ids.length !== sent[i]!.steps.length) continue;
        for (let j = 0; j < ids.length; j++) {
          const s = sent[i]!.steps[j]!;
          const isDelete = s === "delete" || (isObject(s) && (s as { delete?: boolean }).delete === true);
          const want = isDelete ? await tombstoneId(parent as Id) : await revisionId(parent, Array.isArray(s) ? s : (s as { patches: PatchSet }).patches);
          if (ids[j] !== want) throw new ProtocolError(`${path}: item ${sent[i]!.resource} step ${j} answered ${ids[j]}, expected ${want}`);
          parent = want;
        }
      }
    }
    return res;
  }

  // ── gestures ───────────────────────────────────────────────────────────────

  /** Every revision and tombstone written with `gesture` or undoing it (§7.4), oldest first. */
  async *gestures(ns: string, gesture: string, opts: CallOptions = {}): AsyncGenerator<GestureEntry> {
    if (!isGesture(gesture)) throw new InputError(`invalid gesture ${JSON.stringify(gesture)}`);
    const path = `${nsPath(ns)}/gestures/${gesture}`;
    let after: string | undefined;
    for (;;) {
      const a = await this.#request({ method: "GET", path, query: { after }, ok: [200], signal: opts.signal });
      if (!Array.isArray(a.json)) throw new ProtocolError(`${path}: the listing isn't an array`);
      const rows = a.json.filter(isObject) as unknown as GestureEntry[];
      yield* rows;
      const next = a.headers.get("X-Log-Next");
      if (!next) return;
      const last = rows[rows.length - 1];
      if (!last || next !== `${last.resource}/${last.id}`) throw new ProtocolError(`${path}: X-Log-Next ${next} isn't the page's last entry`);
      after = next;
    }
  }

  // ── blobs ──────────────────────────────────────────────────────────────────

  /**
   * Upload bytes as a pending blob of `ns/name` and return its reference. It stays invisible until
   * a write references it, and is deleted after `blobGrace` (24 h) if none does. Pass
   * `nonce: true` (or a nonce) in non-public namespaces so the id can't confirm a guess (§C.7).
   * By default a blob gets a nonce exactly where patch sets do (`needsNonce`), which covers
   * namespaces that require one (§7.8).
   */
  async uploadBlob(ns: string, name: string, data: Uint8Array, type: string, opts: CallOptions & { nonce?: boolean | string } = {}): Promise<BlobRef> {
    const t = blobType(type);
    if (!/^[a-z0-9!#$&^_.+-]+\/[a-z0-9!#$&^_.+-]+$/.test(t)) throw new InputError(`invalid media type ${JSON.stringify(type)}`);
    const want = opts.nonce ?? (await this.needsNonce(ns));
    const nonce = want === true ? newNonce() : typeof want === "string" ? want : "";
    const bid = await blobId(data, t, nonce);
    await this.#request({
      method: "PUT",
      path: `${resPath(ns, name)}/blob/${bid}`,
      headers: { "Blob-Nonce": nonce || undefined },
      body: data,
      contentType: t,
      ok: [201],
      signal: opts.signal,
    });
    const ref: BlobRef = { $blob: bid, type: t, size: data.length };
    if (nonce) ref.nonce = nonce;
    return ref;
  }

  /** Copy a blob another resource already holds instead of uploading it again (§7.8). */
  async copyBlob(ns: string, name: string, from: { ns: string; name: string; ref: BlobRef }, opts: CallOptions & { sourceAuthorization?: string[] } = {}): Promise<BlobRef> {
    checkId("blob", from.ref.$blob);
    await this.#request({
      method: "PUT",
      path: `${resPath(ns, name)}/blob/${from.ref.$blob}`,
      headers: { "Blob-From": `${resPath(from.ns, from.name)}/blob/${from.ref.$blob}` },
      sourceAuthorization: opts.sourceAuthorization,
      ok: [201],
      signal: opts.signal,
    });
    return { ...from.ref };
  }

  /** Download a blob and check its bytes against its id. */
  async getBlob(ns: string, name: string, ref: BlobRef | Id, opts: CallOptions = {}): Promise<{ type: string; data: Uint8Array }> {
    const r: { $blob: Id; nonce?: string } = typeof ref === "string" ? { $blob: ref } : ref;
    checkId("blob", r.$blob);
    const path = `${resPath(ns, name)}/blob/${r.$blob}`;
    const a = await this.#request({ method: "GET", path, ok: [200], signal: opts.signal });
    const type = blobType(a.headers.get("Content-Type") ?? "");
    if (this.#verify && (await blobId(a.bytes, type, r.nonce ?? "")) !== r.$blob) {
      throw new ProtocolError(`${path}: the bytes don't match the blob id${typeof ref === "string" ? " (pass the reference if it has a nonce)" : ""}`);
    }
    return { type, data: a.bytes };
  }

  /** Bytes `start..end` (inclusive) of a blob. Ranges can't be checked against the id. */
  async getBlobRange(ns: string, name: string, bid: Id, start: number, end: number, opts: CallOptions = {}): Promise<Uint8Array> {
    checkId("blob", bid);
    const a = await this.#request({
      method: "GET", path: `${resPath(ns, name)}/blob/${bid}`, headers: { Range: `bytes=${start}-${end}` }, ok: [200, 206], signal: opts.signal,
    });
    return a.status === 206 ? a.bytes : a.bytes.subarray(start, end + 1);
  }

  /** Upload bytes and write the reference at `at` in one step (retrying on 412). */
  async putBlobAt(ns: string, name: string, at: string, data: Uint8Array, type: string, opts: WriteOptions & { blobNonce?: boolean } = {}): Promise<{ ref: BlobRef; write: WriteResult }> {
    parsePointer(at);
    const ref = await this.uploadBlob(ns, name, data, type, {
      signal: opts.signal,
      nonce: opts.blobNonce ?? (await this.needsNonce(ns, opts.nonce)),
    });
    const write = await this.patch(ns, name, [{ op: "add", path: at, value: ref as unknown as Json }], opts);
    return { ref, write };
  }

  /** The blob id a raw document (§7.8) at `id` (default: head) redirects to. */
  async raw(ns: string, name: string, id?: Id, opts: CallOptions = {}): Promise<Id> {
    if (id) checkId("revision", id);
    const path = `${resPath(ns, name)}${id ? `/rev/${id}` : ""}/raw`;
    let a = await this.#request({ method: "GET", path, ok: [302], signal: opts.signal });
    let loc = a.headers.get("Location") ?? "";
    if (!loc && this.#hiddenRedirects) {
      // Browsers hide the 302: follow it with HEAD and read where it landed.
      a = await this.#request({ method: "HEAD", path, ok: [200], follow: true, signal: opts.signal });
      loc = new URL(a.url, this.baseUrl).pathname;
    }
    const bid = loc.split("/blob/")[1];
    if (!bid || !isId(bid)) throw new ProtocolError(`${path} redirects to ${JSON.stringify(loc)}`);
    return bid;
  }

  // ── live: long-poll ────────────────────────────────────────────────────────

  /** One long-poll of the namespace log (§7.7). Echo `cursor` and `since` in the next call. */
  async longPoll(ns: string, since: Id | "" = "", cursor = "", opts: CallOptions = {}): Promise<LongPollResult<NSEntry>> {
    const path = `${nsPath(ns)}/log`;
    const a = await this.#longPoll(path, since, cursor, opts);
    const entries = a.status === 200 && Array.isArray(a.json) ? a.json.map((x) => parseNSEntry(x, path)) : [];
    return lpResult(a, "X-Namespace-Revision", since, entries);
  }

  /** One long-poll of a resource log (§7.7). */
  async resourceLongPoll(ns: string, name: string, since: Id | "" = "", cursor = "", opts: CallOptions = {}): Promise<LongPollResult<LogEntry>> {
    const path = `${resPath(ns, name)}/log`;
    const a = await this.#longPoll(path, since, cursor, opts);
    const entries = a.status === 200 && Array.isArray(a.json) ? a.json.map((x) => parseLogEntry(x, path)) : [];
    if (this.#verify) await verifyChain(entries, since, path);
    return lpResult(a, "X-Revision", since, entries);
  }

  async #longPoll(path: string, since: Id | "", cursor: string, opts: CallOptions): Promise<Answer> {
    if (since) checkId("since", since);
    return this.#request({
      method: "GET",
      path,
      query: { since, live: "long-poll", cursor },
      ok: [200, 204],
      signal: opts.signal,
      timeoutMs: this.#longPollTimeoutMs,
    });
  }

  /**
   * Follow the namespace log by long-poll, yielding entries after `since` as they arrive, until
   * `signal` aborts. Transient failures back off and resume; a stale cursor is dropped.
   */
  followNamespace(ns: string, opts: CallOptions & { since?: Id | "" } = {}): AsyncGenerator<NSEntry> {
    return this.#follow(opts, (since, cursor) => this.longPoll(ns, since, cursor, opts));
  }

  /** Follow a resource log by long-poll (§7.7). */
  followResource(ns: string, name: string, opts: CallOptions & { since?: Id | "" } = {}): AsyncGenerator<LogEntry> {
    return this.#follow(opts, (since, cursor) => this.resourceLongPoll(ns, name, since, cursor, opts));
  }

  async *#follow<E>(opts: CallOptions & { since?: Id | "" }, poll: (since: Id | "", cursor: string) => Promise<LongPollResult<E>>): AsyncGenerator<E> {
    let since = opts.since ?? "", cursor = "", failures = 0;
    while (!opts.signal?.aborted) {
      let r: LongPollResult<E>;
      try {
        r = await poll(since, cursor);
        failures = 0;
      } catch (e) {
        if (opts.signal?.aborted) return;
        if (isBadInput(e) && cursor) {
          cursor = "";
          continue;
        }
        if (!isTransient(e)) throw e;
        await sleep(backoff(++failures, 500, 30_000), opts.signal).catch(() => undefined);
        continue;
      }
      since = r.since;
      cursor = r.cursor;
      yield* r.entries;
    }
  }

  // ── live: server-sent events ───────────────────────────────────────────────

  /**
   * Stream namespace entries after `since` over SSE (§7.3), reconnecting from the last id seen
   * until `signal` aborts or the namespace is purged. Prefer `followNamespace` for many clients.
   */
  nsEvents(ns: string, opts: CallOptions & { since?: Id | "" } = {}): AsyncGenerator<NSEntry> {
    const path = `/ns/${ns}/events`;
    return this.#events(() => nsPath(ns) && path, opts, (ev) => {
      const e = parseNSEntry(ev.data, path);
      return { value: e, id: e.id, end: e.kind === "purge-ns" };
    });
  }

  /**
   * Stream a resource's events (§7.3): `revision` and `tombstone` with the log entry, `purge` and
   * `prune` with the namespace entry recording them. Ends after a purge.
   */
  resourceEvents(ns: string, name: string, opts: CallOptions & { since?: Id | "" } = {}): AsyncGenerator<ResourceEvent> {
    return this.#events(() => `${resPath(ns, name)}/events`, opts, (ev) => {
      const id = ev.type === "revision" || ev.type === "tombstone" ? ev.id : undefined;
      return { value: { type: ev.type, id, data: ev.data }, id, end: ev.type === "purge" };
    });
  }

  async *#events<T>(
    pathOf: () => string,
    opts: CallOptions & { since?: Id | "" },
    map: (ev: { type: string; id?: string; data: JsonObject }) => { value: T; id?: string; end: boolean },
  ): AsyncGenerator<T> {
    const path = pathOf();
    if (opts.since) checkId("since", opts.since);
    let since = opts.since ?? "", failures = 0, retryMs = 1000;
    while (!opts.signal?.aborted) {
      let a: Answer;
      try {
        a = await this.#request({
          method: "GET", path, query: { since }, headers: { Accept: "text/event-stream" },
          ok: [200], stream: true, timeoutMs: 0, signal: opts.signal,
        });
      } catch (e) {
        if (opts.signal?.aborted) return;
        if (!isTransient(e)) throw e;
        await sleep(backoff(++failures, retryMs, 30_000), opts.signal).catch(() => undefined);
        continue;
      }
      try {
        for await (const ev of parseSSE(a.response.body!, opts.signal)) {
          failures = 0;
          if (ev.retry !== undefined) retryMs = ev.retry;
          if (!ev.data) continue;
          if (ev.data[0] !== "{") throw new UnsupportedError(`${path}: sealed event (Addendum E)`);
          const m = map({ type: ev.event || "message", id: ev.id, data: JSON.parse(ev.data) as JsonObject });
          if (m.id) since = m.id;
          yield m.value;
          if (m.end) return;
        }
      } catch (e) {
        if (opts.signal?.aborted) return;
        if (e instanceof UnsupportedError || e instanceof ProtocolError || e instanceof SyntaxError) throw e;
      }
      await sleep(backoff(++failures, retryMs, 30_000), opts.signal).catch(() => undefined);
    }
  }

  // ── sessions ───────────────────────────────────────────────────────────────

  /** Open an editing session on one document. See `DocumentSession`. */
  async session<T extends Json = Json>(ns: string, name: string, opts: SessionOptions = {}): Promise<DocumentSession<T>> {
    const s = new DocumentSession<T>(this, ns, name, opts);
    await s.reload();
    if (opts.live) s.startLive();
    return s;
  }
}

// ─── Document sessions ───────────────────────────────────────────────────────────────────────

export type SessionState = "live" | "absent" | "tombstoned" | "purged" | "frozen" | "closed";

export type SessionEvent<T extends Json> =
  /** The local view changed: a local edit, a remote change, or a dropped edit. */
  | { type: "change"; value: T | undefined; source: "local" | "remote" | "rollback" }
  /** A pending edit reached the server. */
  | { type: "saved"; id: Id; nsId?: Id; status: 200 | 201 }
  /** Pending edits no longer apply after a remote change; they were dropped. */
  | { type: "conflict"; dropped: PendingEdit[]; error: PatchError }
  /** The server refused an edit (422: test, schema, rule, limit…); it was dropped. */
  | { type: "rejected"; dropped: PendingEdit[]; error: PatchlogError }
  /** The session can't write: tombstoned, purged, frozen (with successor), forbidden. */
  | { type: "state"; state: SessionState; error?: unknown }
  /** A save failed transiently and will be retried. */
  | { type: "error"; error: unknown };

export interface PendingEdit {
  patches: PatchSet;
  gesture?: string;
  undoes?: string;
  /** Set on a create. */
  create?: boolean;
}

export interface SessionOptions {
  /** Follow remote changes by long-poll. */
  live?: boolean;
  /** Most ops sent in one write (the namespace's `opsPerSet`). Default 1000. */
  maxOps?: number;
  /** Most canonical bytes sent in one write (`patchSetSize`). Default 256 KiB. */
  maxBytes?: number;
  /** Delay before saving, to collect a burst of edits into one set. Default 0 (next tick). */
  debounceMs?: number;
  /** Merge consecutive replaces of one path (see `compactPatches`). Default true. */
  compact?: boolean;
  /** Bounded retries of transient save failures before giving up on a flush. Default 8. */
  maxSaveAttempts?: number;
}

/**
 * One document being edited. Edits apply to `value` at once and are saved in the background:
 *
 *  - at most one save is in flight; edits made meanwhile wait and are sent together, one write per
 *    gesture, as one patch set (so not one set per keystroke);
 *  - on 412 it reads the log from its head to the new one, applies those revisions, then resends
 *    the same pending patches (never a diff, which would revert others' edits); edits that no
 *    longer apply are dropped and reported as a `conflict`;
 *  - a lost answer is retried unchanged, which the server answers with the original result;
 *  - with `live`, remote revisions are applied as they arrive.
 */
/** A write the session has sent: resent byte for byte until it settles. */
interface InFlight {
  edits: PendingEdit[];
  /** The patch set as sent, `$nonce` included. */
  sent: PatchSet;
  /** "" for a create; else the head it appends on (a tombstone for a restore). */
  parent: Id | "";
  /** The id the write makes: an entry with it in the log is this write, however we learn of it. */
  expected: Id;
  restoring: boolean;
}

export class DocumentSession<T extends Json = Json> {
  readonly ns: string;
  readonly name: string;
  readonly #client: PatchlogClient;
  readonly #opts: Required<Omit<SessionOptions, "live">>;
  #state: SessionState = "absent";
  /** The head: a revision while live, the tombstone while tombstoned. */
  #head: Id | undefined;
  #saved: T | undefined;
  /** While tombstoned: the last live document, which a restore's patches apply to (§8.2). */
  #lastLive: T | undefined;
  #value: T | undefined;
  #pending: PendingEdit[] = [];
  #inflight: InFlight | undefined;
  #listeners = new Set<(ev: SessionEvent<T>) => void>();
  #lock: Promise<unknown> = Promise.resolve();
  #saving: Promise<void> | undefined;
  #timer: ReturnType<typeof setTimeout> | undefined;
  #live: AbortController | undefined;
  #waiters: { resolve: () => void; reject: (e: unknown) => void }[] = [];
  /** Counts edits and flushes, so a halt can tell whether new demand arrived after it. */
  #demand = 0;
  #haltedAt = -1;

  constructor(client: PatchlogClient, ns: string, name: string, opts: SessionOptions = {}) {
    resPath(ns, name);
    this.#client = client;
    this.ns = ns;
    this.name = name;
    this.#opts = {
      maxOps: opts.maxOps ?? 1000,
      maxBytes: opts.maxBytes ?? 256 * 1024,
      debounceMs: opts.debounceMs ?? 0,
      compact: opts.compact ?? true,
      maxSaveAttempts: opts.maxSaveAttempts ?? 8,
    };
  }

  get state(): SessionState { return this.#state; }
  /** The last revision (or tombstone) known saved. */
  get head(): Id | undefined { return this.#head; }
  /** The document at `head`; undefined unless live. */
  get saved(): T | undefined { return this.#saved; }
  /** The document as the user sees it: `saved` with pending edits applied. */
  get value(): T | undefined { return this.#value; }
  /** Edits not yet saved, the one being sent included. */
  get pending(): readonly PendingEdit[] { return this.#pending; }
  get dirty(): boolean { return this.#pending.length > 0; }

  subscribe(fn: (ev: SessionEvent<T>) => void): () => void {
    this.#listeners.add(fn);
    return () => this.#listeners.delete(fn);
  }

  #emit(ev: SessionEvent<T>): void {
    for (const fn of this.#listeners) {
      try {
        fn(ev);
      } catch (e) {
        queueMicrotask(() => { throw e; });
      }
    }
  }

  // Serialize state changes: saves and remote applications never interleave.
  #locked<R>(fn: () => Promise<R>): Promise<R> {
    const run = this.#lock.then(fn, fn);
    this.#lock = run.catch(() => undefined);
    return run;
  }

  /** Read the head and document again, keeping pending edits on top. */
  reload(opts: CallOptions = {}): Promise<void> {
    return this.#locked(() => this.#load(opts));
  }

  async #load(opts: CallOptions = {}): Promise<void> {
    const { head, doc } = await this.#client.load<T>(this.ns, this.name, opts);
    let lastLive: T | undefined;
    if (head.state === "tombstoned" && head.last) {
      lastLive = await this.#client.doc<T>(this.ns, this.name, head.last, opts).then((d) => d.value, () => undefined);
    }
    if (this.#final()) return;
    // Our in-flight write may be the head: then it is saved, and `doc` is its document.
    if (this.#inflight && head.id === this.#inflight.expected) this.#complete(head.id, 200, undefined, false);
    this.#head = head.id;
    this.#saved = doc?.value;
    this.#lastLive = lastLive;
    this.#setState(head.state === "live" ? "live" : head.state);
    this.#rebuild("remote");
  }

  /**
   * Apply an edit locally and queue it for saving. Throws `PatchError` (and changes nothing) if
   * it doesn't apply to the current `value`. Use one gesture per user action.
   */
  edit(patches: PatchSet, opts: { gesture?: string; undoes?: string } = {}): void {
    this.#writable();
    if (this.#value === undefined) throw new Error(`patchlog: ${this.ns}/${this.name} is ${this.#state}; create it first`);
    checkGestures(opts);
    this.#value = applyPatch(this.#value, patches) as T;
    this.#pending.push({ patches: cloneJson(patches as unknown as Json) as unknown as PatchSet, ...opts });
    this.#demand++;
    this.#emit({ type: "change", value: this.#value, source: "local" });
    this.#schedule();
  }

  /** Create the document; if it is tombstoned, this restores it with `doc` as its content. */
  create(doc: T, opts: { gesture?: string } = {}): void {
    this.#writable();
    if (this.#value !== undefined) throw new Error(`patchlog: ${this.ns}/${this.name} already exists`);
    checkGestures(opts);
    this.#value = cloneJson(doc);
    this.#pending.push({ patches: genesis(doc), gesture: opts.gesture, create: true });
    this.#demand++;
    this.#emit({ type: "change", value: this.#value, source: "local" });
    this.#schedule();
  }

  /**
   * Resolves once nothing is pending: every edit was saved, or dropped and reported by a
   * `conflict` or `rejected` event. Rejects if saving stopped (frozen, deleted, forbidden,
   * closed) or gave up after `maxSaveAttempts` transient failures; the edits stay pending, and
   * the next edit or `flush()` tries again.
   */
  flush(): Promise<void> {
    if (this.#state === "closed") return Promise.reject(new Error("patchlog: session closed"));
    if (this.#pending.length === 0 && !this.#saving) return Promise.resolve();
    const p = new Promise<void>((resolve, reject) => this.#waiters.push({ resolve, reject }));
    this.#demand++;
    if (this.#timer !== undefined) {
      clearTimeout(this.#timer);
      this.#timer = undefined;
    }
    this.#kick();
    return p;
  }

  /** Throw away unsaved edits. An edit already sent can't be recalled and is kept. */
  discard(): void {
    const keep = this.#inflight?.edits ?? [];
    if (this.#pending.length === keep.length) return;
    this.#pending = this.#pending.filter((p) => keep.includes(p));
    this.#rebuild("rollback");
  }

  /** Follow remote changes by long-poll until `stopLive()` or `close()`. */
  startLive(): void {
    if (this.#live || this.#final()) return;
    const ctl = (this.#live = new AbortController());
    void (async () => {
      let failures = 0;
      while (!ctl.signal.aborted && !this.#final()) {
        try {
          for await (const e of this.#client.followResource(this.ns, this.name, { since: this.#head ?? "", signal: ctl.signal })) {
            failures = 0;
            await this.#locked(() => this.#applyRemote(e));
            if (this.#final()) return;
          }
        } catch (e) {
          if (ctl.signal.aborted) return;
          if (isGone(e) || isNotFound(e) || isPruned(e)) {
            // Purged, or our `since` left the chain (pruned): start over from the head.
            await this.reload().catch(() => undefined);
          } else {
            this.#emit({ type: "error", error: e });
          }
          await sleep(backoff(++failures, 500, 30_000), ctl.signal).catch(() => undefined);
        }
      }
    })();
  }

  stopLive(): void {
    this.#live?.abort();
    this.#live = undefined;
  }

  /** Stop following and saving, for good. Unsaved edits stay in `pending` but aren't sent. */
  close(): void {
    this.stopLive();
    if (this.#timer !== undefined) clearTimeout(this.#timer);
    this.#setState("closed");
    this.#fail(new Error("patchlog: session closed"));
  }

  /** Closed and purged are final, and nothing but close() ends frozen. */
  #final(): boolean {
    return this.#state === "closed" || this.#state === "purged";
  }

  #writable(): void {
    if (this.#final() || this.#state === "frozen") {
      throw new Error(`patchlog: ${this.ns}/${this.name} is ${this.#state}`);
    }
  }

  #setState(s: SessionState, error?: unknown): void {
    if (this.#state === "closed" || (this.#state === "purged" && s !== "closed")) return;
    if (this.#state === "frozen" && s !== "closed" && s !== "purged" && s !== "frozen") return;
    if (this.#state === s && error === undefined) return;
    this.#state = s;
    this.#emit({ type: "state", state: s, error });
  }

  #schedule(): void {
    if (this.#saving || this.#timer !== undefined || this.#final()) return;
    this.#timer = setTimeout(() => {
      this.#timer = undefined;
      this.#kick();
    }, this.#opts.debounceMs);
  }

  #kick(): void {
    if (this.#saving) return;
    this.#saving = this.#saveLoop().then(
      (halted) => {
        this.#saving = undefined;
        if (!this.#pending.length) this.#settle();
        // Edits made during the last write wait for their own save.
        else if (!halted) this.#schedule();
        // A halt waits for new demand; an edit or flush() that came while the loop was halting
        // is that demand, unless nothing can be written any more.
        else if (this.#demand !== this.#haltedAt && !this.#final() && this.#state !== "frozen") this.#schedule();
        else this.#fail(new Error(`patchlog: ${this.ns}/${this.name}: saving stopped with edits pending`));
      },
      (e) => {
        // A bug or an unexpected failure: never leave flush() hanging or #saving stuck.
        this.#saving = undefined;
        this.#emit({ type: "error", error: e });
        this.#fail(e);
      },
    );
  }

  #settle(): void {
    const w = this.#waiters;
    this.#waiters = [];
    for (const x of w) x.resolve();
  }

  #fail(e: unknown): void {
    const w = this.#waiters;
    this.#waiters = [];
    for (const x of w) x.reject(e);
  }

  // Recompute `value` from the saved state and the pending edits; drop edits that no longer apply.
  #rebuild(source: "remote" | "rollback"): void {
    let v: Json | undefined = this.#saved;
    const kept: PendingEdit[] = [], dropped: PendingEdit[] = [];
    let error: PatchError | undefined;
    for (const p of this.#pending) {
      try {
        if (p.create && this.#state === "live") throw new PatchError(0, p.patches[0], "the document was created meanwhile");
        if (!p.create && v === undefined) throw new PatchError(0, p.patches[0], `the document is ${this.#state}`);
        v = applyPatch(p.create ? undefined : v, p.patches);
        kept.push(p);
      } catch (e) {
        if (!(e instanceof PatchError)) throw e;
        dropped.push(p);
        error ??= e;
      }
    }
    this.#pending = kept;
    this.#value = v as T | undefined;
    this.#repin();
    if (dropped.length) this.#emit({ type: "conflict", dropped, error: error! });
    this.#emit({ type: "change", value: this.#value, source: dropped.length ? "rollback" : source });
  }

  // After the head moved: an in-flight write whose edits were all kept goes again, the same
  // patches on the new head (never a diff); one that lost an edit is unpinned and rebatched.
  #repin(): void {
    const f = this.#inflight;
    if (!f) return;
    if (!f.edits.every((e) => this.#pending.includes(e))) {
      this.#inflight = undefined;
      return;
    }
    const restoring = this.#state === "tombstoned";
    const parent: Id | "" = f.edits[0]!.create && !restoring ? "" : this.#head ?? "";
    if (parent !== f.parent) {
      f.parent = parent;
      f.restoring = restoring;
      f.expected = ""; // recomputed before it is sent
    }
  }

  // The in-flight write is in the log as `id`: it is saved.
  #complete(id: Id, status: 200 | 201, nsId?: Id, apply = true): void {
    const f = this.#inflight!;
    if (apply) {
      const base = f.edits[0]!.create ? undefined : f.restoring ? this.#lastLive : this.#saved;
      this.#saved = applyPatch(base, f.sent) as T;
    }
    this.#lastLive = undefined;
    this.#head = id;
    this.#pending = this.#pending.filter((p) => !f.edits.includes(p));
    this.#inflight = undefined;
    this.#setState("live");
    this.#emit({ type: "saved", id, nsId, status });
  }

  // Apply one log entry to the saved state; false if it doesn't continue our head.
  #advance(e: LogEntry): boolean {
    if (e.parent !== (this.#head ?? "")) return false;
    if (this.#inflight && e.id === this.#inflight.expected) {
      // Our own write, whose answer we haven't had (or lost): not a remote change.
      this.#complete(e.id, 200);
      return true;
    }
    if (e.kind === "tombstone") {
      this.#lastLive = this.#saved;
      this.#saved = undefined;
      this.#head = e.id;
      this.#setState("tombstoned");
      return true;
    }
    if (!e.patches) return false;
    const base = e.parent === "" ? undefined : this.#state === "tombstoned" ? this.#lastLive : this.#saved;
    if (base === undefined && e.parent !== "") return false;
    this.#saved = applyPatch(base, e.patches) as T;
    this.#lastLive = undefined;
    this.#head = e.id;
    this.#setState("live");
    return true;
  }

  async #applyRemote(e: LogEntry): Promise<void> {
    if (e.id === this.#head || this.#final()) return;
    if (this.#advance(e)) this.#rebuild("remote");
    // Our own save already moved past it, or we missed some: read the range we lack.
    else await this.#catchUp();
  }

  // Read the log from our head to the server's (or `target`) and apply it; reload if we can't.
  async #catchUp(target?: Id): Promise<void> {
    try {
      if (!this.#head && target) {
        // We had nothing (a create that lost the race): the target revision is immutable, so
        // read it rather than a head pointer a cache may still answer 404 for.
        const d = await this.#client.doc<T>(this.ns, this.name, target);
        if (this.#final()) return;
        this.#head = target;
        this.#saved = d.value;
        this.#setState("live");
        this.#rebuild("remote");
        return;
      }
      const to = target ?? (await this.#client.head(this.ns, this.name)).id;
      if (!to || to === this.#head || !this.#head) return await this.#load();
      for await (const e of this.#client.log(this.ns, this.name, { since: this.#head, to })) {
        if (this.#final()) return;
        if (!this.#advance(e)) return await this.#load();
      }
      this.#rebuild("remote");
    } catch (e) {
      if (!(isNotFound(e) || isGone(e) || isPruned(e) || e instanceof ProtocolError || e instanceof PatchError)) throw e;
      await this.#load();
    }
  }

  // The leading pending edits that share a gesture and fit the limits, as one patch set.
  #nextBatch(): { edits: PendingEdit[]; patches: PatchSet } | undefined {
    const first = this.#pending[0];
    if (!first) return undefined;
    const edits: PendingEdit[] = [];
    let patches: PatchSet = [];
    for (const p of this.#pending) {
      if ((p.create && p !== first) || p.gesture !== first.gesture || p.undoes !== first.undoes) break;
      const next = patches.concat(p.patches);
      const candidate = this.#opts.compact ? compactPatches(next) : next;
      if (edits.length > 0 &&
        (candidate.length > this.#opts.maxOps || enc.encode(canonicalize(candidate)).length > this.#opts.maxBytes)) break;
      edits.push(p);
      patches = candidate;
    }
    return { edits, patches };
  }

  // Pin the next write: its edits, its exact bytes (nonce included) and the id they make.
  async #pin(): Promise<InFlight | undefined> {
    if (!this.#inflight) {
      const b = this.#nextBatch();
      if (!b) return undefined;
      const sent = (await this.#client.needsNonce(this.ns)) ? withNonce(b.patches) : b.patches;
      const restoring = this.#state === "tombstoned";
      const parent: Id | "" = b.edits[0]!.create && !restoring ? "" : this.#head ?? "";
      this.#inflight = { edits: b.edits, sent, parent, expected: "", restoring };
    }
    const f = this.#inflight;
    if (!f.expected) f.expected = await revisionId(f.parent, f.sent);
    return f;
  }

  // Save until nothing is pending. Resolves true if it halted with edits still pending.
  async #saveLoop(): Promise<boolean> {
    let failures = 0;
    while (this.#pending.length) {
      if (this.#final()) {
        this.#haltedAt = this.#demand;
        return true;
      }
      const step = await this.#locked(async (): Promise<"next" | "halt" | "retry"> => {
        if (this.#final() || this.#state === "frozen") return "halt";
        let f: InFlight | undefined;
        try {
          f = await this.#pin();
          if (!f) return "next";
          const opts = { gesture: f.edits[0]!.gesture, undoes: f.edits[0]!.undoes, nonce: "never" as const };
          const res = f.parent === ""
            ? await this.#client.create(this.ns, this.name, f.sent, opts)
            : await this.#client.append(this.ns, this.name, f.parent, f.sent, opts);
          if (this.#final()) return "halt";
          if (res.id !== f.expected) throw new ProtocolError(`${this.ns}/${this.name}: saved as ${res.id}, expected ${f.expected}`);
          this.#complete(res.id, res.status, res.nsId);
          this.#rebuild("remote");
          failures = 0;
          return "next";
        } catch (e) {
          try {
            return await this.#onSaveError(e, f);
          } catch (e2) {
            // Catching up failed too: transient failures back off, anything else stops.
            if (!isTransient(e2)) {
              this.#fail(e2);
              this.#emit({ type: "error", error: e2 });
              return "halt";
            }
            e = e2;
          }
          this.#emit({ type: "error", error: e });
          if (++failures >= this.#opts.maxSaveAttempts) {
            this.#fail(e);
            return "halt";
          }
          return "retry";
        }
      });
      if (step === "halt") {
        this.#haltedAt = this.#demand;
        return true;
      }
      if (step === "retry") await sleep(backoff(failures, 500, 30_000));
    }
    return false;
  }

  // What a failed write means for the session. Throws a transient error to back off and resend.
  async #onSaveError(e: unknown, f: InFlight | undefined): Promise<"next" | "halt"> {
    if (this.#final()) return "halt";
    if (isStale(e)) {
      // Apply what others wrote, then resend the same patches on the new head (#repin). A
      // stale answer that teaches us nothing new (a lagging cache) backs off instead.
      const before = this.#head;
      await this.#catchUp(e.head);
      if (this.#head === before && this.#inflight === f && f) throw new TransportError("PATCH", resPath(this.ns, this.name), e, false);
      return "next";
    }
    if (e instanceof PatchlogError && e.status === 410) {
      // Deleted or purged under us: reload, which drops edits that no longer apply.
      await this.#load();
      if (this.#pending.length && (this.#final() || !this.#pending[0]!.create)) {
        this.#setState(this.#state, e);
        this.#fail(e);
        return "halt";
      }
      return "next";
    }
    if (isFrozen(e)) {
      this.#setState("frozen", e);
      this.#fail(e);
      return "halt";
    }
    if (f && e instanceof PatchlogError && (e.status === 422 || e.status === 413 || e.status === 400)) {
      this.#pending = this.#pending.filter((p) => !f.edits.includes(p));
      this.#inflight = undefined;
      this.#emit({ type: "rejected", dropped: f.edits, error: e });
      this.#rebuild("rollback");
      return "next";
    }
    if (isTransient(e)) throw e; // keep the write pinned; resend it unchanged
    this.#setState(this.#state, e);
    this.#fail(e);
    return "halt";
  }
}

// ─── helpers ─────────────────────────────────────────────────────────────────────────────────

function isObject(v: unknown): v is JsonObject {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}
const str = (v: unknown): string | undefined => (typeof v === "string" && v !== "" ? v : undefined);
const num = (v: unknown): number | undefined => (typeof v === "number" ? v : undefined);
const strList = (v: unknown): string[] => (Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : []);
const errorMessage = (e: unknown): string => (e instanceof Error ? e.message : String(e));

function statusCode(status: number): string {
  return ({ 400: "bad_input", 401: "unauthenticated", 403: "forbidden", 404: "not_found", 412: "stale", 415: "unsupported_type", 428: "precondition_required", 429: "rate" } as Record<number, string>)[status] ?? "";
}

function describeError(method: string, path: string, status: number, code: string, body: JsonObject): string {
  let msg = str(body.message) ?? "";
  if (!msg && Array.isArray(body.errors)) {
    msg = body.errors.filter(isObject).map((e) => `${str(e.pointer) ?? "(root)"}: ${str(e.message) ?? ""}`).join("; ");
  }
  if (!msg && code === "limit") msg = `${str(body.limit) ?? "?"} ${num(body.measured) ?? "?"} > ${num(body.max) ?? "?"}`;
  if (!msg && code === "rule") msg = `rule ${num(body.rule) ?? "?"} at ${str(body.path) ?? "?"}`;
  return `patchlog: ${method} ${path}: ${status}${code ? " " + code : ""}${msg ? ": " + msg : ""}`;
}

function parseRetryAfter(status: number, body: JsonObject, headers?: Headers): number {
  if (status === 429 && typeof body.retryAfter === "number" && body.retryAfter >= 0) return Math.ceil(body.retryAfter * 1000);
  const ra = headers?.get("Retry-After");
  if (!ra) return 0;
  if (/^\d+$/.test(ra)) return Number(ra) * 1000;
  const t = Date.parse(ra);
  return Number.isNaN(t) ? 0 : Math.max(0, t - Date.now());
}

function reprSha256(field: string | null): string | undefined {
  for (const m of (field ?? "").split(",")) {
    const [k, v] = m.trim().split(/=(.*)/s);
    if (k === "sha-256" && v && /^:[A-Za-z0-9+/]+=*:$/.test(v)) return `sha-256=${v}`;
  }
  return undefined;
}

function checkId(what: string, id: string): void {
  if (!isId(id)) throw new InputError(`invalid ${what} id ${JSON.stringify(id)}`);
}

function checkGestures(o: { gesture?: string; undoes?: string }): void {
  if (o.gesture !== undefined && !isGesture(o.gesture)) throw new InputError(`invalid gesture ${JSON.stringify(o.gesture)}`);
  if (o.undoes !== undefined && !isGesture(o.undoes)) throw new InputError(`invalid undoes ${JSON.stringify(o.undoes)}`);
}

function resPath(ns: string, name: string): string {
  if (!isNamespaceName(ns)) throw new InputError(`invalid namespace name ${JSON.stringify(ns)}`);
  if (!isResourceName(name)) throw new InputError(`invalid resource name ${JSON.stringify(name)}`);
  return `/r/${ns}/${name}`;
}

function nsPath(ns: string): string {
  if (!isNamespaceName(ns)) throw new InputError(`invalid namespace name ${JSON.stringify(ns)}`);
  return `/ns/${ns}`;
}

/** The genesis patch set of a whole document. */
export const genesis = (doc: Json): PatchSet => [{ op: "add", path: "", value: doc }];

/** `patches` with a fresh `$nonce` added (§C.7): inside a whole-document value, else as an op. */
export function withNonce(patches: PatchSet): PatchSet {
  // A genesis or whole-document replace carries the nonce inside the document.
  if (patches.length === 1 && (patches[0]!.op === "add" || patches[0]!.op === "replace") && patches[0]!.path === "") {
    const v = (patches[0] as { value: Json }).value;
    if (isObject(v)) return [{ ...patches[0]!, value: { ...v, $nonce: newNonce() } } as PatchOp];
  }
  return [...patches, { op: "add", path: "/$nonce", value: newNonce() }];
}

function stepWithNonce(s: BatchStep): BatchStep {
  if (s === "delete") return s;
  if (Array.isArray(s)) return withNonce(s);
  if ("patches" in s) return { ...s, patches: withNonce(s.patches) };
  return s;
}

function goneError(ns: string, name: string, h: Head): PatchlogError {
  const status = h.state === "absent" ? 404 : 410;
  return new PatchlogError({
    status,
    body: { code: status === 404 ? "not_found" : "gone", ...(h.id ? { tombstone: h.id } : {}), ...(h.last ? { last: h.last } : {}) },
    method: "GET",
    path: `/r/${ns}/${name}`,
  });
}

function parseLogEntry(x: unknown, path: string): LogEntry {
  if (!isObject(x) || !isId(x.id) || (x.kind !== "rev" && x.kind !== "tombstone")) {
    throw new ProtocolError(`${path}: malformed log entry`);
  }
  return x as unknown as LogEntry;
}

function parseNSEntry(x: unknown, path: string): NSEntry {
  if (!isObject(x) || typeof x.kind !== "string") throw new ProtocolError(`${path}: malformed namespace entry`);
  return x as unknown as NSEntry;
}

// Each entry's id must be what its parent and patches make, and each must follow the last.
async function verifyChain(entries: LogEntry[], since: Id | "", path: string): Promise<void> {
  let prev: string | undefined = since || undefined;
  for (const e of entries) {
    if (prev !== undefined && e.parent !== prev) {
      throw new ProtocolError(`${path}: entry ${e.id} follows ${e.parent || "nothing"}, not ${prev}`);
    }
    if (e.kind === "tombstone") {
      if (e.parent && e.id !== (await tombstoneId(e.parent))) throw new ProtocolError(`${path}: tombstone ${e.id} doesn't hash from ${e.parent}`);
    } else if (e.patches !== undefined) {
      const want = await revisionId(e.parent, e.patches);
      if (e.id !== want) throw new ProtocolError(`${path}: entry ${e.id} doesn't match its patches (${want})`);
    }
    prev = e.id;
  }
}

// The paging rule of §7.1: a page that stops short of `to` names its last entry in X-Log-Next.
function pageNext(a: Answer, last: Id | "", since: Id | "", to: Id, path: string): Id | undefined {
  const next = a.headers.get("X-Log-Next") ?? "";
  if (next && !isId(next)) throw new ProtocolError(`${path}: malformed X-Log-Next ${next}`);
  if (last === to) return undefined;
  if (!next) throw new ProtocolError(`${path}: the range after ${since || "genesis"} ends at ${last || "nothing"}, short of ${to}, without X-Log-Next`);
  if (next !== last) throw new ProtocolError(`${path}: X-Log-Next ${next} isn't the page's last entry ${last}`);
  if (next === since) throw new ProtocolError(`${path}: an empty page names X-Log-Next ${next}`);
  return next;
}

function lpResult<E extends { id: Id }>(a: Answer, header: string, since: Id | "", entries: E[]): LongPollResult<E> {
  const h = a.headers.get(header) ?? "";
  return {
    entries,
    since: h || (entries.length ? entries[entries.length - 1]!.id : since),
    cursor: a.headers.get("X-Cursor") ?? "",
    timeout: a.status === 204,
  };
}

function backoff(attempt: number, baseMs: number, maxMs: number): number {
  return Math.random() * Math.min(maxMs, baseMs * 2 ** Math.min(attempt - 1, 20));
}

function sleep(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) return reject(signal.reason ?? new DOMException("aborted", "AbortError"));
    const t = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    const onAbort = () => {
      clearTimeout(t);
      reject(signal!.reason ?? new DOMException("aborted", "AbortError"));
    };
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

interface SSEEvent { event: string; data: string; id?: string; retry?: number }

/** Parse a text/event-stream body (WHATWG HTML §9.2.6). */
async function* parseSSE(body: ReadableStream<Uint8Array>, signal?: AbortSignal): AsyncGenerator<SSEEvent> {
  const reader = body.getReader();
  const dec = new TextDecoder();
  const onAbort = () => void reader.cancel().catch(() => undefined);
  signal?.addEventListener("abort", onAbort, { once: true });
  let buf = "", event = "", data: string[] = [], id: string | undefined, retry: number | undefined;
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) return;
      buf += dec.decode(value, { stream: true });
      let m: RegExpExecArray | null;
      const lineRe = /\r\n|\r|\n/g;
      let start = 0;
      while ((m = lineRe.exec(buf))) {
        // A lone \r at the end of the buffer may be the first half of \r\n.
        if (m[0] === "\r" && m.index === buf.length - 1) break;
        const line = buf.slice(start, m.index);
        start = m.index + m[0].length;
        if (line === "") {
          if (data.length) yield { event, data: data.join("\n"), id, retry };
          event = "";
          data = [];
          retry = undefined;
          continue;
        }
        if (line[0] === ":") continue;
        const i = line.indexOf(":");
        const field = i < 0 ? line : line.slice(0, i);
        let v = i < 0 ? "" : line.slice(i + 1);
        if (v[0] === " ") v = v.slice(1);
        if (field === "data") data.push(v);
        else if (field === "event") event = v;
        else if (field === "id" && !v.includes("\0")) id = v;
        else if (field === "retry" && /^\d+$/.test(v)) retry = Number(v);
      }
      buf = buf.slice(start);
    }
  } finally {
    signal?.removeEventListener("abort", onAbort);
    await reader.cancel().catch(() => undefined);
  }
}

/** Collect an async iterable into an array: `await collect(pl.heads("ns"))`. */
export async function collect<T>(it: AsyncIterable<T>): Promise<T[]> {
  const out: T[] = [];
  for await (const x of it) out.push(x);
  return out;
}
