# patchlog from TypeScript

Part of the [patchlog-client skill](SKILL.md). It covers code that uses
[`clients/typescript/patchlog.ts`](../../../clients/typescript/patchlog.ts), a single-file client
with no dependencies. It runs in browsers, Node 20+, Deno and Bun. The rules in SKILL.md still
apply; this page shows which call follows each one.

Take the file from a GitHub release (`patchlog.ts` among its assets) and commit it to your
project. `VERSION` in it names the release, and `SPEC` the spec version it implements. Upgrade
by replacing the file with a later release's. `compareVersions((await pl.root()).spec, SPEC)`
is positive where the server implements a newer spec. Never refuse a server on that alone; it
only tells you a newer client may exist.

```ts
import { PatchlogClient, newGesture, isStale, isLimit } from "./patchlog.ts";

const pl = new PatchlogClient({ baseUrl: "https://pl.example", token: grant });
// Under `serve --dev`, there is no grant: pass `author: "name"` instead.
```

`token` can be a function, so the client picks up a refreshed grant.

To hand a less trusted part a weaker grant, narrow it first: a backend hands the browser a
grant, and the browser passes `await narrowGrant(grant, { via: "svc:widget", can: ["read"] })` on.
`sealGrant(grant)` stops further narrowing. Minting needs a key, so the backend or `patchlog
grant mint --aud <origin>` does it: every grant names its deployment's origin (`GET /`'s
`origin`) in `aud`, and is `401` anywhere else. The client refuses (`InputError`) to send a grant
over plain `http` but to loopback, so use an `https` `baseUrl`. Only where the operator runs the
core in a declared network (in-cluster, `serve --declared-network`, §7 Transport) name that one
origin with its ranges: `plainHttpOrigins: [{ origin: "http://patchlog:8080", ranges:
["10.244.0.0/16"] }]`; in Node and Bun the client then resolves the host once, checks every
address, and connects to that address through `node:http` (never a proxy, no redirect followed).
Given your own `fetch`, or in a browser, it can't pin the connection, so it sends only to a host
that is an IP address in the ranges. There is no option for every host.

At sign-out or an account switch, call `await pl.signOut({ edgeGrantPrefixes })` with the
prefixes `POST /edge-grants` returned: it withdraws them and clears the client's own caches
(`clearCaches()`), which a token source returning another token also does. Don't count on the
`Clear-Site-Data` answer to empty the browser's cache from another origin.

## Pick the call

| You want to | Call | Not |
|---|---|---|
| Read a document | `load(ns, name)` → `{ head, doc }` | `head` then `doc` by hand |
| Change one document once (a script, a tool, an agent edit) | `patch(ns, name, patches)` | `append` with a head you read earlier |
| Change a value that depends on what you read | `patch(..., [test…, change…], { ifMatch: head })` | an unguarded `replace` |
| Many writers on one document (counters, shared lists) | `appendLatest(ns, name, head => patches)` | a loop around `patch` |
| Live editing in a UI | `session(ns, name, { live: true })`, then `edit()` and `flush()` | your own save loop |
| Several resources of one namespace, all or nothing | `batch(ns, req, { dryRun: true })`, then without `dryRun` | sequential writes |
| Bulk, generated or reviewable edits | `createBranch`, write there, then hand over `patchlog merge plan` | writing straight to the base |
| A file or binary | `putBlobAt(ns, name, "/photo", bytes, type)` | base64 in the document |
| Follow changes | `followNamespace` / `followResource` (long-poll) | polling `head` |
| Follow changes, few clients | `nsEvents` / `resourceEvents` (SSE) | |

## What the client already does: don't redo it

- **Lost answers** are resent unchanged, and the server answers with the original write. Don't
  add your own retry around writes. A second, different request after a lost answer can write
  the change twice.
- **`patch` handles 412 (rule 4):** it resends the *same* patches on the new head. Never catch
  `isStale` and send a diff from the new head; that reverts other writers' edits. If a 412
  hides that your first send was written, `patch` and `appendLatest` return that revision
  (status 200) instead of writing it again (v0.92), but only one your own principal wrote:
  another writer's identical set has the same id (v0.93).
- **A resource as of a namespace revision:** `headAt(ns, nsId, name)`.
- **Nonces (rule 7)** are added where the namespace requires them (`nonce: "auto"`), to blobs too.
- **Checking answers:** every returned id, log chain and `Repr-Digest` is checked (`verify: true`).
  A `ProtocolError` means the server or a proxy answered wrongly. Report it; don't retry it.
- **Paging** is handled: `log`, `nsLog`, `heads`, `branches` and `gestures` are async iterators.
  Use `collect()` to get an array.
- **`429`** is waited out (up to `retry.maxRetryAfterMs`).

## Write well with it

- **Minimal paths (rule 2).** Write `{ op: "replace", path: "/score", value: "2-0" }`. Don't put
  the document back with `replace ""`. Use `pointer("items", id, "title")` to build paths with
  escaping.
- **One gesture per user action (rule 1).** Call `newGesture()` when the action starts. Pass it as
  `{ gesture }` to every write, `edit()` and batch the action makes. Don't make a new one per
  keystroke.
- **Sessions combine for you (rule 6).** Edits with the same gesture go out as one write. Typing
  into a field becomes a single `replace`. Set `debounceMs` to collect a burst. Subscribe:
  - `conflict` means an edit no longer applies after a remote change, and was dropped;
  - `rejected` means the server refused it: `422` invalid, rule, limit or schema;
  - `state` covers `frozen` (with `successor`), `tombstoned` and `purged`.
  Tell the user about all of these rather than hide them.
- **Batches:** in a batch, rules 1, 2 and 3 apply to each item's `steps`. Use chained steps for
  parts that must land together. `revisionId(parent, patches)` gives the id of each step if you
  need to chain items by hand.

## Errors

```ts
try {
  await pl.patch(ns, name, patches);
} catch (e) {
  if (isLimit(e)) { /* e.limit: { key, measured, max }: split the change (SKILL.md, Large changes) */ }
  else if (isFrozen(e)) { /* e.successor: reload there and replay */ }
  else if (isInvalid(e)) { /* e.validationErrors: a test, patch or schema failed; surface it */ }
  else if (isAuth(e)) { /* report it; don't retry */ }
  else throw e;
}
```

| Class | Meaning |
|---|---|
| `PatchlogError` | The server refused. It carries `status`, `code`, and helpers such as `head`, `limit` and `successor` |
| `TransportError` | No answer, after the client's own retries |
| `InputError` | Your value isn't I-JSON, or a name or id is malformed. Caught before sending |
| `PatchError` | A patch doesn't apply locally (`applyPatch`, sessions) |
| `ProtocolError` | The answer broke the protocol |
| `UnsupportedError` | A sealed or e2e namespace: this client holds no keys; or no Ed25519 in WebCrypto for `narrowGrant`/`sealGrant` |
| `FilteredReadError` | Your grant reads a filtered view (§7.9) |

## Limits of this client

- **Encrypted namespaces:** sealed (E2) and end-to-end (E3) namespaces are refused. Use the Go
  client (`internal/client`) or the CLI.
- **Merges and rebases** aren't built in. Run `patchlog merge plan --branch BR --json`, review it,
  then submit its `batch` with `pl.batch(base, plan.batch)` (see [merging.md](merging.md)).
