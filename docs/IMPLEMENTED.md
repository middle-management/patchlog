# What's implemented

How far the reference implements the spec, area by area, and what it leaves out.

| Area | Spec | Status |
|---|---|---|
| I-JSON input, JCS canonical form, base32 ids (`1…`) | §3 | ✅ |
| Revisions, tombstones, namespace chain, names grammar, canonical URLs | §3.3–§3.6 | ✅ |
| Opt-in `$schema` validation (JSON Schema 2020-12, format assertions, strict refs, unknown keywords rejected, a schema document's top-level fresh `$nonce` aside); `schema import` brings in external schemas (e.g. schemastore) with refs pinned | §6.1–§6.3, §6.5 | ✅ |
| Draft schema revisions in branches (`drafts.for`, repeated `Source-Authorization`), `in_use` by last available copy | §6.1, §7.4 | ✅ |
| Releases across namespaces: release documents, the release merge (plan, approve, resume), release rebases, janitor ordering | §F.9, §F.8 | ✅ (`patchlog merge release`; see [Releases across namespaces](GUIDE.md#releases-across-namespaces-f9)) |
| Change envelopes, rule engine (`test`, `writes`, `compare`, `all`/`any`/`not`/`if`) | §6.4 | ✅ |
| Limits (configurable, deployment maximums) and token-bucket rate limits; a refusal names the limit (`limit`) and, for sizes and counts, `measured` and `max` | §6.6, §12 | ✅ (see [Limit refusals](DESIGN.md#design-notes)) |
| `GET /ns/{ns}/principal`: what the grant in `Authorization` is in a namespace (principal, `kid`, the verifying key's thumbprint `key`, `operator`, verbs, roles as `{ name, can, rules }`) and what a writer needs from the namespace document (frozen, successor, nonce, signatures, level, limits in force), to a grant limited to some resources or without `read` too | §7.4, §C.5, §C.7, §8.5 | ✅ (client `NSPrincipal`; see [Design notes](DESIGN.md#design-notes)) |
| The rendering of a JSON file shared by tools (`internal/files`) | §H.1 | ✅ (see [WebDAV](GUIDE.md#webdav-prototype)) |
| Streams and shared agent sessions: a proxy that keeps an upstream's streamed response as a resource, sessions of people and agents in one namespace, agents through MCP, recorded model calls | TOOLS Addendum J (suggested, non-normative; v0.83) | Partly: J.1–J.4, the stream proxy, are implemented by `patchlog streams` (see [Stream proxy](GUIDE.md#stream-proxy-addendum-j1j4)): the stream document, writing, the narrowed read grant, resuming, abort and expiry, in plain and at-rest namespaces; sealed and end-to-end namespaces are refused at start, as the pattern is for neither (J.4 Encryption, v0.85). J.5–J.7 (shared sessions, agents through MCP, recording model calls) are not implemented: they are patterns built from core requests by tools outside this repository |
| Reads, writes, gate order, `412`/`428`, idempotent retry, paged log ranges (`X-Log-Next`, bounded by entries and by `logPageBytes`) | §6.2, §7.1–§7.2 | ✅ (`serve --log-page-size`, `--log-page-bytes`; see [Design notes](DESIGN.md#design-notes)) |
| SSE events, long-poll with cursors | §7.3, §7.7 | ✅ |
| Namespace documents (the spec's members validated strictly, others must start with `x-`), log, `/heads` (byte order of name, `?prefix=`), one resource as of a namespace revision (`GET /ns/{ns}/rev/{ns_id}/r/{name}`, v0.92), `/branches` (paged: `?after={key}`, `{ branches, next? }`, byte order of name; local branches only since v0.87) | §7.4 | ✅ |
| `GET /ns?after={name}`: the deployment's namespaces for operators, branches and purged namespaces included, as `{ name, created, base?, frozen, purged }` (a purged one's `{ name, frozen, purged }`, v0.91) in byte order of name, paged by `logPageSize`, with `?prefix=`; answered only to an operator grant whose blocks name `"*"`, that carries no roles, and whose blocks list `config` where they carry `can` and carry no rule (`403`, `401`, `403` in that order, a key-scope failure being `403`), or to anyone under `serve --dev` | §7.4, §C.4 (v0.84, v0.85) | ✅ (`client.Namespaces`, `patchlog ns ls`; see [Grants](GUIDE.md#grants)) |
| Files and sync clients: `Last-Modified`, `Repr-Digest` and `If-Modified-Since` on `…/rev/{id}`, and `created`, `size` and `digest` on `/heads` entries, outside E2 and E3; raw documents at `…/raw`; moves recorded as `$successor`, named by the head's `410`; whole-document appends up to `documentSize` | §6.2, §6.6, §7.1, §7.4, §7.8, §8.1 | ✅ (see [Files and sync clients](GUIDE.md#files-and-sync-clients-71-74-78-81)) |
| Atomic batches (multi-step items, config changes, dry run, retry) | §7.5 | ✅ |
| Gestures for undo and redo: `Gesture`/`Undoes` on writes and batch steps, in logs, `GET /ns/{ns}/gestures/{gesture}`, carried by merges and bundles | §7.2, §7.4, §7.5, §F.3, §G.4.1 | ✅ (server, tooling, client library, and the undo/redo procedure of §11.2 in the client and the playground; see [Undo and redo](GUIDE.md#undo-and-redo-112)) |
| Local branches: read-through, foreign parents, keys follow the base (the base's current keys work in its branches) | §7.6, §C.4 | ✅ |
| Filtered namespace reads: in a private namespace (no branch, v0.78), a reader limited by its grant's rules (a partial reader, §7.9) reads `/heads`, log ranges, long-poll and events filtered to the resources its rules allow, at `/ns/{ns}/g/{gs}/…` pinned to a checkpoint (the namespace's `ns_id`); the gestures listing and the search index filter alike, and `/branches` is `403` to such a reader | §7.9, §A.4 | ✅ (on unless `core.Options.NoFilteredReads`; client: the plain `NSLog`, `Heads`, `LongPoll` and their pages read the view, in a public namespace too, and say so in their `FilteredAt`; `WithUnfilteredOnly` keeps the unfiltered reads; `FilteredLog`, `FilteredNSEvents`) |
| `schemaReads`: schemas follow their documents into listed namespaces | §6.1 | ✅ |
| Edge grants as cookies in §C.5's default format (`kid`): `POST /edge-grants` for one grant or up to 50 (`{ "grants": [ … ] }`), fixed to finite sets of resources (`enum`, `compare` `in`), at most 100 distinct prefixes, drawing on each principal's `exchangeRate` bucket once a request, keys rotated (`--edge-grant-key KID=FILE`, repeatable), withdrawn with `DELETE /edge-grants`, verified by the origin with or without an edge, an edge's checks in Go (`edge.Cookies.Check`), `/ns/{ns}/g/{gs}` for a filtered reader (§7.9); the search index mints its own for its queries, bound to a subject set (`/{ns}/g/{gs}`) | §C.5, §9, §A.4 | ✅ |
| Required nonces: `"nonce": "required"`, `422 nonce` at gate step 3 (sealed namespaces too), kept by branches, required by a base only once its branches require them (`409 in_use`), added by undo, merges, imports, schema import and release tools, and by writers that can't read the setting in private namespaces (`GET /ns/{ns}/principal` tells one that asks) | §C.7, §7.4 | ✅ |
| Tombstone, restore, purge (with propagation), freeze, namespace purge (a sealed namespace's documents, log, long-polls and events then answer `410 purged` with `head`, which followers, services and the janitor take as the purge) | §8.1–§8.5 | ✅ |
| Pruning with horizons, protected revisions, kept documents, archives and retention | §8.6 | ✅ (file:// archives) |
| Blobs: uploads, copies (`Blob-From`, `Source-Authorization`), pending entries and `blobGrace`, availability (bases, batch sources), attach at write, ranges, `nosniff` and `Content-Security-Policy: sandbox` on every blob response, purge and pruning (`410`, archived as blob lines, back on restore), bundle blob lines | §7.8, §G.4.1 | ✅ (bytes in files under `--blob-dir` or in S3 with `--blob-store`, encrypted per resource at rest; sealed and e2e specifics to come) |
| Cache-Control classes and cache tags | §9 | ✅ (tag purges over HTTP with `--purge-url`, default: log; a local Varnish CDN in the compose stack; private content cached at the edge only for reads a verifying edge vouches for, with `--edge-secret`; in browsers private plaintext is `private, no-cache`, revalidated against the current grant, ciphertext alike for every reader keeping its lifetime, and `DELETE /edge-grants` answers `Clear-Site-Data: "cache"`, v0.93) |
| Grants (Biscuit v3, §C.8), narrowing, sealing, roles, attributes, key scopes, revocation, `aud` bound to the deployment's origin (checked by the origin, `grantcheck` services and the dav gateway; history from before v0.93 still verifies), the bounded transition for grants from before `aud` (`serve --accept-grants-without-aud-until`; `index --follow-aud-transition` asks the core before any other answer, v0.95) | Addendum C | ✅ |
| Transport: canonical origins `https` (or `http` on loopback, or for a declared network), clients sending credentials only over TLS, to loopback, or to an origin each is configured for with its declared network's ranges (`--plain-http-origin`), `serve --tls-cert`, credentials over plain http from a peer that isn't loopback or in the declared network (`serve --declared-network`) treated as absent; clients check the address the connection uses (Go: the peer, no proxy, redirects within the origin; TypeScript: a pinned resolution through `node:http`, IP-address hosts only with a caller's `fetch` or in a browser) | §7 | ✅ (v0.95) |
| Earlier drafts' data (Reading this spec: Upgrading to v0.93): sealed and end-to-end data an earlier draft wrote refuses `serve` at start, before any migration; `patchlog check-upgrade` lists, read-only, what this version won't read; a namespace document an earlier draft wrote yields to an operator's forced purge | Reading this spec | ✅ (no conversion of earlier drafts' encrypted data) |
| Bundles: history and snapshot export and import, sealed bundles, access levels, e2e ciphertext | §G.4, §G.5.1 | ✅ (`patchlog export/import`) |
| Storage layout | §5 (D.2) | ✅ SQLite (pure Go, `modernc.org/sqlite`) |
| Encryption at rest, cryptographic purge | Addendum E.1 | ✅ (local master key file; KMS adapters to come) |
| Sealed for delivery: epoch keys, namespace keys `K_n`, JWE responses, `POST /ns/{ns}/keys`, rotation, `$nonce`, the message bound per key | Addendum E.2 | ✅ (client library decrypts; other consumers don't re-seal yet) |
| End-to-end from creation: sealed patch sets, header checks, three-valued rules, client-side folds (the server serves a prune's stored snapshot or `404 not_offered`), keyring relay, sealed prune snapshots; a raise to e2e is `422` | Addendum E.3, Addendum E Levels | ✅ (client library seals, folds, validates and administers keyrings; merge and rebase need a key-holding view; export carries ciphertext) |

## Not implemented

- **§F.7 merge service** (scheduled merges, web status): not built. Its logic is in
  `internal/merge` and the CLI.
- **Addendum E.3 gaps:** merging or rebasing e2e branches needs a client holding the keys
  (`merge --identity`, §F.8.1); without one the tools refuse. Snapshot bundles of e2e namespaces
  (§G.5.1: a sealed genesis by a key holder) are refused; retention for e2e
  namespaces needs a key-holding janitor, which isn't built (the server skips them); no
  size-bucket padding (§E.4).
- **Addendum E.2 gaps:** importing plaintext into an e2e target (sealing each patch set with the
  target's keys, §G.5.1) isn't done; no size-bucket padding (§E.4). (The search index seals what
  it derives from sealed and e2e namespaces, under the epoch each source revision is served
  under, §E.2.6.)
- **Addendum G** (federation): following the purges of origins a deployment imported from
  (§G.1; v0.87 removed remote branches, so work across deployments is export and import).
  Bundles (§G.4) are implemented as `patchlog export/import`.
- **Archives other than `file://`** (§8.6), e.g. object storage.
- **Blob gaps** (§7.8): importing a private or
  sealed source into an e2e target, which re-encrypts each blob and rewrites its references to
  the new ids (a MAY of §G.5.1, for a client holding the target's keys), isn't implemented; no
  resumable uploads. Ranges of sealed blobs are served over the sealed bytes (§E.2.2), so a
  download resumes, but a range can't be opened on its own. A branch keeps its stored sealings
  of a base's blobs after the base prunes them (it stops serving them; deleting them is a MAY
  of §E.2.2 not done).
- A CDN edge that verifies edge grants (§C.5): none is included, though `edge.Cookies.Check`
  makes its checks in Go. The origin issues edge grants as cookies and verifies them itself,
  and checks grants on every read. Both §9 deployments are supported: behind a grant-verifying
  edge (`--edge-secret`) private reads it verified get edge lifetimes, and everything else
  private is `no-store` for shared caches (see
  [Private namespaces and the edge](GUIDE.md#private-namespaces-and-the-edge), which also gives the
  cookie format and what such an edge must check).
- Author signatures (§C.3.1): a signature whose kid the grant's root `signers` lists is
  verified at the gate (`422 signature`); others are stored unverified. See
  [Author signatures](GUIDE.md#author-signatures).
