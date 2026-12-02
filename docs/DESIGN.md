# Design notes


- **A delete's `doc` (§6.4.1).** The envelope of a `delete` carries the document
  being deleted as `doc`: the resource's last live document as the namespace sees it (read
  through its bases in a branch, or produced by the item's earlier steps in a batch).
  `patches` is `[]` and `writes` is `[]`, as before. Rules can then decide deletes by content,
  e.g. only a document's owner may delete it:
  `{"if":[{"op":"test","path":"/action","value":"delete"}],"then":[{"op":"compare","path":"/doc/owner","eq":{"path":"/principal/id"}}]}`.
  At E3 the server can't see the document, so `doc` is unknown, and a rule whose outcome depends
  on it fails the delete as a whole (§6.2, v0.73). `purge` keeps `doc: null`.
  A batch item with two `"delete"` steps in a row is `422 invalid`, at step 2.5 with the other
  precondition failures, in request order (§7.5, v0.73).
- **Heavy work outside the write lock (D.3).** Resource writes and batches run steps 1–6 of
  the gate (§6.2: authorisation and rate limits, idempotent-retry lookup, frozen,
  precondition, apply, limits, schema validation, rules) in a read transaction, without the
  write lock. They then take the lock (an in-process mutex plus `BEGIN IMMEDIATE`, which also
  serialises other processes sharing the file) and re-check, inside that transaction, that
  everything the decision read is unchanged: every namespace consulted (the target, every
  base whose keys and revocations apply, §C.4, the namespaces of resolved schemas and of a
  batch source) keeps its config revision, frozen and purged flags;
  every item's resource keeps its state and head (or its absence), read through bases in a
  branch; and every schema revision resolved from storage is still available to the writer
  (a schema referenced only by the pending write can be purged meanwhile). If so the write is
  inserted; the configuration, heads and revocations it was checked against are exactly those
  it is inserted against, so invariant 6 holds. If not, it rolls back and redoes the whole
  check, so a moved head is answered `412` with the new head, and an idempotent retry that
  landed meanwhile is answered `200`. After three rounds the gate runs entirely inside the
  lock, so a write always terminates. Rate-limit tokens are drawn once per request. Error
  precedence is unchanged: a refusal is decided on one consistent snapshot, in §6.2 order.
  `UNIQUE (res, parent_seq)` and `UNIQUE (ns, prev_seq)` remain the safety net: a violation
  is treated as a lost race and redone. Caches, CDN purges and live readers hear of a write
  only after it commits. Dry runs stay read transactions. Config writes, batches with a config
  change, branch creation, purges and prunes are rare and still run
  their whole gate inside one write transaction.
- **Additions to the D.2 layout**: `namespaces.head_seq/config_seq/base_config_seq`,
  `ns_log.body` (the canonical entry exactly as hashed) and `ns_log.config_seq`,
  `ns_config.doc`, `revisions.signature/schema_ref`, `revisions.rules` (the schema rules a
  revision was written under, v0.73, served with a schema revision read in the clear as
  `X-Schema-Rules: v0.73` or `legacy`; metadata only since v0.74, when every schema compiles
  under the current version),
  `revisions.size/digest` (a head's document, for `/heads`, about 40 bytes a row: see
  [Files and sync clients](GUIDE.md#files-and-sync-clients-71-74-78-81)),
  `resources.keep`, `heads.seq`, `deks`
  (wrapped data keys of encryption at rest, Addendum E.1), `epoch_keys`, `rev_epochs` and
  `sealed` (sealed namespaces, Addendum E.2; `kver`, the key a row is under, since v0.81),
  and `seal_counts` (sealings per key under the message bound, §E.2.1, v0.81). The remote
  branch tables are dropped by core migration 026 (027 on Postgres), v0.87.
- **Documents are cached by revision id**, since an id determines its document everywhere
  (§3.3). Head snapshots are kept only for documents up to 16 KiB. An intermediate snapshot is
  written after every 100 revisions or 64 KiB of patch sets, so every read folds from the nearest
  snapshot and never folds more than that (D.4). A genesis that adds the whole document counts
  as its snapshot: the count starts after it, and a read there cuts the document from its
  canonical patch set.
- **Namespace-document members** (§7.4). A namespace document may hold only the members the
  spec defines: `read`, `keys`, `roles`, `revoked`, `rules`, `limits`, `allowances`,
  `retention`, `encryption`, `base`, `frozen`, `successor`, `drafts`, `signatures`,
  `schemaReads` and `nonce`, and Addendum F's `merge`,
  `merged`, `cleanup` and `abandoned`. Any
  other member must start with `x-` (`"x-title": "Docs"`) and is stored as data. Creating a
  namespace, a config write (in a batch too), and creating a branch (the base's document plus the
  patches) answer anything else with `422`, `code: "invalid"` and
  `errors: [{ "pointer", "message" }]`, as for schema validation (`"pointer": "/title"`; the
  body's `message` repeats the error), saying other members must start with `x-`. The check
  runs before the `*`-key guard. Other invalid namespace documents (a malformed `read`, `keys`,
  …) answer the same way, with the pointer their message names. Since v0.73 the whole document a
  config write or a creation produces is validated first (§6.2 step 4, §7.4, §C.2): members,
  `base`, `drafts`, levels, a base's `*` keys, a public branch, the base's nonce requirement and
  `successor`; then come the patch-set and document limits and an unfrozen branch's
  `branchesPerNamespace`; step 6 runs the `*`-key guard (`403`), then the `in_use` refusals
  (`409`), then the rules. So a write without a `*` key that touches a guarded member and breaks
  a branch field gets the `422`. Branch fields answer `422 invalid` with `errors` pointing at
  the member (`/base`, `/base/at`, `/drafts`, `/encryption`, `/encryption/epoch`, `/keys`,
  `/read`, `/nonce`, `/successor`), at branch creation and in config writes. A branch's level is
  compared with its base's only at creation (a raise to `e2e` is `422` for any namespace,
  v0.78). A config write to a branch
  keeps only the base `*` key entries the branch's document already holds (keys follow the
  base), so one after a base added, replaced or rotated a `*` key goes through; removing or
  changing a copied base `*` key is still `422`. `successor` is checked only by a write that
  sets or changes it: another namespace that exists and isn't purged, for a branch a branch of
  the same base or of a namespace further up its base chain, for any other namespace one that
  isn't a branch (a namespace's creation still refuses any `successor`). The addenda's members
  are checked in their shapes: `merge: { authors: [{ sub,
  kid }] }`, `merged: { at: ns_id }`, `cleanup: { merged?, superseded?, abandoned? }` (ISO
  8601 durations), `abandoned` a boolean; and `revoked` lists revocation ids. `merge`, `merged` and
  `cleanup` may also carry `x-` members (v0.38). Since v0.87 `catalog`, `catalogs` and `maxLag`
  are no members, so they answer `422` as any other unknown one.
  Role entries keep their other fields (`move`, `place`, `includes`), which the core ignores
  (§C.1.1); key entries, `merge.authors` entries and the core's nested objects are strict
  (key entries hold only the fields of §C.4; `x-` fields too are refused). **Upgrading:**
  documents stored by an earlier version are served as they are. A config write keeps a member
  the namespace's current document holds, if the write leaves it unchanged, and likewise
  entries of `revoked` and `keys`, so such a namespace can still be frozen, rotated and merged,
  and a revocation added next to a malformed one; a write may remove it; one that adds or
  changes it gets the `422`, and a `{"op":"move","from":"/title","path":"/x-title"}` renames
  it. A branch is a new
  namespace: it keeps the base's members the spec defines as stored, but a member it would
  inherit that isn't one is refused (the message gives the `move` the branch's patches can
  rename it with). Bundles carry no namespace
  documents, so an import from an older deployment brings no such members (§G.4).
- **Paged log ranges** (§7.1). `…/rev/{id}/log?since=` (resources and namespaces) answers at most
  the log page size of entries (§6.6, default 1,000, `serve --log-page-size`), oldest first; a
  resource page at most `logPageBytes` of patch sets (§6.6, default 16 MiB, `serve
  --log-page-bytes`), measured as served (decompressed, decrypted at rest, the sealed op at E3,
  and at E2 the per-entry JWEs themselves, stored or sealed for the page, so where a page ends
  says no more than their padded lengths do, §E.2.2); and a namespace page, whose entries carry
  no patch sets, at most as many resource entries as the page size, a batch entry counting as
  its items. Either bound ends a page before an entry that would take it past, but a page always
  holds one, so a patch set over `logPageBytes` is a page of its own. The byte bound stops the
  scan once the stored rows are sure to exceed it (their stored lengths bound what they serve,
  and a JWE is no shorter than its plaintext unless compressed, which a padded one never is: an
  unpadded E2 page may end sooner than its JWEs would), so a page of large patch sets reads no
  more rows than it serves; a
  range that goes on carries `X-Log-Next: {id}`, the page's last entry and the `since` of the
  next page, an immutable range up to the same id, so every page caches as immutable. Errors are
  the range's on every page: a range crossing a pruning horizon is `410` on all of them. A page
  costs its own rows, however long the range: a resource's chain is its rows in seq order, so a
  page is one `seq > ? … LIMIT` query per ancestry segment it reaches, after a query or two per
  segment to place `since` and look for pruned patch sets, which only exist at or below a
  resource's horizon (or in a purged one); a namespace page is one `LIMIT` query, over the index
  `ns_log (ns, seq)`, so it reads the page's rows however long the namespace. The rows a
  page reads are checked to chain (each one's parent is the row before it), so a broken chain is
  a `500`, never a range with rows that aren't ancestors. Long-polls (§7.7) answer pages of the
  same size and shape, without `X-Log-Next` (their header names the next `since`), and `/heads`
  pages are as long. Event streams (§7.3) catch up a page per fetch too, before they go live, so
  a stream from far back never builds (or, sealed, seals) the whole history at once. In an e2e
  namespace, a range or page whose `since` is a pruning horizon holds only the entries after it:
  the horizon's sealed snapshot is served as `/rev/{H}`, never as a log entry, so a page whose
  `since` became the horizon between two reads (pruned at the previous page's end) is like any
  other, and every e2e fold (the client's `DocE2E`, and so merge and rebase, PruneE2E, derived
  views; the playground) fetches `/rev/{H}` when it starts at the horizon. Every reader follows pages and treats a page that stops short of the range's id without
  `X-Log-Next` as an error: `client.Log`, `NSLog` (one page each: `LogPage`, `NSLogPage`) and e2e
  folds, and so `follow` (catch-up delivers and checkpoints page by page, §10; a snapshot
  bootstrap, `WithSnapshot` or a new branch, delivers its `/heads` listing a page per batch, the
  first replacing what the consumer holds and the last carrying the checkpoint, and a consumer
  whose checkpoints record the pages in between, `SQLCheckpoints.SaveBatch`, resumes after the
  last one recorded when restarted), the index (`?min`
  checks only the first page), merge, rebase, release and janitor tooling,
  bundle export and import (whether `requires` is in the target's chain takes one page), and the playground (namespace logs,
  histories and e2e folds; each sealed page is opened as its own range).
- **Long-poll reads are shared** (§7.7, `internal/core/live.go`). A write wakes every long-poll
  waiting on its namespace, and each would read the log after its `since` again: thousands of
  identical transactions for a private namespace that thousands of devices follow, which a CDN
  can't collapse unless it verifies edge grants (§C.5). So a long-poll's first read is checked as
  any read, and while that decision holds its later reads skip the check and are shared: the
  waiters woken by one commit that read the same `since` and page make one read, and its answer
  serves those that ask after it is done, until the namespace's next commit. The decision holds
  while the read cache's meta counter (configuration, purges, prunes, restores, key destruction;
  on Postgres while the tailer is fresh) hasn't moved, and before the grant's earliest `exp`
  (since v0.78 a rule on `/now` never passes for a read, so it no longer matters here); edge
  grants and resource long-polls are read on their own, as before. A resource's long-polls and
  event streams wait on the resource, not the namespace (`Engine.WaitResource`): they are woken
  by commits naming it (a write, a batch item, a purge or a prune) and by entries that name no
  resource (configuration changes, branches, namespace purges), not by writes to its other
  resources. So a client following its own document doesn't read it again on every write to the
  namespace; on Postgres the tailer wakes by resource too, from the `ns_log` entries it reads
  ([docs/CAPACITY.md](CAPACITY.md), "Resource followers"). Nor does it read its quiet
  resource at every interval boundary: a long-poll read that ends at the resource's head is
  remembered, by resource and by credentials (any, in a public namespace or with authentication
  off; the same bearer grant otherwise, never an edge grant), and a later long-poll from that
  head is answered without a transaction while the resource's waiter channel is still open, the
  read cache's meta counter hasn't moved, the grant hasn't expired and, on Postgres, the tailer
  has polled within a quarter of the long-poll interval: more loosely than the read cache, since
  the answer carries no content (`Engine.ResourceLiveLog`, `internal/core/live.go`). The metric
  `patchlog.longpoll.resource.reads` counts these reads by answer: `memory`, `read`, or `stale`
  (read because the tailer was behind). A write to 5,000 private followers at the origin costs the
  core about 0.03–0.04 ms of CPU each ([docs/CAPACITY.md](CAPACITY.md), "Long-poll followers
  and the CDN"). The local CDN's VCL lets a long-poll with credentials skip Varnish's
  waiting list (`hash_ignore_busy`), so a private one isn't held behind an identical request in
  flight.
- **Live reads** (§7.3, §7.7, v0.73). A long-poll without a cursor, or with one behind by an
  hour's worth of intervals or less, is answered at once (`200`, or `204` with the current
  `X-Cursor`); one further behind is `400 bad_input`, which followers and `cmd/capacity` answer
  by dropping the cursor and polling again. Each log's intervals are counted from the epoch plus
  the log's phase (§7.7 as of v0.86, vectors §I.25): the first 8 bytes of the SHA-256 of
  `/r/{ns}/{name}/log`, `/ns/{ns}/log` or `/ns/{ns}/g/{gs}/log`, modulo the interval in
  milliseconds, so the waits of a deployment's logs don't all end at one instant. Every
  deployment counts them so; there is no option to count them from the epoch alone. Followers of
  one URL share its boundaries and cursors; a cursor carried from
  one log to another (a partial reader's long-poll, redirected to its filtered log) is at most one
  off there, and answered as any cursor behind or ahead is. A long-poll or stream of a resource with no entries
  waits for its first. A stream judges its read check again before each page and keep-alive,
  ends at the latest when the grant or cookie it was admitted under expires, and a namespace
  stream ends after its `purge-ns` event.
- **In-memory caches, per instance**, each bounded and evicting gradually:
  - **Verified bearer grants**, by token: 65,536 by default (`serve --grant-cache`), at most
    32 MiB of tokens, the least recently used out first. A request whose grant isn't kept
    decodes and verifies it (signatures, revocations), so a fleet of devices with grants of their
    own should fit (docs/CAPACITY.md). Only grants whose signature chain verified are kept.
  - **Documents by revision id**: 256 MiB by default (`serve --doc-cache-size`), the least recently
    used out first; a document over a quarter of it isn't kept. Bounded by count before, 4,096
    documents of up to 4 MiB could hold 16 GiB.
  - **The read cache** (revisions and head pointers served without a transaction): 64 MiB of
    revisions by default (`serve --read-cache-size`) and 65,536 entries; past either, entries are
    evicted until both are within three quarters, where it used to start over empty.
  - **Compiled schemas** by revision path: the 512 most recently used, and the 2,048 schema
    documents they were compiled from; one evicted is compiled again when next used.
  - **Rate-limit buckets** (§6.6), on SQLite and under `serve --local-rate-buckets` (on Postgres
    they are rows of `rate_buckets`, shared by the instances, see [Postgres](GUIDE.md#postgres-d8)): one
    per namespace, principal and (namespace, resource, principal) written. A bucket that has
    refilled to its burst is the same as a new one, so they are swept once a minute when there
    are more than 1,024.
- **Allowances** (§6.6): `allowances: [{ sub, kid, bucket: { rate, burst }, itemsPerBatch,
  batchSize, until? }]` in a namespace document gives one principal its own bucket (replacing the
  principal and namespace buckets, and a key scope's lower rate) and batch limits, until the
  optional RFC 3339 `until`; the first matching entry whose `until` hasn't passed applies, so an
  ended entry no longer hides a later one (v0.73). They can go
  up to the deployment maximums, set with `serve --max-items-per-batch` and `--max-batch-size`
  (the flag accepts `64MiB`; the document takes bytes); a `bucket` above the maximum of
  `ratePerNamespace` (500/s, burst 1000, unless `serve --max-rate-per-namespace RATE,BURST`
  says otherwise) is `422 limit` naming `ratePerNamespace` (F-L3 default), and stored ones are
  clamped to it, so importers and load harnesses that need more raise that maximum.
- **Per-resource and per-principal rates.** A namespace's `limits` may set `ratePerResource`
  and `ratePerPrincipal` up to the deployment maximums, which are the defaults (10/s burst 20,
  and 50/s burst 100) unless `serve --max-rate-per-resource RATE,BURST` and
  `--max-rate-per-principal RATE,BURST` raise them; the defaults themselves don't change. No
  allowance lifts the per-resource rate: per-resource buckets still apply under one, at the
  namespace's `ratePerResource` (§6.6), so a document one writer writes more than ten
  times a second needs either batch steps (one item of many steps draws one token) or a
  namespace with a raised `ratePerResource`. Several writers on one document mostly collide
  whatever the rate ([docs/CAPACITY.md](CAPACITY.md), "Writes to one document"); the Go
  client's `AppendLatest(ctx, ns, name, head, Backoff{}, build)` retries a lost race on the
  head the `412` names after a short random wait, which loses about half as many requests as
  retrying at once but doesn't share the document fairly between writers that never pause.
  Before it rebases its first send on a `412`, it checks whether the log already holds the
  revision its patches produce on the head it sent, written by its own principal (an earlier
  call's write whose answer was lost), and then answers that revision instead of applying the
  change twice (§3.3, TOOLS §11, v0.92); an e2e write resent after a lost answer checks the same.
  Another writer's identical set on that head has the same id, and is rebased on.
  Where several parties add to one list, make each entry a resource of its own: creates of
  different resources never collide, and they did 1,420 writes a second from 32 writers on
  Postgres where the shared document did 64 ("One resource per item").
- **Limit names** in a namespace document's `limits` object, exactly as §6.6's table:
  `patchSetSize`, `opsPerSet`, `documentSize`, `valueSize`, `pathSize`, `nestingDepth`,
  `rulesPerNamespace`, `itemsPerBatch`, `batchSize`,
  `branchesPerNamespace`, `keepPerResource`, `blobsPerDocument`, `blobSize`, `blobPending`
  (integers, sizes in bytes, up to the deployment maximums, which equal the defaults but for
  `documentSize`), `ratePerResource`, `ratePerPrincipal`,
  `ratePerNamespace`, `blobRate` (`{ rate, burst }`, `blobRate` in bytes), `retryWindow`
  and `blobGrace` (ISO 8601 durations; `blobGrace` at least `retryWindow`).
  Sizes written with units (`"64 MiB"`), unknown or earlier names (`liveBranches`,
  `remoteBranchLife`, `remoteRegistration`) and the deployment-only `logPageSize`, `logPageBytes`
  (`serve --log-page-bytes`), `branchDepth`, `exchangeRate` (`serve --exchange-rate`, §C.5),
  `grantSize` and `rulesPerGrant` (§12.2, v0.63) are `422`; documents stored with the last two
  still load, their values ignored. Lowering a deployment maximum doesn't break existing
  namespaces: stored limits, allowances and rule counts are held to the new maximum, as are
  values a write keeps unchanged, and only a write that sets a value above it is `422 limit`.
  `rulesPerNamespace` counts every rule form, role and key-scope rules and nested
  `all`/`any`/`not`/`if`/`then` forms included, and holds a branch's creation as a namespace's. Creates, and appends and restores whose first operation other than `test` is a root
  `replace` or `add` (§6.6 Whole documents), may be as large as `documentSize` instead of
  `patchSetSize`; at E3, where the patch set's shape is sealed, every create and restore may and
  no append does; in a batch they still count toward `batchSize`. Config writes, a batch's
  config change, namespace and branch creations are held to `patchSetSize`,
  `opsPerSet`, `documentSize`, `nestingDepth`, `valueSize` and `pathSize` too, a creation
  counting as a create. `valueSize` and `pathSize` bound strings and pointers, and every
  namespace's creation, a branch's, and a config write that changes `limits` or `encryption`
  other than its `epoch`, need `3 × (valueSize + pathSize) + 1 KiB ≤ patchSetSize` (§6.6
  Values; an e2e configuration adds `36 B × blobsPerDocument`); stored documents aren't held to
  it, and an epoch rotation goes through. `$blob`
  objects must be well-formed and name available blobs that match their type, size and nonce
  (`422`, `code: "blob"`). Allowances may also set `blobRate` and `blobPending`; the deployment
  maximums are set with `serve --max-blob-size` and `--max-blob-pending`.
- **A write's validation may take 5,000,000 steps** (`validationSteps`, §6.6 Validation work,
  §12.2), a step being one schema or subschema applied to one value: a 1 MiB document of 9,500
  small typed objects takes 85,503. The limit covers validating the resulting document against
  its `$schema` (step 5) and the `schema` tests of the rules evaluated for the write, together:
  grant, key-scope and role rules at step 1 and step 6, and namespace rules. Each step of each
  batch item has the limit to itself, as each is checked with its own envelope and document
  (§7.5); a config, branch or prune write, a purge and a blob upload have one
  each for their rules, and a batch's `config` change its own. A write that needs more is
  refused `422` with `code: "limit"`, `limit: "validationSteps"`, `max`, and `measured`, the
  steps taken where it stopped, which is left out for a writer who can't read the resource.
  It is `422` at whatever stage the steps run out, also inside a grant rule whose own failure
  would be `403`. At step 1 it answers only if no check there fails outright (a verb, or a
  rule that is false whatever the tests cut short would have said, is `403` and draws
  nothing), and after the rate limits: `429` if a bucket is empty, else a token from the
  principal's bucket (or its allowance's) and from each per-resource bucket the write would
  draw on, never from the namespace's; an exempt write still draws nothing, and an upload
  none of its bytes. In a batch such an item counts as failing authorisation. Listing an
  invalid document's failures takes what finding the first left of the limit; if that runs
  out, the `422 invalid` names the first failure alone. The limit is the deployment's
  (`serve --max-validation-steps`, at least 1: no deployment is unbounded, and `0` is
  refused): a namespace document that sets `limits.validationSteps` is `422 invalid`, and
  `GET /ns/{ns}/principal` lists it among `writer.limits`.
- **Read checks have the same budget each.** Every read check under a grant, every exchange
  (`POST /edge-grants`, one budget for all the namespaces and names of the grant), every key
  request, every read check a write makes (schema reads, `referencing`, branching's
  unrestricted read, whether a refusal may carry `measured`) and every item a filtered read
  judges has `validationSteps` steps for its rules' `schema` tests. Running out fails the
  check with its usual refusal (`404` for a resource of a private namespace, `403` for the
  namespace's log, an exchange, a key request and branching) or leaves the item out; a test
  cut short never passes, under a `not` either. A key scope's `attrs` schema is held to the
  count, that of the check it is verified for (v0.88). A read request has one budget for all
  its checks (v0.88). The index applies it per read check and per item too; the limit is in
  no namespace document, so the index reads the origin's from `GET /ns/{ns}/principal`'s
  `writer.limits` when it opens (v0.88), unless `--max-validation-steps` overrides it.
  Annotation walks are not counted.
- **A patch to a typed document is validated where it changes it**, when this instance has
  validated the document it applies to against the same schema revision: the changed values,
  and each schema's own keywords on the way to them. The verdict and the `422` are those of
  validating the whole document, which is still done for a create, a restore, a change of
  `$schema`, a change at the root and the first patch after a restart;
  `serve --full-validation` does it always.
- **`documentSize` is 1 MiB by default**, where §6.6 says 4 MiB, and a namespace may set it up to
  the deployment maximum, 4 MiB unless `serve --max-document-size` says otherwise;
  `serve --document-size` changes the default (at most the maximum). Every write re-serialises,
  checks and validates the whole document, so an append to a 3.5 MiB document costs 4 times one
  to a 16 KiB document, and large documents weigh on the caches ([docs/CAPACITY.md](CAPACITY.md)).
  A namespace holding larger documents sets `"limits": { "documentSize": 4194304 }`; until it
  does, appends that leave a document over 1 MiB, and creates over it, are `422 limit`
  (`413` only where the body is cut off unread, §6.6).
- **Batch sources** (§7.5, §7.8): a local `source.at` is checked against `source.ns`'s chain
  (`422`, `code: "source"`) at step 4, right after the batch limits and before any item's own
  limits and blob references (v0.73), only when the caller may read
  `source.ns` unrestricted (with `Source-Authorization`, if given); then the blobs attached to
  the same resource there, or in a base it reads through, are available as `source.ns` sees it
  at `source.at`. Anyone else's source is recorded unchecked and makes no blobs available. A
  `source.origin` equal to this deployment's own is `422 source` for any caller (v0.73). A
  dry run reports an unavailable blob and runs the later steps anyway: the item reports
  `blob` with the ids it would produce, or a later step's failure with the blob failure under
  `blob`. A write referencing a blob ends every pending entry for it in that resource.
- **Batch limits after authentication** (§7.5): the server authenticates a batch before
  reading its body, and stops reading at 4 × max(the principal's `batchSize`, its allowance's
  if any, and the deployment maximum of `documentSize`), 64 MiB at the defaults, with `413`
  naming `batchSize` and the principal's value as `max`. Item counts and the patch-set total are
  checked at step 4 (`422 limit`).
- **Candidate verbs** (§6.2): a `PATCH` with `If-Match` (in a batch, an item whose first step
  is a patch set) passes step 1 with `append` or `restore`; step 2 settles the verb from the
  resource's state (a branch's view, read-through included) after the idempotent-retry lookup
  and before frozen and the precondition, so a grant that can't restore gets `403` on a
  tombstoned resource, whatever `If-Match` says. A `PATCH` without a precondition (in a batch,
  an item whose first step is a patch set) is checked against `create`, `append` and `restore`
  at step 1 and then gets `428`, so a create-only grant sees `428`, not `403` (§C.2 item 2); a
  `DELETE` with `If-None-Match: *`, and a batch item under `ifNoneMatch` whose first step is a
  delete, get `428` after authorisation, a purged namespace's `410 purged` first (§7.5, v0.73).
  On a tombstoned resource a create is `410 gone` with `head`, the tombstone, never `412`, and
  so are an append on another head and a `DELETE` (§7.2, §8.1, v0.73): clients that took a
  create's `412` as "exists, restore" handle the `410` too, as the merge tool, the release lock,
  the importer, undo and the WebDAV gateway do. A `412 stale` carries no `"head": null` when
  there is no head (§12.1). A create's patches apply to the document `null` (`test "" null`,
  a root `replace`, `copy` or `move`), and stored histories fold, archive, mirror and replay
  their genesis so; one that writes nothing (`[]`, only tests) is `422 invalid`, one that writes
  `null` stores the document `null` (§6.2 step 3).
- **Step 6** (§6.2, §6.4.3, §C.2 item 4, v0.73) runs the `*`-key guard, then a config write's
  `in_use` refusals, then grant, key and role rules (`403 forbidden`), then namespace rules
  (`422 rule`), for every kind of write, so a write failing both kinds of rule is `403`. In a
  batch each sub-step runs for every item before the next: the status is the earliest failing
  sub-step's, only the items that failed it are listed, and a dry run drops them and goes on.
  Namespace rules don't judge a config write under a `*` key (or with authentication disabled),
  a namespace's creation by the operator grant, whose own rules do (`403`),
  or a purge forced past `in_use` under a deployment operator grant, whose own rules still do.
- **Idempotent retries** (§7.2, v0.73) need the same principal: the same root `sub` and the
  signing `kid`, or, for an entry written with authentication disabled or recording no grant,
  the same author; a retry under another key with the same `sub` gets `412`. That holds for
  resource writes, batches, config writes, namespace creation and branch creation. A branch
  creation's retry matches on principal, `at` (one that omits it counts as naming the
  recorded `at`) and `patches`, judged against the base document in force at the creation, so
  config writes to the base since then don't turn it into a `412`; a taken name is `412` before
  an `at` outside the base's chain gets its `422`, and a namespace creation or branch under a
  taken name is `412` without `config` (an `If-Match` mismatch keeps `{ config }`).
- **Dry runs** (`?dry-run=1`, §7.5, v0.73): an item that would pass reports `status: 201`; a
  batch a submit would answer as an idempotent retry reports every item at `200` with its ids,
  and its config change as `{ status: 200, config }`; a dry run carries no `ns_id`,
  `X-Namespace-Revision` or `X-Config-Revision`. A config change runs its step 1 first, and a
  failure there answers as the config write would; any later failure, the `*`-key guard and the
  rules included, is reported as `config: { status, code, … }` and the items are judged against
  the current configuration; on success `config` is `{ status: 201, config: <id> }`
  (`client.BatchResult.ConfigReport`, `ConfigError()`; `Config` is set only on a submit). Such a
  batch draws the same tokens submitted or dry-run once its items pass step 1, one per item and
  one for the change unless a `*` key made it (F-G4 default). A submitted batch with a config
  change sets `X-Config-Revision` on its `201` and its retry's `200`.
- **Namespace log entries** are `{ …entry, id, prev?, author, via?, grant?, gesture?, undoes?,
  gestures?, created }` (§7.4). `via` (v0.73; resource log entries carry it too, §7.1) lists the
  delegatees of the grant the entry was written under, in order, unhashed; it is absent when
  there are none, sealed with the entry at E2, never recorded on entries the server writes
  itself, and absent on entries written before (`ns_log.via`
  is added empty: a grant is stored once per root id, without its narrowing blocks, so it can't
  be recovered). The client reads it as `LogEntry.Via` and `NSEntry.Via`. `author`, `grant`,
  the gesture members (see Gestures) and
  `created` are stored alongside the hashed entry, not in it. `grant` is
  `{ "id", "sub", "kid" }`: the id (§C.3) of the grant the entry was written under, stored as
  `ns_log.grant_id` (D.2), and its root `sub` and `kid`, stored in plaintext next to the
  non-bearer grant (`grants.root_sub`, `root_kid`; neither is secret, the log serves both), so
  reading a log never needs the key store even when the grant itself is encrypted at rest
  for some at-rest namespace. Opening a database from before them fills them for grants
  stored in plaintext; grants an earlier version stored encrypted are still decrypted to
  serve them. Every kind of entry written on a request has one (`head`,
  `tombstone`, `purge`, `config`, `batch`, `branch`, `purge-ns`, `prune`), in
  sealed namespaces inside the sealed ranges. Entries the server writes itself have none, though
  they keep an author: purges propagated to branches (the purger), retention's prunes
  and epoch rotations. Entries written on a request with authentication disabled record
  `"grant": null` (`ns_log.no_auth`, v0.38), so tools can tell them from the server's own;
  references recorded while authentication was on are still served if the database is later
  served with `--dev`. Entries a development server wrote before v0.38 can't be told from the
  server's own (neither stored anything): opening such a database adds `no_auth` empty, so they
  keep serving no `grant` and count for no one, and an `"abandoned": true` or merge batch
  written that way in development must be written again to count. Merge tools and
  the janitor match the grant's root `sub` and `kid` against the base's
  `merge: { authors: [{ sub, kid }] }` (§F.3, §F.6), which the server validates and guards with
  a `*` key like `/keys`, and the janitor accepts `"abandoned": true` only from an entry whose
  stored grant verifies under the branch's current `*` key for its kid (local bases only). Databases from before v0.37 recorded only the
  root `kid` (`ns_log.kid`, kept but no longer read): opening one adds `grant_id` and fills it
  for `head`, `tombstone` and `batch` entries from the revisions they record, which store the
  request's grant (in the same transaction as adding the column). Their other entries
  (`config`, `branch`, `purge`, `purge-ns`, `prune`) serve no `grant`: a kid alone can't make a
  §C.3 grant reference, which names the grant by id. Sealed log ranges stored before the
  upgrade are served as sealed then (§E.2.2: stored once, served forever), with `kid`, which
  the client no longer reads. The cost: tools count those entries for no one, so an
  `"abandoned": true` set before the upgrade must be set again, and a merge batch the backfill
  couldn't fill (only `[]` items, or config only) no longer counts as a common ancestor.
- **Gestures** (§7.2, §7.4, §7.5, v0.39). `Gesture` and `Undoes` on `PATCH`, `DELETE` and
  restores, each one gesture id (`^[a-z2-7]{26}$`, otherwise `400`; blob uploads, purges and
  prunes write no revision or tombstone and don't read them), are stored with the revision
  or tombstone (`revisions.gesture`, `undoes`, with partial indexes, D.2), outside its id and the
  change envelope, so ids don't depend on them and rules never see them; pruning keeps them
  (§8.6), purges keep them with the ids. Write responses carry `Gesture`/`Undoes` naming what the
  entry recorded, so an idempotent retry, answered with the entry as first recorded, says so
  whatever it sent. In a batch a step may be `{ "patches": [...] | "delete": true, "gesture"?,
  "undoes"? }`; an item's and the batch's `gesture`/`undoes` are defaults, a step's own values
  override each, and the older step forms (`[...]`, `"delete"`) still work. Resource log entries
  carry `gesture?`/`undoes?`; namespace entries of single writes `gesture?`/`undoes?`, and batch
  entries `gestures: { resource: [{ gesture?, undoes? }, …] }`, one object per step (`{}` for a
  step with neither) for every resource of the batch, the member left out when no step has one.
  None of them are hashed: namespace entries keep them beside the hashed body
  (`ns_log.gestures`) and merge them in when served, by ranges, long-polls and event streams
  alike; sealed namespaces seal them inside their entries (§E.4), e2e ones serve them in
  plaintext. Opening an older database adds the columns and indexes empty.
  `GET /ns/{ns}/gestures/{gesture}` (optional in the spec) lists `{ resource, id, kind,
  gesture?, undoes?, author, ns_id }` for every revision and tombstone written with the gesture
  or undoing it, in insertion order (a resource's chain order; across resources, the order of a
  client's successive saves), `no-store`. Pages are as long as log pages; `X-Log-Next` names the
  next page's `after`, `{resource}/{id}` of the page's last entry (ids repeat across resources),
  and the last page has none. It answers any reader, listing only entries of resources its
  grant may read (a cursor naming another resource is `404`; v0.46, before it needed
  unrestricted read), answers `404 not_offered` in sealed and e2e namespaces after
  authorisation (`410 purged` first in a purged one, v0.49), leaves out purged resources, and
  in a branch lists only the
  branch's own rows, not what it reads through from its base (ask the base). Merges carry each
  fast-forwarded or replayed revision's gestures in their steps (§F.3); squashes don't. The client library sends them with `client.WithGesture`,
  `WithUndoes` (writes, `Delete` included), `Step.Gesture`/`WithGesture` and
  `BatchItem`/`BatchRequest` defaults, reads them from `WriteResult`, `LogEntry`, `NSEntry`
  (`Gestures` for batches) and lists with `Gestures`/`GesturesPage`; `client.NewGesture` makes
  an id.
- **Query parameters** (§7): every core endpoint accepts only those the spec defines for it
  (`since`, `live`, `cursor`, `after`, `dry-run=1`, `force=1`, each on its own routes, and
  `prefix` on `DELETE /edge-grants`, the one that may repeat), and answers anything else, a
  repeated parameter or another flag value with `400 bad_input`, `no-store`, before
  authentication.
- **`GET /ns/{ns}/principal`** (§7.4, v0.55) answers `200` with `{ "principal", "kid", "key",
  "operator", "can", "roles", "writer": { "frozen", "successor"?, "nonce",
  "signatures", "level"?, "limits" } }` and `X-Config-Revision` (`key` and `operator`
  since v0.73: the RFC 7638 thumbprint of the verifying key, the same in every namespace; and
  whether the grant is an operator grant, false while authentication is disabled; the client's
  `PrincipalInfo.Key` and `Operator`; v0.87 removed `catalog`): the principal of §6.4.1 (`{ id, groups,
  roles, attrs, via, grant }`),
  the root block's `kid`, the verbs its blocks allow, sorted (with roles, only those an
  effective role lists), its effective roles, each `{ name, can, rules }` as the configuration of
  `X-Config-Revision` defines it (v0.75; `principal.roles` keeps the names, the client's
  `PrincipalInfo.RoleDefs`), and what a writer needs from the namespace
  document, which a grant limited to some resources can't read: `frozen`, `successor` if set,
  `nonce` and `signatures` (`"required"` or `"optional"`; a sealed namespace says `"required"`,
  as §E.2.5 holds every patch set there to a fresh `$nonce`), `level` (`at-rest`, `sealed`,
  `e2e`; absent without `encryption`) and `limits`, every key of §6.6 as a namespace document
  writes it (sizes and counts as integers, durations as ISO 8601, rates as `{ rate, burst }`),
  the deployment's defaults and maximums applied, the deployment-only ones being the
  deployment's (an allowance isn't applied). Only the `ns` check and verification apply, so a
  grant limited to some resources or without `read` gets it; none, or one that can't be used, is
  `401`, in a public namespace too; an edge-grant cookie is no grant here; a grant chained to an
  operator key verifies against the operator keys and gets `404` for an absent namespace (and
  `200` for an existing one, as §7.4 says; §C.4 still says `401`); a purged namespace is `410
  purged` with `head` once the grant verifies. It takes no query parameter, draws no rate
  token, works in frozen, sealed and e2e namespaces alike, and every answer is `no-store`. With
  authentication disabled it leaves out `principal` and `kid` and lists every verb. The client
  reads it with `Client.NSPrincipal` (`PrincipalInfo`, `WriterInfo`); undo asks it for the
  namespace's `opsPerSet` and `patchSetSize` when the namespace document can't be read (§11.2),
  falling back to §6.6's defaults on a server that answers `404` there, and such a writer still
  adds a fresh `$nonce` in a private namespace (`NeedsNonce`), as §C.7 recommends. Verification now also applies a key's `readScope:
  "resource"` (§C.2 item 1, §C.4) to every request: a `read` grant it signs that doesn't fix
  `/resource` (§2.1) is refused (`403`, or `404` on a read of a private namespace, as any
  refusal there). `grant.Verify` applies it, so the services' grant checks (`grantcheck`: the
  index) refuse the same grants.
- **Limit refusals** (§6.6, §12, v0.55, v0.73): step-4 refusals are `422`, and `413` is kept
  for bodies cut off unread, `grantSize` and blob sizes. Every `413` or `422` with
  `code: "limit"` names the
  limit's key in `limit`, and for sizes and counts carries `measured` and `max`, the limit in
  force: `patchSetSize` (or `documentSize` for a whole-document patch set) and `opsPerSet` of
  the patch set, `documentSize` and `nestingDepth` of the resulting document, `valueSize` and
  `pathSize` of the first string or pointer found too long (canonical bytes, quotes included),
  `blobsPerDocument`, `itemsPerBatch` and `batchSize` (the principal's, with an allowance),
  `branchesPerNamespace` (the live branches with the new one), `branchDepth`, `keepPerResource`,
  `rulesPerGrant` and `rulesPerNamespace`, `grantSize`, `blobSize` and `blobPending`; a
  namespace document over a deployment maximum names that key with its value and the maximum,
  a document failing §6.6's Values inequality names `patchSetSize` with the left side as
  `measured`, and durations and rates (`retryWindow`, `blobGrace`, the
  rates, an allowance's `blobRate`) carry the key alone. For limits on the resulting document
  (`documentSize`, `nestingDepth`, `valueSize`, `pathSize`, `blobsPerDocument`), `measured` is
  left out when the caller can't read the resource (for a namespace document, without
  unrestricted read). A body the server stops reading names the deployment's `documentSize`
  (resource patch sets, config writes, namespace creations and branches alike) or, for a batch,
  the principal's `batchSize`, with the bytes read as `measured`, a lower bound; a blob sent without `Content-Length` gives `blobSize + 1`.
  A batch item's report carries its refusal's fields. The prune and `/keys` bodies, which no
  limit covers, are `400 bad_input` above 1 MiB, and so is an edge-grant exchange body over room
  for 50 grants of `grantSize` (§12: an exchange over its limits; a grant too large is `413
  grantSize` once decoded). A bearer is held to the deployment's `grantSize` and
  `rulesPerGrant` as it is decoded, before step 1 and the `ns` check (§C.8): `413` for either,
  `rulesPerGrant` counting every rule form of the token's blocks, nested ones included, not
  key-scope rules; a rule that doesn't compile then makes the grant `401`. A config write that
  creates a namespace, or changes its rules or its own `rulesPerNamespace`, is held to that
  bound, as §6.6 says, not only to the deployment's maximums; a document an earlier release
  stored over its own `rulesPerNamespace` takes other writes, a freeze among them. The client reads them with `APIError.Limit` and
  `client.IsLimit`.
- **`GET /`** answers `{ "spec": "0.82", "auth": "grants" | "disabled", "origin", "jwks_uri" }` (§1, §7,
  §G.1): the spec version, dotted decimal, from one constant (`core.SpecVersion`), and whether
  authentication is on. `client.Root` reads all three; `client.AuthDisabled` asks again every
  time, for tools that decide on the mode. Only a tool that copies a namespace
  document into a namespace would refuse unknown members that don't start with `x-`; this
  repository has none (bundle imports create namespaces from a fresh document, §G.4).
- **`PATCH /ns/{ns}`** answers `201` with `X-Config-Revision`, `X-Namespace-Revision` and
  `Location: /ns/{ns}/rev/{ns_id}`, naming the entry it wrote, and the body
  `{ "config", "ns_id" }` (§7.4); an idempotent retry answers `200` with the same, also when
  the config change was written by a batch. `client.PatchConfig` and `CreateNamespace` return
  both.
- **Retries and purges** (§6.2, §7.2): the idempotent-retry lookup never applies to a purged
  resource, so a write, or a batch with an item for one, answers `410` like every URL of the
  resource, before the frozen check (purges are allowed in frozen namespaces). A retried
  batch whose config change is stale by then answers `410` too, not the config's `412`, which
  would tell the client its change didn't apply when it did. Nor does it apply in a purged
  namespace, where every write is `410 purged`, with `head`, at that point (§8.5, v0.49).
  Its reach is the resource's whole log in the namespace written, not just the retry window
  that v0.92 lets it stop at: it is a lookup of one id, which a bound would make no cheaper, so a
  retry from any time back is `200` with the entry as first recorded, never written again.
- **Blobs before a restore** (§7.8): a tombstoned resource accepts uploads (only a purged one
  is `410`, and any upload to a purged namespace `410 purged`), so a restore can reference
  blobs uploaded after the delete, by a grant that may only restore.
- **A forced schema purge** (`POST …/purge?force=1`, §6.1) needs a deployment operator key, or in
  a branch a `*` key of the branch; its entries say `"forced": true`. `?force=1` under a grant
  that can't force is `403` right after authorisation, whether or not the purge needs it (v0.73).
- **Purge order** (§8.3, §8.5, v0.73). A resource purge answers a purged namespace's `410`, then
  a purged resource's `410` (before the precondition), `428`, a never-written name's `404`,
  `412` with `head`, `in_use` and the rules; a namespace purge `410`, `409 not_frozen`, `428`,
  `412`, dependents and then schema references (`409 in_use`), and the rules.
