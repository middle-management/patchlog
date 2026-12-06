# Development

## Layout

```
cmd/patchlog        CLI: serve, keygen, grant mint/narrow
internal/playground web UI served at /playground/
internal/client      typed API client (+ clienttest: in-process server)
internal/follow      §10 consumer loop with transactional checkpoints
internal/verify      id and chain verification (§G.2)
internal/grantcheck  local grant checks for services
internal/annot       x-* annotations and x-ref references
internal/index       search index service (Addendum A)
internal/merge       merge, rebase, status, diff; release merges and rebases (Addendum F, §F.9)
internal/release     release documents (§F.9)
internal/janitor     branch cleanup with claim verification (§F.6)
internal/dav         WebDAV for file managers and editors: namespaces as files, saves as diffs (a prototype)
internal/streams     stream proxy: an upstream's streamed response kept as a resource, with a reader (TOOLS §J.1–J.4)
internal/bundle      bundle format, export and import (§G.4)
internal/archive     file:// archives for pruning and offline restore (§8.6)
internal/pgtest      a fresh Postgres database per test (PATCHLOG_TEST_PG)
internal/testenv     test-suite knobs: the log page size of test servers (PATCHLOG_TEST_LOG_PAGE_SIZE), their blob store (PATCHLOG_TEST_BLOBS)
internal/blobstores  opens a blob store from --blob-store/--blob-dir: fsblobs (a directory) or s3blobs (an S3 bucket)
internal/keystore    master key file and key wrapping for encryption at rest (Addendum E.1)
internal/seal        JWE sealing, key derivation, HPKE wrapping, $nonce (Addendum E)
internal/jsonv      I-JSON parsing, JCS canonicalisation, equality
internal/ids        content-addressed ids (§3.2–§3.5)
internal/pointer    JSON Pointer
internal/patch      JSON Patch and the `writes` of §6.4.1
internal/rules      the rule language of §6.4.2
internal/jsv        JSON Schema draft 2020-12 validator: compile, validate, list failures, validate a change
internal/schema     $schema resolution and JSON Schema validation
internal/schemaimport external JSON Schemas into a namespace, refs pinned (schema import)
internal/grant      grants, keys, roles and verification (Addendum C)
internal/core       storage and semantics (gate, batches, branches, purge, prune); schema migrations in migrations/
internal/dbmigrate  applies a package's schema migrations (mmmigrate), and checks them all
internal/sqlitedsn  SQLite DSNs: a database path escaped, so the driver opens that file; the file earlier releases opened instead
internal/server     HTTP API
internal/lifecycle  /_health and /_ready, phased graceful shutdown (serve, index, dav)
internal/cdnpurge   HTTP cache-tag purges to a CDN (--purge-url)
internal/repurge    the index's second CDN purges, queued with their commits (D.8)
internal/edge       the verifying edge's headers, private edge directives, edge-grant cookies and an edge's checks (§9, §C.5)
internal/telemetry  OpenTelemetry from OTEL_* (off by default), HTTP handler and transport
deploy/varnish      the compose stack's local CDN (Varnish VCL)
```

`go test ./...` runs the unit and HTTP integration tests. `PATCHLOG_TEST_LOG_PAGE_SIZE=2 go test
./...` starts the API consumers' test servers (`clienttest`, bundles) with log ranges paged after
two entries, so every multi-page path runs; each consumer package also has a `TestPagedFlows`
that runs some of its flows that way (`clienttest.Paged`), and the server package tests paging,
sealed page bounds and `/heads` byte order directly (with `PATCHLOG_TEST_PG`, also on a database
whose default collation isn't byte order). `PATCHLOG_TEST_BLOBS=s3://bucket?region=…&endpoint=…
go test ./...` keeps the test servers' blob bytes in S3, a prefix per test; `make test-s3` runs
that against SeaweedFS in Docker.

## Schema migrations

Every database's schema is a series of
[mmmigrate](https://github.com/middle-management/mmmigrate) migrations, kept by the package that
owns the tables, in its `migrations` directory, one subdirectory per dialect it runs on
(`internal/dbmigrate`, whose `Migrate` picks the dialect from the database's driver):

| Directory | Namespace | Database |
|-----------|-----------|----------|
| `internal/core/migrations/sqlite`, `…/postgres` | `patchlog` (`patchlog@<schema>` on Postgres) | the core's |
| `internal/index/migrations/sqlite` | `index` | the search index's (but its `text` table, FTS5 or a plain table depending on the SQLite build) |
| `internal/derived/migrations/sqlite` | `derived` | the index's (sealed views) |
| `internal/repurge/migrations/sqlite` | `repurge` | the index's (second CDN purges) |

The index's own edge grants (`edge_subjects`, `edge_buckets`) were the `svcedge` namespace's
until v0.87; the index's migration 015 creates them where missing, and leaves the old
namespace's records in place.

The services run on SQLite only, so their packages have no `postgres` directory; a database whose
dialect has none is refused rather than given another dialect's SQL.

They are embedded in the binary, and every start applies the ones a database lacks, in order, each
in its own transaction, and records them per namespace (in `mmmigrate_applied`, or the
`mmmigrate` schema on Postgres). Committed migrations are never edited: their checksums chain, and
`TestMigrations` (`internal/dbmigrate`) fails if one changed. A rebuild (`--rebuild`) empties the
tables it replays and leaves the schema as it is.

Rows the code expects to exist (seeds) are SQL as well, in `migrations/seed/<dialect>.sql` (the
core's `cache_gen` row on Postgres): they run after the migrations on every start, so they must be
safe to run again (`INSERT … ON CONFLICT DO NOTHING`). Changes an upgrade makes once to rows an
earlier version stored (data migrations, such as the core's 008–010) are numbered migrations
like the schema's, in SQL, so they run exactly once, in order with them.

To change a schema, write the change in the `current.sql` of each dialect's directory (plain SQL, safe to run twice, since tests apply it after every edit), test it
(`go test ./...`, and `make test-pg` for the core), and commit it with
`make migration DESC="what it changes"`, which commits every `current.sql` holding SQL and needs
the `mmmigrate` CLI (`brew install middle-management/tap/mmmigrate`, or a release binary). Tests
apply `current.sql`; services apply only committed migrations, and CI fails while a `current.sql`
holds any SQL.
