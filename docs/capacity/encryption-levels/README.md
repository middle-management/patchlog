# Encryption levels

`BenchmarkLevels` (`internal/client/levels_bench_test.go`) compares the levels of Addendum E end
to end: the Go client against an in-process server (`clienttest`, SQLite in memory, store
compression off), over HTTP on loopback, one namespace per level (`read: "public"`), the same
documents in each. Times include both sides: the server's work and the client's (decrypting
sealed answers, and at e2e sealing, folding and validating), so they show what a reader or
writer waits for, not the server's capacity.

Taken on 2026-12-05 at `39a5456`, on a 4-vCPU Intel Xeon @ 2.10GHz cloud container:

```sh
go test ./internal/client -run '^$' -bench Levels -benchtime 0.5s -count 5 > levels.txt
benchstat -col /level levels.txt > benchstat.txt
```

`levels.txt` is the raw output and `benchstat.txt` the comparison. Medians of five runs follow.

## Time per operation

| Operation | none | at-rest | sealed | e2e |
|---|---|---|---|---|
| create 1 KiB | 0.69 ms | 0.85 ms | 0.94 ms | 1.72 ms |
| create 64 KiB | 2.92 ms | 3.01 ms | 3.00 ms | 5.04 ms |
| append (small) on a 1 KiB doc | 0.75 ms | 0.83 ms | 0.90 ms | 3.92 ms |
| append (small) on a 64 KiB doc | 1.29 ms | 1.27 ms | 1.33 ms | 5.73 ms |
| read, warm, 1 KiB | 0.14 ms | 0.12 ms | 0.36 ms | 1.00 ms |
| read, warm, 64 KiB | 0.57 ms | 0.60 ms | 1.37 ms | 3.02 ms |
| read, caches flushed, 64 KiB | 0.52 ms | 0.52 ms | 1.80 ms | 2.75 ms |
| first read, 1 KiB | 0.38 ms | 0.39 ms | 0.64 ms | 2.27 ms |
| first read, 64 KiB | 0.96 ms | 1.14 ms | 2.84 ms | 4.56 ms |
| head of 16 revisions (1 KiB) | 0.17 ms | 0.15 ms | 0.41 ms | 1.77 ms |
| head of 128 revisions (1 KiB) | 0.22 ms | 0.24 ms | 0.47 ms | 7.54 ms |

## Bytes served per operation

| Operation | none | at-rest | sealed | e2e |
|---|---|---|---|---|
| read 1 KiB | 1.26 KiB | 1.26 KiB | 1.88 KiB | 2.11 KiB |
| read 64 KiB | 64.1 KiB | 64.1 KiB | 85.7 KiB | 86.0 KiB |
| append on a 64 KiB doc | 276 B | 276 B | 276 B | 86.9 KiB |
| head of 128 revisions | 3.3 KiB | 3.3 KiB | 4.6 KiB | 57.8 KiB |

## Reading them

- **At rest costs next to nothing.** Most rows are within noise of plaintext. The significant
  differences are small (+22% on 1 KiB creates, +18% on 64 KiB first reads) and one is in
  at-rest's favour (−15% on warm 1 KiB reads, run-to-run noise). Data keys stay in memory, and the
  document cache holds plaintext. What it gives up, store compression, these runs don't use.
- **Sealed costs on reads, not writes.** Writes are within noise of at-rest (+20% on 1 KiB
  appends). Reads take about 2.5× as long and serve about a third more bytes (base64 JWE), sealed
  answers never being compressed. A first read, which seals and stores the JWE, costs more again
  (2.84 ms against 1.37 ms warm at 64 KiB). These are single readers; what sealed buys, ciphertext
  a CDN can cache, isn't measured here.
- **End-to-end grows with history.** The server keeps no documents, so every read folds the log
  on the client: 1.8 ms at 16 revisions and 7.5 ms at 128, against a flat 0.2 to 0.5 ms
  elsewhere, about 55 µs and 450 B served per revision. A write folds its parent first, to
  validate the result (§E.3.2), so an append on a 64 KiB document downloads it (87 KiB) and takes
  about 4.5× as long as at the other levels, more as history grows. Pruning with a sealed snapshot
  (`PruneE2E`) resets the fold's start.
- Flushing caches barely changes plaintext and at-rest reads: SQLite in memory is fast. On a
  real disk or Postgres the gap between warm and cold reads would be wider.

# Scaling

`BenchmarkLevelsScale` (`internal/client/levels_scale_bench_test.go`) takes the same setup along
three axes, and reports `req/op` (requests per operation) and `server-µs/op` (time in the
server's handler, queueing included) beside time and bytes. Taken on 2026-12-05 on the same
container. The depth and size axes ran at `5cfdd2b` on the in-memory database. The clients axis
ran at `116eb70` on a SQLite file (WAL, on the container's disk): the in-memory database has
one connection, on which every read that reaches the database queues.

```sh
go test ./internal/client -run '^$' -bench 'LevelsScale/axis=(depth|size)' -benchtime 0.5s -count 5 > scale.txt
go test ./internal/client -run '^$' -bench 'LevelsScale/axis=clients' -benchtime 0.5s -count 5 > clients.txt
```

`scale.txt` and `clients.txt` are the raw output, `*-benchstat.txt` the comparisons. Medians of
five runs follow.

## History depth

The head of a resource N revisions deep: a 1 KiB document, then a small patch set per revision
(each adds a member, so the document grows from 1.3 to 19 KiB at 1024). No prune.

| Revisions | none | at-rest | sealed | e2e | e2e server time | e2e bytes served |
|---|---|---|---|---|---|---|
| 1 | 0.12 ms | 0.12 ms | 0.28 ms | 0.77 ms | 0.41 ms | 2.1 KiB |
| 8 | 0.11 ms | 0.12 ms | 0.31 ms | 1.05 ms | 0.55 ms | 5.2 KiB |
| 64 | 0.12 ms | 0.13 ms | 0.33 ms | 2.92 ms | 1.25 ms | 30 KiB |
| 256 | 0.20 ms | 0.21 ms | 0.40 ms | 9.33 ms | 3.16 ms | 115 KiB |
| 1024 | 0.50 ms | 0.53 ms | 0.69 ms | 60.7 ms | 11.7 ms | 458 KiB |
| 1024, caches flushed | 0.58 ms | 0.56 ms | 2.28 ms | 69.3 ms | 13.8 ms | 458 KiB |

## Document size

| | none | at-rest | sealed | e2e |
|---|---|---|---|---|
| read, warm, 1 KiB | 0.11 ms | 0.11 ms | 0.35 ms | 0.90 ms |
| read, warm, 16 KiB | 0.24 ms | 0.23 ms | 0.66 ms | 1.50 ms |
| read, warm, 128 KiB | 0.92 ms | 0.92 ms | 2.18 ms | 5.01 ms |
| read, warm, 512 KiB | 2.14 ms | 2.16 ms | 5.99 ms | 16.7 ms |
| server time of that read | 0.15 ms | 0.15 ms | 1.98 ms | 8.54 ms |
| first read, 512 KiB | 3.26 ms | 4.45 ms | 14.1 ms | 17.6 ms |
| create, 128 KiB | 4.22 ms | 4.02 ms | 4.18 ms | 7.81 ms |
| create, 512 KiB | 13.6 ms | 14.3 ms | 14.0 ms | 27.6 ms |

## Concurrent clients

Each client sends one request after another. Clients and server share the 4 vCPUs.

| | none | at-rest | sealed | e2e |
|---|---|---|---|---|
| reads/s, 1 client | 7,880 | 7,570 | 2,420 | 1,030 |
| reads/s, 4 clients | 30,200 | 31,000 | 9,640 | 3,050 |
| reads/s, 16 clients | 37,400 | 38,700 | 11,400 | 4,040 |
| reads/s, 64 clients | 44,400 | 44,700 | 12,300 | 4,090 |
| server time per read, 64 clients | 16 µs | 15 µs | 4.0 ms | 14.3 ms |
| creates/s, 1 client | 1,020 | 1,030 | 860 | 570 |
| creates/s, 16 clients | 1,870 | 1,570 | 1,200 | 1,450 |
| creates/s, 64 clients | 1,670 | 1,540 | 1,230 | 1,340 |

## Requests per operation

Plaintext, at-rest and sealed take one request per read or write. An e2e read takes two: the
revision, which answers `404 not_offered`, then the log (three past 1,000 revisions, a log page
being 1,000 entries). An e2e create takes four, and a client's first read of a resource five.
Over a network, each is a round trip.

## Reading them

- **Depth only costs at e2e.** The other levels fold on the server from its snapshots and cache
  the result; their growth to about 0.5 ms at 1,024 revisions is the document growing. At e2e the
  client folds the whole log on every read: about 57 µs and 450 bytes per revision, 61 ms and
  458 KiB at 1,024. The server pays too, 11.7 ms at 1,024, as it serves the log from storage,
  decrypting each row at rest. Pruning with a sealed snapshot (`PruneE2E`) is what bounds it.
- **Size is linear at every level.** Sealed reads take about 2.8× as long as plaintext at
  512 KiB, and e2e reads 7.8×. On the server, plaintext is served from memory (0.15 ms), a sealed
  read loads its stored JWE from the database (2 ms) and an e2e read loads and decrypts its log
  (8.5 ms). A first sealed read of 512 KiB spends 9.4 ms on the server sealing and storing it.
  Creates cost the same at the server-side levels. At e2e they take twice as long: the client
  seals, uploads a third more (base64) and makes four requests.
- **Plaintext and at-rest reads scale with CPU; sealed and e2e reads with the database.** Served
  from memory, the first two reach about 44,000 reads/s at 64 clients, 5.6× one client, with the
  server's time per read flat. Sealed levels off at about 12,000 and e2e at about 4,000, as each
  read goes to the database, whose wait shows in their server time.
- **Writes are bounded by the one SQLite writer at every level,** 1,200 to 1,900 creates/s. At 16
  clients at-rest is 16% below plaintext, sealed 36% and e2e 22%. E2e writes outscale sealed
  ones under concurrency because the server does less per e2e write (no validation, no fold) and
  the clients seal in parallel.
- **What this host can't show:** Postgres, several core instances, and a CDN in front of a sealed
  namespace, where repeat reads of public ciphertext never reach the origin.

# On Postgres

Both benchmarks again, on Postgres 16 (Ubuntu's 16.15, stock settings: `fsync` and
`synchronous_commit` on, 128 MB `shared_buffers`, `max_connections=300` as in CI) on the same
4-vCPU container, sharing its CPUs and disk with the clients and the core. Taken on 2026-12-06
at `860a6dc`. Each run gets a database of its own from `internal/pgtest`, opened with the
core's default pool (16 connections at 4 CPUs), not the 8 that `pgtest` gives test runs.

```sh
export PATCHLOG_TEST_PG='postgres://postgres:postgres@127.0.0.1:5432/postgres?sslmode=disable'
go test ./internal/client -run '^$' -bench '^BenchmarkLevels$' -benchtime 0.5s -count 5 > pg-levels.txt
go test ./internal/client -run '^$' -bench LevelsScale -benchtime 0.5s -count 5 > pg-scale.txt
```

`pg-levels.txt` and `pg-scale.txt` are the raw output, `pg-*-benchstat.txt` the comparisons.
Medians of five runs follow, SQLite's beside them where they differ (the SQLite clients axis is
the file database's).

## Time per operation

| Operation | none | at-rest | sealed | e2e |
|---|---|---|---|---|
| create 1 KiB | 2.81 ms | 3.47 ms | 4.79 ms | 5.68 ms |
| append (small) on a 64 KiB doc | 3.82 ms | 3.18 ms | 3.85 ms | 12.4 ms |
| read, warm, 1 KiB | 0.09 ms | 0.11 ms | 0.67 ms | 2.01 ms |
| read, warm, 64 KiB | 0.44 ms | 0.41 ms | 1.89 ms | 3.42 ms |
| first read, 64 KiB | 1.59 ms | 1.75 ms | 6.91 ms | 6.70 ms |
| read, warm, 512 KiB | 1.60 ms | 1.64 ms | 13.4 ms | 17.8 ms |
| server time of that read | 0.28 ms | 0.33 ms | 9.71 ms | 12.8 ms |
| first read, 512 KiB | 6.18 ms | 6.57 ms | 31.3 ms | 22.9 ms |
| head of 1024 revisions | 0.35 ms | 0.31 ms | 1.04 ms | 45.9 ms |
| the same, caches flushed | 0.41 ms | 0.41 ms | 6.69 ms | 53.4 ms |

## Concurrent clients

| | none | at-rest | sealed | e2e |
|---|---|---|---|---|
| reads/s, 1 client | 13,700 | 12,300 | 1,390 | 430 |
| reads/s, 64 clients | 43,100 (SQLite 44,400) | 43,500 (44,700) | 7,270 (12,300) | 3,140 (4,090) |
| server time per read, 64 clients | 19 µs | 16 µs | 5.6 ms | 15.3 ms |
| creates/s, 1 client | 355 (SQLite 1,020) | 310 (1,030) | 296 (860) | 210 (570) |
| creates/s, 16 clients | 1,820 (1,870) | 1,400 (1,570) | 1,040 (1,200) | 1,280 (1,450) |
| creates/s, 64 clients | 3,670 (1,670) | 2,530 (1,540) | 1,580 (1,230) | 1,880 (1,340) |

## Reading them

- **Writes are slower alone and scale further.** A create waits for its commit's flush: 2.8 ms
  against SQLite's 0.7 ms with one client. Commits are grouped, so creates/s grow with clients,
  10× from 1 to 64 for plaintext, past SQLite's single writer from 16 clients on. The levels
  part more there: at 64 clients at-rest is 31% below plaintext, sealed 57% and e2e 49%, against
  7%, 27% and 19% on SQLite.
- **Plaintext and at-rest reads are the same as on SQLite,** served from memory: about 43,000/s
  at 64 clients.
- **Sealed and e2e reads cost more than on SQLite,** each reaching the database over a
  connection rather than in process. A warm sealed read spends 0.4 to 0.6 ms on the server
  (0.1 ms on SQLite), and 9.7 ms at 512 KiB, where a stored JWE of 683 KiB is read from TOAST.
  Sealed reads level off at about 7,300/s at 64 clients, e2e at about 3,100/s.
- **First sealed reads of large documents cost most:** 31 ms at 512 KiB, 27 ms of it on the
  server sealing and storing the JWE. A sealed head 1024 revisions deep read with caches flushed
  takes 6.7 ms against 1.0 ms warm.
- **E2e depth behaves as on SQLite:** linear, 46 ms and 9.5 ms on the server at 1024 revisions.
