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
