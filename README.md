# patchlog

The reference implementation of the **Patch Log** specification, in Go.

Each resource is an append-only log of content-addressed JSON Patch sets. The server validates
documents that opt in with `$schema`, enforces namespace rules and grants, and serves immutable,
CDN-cacheable revisions. Around it: branches and merges, batches, blobs, a search index,
encryption at rest and end to end, bundles, a WebDAV gateway and a stream proxy.

## Quick start

```sh
go build -tags grpcnotrace -o patchlog ./cmd/patchlog
./patchlog serve --dev --db dev.db        # no authentication: X-Author names the author
```

Or with Docker:

```sh
docker run -p 8080:8080 -v patchlog-data:/data ghcr.io/middle-management/patchlog:edge \
  serve --dev --addr=:8080 --db=/data/patchlog.db --origin=http://localhost:8080
```

`make up` starts the whole stack (core, search index, WebDAV, a local CDN, the playground) with
Docker Compose. Without `--dev`, create an operator key with `patchlog keygen` and pass
`--operator-key`; see [Grants](docs/GUIDE.md#grants).

## A short tour

```sh
export PATCHLOG_API=http://localhost:8080
export PATCHLOG_AUTHOR=me

patchlog ns create matches '{"read":"public"}'
patchlog put matches/derby '{"score":"0-0"}'
patchlog patch matches/derby '[{"op":"replace","path":"/score","value":"1-0"}]'
patchlog get matches/derby
patchlog log matches/derby
patchlog get matches/derby --follow           # each new revision as it is written
```

The same over HTTP:

```sh
curl -X PATCH localhost:8080/r/matches/derby -H 'X-Author: me' \
  -H 'Content-Type: application/json-patch+json' -H 'If-Match: "<head id>"' \
  -d '[{"op":"replace","path":"/score","value":"2-0"}]'
curl -L localhost:8080/r/matches/derby
```

## Clients

- **Go:** `internal/client`, which the CLI and every tool here use.
- **TypeScript:** [clients/typescript/patchlog.ts](clients/typescript/patchlog.ts), one file with
  no dependencies, attached to every release. It narrows and seals grants too.
- **How to write well** (patch sizes, retries, conflicts, branches and merging):
  [.claude/skills/patchlog-client](.claude/skills/patchlog-client/SKILL.md), also usable as a
  Claude Code skill.

## Documentation

| | |
|---|---|
| [docs/GUIDE.md](docs/GUIDE.md) | Running, configuring and using the server, services and tools |
| [docs/IMPLEMENTED.md](docs/IMPLEMENTED.md) | What's implemented, spec area by area, and what isn't |
| [docs/DESIGN.md](docs/DESIGN.md) | Design notes: choices the spec leaves to the implementation |
| [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) | Code layout, tests, schema migrations |
| [docs/SPEC.md](docs/SPEC.md), [SERVICES.md](docs/SERVICES.md), [TOOLS.md](docs/TOOLS.md) | A mirror of the spec, maintained elsewhere |
| [docs/SPEC-FEEDBACK.md](docs/SPEC-FEEDBACK.md) | Where the reference differs from or extends the spec text |
| [docs/TESTVECTORS.md](docs/TESTVECTORS.md) | Test vectors, and the ones the reference confirms |
| [docs/CAPACITY.md](docs/CAPACITY.md) | Capacity measurements |
| [CHANGELOG.md](CHANGELOG.md) | Changes per release |

Where the spec mirror and the reference disagree, the reference is what implementations are
measured against.

## Releases

Tags `vX.Y.Z` publish binaries for Linux, macOS and Windows and the image
`ghcr.io/middle-management/patchlog:X.Y.Z`; every push to `main` publishes `:edge`.
`patchlog version` prints the build's version.

## License

MIT, see [LICENSE](LICENSE).
