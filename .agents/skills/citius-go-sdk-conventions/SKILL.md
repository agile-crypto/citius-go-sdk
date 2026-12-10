---
name: citius-go-sdk-conventions
description: "Use before changing, reviewing or planning the Citius Go client SDK (citius-go-sdk): remote service clients, request builders, YAML config, TLS and bearer auth, API pin, contracts and the merge-gate checks."
---

# Citius Go SDK conventions

## Scope

This is `github.com/agile-crypto/citius-go-sdk`, the Go client of the Citius API (`citius-go-sdk/go.mod`).
It targets the Go version in `citius-go-sdk/go.mod` and wraps seven gRPC services of a remote `citius-server`.
It does not implement cryptography, policy or domain orchestration.
Its only Citius dependency is `citius-api-go` (`citius-go-sdk/go.mod`).
It does not import `citius-core`, and it has no embedded or in-process mode.

The `citius-api-go` pin is a pseudo-version in `citius-go-sdk/go.mod`. Its commit message names the `api` commit it was generated from; compare that with `api` main before relying on either.

## Layout

| Path | Owns | May depend on |
|---|---|---|
| `client/common/` | SDK scope, primitive, security, provider and template types | Generated API types, stdlib |
| `client/common/{scope,primitive}/` | Local enums with proto conversion | Generated API types |
| `client/auth/` | Token providers and unary bearer interceptor | Context, file I/O, gRPC metadata |
| `client/config/` | YAML load, per-service resolve, TLS/auth settings | Auth, private SDK errors, YAML |
| `client/internal/dial/` | The one remote connection factory (`Connect`) | Config, auth, TLS, gRPC |
| `client/internal/errors/` | Private SDK operation/error chain | Stdlib only |
| `client/{crypto,keymanagement,cryptopolicy}/` | Builders, typed responses, config timeout | Shared SDK packages, generated stubs |
| `client/{discovery,provider,keyestablishment}/` | Thin wrappers returning generated responses | Shared SDK packages, generated stubs |
| `client/streamingcrypto/` | Multi-part sessions (operation-ID threading) | Generated API, shared SDK packages |
| `examples/{mtls,reference_implementation/client}/` | Separate Go modules with `replace` to the repo | SDK, demo server and demo PEM files |
| `.github/workflows/merge-gate.yml`, `.golangci.yml`, `Makefile` | CI gate, lint config, local targets | Go from `go.mod`, golangci-lint version pinned in the workflow |

## Before you change code

1. Read `citius-plans/GOLDEN_RULES.md` and this skill's references.
2. Record existing edits. Do not rewrite unrelated files or generated output.
3. Query the SDK graph (`graphify-out/`, local only), then confirm locations in source.
   Graphs are orientation, not contract evidence.
4. Identify the service package, builder, response and generated stub affected.
5. Compare with the pinned `citius-api-go`, then with `api/proto`.
   Check that the API RPC or field exists and that the SDK sends it.
6. Decide whether examples change too. CI does not build or lint them.
7. Trace validation, context propagation, auth and metadata preservation.
   Policy, provider matching and lifecycle decisions stay in core/server.

## Most important rules

- **R1.1 / R1.4** — Depend only on `citius-api-go`, gRPC, protobuf and YAML; orchestration stays server-side.
- **GO-SDK-13** — Dial only through `internal/dial.Connect`; clients wrap the generated stub.
- **GO-SDK-14** — The SDK owns its vocabulary in `client/common`; keep every value mapped to the API enums.
- **R1.10** — Do not stage generated code, `graphify-out/` or coverage output.
- **GO-SDK-3** — Select the right YAML service; TLS/auth overrides replace whole blocks.
- **R6.2** — Take the caller's `ctx` first and pass it to the RPC.
- **GO-SDK-4** — Only three clients apply the config timeout; bound the others with caller contexts.
- **GO-SDK-5** — Set scope parameters explicitly; fluent oneof setters are last-setter-wins.
- **GO-SDK-6** — Keep the full operation metadata with outputs and replay it unchanged.
- **GO-SDK-7** — Use verified TLS outside development; mTLS cert and key go together.
- **GO-SDK-8** — Configure one token source; the token is fetched before each unary RPC.
- **GO-SDK-9** — Serialize a session's calls; one session per operation.
- **GO-SDK-12 / R2.3** — Preserve error chains; private SDK codes are not wire codes.
- **R3.2 / R5.5** — Never accept and drop an option; keep secrets out of user context and logs.
- **GO-SDK-11 / GO-SDK-15** — Pass the merge-gate locally; bump the API pin deliberately.

## Before you commit

Run from the repository root. CI runs the first two (`citius-go-sdk/.github/workflows/merge-gate.yml` (`merge-gate.steps["Lint client"].run`, `merge-gate.steps["Run client tests"].run`)):

- `make lint` — `golangci-lint run ./client/...` with `.golangci.yml`. Use the version pinned in the workflow.
- `make test-race` — `go test ./client/... -race -count=1`. Needs cgo and a C compiler.
- `make vet` — `go vet ./client/...`. Not in CI.
- `make test` — non-race run when no C compiler is available. Report that race was skipped.
- If examples change: `GOWORK=off GOFLAGS=-mod=readonly go -C examples/mtls build -o /dev/null ./...`, and the same for `examples/reference_implementation/client`.
- Use explicit staging paths and follow R4.4, R4.5, R6.1 and R6.6.

The merge-gate runs on pushes and pull requests to `main` (`citius-go-sdk/.github/workflows/merge-gate.yml` (`on`)).
There are no tracked git hooks and no `make ci` or `make hooks` target.
Lint has depguard only for testify in production code. It has no layering rules.
Branch protection and required checks are not visible in the repository.

## References

- [Hard rules](./RULES.md)
- [Architecture and Boundary pattern mapping](./references/architecture.md)
- [Full rule catalogue and evidence](./references/rules.md)
- [Public contracts and API drift](./references/contracts.md)
- [Checks, exact targets and measured baseline](./references/checks.md)
- [Security and fixture classification](./references/security.md)
- [Findings and doc/code disagreements](./references/findings.md)

