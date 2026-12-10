# citius-go-sdk

## About this repo

<!-- Owned by people. Agents propose changes by pull request (factory-knowledge skill). -->

- **Purpose:** Go client library (`github.com/agile-crypto/citius-go-sdk`) for the seven Citius gRPC services. Go programs use it to call a remote `citius-server` over TLS with a bearer token. It does not implement cryptography.
- **Layout:**
  - `client/<service>/` - one package per service: `crypto`, `keymanagement`, `cryptopolicy`, `discovery`, `keyestablishment`, `provider`, `streamingcrypto`.
  - `client/config/` - YAML config: a `default` block plus per-service override blocks.
  - `client/internal/dial/` - shared gRPC connection, TLS and auth setup (`Connect`).
  - `client/auth/` - token providers and the bearer-token interceptor.
  - `client/common/` - SDK-level scope, primitive and security-property types.
  - `examples/` - `mtls` and `reference_implementation`, each a separate Go module with a `replace` to this repo.
- **Build and test:** `.github/workflows/merge-gate.yml` runs `golangci-lint run ./client/...` (pinned v2.14.0, config in `.golangci.yml`) and `go test ./client/... -race -count=1`, which is `make test-race`. `make lint` and `make vet` exist locally. Needs Go from `go.mod` (1.26.1) and golangci-lint. Tests use in-process fake gRPC servers; no running Citius server is needed.
- **Uses / used by:** uses `citius-api-go` for all generated messages and stubs (`go.mod`). It does not import `citius-core`, and there is no embedded mode at this commit. `api` holds the protos that `citius-api-go` is generated from; the SDK does not use it directly. No other agile-crypto repo imports this module at present.
- **Pitfalls:**
  - A service needs its own block in the YAML, even if empty (`crypto: {}`); otherwise `Resolve` fails with "service is not configured" (`client/config/config.go:181`).
  - An override `tls:` or `auth:` block replaces the whole default block; fields are not merged (`client/config/config.go:190`).
  - `cryptopolicy.NewClientFromConfigFile` reads the `crypto` block, not `crypto_policy` (`client/cryptopolicy/client.go:28`).
  - Only `crypto`, `keymanagement` and `cryptopolicy` have `NewClientFromConfigFile` and apply the configured timeout; `discovery`, `provider`, `keyestablishment` and `streamingcrypto` take proto-shaped requests and no timeout (`client/discovery/client.go:18`, `README.md:354`).
  - CI and the Makefile cover only `./client/...`; the example modules are not built or linted (`.golangci.yml:92`).
- **Ask the graph:**
  - `graphify explain "Connect()"` - who dials, and the TLS and interceptor steps.
  - `graphify query "how does a client dial the server with TLS and bearer token" --budget 1500`
  - `graphify query "streaming crypto session encrypt init update final" --budget 1500`

Hard rules: see the `citius-go-sdk-conventions` skill `RULES.md`.

<!-- factory-console:skills -->
## Project knowledge

- Design goals of Citius-Agent-Project: [citius-plans/DESIGN_GOALS.md](https://github.com/agile-crypto/citius-plans/blob/HEAD/DESIGN_GOALS.md). Read them before you plan, spec or review a change.
- This repo in Citius-Agent-Project: Go client SDK for the Citius services.. Uses `citius-api-go`.
- People own the "About this repo" section of this file, outside these markers: purpose, layout, build and test, pitfalls.
- Find your way with the code graph before grepping: `graphify update .`, then `graphify query "..."` (`code-graph` skill). `graphify-out/` is local: never commit it.
- Learned something that will still be true next month? Propose it by a small docs-only pull request: facts about this repo go in "About this repo" (outside these markers, which the console rewrites), goals and decisions in the design goals file. Agent memory holds only short working notes.

## Skills

People and agents working here use these skills, kept in `.agents/skills/`. The factory console
installs and updates them from the project's catalog by pull request; change them there, not in this repo.

- `agilecrypto-contracts`: Use before planning, changing or reviewing a Citius interface that crosses repositories: public, provider or storage protobufs, generated bindings, SDK and C consumers, gRPC error mapping and golden rules R1–R6.
- `citius-boundary-pattern`: Use before planning, changing or reviewing Citius Go architecture: Boundary-inspired repositories, domain wrappers, functional options, errors, factories and thin handlers. Distinguish implemented patterns, documented differences and unexplained deviations.
- `citius-go-conventions`: Use before changing or reviewing handwritten Go across citius-core, citius-server, citius-go-sdk and ossl-go: context, errors, slog, naming, tests, concurrency, generics, formatting and module boundaries. Says where each rule is enforced and which low-level exceptions are deliberate.
- `citius-go-sdk-conventions`: Use before changing, reviewing or planning the Citius Go client SDK (citius-go-sdk): remote service clients, request builders, YAML config, TLS and bearer auth, API pin, contracts and the merge-gate checks.
- `citius-proto-sync`: Synchronize Citius protobuf contracts, generated Go/Python binding releases and consumers after a public API, provider or storage proto change. Use to review generation, publishing order, import paths, compatibility and source/output drift.
- `code-graph`: Use before grepping or reading many files in a repo: build or refresh the repo's graphify knowledge graph and ask it where something is defined, who calls it, what a change affects and how a flow runs; then read only what it points to.
- `factory-knowledge`: Use at the start of every card and whenever you are unsure what a project wants: where the project's design goals, each repo's facts and rules, the card's own history and your notes live, which one wins, and how to change what agents know (by pull request, never by memory).
- `intent-api-design`: Review Citius RPC, message, domain and SDK changes against the intent-based API: scopes, typed parameters, templates, properties, policy and metadata. Use before planning or reviewing public cryptographic contracts and their consumers.

## Rules

Hard rules for this repo. Each skill's `references/` folder holds the evidence and the exceptions.

### Citius Go SDK hard rules

Evidence and limitations: `.agents/skills/citius-go-sdk-conventions/references/`.
"CI" means the `merge-gate` workflow: `golangci-lint run ./client/...` and `go test ./client/... -race -count=1`.
"lint" means a linter in `.golangci.yml`, run by CI. There are no git hooks.
Retired: GO-SDK-1 (RPCClient seam and embedded module) and GO-SDK-2 (citius-core aliases); main has neither.

| ID | Rule | Enforced |
|---|---|---|
| R1.1 | Production imports stay `citius-api-go`, gRPC, protobuf, YAML and stdlib. Never import citius-core, citius-server, Vault, OpenSSL or identity adapters. | review |
| R1.4 | Domain orchestration stays in core `service/` behind the server; SDK clients only adapt calls. | review |
| R1.10 | Never stage generated bindings, `graphify-out/` or coverage output. `.gitignore` covers none of them. | review |
| GO-SDK-3 | Resolve the correct service block. `{}` inherits defaults; TLS/auth overrides replace the whole block. | test (partial); review |
| GO-SDK-4 | Config timeouts apply only to crypto, keymanagement and cryptopolicy; pass bounded caller contexts to other clients. | review |
| GO-SDK-5 | Set the intended scope-parameter arm explicitly; do not mistake multiple fluent setters for combined parameters. | test (partial); review |
| GO-SDK-6 | Preserve complete operation metadata and replay it with its ciphertext/signature, including key version and provider output. | test (partial); review |
| GO-SDK-7 | Use verified TLS in real deployments, an explicit server name and TLS 1.2/1.3; set mTLS cert and key together. Insecure mode is development-only. | test (partial); review |
| GO-SDK-8 | With auth enabled configure exactly one static token or token file; the token is read per unary call and errors abort the call. | test (partial); review |
| GO-SDK-9 | Keep one streaming session per operation and serialize its Update/Begin/Next/Final calls. | review |
| GO-SDK-10 | Do not add mutation retries without an idempotency contract. No SDK retry policy exists today. | review |
| GO-SDK-11 | Pass the merge-gate commands locally (race needs cgo); run `make vet`; build changed example modules separately and report skipped checks. | CI (`./client/...` only); review |
| GO-SDK-12 | Preserve `%w`/Unwrap error chains. Private SDK codes are not core or gRPC codes; do not reconstruct hidden server causes. | review |
| R2.3 | Inspect errors through codes, `errors.As` and status codes, not message text. | lint (errorlint, partial); review |
| R2.8 | No panic, process exit or fatal logging in SDK library code. | lint (forbidigo `os.Exit`/`log.Fatal`/`log.Panic`, revive deep-exit; `panic` itself: review) |
| R3.2 | Reject unsupported input/options rather than silently dropping them. | review |
| R4.1 | Use named table subtests and testify for Go tests; never import testify in production code. | lint (depguard testify fence); table style: review |
| R4.4 | Prove a new check with a negative control and restore the original bytes. | review |
| R4.5 | Do not weaken existing assertions to pass; never edit conformance cases as an agent. | review |
| R4.6 | Cryptographic behavior changes need official vectors or independent interop, not fake-server round-trips alone. | review |
| R5.5 | Never log key bytes, tokens, PINs or credentials. Use secret references, and keep user context non-secret. | review |
| R6.1 | Comments explain intent; no process/ticket IDs or staged-work notes in code. | review |
| R6.2 | Put `ctx context.Context` first on I/O methods and propagate the caller's cancellation. | review |
| R6.4 | Operational logging uses slog key/value fields, never `fmt.Print*` or raw request/credential dumps. | lint (forbidigo `fmt.Print*`); slog fields: review |
| R6.5 | Document exports; use lowercase import aliases and snake_case file names. | lint (revive alias and file name); doc comments: review |
| R6.6 | Keep commits scoped, checks green, stage explicit paths, never bypass verification/amend, and push only when asked. | CI on pull requests; rest: review |
| GO-SDK-13 | Build remote connections only with `internal/dial.Connect`; each client wraps its generated `citius-api-go` stub. Do not add an embedded mode or a second dial path. | review |
| GO-SDK-14 | `client/common` owns the SDK vocabulary. Map every scope, primitive and operation value to the `citius-api-go` enums in both directions. | test (scope mapping only); review |
| GO-SDK-15 | Bump `citius-api-go` deliberately with `go get`, in the root and both example modules; then close or document new RPC and field gaps. | CI (root build and tests); review |

### Citius Boundary rules

Scope: handwritten Go in core/server; applicable consumer and lifetime rules in SDK/ossl-go. Do not impose server repositories or domain errors on the OpenSSL wrapper.
Evidence and exceptions: `.agents/skills/citius-boundary-pattern/references/patterns.md`; unresolved deviations: `.agents/skills/citius-boundary-pattern/references/findings.md`.

| ID | Rule | Enforced |
|---|---|---|
| R1.1–R1.3 | Core never imports server/Vault/OpenSSL/Zitadel adapters; preserve vocabulary/error leaves and sibling isolation. | lint (core depguard: leaves, siblings); adapters: review |
| R1.4 | Put cross-context use cases in core `service/`; composition in server wiring. | review |
| R1.5 | Handlers use narrow per-request factories, not storage/providers; never cache returned request objects. | review |
| R1.8 | Depend on the narrowest port. Read-only repositories can still expose key material. | review |
| R1.9 | New remotable ports use ctx, errors, explicit semantics and pagination, not functional options; raw key write repositories stay local. | review |
| R6.2 | Resolve functional-option defaults in their owning domain; pass ctx first in request APIs. | review |
| R1.6/R5.1 | Core owns proto/domain mappings; key-management responses contain metadata/public halves, and returned catalogue messages are cloned. | review |
| R2.1–R2.4 | Core/server services use domain errors with op and one gRPC mapper; entity validators may return ordinary errors for wrapping. | lint (forbidigo `fmt.Errorf`, partial); review |
| R2.5–R2.6 | A1 exposes only outer domain message; A2 logs direct unexpected errors and returns Internal `internal error`. Never expose inner causes. | review |
| R3.1–R3.4 | Authorize before protected access; reject unsupported fields; service re-validates; required dependencies and auth callbacks are nonnil. | review |
| BP-1 | Prove aggregate atomicity, shared locks, concurrent safety and compensation; local locking is not crash/remote transaction safety. | test; review |
| BP-2 | Prove actual wrapping before claiming encrypted persistence. Tag comments and ciphertext fields alone provide no encryption. | review |
| BP-3 | Deferred event/scheduler/oplog/Vault-plugin designs are not implemented capabilities; gate them before exposure. | review |
| R2.8/R4.1–R4.6 | Do not ship panic stubs; use scenario table tests, exact errors, negative controls, real wiring and independent crypto vectors. | lint (os.Exit/log.Fatal, deep-exit; bare panic: review); test; review |
| R1.10/R6.6 | Keep generation ownership: commit canonical generated repos/core store, not incidental build output or graphify; explicit staging, no bypass/amend, push only when asked. | hook (core/server); review |

More rules: `.agents/skills/agilecrypto-contracts/RULES.md`, `.agents/skills/citius-go-conventions/RULES.md`.
<!-- /factory-console:skills -->
