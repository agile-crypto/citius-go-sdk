# Citius Go SDK hard rules

Evidence and limitations: `.agents/skills/citius-go-sdk-conventions/references/`.
Snapshot: `citius-go-sdk` main `f2551fc`.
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