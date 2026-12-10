# Full rule catalogue

Evidence paths are relative to the Citius workspace. All cited paths and symbols were checked against main.
The pinned `citius-api-go` (see `citius-go-sdk/go.mod`) is generated from an `api` commit; compare it with `api` main before citing proto fields.
"CI" is the merge-gate workflow (lint and race tests on `./client/...`). Lint is CI-run `.golangci.yml`.
Review-only rules remain review-only even when core/server lint enforces the same ID elsewhere.
Retired: GO-SDK-1 (RPCClient seam, embedded module) and GO-SDK-2 (core aliases). Neither exists on main.

## Layering

| ID | Rule | Evidence | Enforced |
|---|---|---|---|
| R1.1 | SDK production imports point only at the API module and transport libraries, never core, server or adapters. | `citius-plans/GOLDEN_RULES.md`; `citius-go-sdk/go.mod` | review |
| R1.4 | Keep policy/lifecycle/provider orchestration server-side, not in client adapters. | `citius-plans/GOLDEN_RULES.md`; `citius-core/service/doc.go`; `citius-go-sdk/client/crypto/client.go` (`Client.Encrypt`) | review |
| GO-SDK-13 | One dial path; clients wrap their generated stub; no embedded mode or second transport. | `citius-go-sdk/client/internal/dial/dial.go` (`Connect`); `citius-go-sdk/client/crypto/client.go` (`Client`, `newClient`); `citius-go-sdk/client/discovery/client.go` (`NewClientFromConfig`, `NewClient`) | review |
| GO-SDK-14 | `client/common` owns the SDK vocabulary and must map 1:1 to the generated enums. | `citius-go-sdk/client/common/scope/scope.go` (`Scope.ToProto`, `FromProto`); `citius-go-sdk/client/common/scope/scope_test.go` (`TestScope_AllScopesCanBeObtainedFormSomeProtoScope`); `citius-go-sdk/client/common/crypto_operations.go` (`CryptoOperationFromProto`) | test (scope only); review |

## Errors

| ID | Rule | Evidence | Enforced |
|---|---|---|---|
| GO-SDK-12 | Retain local error chains; private SDK codes are not core/wire codes, and hidden server causes must not be reconstructed. | `citius-go-sdk/client/internal/errors/errors.go` (`Code`, `Wrap`, `Error.Unwrap`, `As`); `citius-server/internal/grpc/status/status.go` (`ToStatusError`) | review |
| R2.3 | Assert codes, `errors.As` or gRPC status codes, not error strings. | `citius-plans/GOLDEN_RULES.md`; `citius-go-sdk/client/crypto/crypto_auth_test.go` (`TestTLS_ValidCA_ConnectsSuccessfully`); `citius-go-sdk/client/internal/dial/dial_test.go` (`TestConnect_InvalidConfig`); `citius-go-sdk/.golangci.yml` (`linters.enable`) | lint (errorlint, partial); review |
| R2.8 | Keep panic/exit/fatal calls out of SDK library code. | `citius-plans/GOLDEN_RULES.md`; `citius-go-sdk/.golangci.yml` (`settings.forbidigo.forbid`, `settings.revive.rules["deep-exit"]`) | lint (partial: `panic` not banned) |

## Contracts and validation

| ID | Rule | Evidence | Enforced |
|---|---|---|---|
| R1.10 | API sources live in `api`; never stage generated bindings, graph or coverage output. | `citius-plans/GOLDEN_RULES.md`; `citius-go-sdk/README.md` (§ Generated files); `citius-go-sdk/.gitignore`; `citius-go-sdk/Makefile` (target `test-cover`) | review |
| GO-SDK-3 | A configured service needs a block; `{}` inherits defaults, while TLS/auth blocks replace defaults wholesale. | `citius-go-sdk/client/config/config.go` (`Config.Resolve`); `citius-go-sdk/client/config/config_test.go` (`TestResolve`) | test (partial); review |
| GO-SDK-4 | Crypto/keymanagement/cryptopolicy derive configured deadlines; other clients need caller deadlines. A constructor success does not prove the endpoint is reachable. | `citius-go-sdk/client/crypto/client.go` (`NewClientFromConfig`, `execWithTimeout`); `citius-go-sdk/client/discovery/client.go` (`NewClientFromConfig`, `Client.ListScopes`); `citius-go-sdk/client/internal/dial/dial.go` (`Connect`) | review |
| GO-SDK-5 | Match the operation's scope oneof; crypto builders collect structural errors, and later setters replace earlier arms. | `citius-go-sdk/client/crypto/requests.go` (`buildErr`, `EncryptRequest.WithAeadParams`); `api/proto/messages/encryption.proto` (`EncryptRequest`) | test (partial); review |
| GO-SDK-6 | Store and replay the entire operation metadata, not only output bytes or selected nonce/version fields. | `api/proto/messages/metadata.proto`; `citius-go-sdk/client/crypto/responses.go` (`EncryptResponse.Metadata`); `citius-go-sdk/client/crypto/metadata.go` (`Metadata.ToProto`) | test (partial); review |
| R3.2 | Reject unsupported inputs/options instead of dropping them. | `citius-plans/GOLDEN_RULES.md`; `citius-go-sdk/client/keymanagement/requests.go` (`ImportKeyRequest.WithSecurityProperties`, `ImportKeyRequest.build`); `citius-go-sdk/client/crypto/requests.go` (`NewDigestSignRequest`) | review |
| GO-SDK-9 | One operation owns one session; serialize its methods and follow the Init/Update/Final/message contract. | `citius-go-sdk/ARCHITECTURE.md` (§ Concurrency); `citius-go-sdk/client/streamingcrypto/session.go` (`EncryptSession`, `EncryptSession.Update`, `EncryptSession.Final`) | review |
| GO-SDK-10 | Mutation retry needs an idempotency contract; do not add blind SDK retries. | `citius-go-sdk/client/internal/dial/dial.go` (`Connect`); `citius-go-sdk/client/crypto/client.go` (`execWithTimeout`) | review |
| GO-SDK-15 | Bump the API pin on purpose (root and examples), then close or document RPC and field gaps. | `citius-go-sdk/README.md` (§ Generated files); `citius-go-sdk/go.mod`; `citius-go-sdk/examples/mtls/go.mod` | CI (root build/tests); review |

## Tests and checks

| ID | Rule | Evidence | Enforced |
|---|---|---|---|
| GO-SDK-11 | Run the merge-gate commands and `make vet`; build changed examples separately; report skipped checks. | `citius-go-sdk/.github/workflows/merge-gate.yml` (`merge-gate.steps["Lint client"].run`, `merge-gate.steps["Run client tests"].run`); `citius-go-sdk/Makefile` (targets `test-race`, `vet`); `citius-go-sdk/.golangci.yml` (`linters.exclusions.paths`) | CI (`./client/...`); review |
| R4.1 | Use table-driven t.Run tests and testify only in tests; match surrounding style. | `citius-plans/GOLDEN_RULES.md`; `citius-go-sdk/client/crypto/crypto_test.go` (`TestEncrypt`); `citius-go-sdk/.golangci.yml` (`depguard.rules.no-test-deps-in-prod`, `rules.no-test-deps-in-prod.deny`) | lint (testify fence); review |
| R4.4 | Every added check gets a negative control, followed by byte-for-byte restoration. | `citius-plans/GOLDEN_RULES.md` | review |
| R4.5 | Do not weaken existing tests or edit conformance cases as an agent. | `citius-plans/GOLDEN_RULES.md` | review |
| R4.6 | Crypto behavior changes require independent vectors/interop; fake-server tests are insufficient. | `citius-plans/GOLDEN_RULES.md`; `citius-go-sdk/client/crypto/crypto_test.go` (`startServer`) | review |

## Security

| ID | Rule | Evidence | Enforced |
|---|---|---|---|
| GO-SDK-7 | Real deployments use verified TLS, explicit server name, TLS 1.2/1.3 and complete mTLS credentials; insecure disables TLS. | `citius-go-sdk/client/internal/dial/dial.go` (`buildCredentials`); `citius-go-sdk/client/internal/dial/dial_test.go` (`TestConnect_InvalidConfig`); `citius-go-sdk/README.md` (§ Configuration) | test (partial); review |
| GO-SDK-8 | Auth-enabled config resolves exactly one static/file source; provider failure aborts and the token is read per unary RPC. | `citius-go-sdk/client/config/config.go` (`ServiceConfig.ResolveTokenProvider`); `citius-go-sdk/client/auth/interceptor.go` (`UnaryInterceptor`) | test (partial); review |
| R5.5 | Never log secret/key/PIN/token values. User context is non-secret audit enrichment. | `citius-plans/GOLDEN_RULES.md`; `api/proto/messages/metadata.proto` (`OperationMetadata`); `citius-go-sdk/client/auth/token.go` (`TokenSource.Token`) | review |

## Style and commits

| ID | Rule | Evidence | Enforced |
|---|---|---|---|
| R6.1 | Explain why in comments; no ticket/process IDs or staged-work notes in the tree. | `citius-plans/GOLDEN_RULES.md`; `citius-go-sdk/client/crypto/prompt.md` | review |
| R6.2 | Put caller ctx first and derive, never replace, its cancellation. | `citius-plans/GOLDEN_RULES.md`; `citius-go-sdk/client/crypto/client.go` (`execWithTimeout`); `citius-go-sdk/client/auth/token.go` (`TokenProvider`) | review |
| R6.4 | Logging uses slog key/value fields and omits request/credential payloads; no `fmt.Print*`. | `citius-plans/GOLDEN_RULES.md`; `citius-go-sdk/.golangci.yml` (`settings.forbidigo.forbid`); `citius-go-sdk/examples/reference_implementation/client/main.go` (`main`) | lint (fmt.Print only); review |
| R6.5 | Document exports; lowercase import aliases and snake_case file names. | `citius-plans/GOLDEN_RULES.md`; `citius-go-sdk/.golangci.yml` (`settings.revive.rules["exported"]`, `settings.revive.rules["import-alias-naming"]`, `settings.revive.rules["filename-format"]`, `linters.exclusions.presets`) | lint (alias, file name); doc comments: review |
| R6.6 | Keep commits scoped, pass the gate, stage explicit paths, never bypass verification/amend, push only when asked. | `citius-plans/GOLDEN_RULES.md`; `citius-go-sdk/.github/workflows/merge-gate.yml` (`on`, `on.pull_request.branches`) | CI on PRs; review |

## Golden-rule scope

R2.1/R2.2 require core's domain errors for core services/handlers. The SDK has a private, different error package and fmt-based builders; do not invent a public domain-error mapping.
R2.5 governs server disclosure; clients must not request wrapped server messages.
R5.1 describes ordinary domain metadata responses, not a ban on the explicit ExportKey RPC.
R5.2 and R5.3 remain server/core invariants; SDK requests cannot enforce export policy locally.
The SDK runs errorlint, forbidigo, revive and a testify depguard fence, but not core/server layering depguard, comment-diff checks or git hooks.
The `comments` exclusion preset hides revive's missing-doc warnings, so "document exports" is review-only.