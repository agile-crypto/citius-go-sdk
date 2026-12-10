# Full rule catalogue

Evidence paths are relative to the Citius workspace. All cited paths/lines were checked by script.
Snapshot: `citius-go-sdk` main `f2551fc`; `api` main `7da2c0e`, from which the pinned `citius-api-go` is generated.
"CI" is the merge-gate workflow (lint and race tests on `./client/...`). Lint is CI-run `.golangci.yml`.
Review-only rules remain review-only even when core/server lint enforces the same ID elsewhere.
Retired: GO-SDK-1 (RPCClient seam, embedded module) and GO-SDK-2 (core aliases). Neither exists on main.

## Layering

| ID | Rule | Evidence (path:line) | Enforced |
|---|---|---|---|
| R1.1 | SDK production imports point only at the API module and transport libraries, never core, server or adapters. | `citius-plans/GOLDEN_RULES.md:16`; `citius-go-sdk/go.mod:6,7,8,9,10` | review |
| R1.4 | Keep policy/lifecycle/provider orchestration server-side, not in client adapters. | `citius-plans/GOLDEN_RULES.md:19`; `citius-core/service/doc.go:1`; `citius-go-sdk/client/crypto/client.go:72` | review |
| GO-SDK-13 | One dial path; clients wrap their generated stub; no embedded mode or second transport. | `citius-go-sdk/client/internal/dial/dial.go:21`; `citius-go-sdk/client/crypto/client.go:16,58`; `citius-go-sdk/client/discovery/client.go:18,27` | review |
| GO-SDK-14 | `client/common` owns the SDK vocabulary and must map 1:1 to the generated enums. | `citius-go-sdk/client/common/scope/scope.go:169,177`; `citius-go-sdk/client/common/scope/scope_test.go:24`; `citius-go-sdk/client/common/crypto_operations.go:25` | test (scope only); review |

## Errors

| ID | Rule | Evidence (path:line) | Enforced |
|---|---|---|---|
| GO-SDK-12 | Retain local error chains; private SDK codes are not core/wire codes, and hidden server causes must not be reconstructed. | `citius-go-sdk/client/internal/errors/errors.go:8,38,66,71`; `citius-server/internal/grpc/status/status.go:31,41` | review |
| R2.3 | Assert codes, `errors.As` or gRPC status codes, not error strings. | `citius-plans/GOLDEN_RULES.md:33`; `citius-go-sdk/client/crypto/crypto_auth_test.go:386`; `citius-go-sdk/client/internal/dial/dial_test.go:70`; `citius-go-sdk/.golangci.yml:10` | lint (errorlint, partial); review |
| R2.8 | Keep panic/exit/fatal calls out of SDK library code. | `citius-plans/GOLDEN_RULES.md:38`; `citius-go-sdk/.golangci.yml:49,51,64` | lint (partial: `panic` not banned) |

## Contracts and validation

| ID | Rule | Evidence (path:line) | Enforced |
|---|---|---|---|
| R1.10 | API sources live in `api`; never stage generated bindings, graph or coverage output. | `citius-plans/GOLDEN_RULES.md:25`; `citius-go-sdk/README.md:50`; `citius-go-sdk/.gitignore:1`; `citius-go-sdk/Makefile:28` | review |
| GO-SDK-3 | A configured service needs a block; `{}` inherits defaults, while TLS/auth blocks replace defaults wholesale. | `citius-go-sdk/client/config/config.go:182,190,193`; `citius-go-sdk/client/config/config_test.go:140,144,165` | test (partial); review |
| GO-SDK-4 | Crypto/keymanagement/cryptopolicy derive configured deadlines; other clients need caller deadlines. A constructor success does not prove the endpoint is reachable. | `citius-go-sdk/client/crypto/client.go:45,61`; `citius-go-sdk/client/discovery/client.go:18,39`; `citius-go-sdk/client/internal/dial/dial.go:26,48` | review |
| GO-SDK-5 | Match the operation's scope oneof; crypto builders collect structural errors, and later setters replace earlier arms. | `citius-go-sdk/client/crypto/requests.go:17,50,82`; `api/proto/messages/encryption.proto:24` | test (partial); review |
| GO-SDK-6 | Store and replay the entire operation metadata, not only output bytes or selected nonce/version fields. | `api/proto/messages/metadata.proto:105,106`; `citius-go-sdk/client/crypto/responses.go:32`; `citius-go-sdk/client/crypto/metadata.go:240` | test (partial); review |
| R3.2 | Reject unsupported inputs/options instead of dropping them. | `citius-plans/GOLDEN_RULES.md:45`; `citius-go-sdk/client/keymanagement/requests.go:686,714`; `citius-go-sdk/client/crypto/requests.go:507` | review |
| GO-SDK-9 | One operation owns one session; serialize its methods and follow the Init/Update/Final/message contract. | `citius-go-sdk/ARCHITECTURE.md:299`; `citius-go-sdk/client/streamingcrypto/session.go:12,18,25` | review |
| GO-SDK-10 | Mutation retry needs an idempotency contract; do not add blind SDK retries. | `citius-go-sdk/client/internal/dial/dial.go:31,48`; `citius-go-sdk/client/crypto/client.go:61` | review |
| GO-SDK-15 | Bump the API pin on purpose (root and examples), then close or document RPC and field gaps. | `citius-go-sdk/README.md:50,53`; `citius-go-sdk/go.mod:6`; `citius-go-sdk/examples/mtls/go.mod:8` | CI (root build/tests); review |

## Tests and checks

| ID | Rule | Evidence (path:line) | Enforced |
|---|---|---|---|
| GO-SDK-11 | Run the merge-gate commands and `make vet`; build changed examples separately; report skipped checks. | `citius-go-sdk/.github/workflows/merge-gate.yml:35,38`; `citius-go-sdk/Makefile:25,36`; `citius-go-sdk/.golangci.yml:92` | CI (`./client/...`); review |
| R4.1 | Use table-driven t.Run tests and testify only in tests; match surrounding style. | `citius-plans/GOLDEN_RULES.md:54`; `citius-go-sdk/client/crypto/crypto_test.go:155,224`; `citius-go-sdk/.golangci.yml:35,40` | lint (testify fence); review |
| R4.4 | Every added check gets a negative control, followed by byte-for-byte restoration. | `citius-plans/GOLDEN_RULES.md:57` | review |
| R4.5 | Do not weaken existing tests or edit conformance cases as an agent. | `citius-plans/GOLDEN_RULES.md:58` | review |
| R4.6 | Crypto behavior changes require independent vectors/interop; fake-server tests are insufficient. | `citius-plans/GOLDEN_RULES.md:59`; `citius-go-sdk/client/crypto/crypto_test.go:48,129` | review |

## Security

| ID | Rule | Evidence (path:line) | Enforced |
|---|---|---|---|
| GO-SDK-7 | Real deployments use verified TLS, explicit server name, TLS 1.2/1.3 and complete mTLS credentials; insecure disables TLS. | `citius-go-sdk/client/internal/dial/dial.go:53,56,61,73`; `citius-go-sdk/client/internal/dial/dial_test.go:22,29`; `citius-go-sdk/README.md:74` | test (partial); review |
| GO-SDK-8 | Auth-enabled config resolves exactly one static/file source; provider failure aborts and the token is read per unary RPC. | `citius-go-sdk/client/config/config.go:206,220,223`; `citius-go-sdk/client/auth/interceptor.go:22,27` | test (partial); review |
| R5.5 | Never log secret/key/PIN/token values. User context is non-secret audit enrichment. | `citius-plans/GOLDEN_RULES.md:70`; `api/proto/messages/metadata.proto:343`; `citius-go-sdk/client/auth/token.go:48` | review |

## Style and commits

| ID | Rule | Evidence (path:line) | Enforced |
|---|---|---|---|
| R6.1 | Explain why in comments; no ticket/process IDs or staged-work notes in the tree. | `citius-plans/GOLDEN_RULES.md:76`; `citius-go-sdk/client/crypto/prompt.md:1` | review |
| R6.2 | Put caller ctx first and derive, never replace, its cancellation. | `citius-plans/GOLDEN_RULES.md:77`; `citius-go-sdk/client/crypto/client.go:61,64`; `citius-go-sdk/client/auth/token.go:14` | review |
| R6.4 | Logging uses slog key/value fields and omits request/credential payloads; no `fmt.Print*`. | `citius-plans/GOLDEN_RULES.md:79`; `citius-go-sdk/.golangci.yml:47`; `citius-go-sdk/examples/reference_implementation/client/main.go:133` | lint (fmt.Print only); review |
| R6.5 | Document exports; lowercase import aliases and snake_case file names. | `citius-plans/GOLDEN_RULES.md:80`; `citius-go-sdk/.golangci.yml:61,66,69,75` | lint (alias, file name); doc comments: review |
| R6.6 | Keep commits scoped, pass the gate, stage explicit paths, never bypass verification/amend, push only when asked. | `citius-plans/GOLDEN_RULES.md:81`; `citius-go-sdk/.github/workflows/merge-gate.yml:3,7` | CI on PRs; review |

## Golden-rule scope

R2.1/R2.2 require core's domain errors for core services/handlers. The SDK has a private, different error package and fmt-based builders; do not invent a public domain-error mapping.
R2.5 governs server disclosure; clients must not request wrapped server messages.
R5.1 describes ordinary domain metadata responses, not a ban on the explicit ExportKey RPC.
R5.2 and R5.3 remain server/core invariants; SDK requests cannot enforce export policy locally.
The SDK runs errorlint, forbidigo, revive and a testify depguard fence, but not core/server layering depguard, comment-diff checks or git hooks.
The `comments` exclusion preset hides revive's missing-doc warnings, so "document exports" is review-only.