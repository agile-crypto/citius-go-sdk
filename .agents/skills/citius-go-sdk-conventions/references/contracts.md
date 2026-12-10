# Public contracts

Snapshot: `citius-go-sdk` main `f2551fc`; `api` main `7da2c0e`.

## Version and generated-code ownership

The module is `github.com/agile-crypto/citius-go-sdk`, Go 1.26.1 (`citius-go-sdk/go.mod:1,3`).
It requires `citius-api-go` at pseudo-version `v0.3.1-0.20261119075559-7959ff73baa4`, gRPC v1.85.0,
protobuf v1.36.12 and yaml.v3 (`citius-go-sdk/go.mod:6,8,9,10`). `go.sum` is tracked.
That `citius-api-go` commit says it is regenerated from `api` `7da2c0e`, which is `api` main at this snapshot.
So the pin and `api/proto` agree today. Re-check this whenever either side moves.

The repo has no `proto/` or `gen/` directory and generates no code.
`citius-go-sdk/README.md:50` states this; `:53` gives the update command (`go get .../citius-api-go@main`).
Examples pin the same API version separately (`citius-go-sdk/examples/mtls/go.mod:8`). Bump them together.
Never hand-edit generated code or `go.sum`.

Metadata's versioning policy is minor for additive fields/enums and major for breaking semantics/removals
(`api/proto/messages/metadata.proto:333,334`).
Preserve proto field numbers, reserved names and service identity when reviewing compatibility.
The SDK has no Buf breaking gate or generated-drift test.

## Client constructors and options

| Package | Public constructors | Responses/behavior | Evidence |
|---|---|---|---|
| `crypto` | `NewClientFromConfigFile(ctx,path)`, `NewClientFromConfig(ctx,cfg)` | SDK response wrappers; config timeout | `citius-go-sdk/client/crypto/client.go:25,39` |
| `keymanagement` | Same two shapes | Converted SDK metadata/results; config timeout | `citius-go-sdk/client/keymanagement/client.go:27,41` |
| `cryptopolicy` | Same two shapes; the file constructor reads the `crypto` block | CRUD convenience arguments, results and evaluation builders; config timeout | `citius-go-sdk/client/cryptopolicy/client.go:26,28,40` |
| `discovery` | `NewClientFromConfig(cfg)`, `NewClient(conn)` | Raw generated responses; caller ctx only | `citius-go-sdk/client/discovery/client.go:18,27` |
| `provider` | Same two shapes as discovery | Raw generated responses; caller ctx only | `citius-go-sdk/client/provider/client.go:18,27` |
| `keyestablishment` | Same two shapes as discovery | Raw generated responses; caller ctx only | `citius-go-sdk/client/keyestablishment/client.go:19,28` |
| `streamingcrypto` | Same two shapes as discovery | Sessions plus generated responses; caller ctx only | `citius-go-sdk/client/streamingcrypto/client.go:19,28` |

`newClient(conn,opts...)` is private in the first three packages.
So callers cannot give those clients their own connection, interceptors or credentials.
`crypto.Option` covers plaintext length, tweak, vendor params, security properties, policy, template, provider
and a deprecated hash OID (`citius-go-sdk/client/crypto/options.go:61,128`).
Its timeout option is private and comes from configuration (`:137`).

No client exposes `Close`, so config-created connections cannot be released.
`grpc.NewClient` is lazy; a successful constructor does not prove the endpoint is reachable
(`citius-go-sdk/client/internal/dial/dial.go:48`).

## Service coverage

| Service | SDK surface | Upstream RPCs | Evidence |
|---|---|---|---|
| Crypto | 12 typed methods; no `VerifyWithPublicKey` | 13 | `citius-go-sdk/client/crypto/client.go:72`; `api/proto/services/crypto_service.proto:31,136` |
| Key management | 11 typed methods; no `UpdateKeyState` | 12 | `citius-go-sdk/client/keymanagement/client.go:77`; `api/proto/services/key_management_service.proto:34,85` |
| Crypto policy | 7 convenience methods; no `ListAllowedAlgorithms` | 8 | `citius-go-sdk/client/cryptopolicy/client.go:76`; `api/proto/services/crypto_policy_service.proto:27,88` |
| Discovery | 3 builder/RPC pairs | 3 | `citius-go-sdk/client/discovery/client.go:31`; `api/proto/services/discovery_service.proto:64` |
| Provider | 8 read/write/match operations | 8 | `citius-go-sdk/client/provider/client.go:31`; `api/proto/services/provider_service.proto:37` |
| Key establishment | 6 operations | 6 | `citius-go-sdk/client/keyestablishment/client.go:32`; `api/proto/services/key_establishment_service.proto:34` |
| Streaming crypto | 43 RPCs; no MAC sessions and no `CancelOperation` | 50 | `citius-go-sdk/client/streamingcrypto/client.go:35`; `api/proto/services/streaming_crypto_service.proto:41,311,445` |

The upstream total is 100; the SDK reaches 90. Counts were taken from source, not docs.
Streaming means stateful unary Init/Update/Final RPCs; the unary bearer interceptor covers them.

## Intent and compatibility

CreateKey requires name, policy and SDK `scope.Scope`; template, provider and filters are fluent options
(`citius-go-sdk/client/keymanagement/requests.go:49,68,88`).
Scope, primitive, security and provider types are SDK-local, not core aliases
(`citius-go-sdk/client/common/scope/scope.go:8`; `citius-go-sdk/client/common/provider_requirements.go:5`).
The local provider-requirements type lacks the proto's `memory_safe` field (`api/proto/types/implementation.proto:224`).
`CryptoOperation` numbers drift from the API enum: SDK `MigrateKey` is 110, API `MIGRATE_KEY` is 9
(`citius-go-sdk/client/common/crypto_operations.go:18,19`; `api/proto/types/common.proto:864,865`).

Crypto constructors bind a key name and bytes; With methods select scope arms.
A nil AAD/context is an error; an empty slice is allowed (`citius-go-sdk/client/crypto/requests.go:79,82`).
The builder returns all collected errors but joins them as strings, losing the typed chain (`:17,25`).
`NewDigestSignRequest` takes `opts` and never reads them (`:507`).

Save `Metadata` with output bytes and reuse it in Decrypt/Verify.
`ToProto`/`FromProto` expose the mutable generated message (`citius-go-sdk/client/crypto/metadata.go:240,244`).
Ordinary key metadata returns public key information; ExportKey deliberately returns key material
(`citius-go-sdk/client/keymanagement/responses.go:59,400`).

## Error contract

`client/internal/errors.Error` has Op, Code, Message and Wrapped, with Unwrap.
It is internal, so external callers cannot name it (`citius-go-sdk/client/internal/errors/errors.go:24,66`).
Its iota values are 0..7; the comments beside NotImplemented/Unauthenticated/FailedPrecondition say 9/10/13 (`:15,16,17`).
There is no remote status-to-SDK-code mapping. Crypto returns the transport error directly,
keymanagement wraps it, and cryptopolicy uses `%w`
(`citius-go-sdk/client/crypto/client.go:82`; `citius-go-sdk/client/keymanagement/client.go:87`; `citius-go-sdk/client/cryptopolicy/client.go:91`).
Preserve the transport error chain; do not infer a domain cause from a many-to-one gRPC status.
Server disclosure stays code plus outer domain message (`citius-server/internal/grpc/status/status.go:31,41`).

## Known gaps against the pinned API

- Message sessions cannot set `end_of_message`; verify cannot send its signature, and `Final` drops it (`citius-go-sdk/client/streamingcrypto/session.go:157,235,242`; `api/proto/messages/signing.proto:362,364,378`; `api/proto/messages/encryption.proto:226`).
- NewReadKeyRequest has no version option (`citius-go-sdk/client/keymanagement/requests.go:158`; `api/proto/messages/key_management.proto:205`).
- Converted key metadata drops key_id, activation/expiration time and origin (`citius-go-sdk/client/keymanagement/responses.go:81`; `api/proto/messages/key_management.proto:163`).
- ValidateKeyOperation results drop current_state (`citius-go-sdk/client/keymanagement/responses.go:376`; `api/proto/messages/key_management.proto:773`).

Do not delete legacy public methods as an incidental cleanup. Reconcile pin, wire behavior and compatibility deliberately.