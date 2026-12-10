# Public contracts

## Version and generated-code ownership

The module is `github.com/agile-crypto/citius-go-sdk` (`citius-go-sdk/go.mod`).
It requires `citius-api-go` at a pseudo-version, plus gRPC, protobuf and yaml.v3; versions are pinned in
`citius-go-sdk/go.mod`, and `go.sum` is tracked.
The pinned `citius-api-go` commit message names the `api` commit it was regenerated from.
Check whether that matches `api` main whenever either side moves.

The repo has no `proto/` or `gen/` directory and generates no code.
`citius-go-sdk/README.md` (§ Generated files) states this; `citius-go-sdk/README.md` (§ Generated files) gives the update command (`go get .../citius-api-go@main`).
Examples pin the same API version separately (`citius-go-sdk/examples/mtls/go.mod`). Bump them together.
Never hand-edit generated code or `go.sum`.

Metadata's versioning policy is minor for additive fields/enums and major for breaking semantics/removals
(`api/proto/messages/metadata.proto` (`OperationMetadata`)).
Preserve proto field numbers, reserved names and service identity when reviewing compatibility.
The SDK has no Buf breaking gate or generated-drift test.

## Client constructors and options

| Package | Public constructors | Responses/behavior | Evidence |
|---|---|---|---|
| `crypto` | `NewClientFromConfigFile(ctx,path)`, `NewClientFromConfig(ctx,cfg)` | SDK response wrappers; config timeout | `citius-go-sdk/client/crypto/client.go` (`NewClientFromConfigFile`, `NewClientFromConfig`) |
| `keymanagement` | Same two shapes | Converted SDK metadata/results; config timeout | `citius-go-sdk/client/keymanagement/client.go` (`NewClientFromConfigFile`, `NewClientFromConfig`) |
| `cryptopolicy` | Same two shapes; the file constructor reads the `crypto` block | CRUD convenience arguments, results and evaluation builders; config timeout | `citius-go-sdk/client/cryptopolicy/client.go` (`NewClientFromConfigFile`, `NewClientFromConfig`) |
| `discovery` | `NewClientFromConfig(cfg)`, `NewClient(conn)` | Raw generated responses; caller ctx only | `citius-go-sdk/client/discovery/client.go` (`NewClientFromConfig`, `NewClient`) |
| `provider` | Same two shapes as discovery | Raw generated responses; caller ctx only | `citius-go-sdk/client/provider/client.go` (`NewClientFromConfig`, `NewClient`) |
| `keyestablishment` | Same two shapes as discovery | Raw generated responses; caller ctx only | `citius-go-sdk/client/keyestablishment/client.go` (`NewClientFromConfig`, `NewClient`) |
| `streamingcrypto` | Same two shapes as discovery | Sessions plus generated responses; caller ctx only | `citius-go-sdk/client/streamingcrypto/client.go` (`NewClientFromConfig`, `NewClient`) |

`newClient(conn,opts...)` is private in the first three packages.
So callers cannot give those clients their own connection, interceptors or credentials.
`crypto.Option` covers plaintext length, tweak, vendor params, security properties, policy, template, provider
and a deprecated hash OID (`citius-go-sdk/client/crypto/options.go` (`WithPlaintextLength`, `WithHashAlgorithmOID`)).
Its timeout option is private and comes from configuration (`citius-go-sdk/client/crypto/options.go` (`withTimeout`)).

No client exposes `Close`, so config-created connections cannot be released.
`grpc.NewClient` is lazy; a successful constructor does not prove the endpoint is reachable
(`citius-go-sdk/client/internal/dial/dial.go` (`Connect`)).

## Service coverage

| Service | SDK surface | Evidence |
|---|---|---|
| Crypto | Typed methods; no `VerifyWithPublicKey` | `citius-go-sdk/client/crypto/client.go` (`Client.Encrypt`); `api/proto/services/crypto_service.proto` (`CryptoService`, `VerifyWithPublicKey`) |
| Key management | Typed methods; no `UpdateKeyState` | `citius-go-sdk/client/keymanagement/client.go` (`Client.CreateKey`); `api/proto/services/key_management_service.proto` (`KeyManagementService`, `UpdateKeyState`) |
| Crypto policy | Convenience methods; no `ListAllowedAlgorithms` | `citius-go-sdk/client/cryptopolicy/client.go` (`Client.CreatePolicy`); `api/proto/services/crypto_policy_service.proto` (`CryptoPolicyService`, `ListAllowedAlgorithms`) |
| Discovery | Builder/RPC pairs for every RPC | `citius-go-sdk/client/discovery/client.go` (`Client.ListTemplates`); `api/proto/services/discovery_service.proto` (`AlgorithmDiscoveryService`) |
| Provider | Read/write/match operations for every RPC | `citius-go-sdk/client/provider/client.go` (`Client.ListProviders`); `api/proto/services/provider_service.proto` (`ProviderService`) |
| Key establishment | One operation per RPC | `citius-go-sdk/client/keyestablishment/client.go` (`Client.WrapKey`); `api/proto/services/key_establishment_service.proto` (`KeyEstablishmentService`) |
| Streaming crypto | Session wrappers; no MAC sessions and no `CancelOperation` | `citius-go-sdk/client/streamingcrypto/client.go` (`Client.NewEncryptSession`); `api/proto/services/streaming_crypto_service.proto` (`StreamingCryptoService`, `GenerateMACInit`, `CancelOperation`) |

The gaps were found by comparing each client package with its service proto, not docs. Recount from source before quoting totals.
Streaming means stateful unary Init/Update/Final RPCs; the unary bearer interceptor covers them.

## Intent and compatibility

CreateKey requires name, policy and SDK `scope.Scope`; template, provider and filters are fluent options
(`citius-go-sdk/client/keymanagement/requests.go` (`NewCreateKeyRequest`, `CreateKeyRequest.WithTemplateID`, `CreateKeyRequest.WithProviderConfiguration`)).
Scope, primitive, security and provider types are SDK-local, not core aliases
(`citius-go-sdk/client/common/scope/scope.go` (`Scope`); `citius-go-sdk/client/common/provider_requirements.go` (`ProviderRequirements`)).
The local provider-requirements type lacks the proto's `memory_safe` field (`api/proto/types/implementation.proto` (`ProviderRequirements.memory_safe`)).
`CryptoOperation` numbers drift from the API enum: SDK `MigrateKey` is 110, API `MIGRATE_KEY` is 9
(`citius-go-sdk/client/common/crypto_operations.go` (`CryptoOperationUpdateKeyProvider`, `CryptoOperationMigrateKey`); `api/proto/types/common.proto` (`CryptoOperation`)).

Crypto constructors bind a key name and bytes; With methods select scope arms.
A nil AAD/context is an error; an empty slice is allowed (`citius-go-sdk/client/crypto/requests.go` (`EncryptRequest.WithAeadParams`)).
The builder returns all collected errors but joins them as strings, losing the typed chain (`citius-go-sdk/client/crypto/requests.go` (`buildErr`)).
`NewDigestSignRequest` takes `opts` and never reads them (`citius-go-sdk/client/crypto/requests.go` (`NewDigestSignRequest`)).

Save `Metadata` with output bytes and reuse it in Decrypt/Verify.
`ToProto`/`FromProto` expose the mutable generated message (`citius-go-sdk/client/crypto/metadata.go` (`Metadata.ToProto`, `Metadata.FromProto`)).
Ordinary key metadata returns public key information; ExportKey deliberately returns key material
(`citius-go-sdk/client/keymanagement/responses.go` (`KeyMetadata`, `ExportKeyResponse.KeyMaterial`)).

## Error contract

`client/internal/errors.Error` has Op, Code, Message and Wrapped, with Unwrap.
It is internal, so external callers cannot name it (`citius-go-sdk/client/internal/errors/errors.go` (`Error`, `Error.Unwrap`)).
Its iota values run from 0; the comments beside NotImplemented/Unauthenticated/FailedPrecondition give core's numbers instead (`citius-go-sdk/client/internal/errors/errors.go` (`CodeNotImplemented`, `CodeUnauthenticated`, `CodeFailedPrecondition`)).
There is no remote status-to-SDK-code mapping. Crypto returns the transport error directly,
keymanagement wraps it, and cryptopolicy uses `%w`
(`citius-go-sdk/client/crypto/client.go` (`Client.Encrypt`); `citius-go-sdk/client/keymanagement/client.go` (`Client.CreateKey`); `citius-go-sdk/client/cryptopolicy/client.go` (`Client.CreatePolicy`)).
Preserve the transport error chain; do not infer a domain cause from a many-to-one gRPC status.
Server disclosure stays code plus outer domain message (`citius-server/internal/grpc/status/status.go` (`ToStatusError`)).

## Known gaps against the pinned API

- Message sessions cannot set `end_of_message`; verify cannot send its signature, and `Final` drops it (`citius-go-sdk/client/streamingcrypto/session.go` (`EncryptMessageSession.Next`, `VerifyMessageSession.Next`, `VerifyMessageSession.Final`); `api/proto/messages/signing.proto` (`VerifyMessageNextRequest.end_of_message`, `VerifyMessageNextRequest.signature`, `VerifyMessageFinalRequest`); `api/proto/messages/encryption.proto` (`EncryptMessageNextRequest.end_of_message`)).
- NewReadKeyRequest has no version option (`citius-go-sdk/client/keymanagement/requests.go` (`NewReadKeyRequest`); `api/proto/messages/key_management.proto` (`ReadKeyRequest.version`)).
- Converted key metadata drops key_id, activation/expiration time and origin (`citius-go-sdk/client/keymanagement/responses.go` (`keyMetadataFromProto`); `api/proto/messages/key_management.proto` (`KeyMetadata.key_id`)).
- ValidateKeyOperation results drop current_state (`citius-go-sdk/client/keymanagement/responses.go` (`ValidateKeyOperationResponse`); `api/proto/messages/key_management.proto` (`ValidateKeyOperationResponse.current_state`)).

Do not delete legacy public methods as an incidental cleanup. Reconcile pin, wire behavior and compatibility deliberately.