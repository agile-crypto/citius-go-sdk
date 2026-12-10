# Architecture

## Layers and dependency direction

| Layer/path | Responsibility | Dependency boundary and evidence |
|---|---|---|
| Generated contract dependency | Wire messages, enums and service stubs | Pseudo-version of a `citius-api-go` commit (`citius-go-sdk/go.mod`); API sources live in `api/proto` |
| `client/common/` | SDK vocabulary and catalogue views | Local types over generated `types` (`citius-go-sdk/client/common/scope/scope.go` (`Scope`); `citius-go-sdk/client/common/security_properties.go` (`SecurityProperties`); `citius-go-sdk/client/common/scope_specification.go` (`ScopeSpecification`)) |
| `client/auth/` | Credential port and middleware | `TokenProvider.Token(ctx)`; no service or domain imports (`citius-go-sdk/client/auth/token.go` (`TokenProvider`)) |
| `client/config/` | Configuration adapter | Imports auth, private SDK errors and YAML only (`citius-go-sdk/client/config/config.go`) |
| `client/internal/dial/` | Remote transport adapter | Config, auth, TLS and gRPC only (`citius-go-sdk/client/internal/dial/dial.go`) |
| `client/internal/errors/` | SDK-local error chain | Stdlib only; not core's domain taxonomy (`citius-go-sdk/client/internal/errors/errors.go` (`Op`)) |
| Seven service packages | Build requests, call the stub, expose responses | Each `Client` holds a generated `services.XxxServiceClient` (`citius-go-sdk/client/crypto/client.go` (`Client`, `newClient`)) |
| `client/streamingcrypto/` | Operation-ID threading | Sessions hold a client and an operation ID (`citius-go-sdk/client/streamingcrypto/session.go` (`EncryptSession`)) |
| `examples/` | Applications, not SDK internals | Separate modules with `replace` to the repo (`citius-go-sdk/examples/mtls/go.mod`; `citius-go-sdk/examples/reference_implementation/client/go.mod`) |

`go.mod` requires only `citius-api-go`, testify, gRPC, protobuf and yaml.v3 (`citius-go-sdk/go.mod`).
No client package imports citius-core, citius-server, Vault, ossl-go or Zitadel, or another service client.
Scope, primitive, security properties, provider requirements and `CryptoOperation` are all SDK-local.
They must convert to and from the generated enums; only scope has a completeness test
(`citius-go-sdk/client/common/scope/scope_test.go` (`TestScope_AllScopesCanBeObtainedFormSomeProtoScope`)).

The only depguard rule is the testify fence (`citius-go-sdk/.golangci.yml` (`depguard.rules.no-test-deps-in-prod`)).
Its comment says core layering rules were removed because core is a separate module (`citius-go-sdk/.golangci.yml` (`settings.depguard.rules`)).
So the core/server rule names in `citius-plans/GOLDEN_RULES.md` are not SDK enforcement.
Go's `internal` visibility protects `client/internal/`, not the other boundaries.

## Remote flow

Builder → service `Client` → generated stub → gRPC connection from `dial.Connect`.
There is no `RPCClient` port, no `NewClientFromRPCClient` and no embedded module on main.
Crypto validates the builder, then applies the optional configured timeout
(`citius-go-sdk/client/crypto/client.go` (`Client.Encrypt`)).
`dial.Connect` validates the timeout, builds TLS credentials and adds the bearer interceptor
(`citius-go-sdk/client/internal/dial/dial.go` (`Connect`)).
Domain orchestration stays in core `service/` behind the server (`citius-core/service/doc.go`).
Remote clients can use separate endpoints per service through YAML overrides.

## Boundary-pattern mapping

| Pattern | Current use/deviation | Evidence |
|---|---|---|
| Functional options | Private options/defaults/With functions in crypto; timeout option is private | `citius-go-sdk/client/crypto/options.go` (`getOpts`, `getDefaultOptions`, `WithPlaintextLength`, `withTimeout`) |
| Port and adapter | No consumer-defined port: clients hold the generated stub; `NewClient(conn)` exists only in the four thin packages | `citius-go-sdk/client/crypto/client.go` (`newClient`); `citius-go-sdk/client/discovery/client.go` (`NewClient`) |
| Proto wrappers | Builders hide oneofs; crypto metadata wraps its proto; thin clients return raw generated messages | `citius-go-sdk/client/crypto/requests.go`; `citius-go-sdk/client/crypto/metadata.go` (`Metadata`, `Metadata.ToProto`); `citius-go-sdk/client/discovery/client.go` (`Client.ListScopes`) |
| Operation-named structured errors | Constructors and keymanagement use `const op` and private Wrap; crypto returns raw errors; cryptopolicy uses `fmt.Errorf("%w")` | `citius-go-sdk/client/keymanagement/client.go` (`Client.CreateKey`); `citius-go-sdk/client/cryptopolicy/client.go` (`Client.CreatePolicy`); `citius-go-sdk/client/crypto/client.go` (`Client.Encrypt`) |
| Repository, KMS wrapping, transactional retries | Not SDK responsibilities; no such layer is present | `citius-core/service/doc.go` |
| Thin authorized handlers | Server-side only; the SDK has bearer middleware, not authorization decisions | `citius-go-sdk/client/auth/interceptor.go` (`UnaryInterceptor`) |
| Audit/event classification | Non-secret user context is forwarded; no SDK eventer or redaction | `citius-go-sdk/client/crypto/requests.go` (`EncryptRequest.WithUserContext`); `api/proto/messages/metadata.proto` (`OperationMetadata`) |
| Compile-time mock interface checks | Tests embed Unsafe server interfaces and assert implementation | `citius-go-sdk/client/crypto/crypto_test.go` |

## Design versus implementation

`citius-go-sdk/ARCHITECTURE.md` mostly matches the layout, but its constructor and `Connect`
signatures are stale (`citius-go-sdk/ARCHITECTURE.md` (§ Connection Factory; § Dual constructors)). See findings D2, D3 and D8.
Older Citius design docs and earlier versions of this skill describe an SDK `embedded/` module,
an `RPCClient` seam and core aliases. Main has none of them. Do not reintroduce them as current facts.