# Architecture

This document explains the internal design of the Citius Go SDK for contributors and advanced users.

---

## Overview

The SDK sits between application code and seven Citius gRPC services. The generated protobuf code comes from the `github.com/agile-crypto/citius-api-go` module and is treated as an opaque dependency — it is never exposed directly to callers. The `client/` layer provides:

- **Request builders** — enforce required parameters at compile time, hide proto oneof boilerplate
- **Session types** — encapsulate the operationId threading required by stateful streaming RPCs
- **Configuration** — YAML-based with default-plus-override semantics
- **Auth** — pluggable `TokenProvider` interface wired into a gRPC unary interceptor
- **TLS** — single connection factory handles all credential variants

---

## Repository Layout

```
client/
  config/            # YAML schema structs + Load/Resolve, ResolveConfigFromFile, ResolveTokenProvider
  auth/              # TokenProvider interface, StaticToken, TokenSource, UnaryInterceptor
  internal/
    dial/            # gRPC connection factory (not importable outside the module)
  keymanagement/     # client, requests/responses
  crypto/            # client, requests/responses, metadata
  cryptopolicy/      # client, requests/responses
  discovery/         # client, requests (old SDK-style with proto types exported, to be updated)
  keyestablishment/  # client, requests (old SDK-style with proto types exported, to be updated)
  provider/          # client, requests (old SDK-style with proto types exported, to be updated)
  streamingcrypto/   # client, requests, session.go (old SDK-style with proto types exported, to be updated)

```

The generated code is not in this repository. It comes from the
`github.com/agile-crypto/citius-api-go` module (`gen/go/`):

```
messages/            # protobuf request/response message types
services/            # gRPC service interfaces and generated stubs
types/               # shared enums, algorithm parameters, scope specs
```

---

## Configuration Layer

**File:** `client/config/config.go`

### Structs

```go
// Config holds the top-level configuration loaded from a YAML file.
type Config struct {
	Default   ServiceConfig
	Overrides map[Service]*ServiceConfigOverride
}

// configYAML is an intermediate struct used for unmarshaling the YAML configuration file, that
// is then converted to the final [Config] struct.
type configYAML struct {
	Default   ServiceConfig                     `yaml:"default"`
	Overrides map[string]*ServiceConfigOverride `yaml:",inline"`
}

// ServiceConfig is a fully resolved configuration for a single service.
type ServiceConfig struct {
	Endpoint string     `yaml:"endpoint"`
	TLS      TLSConfig  `yaml:"tls"`
	Auth     AuthConfig `yaml:"auth"`
	Timeout  string     `yaml:"timeout"`
}

// ServiceConfigOverride holds per-service overrides on top of the default.
// Fields left at their zero value inherit from the default.
type ServiceConfigOverride struct {
	Endpoint string      `yaml:"endpoint"`
	TLS      *TLSConfig  `yaml:"tls"`
	Auth     *AuthConfig `yaml:"auth"`
	Timeout  string      `yaml:"timeout"`
}

// ResolveFromConfigFile reads a YAML config file at path and resolves the configuration for the given service.
// Returns an error if the service is not configured or if the config file cannot be read or parsed.
func ResolveConfigFromFile(ctx context.Context, path string, serviceName Service) (*ServiceConfig, error) {...}

// ResolveTokenProvider returns the instance of [auth.TokenProvider] described by the configuration.
func (cfg *ServiceConfig) ResolveTokenProvider() (auth.TokenProvider, error) {...}

```

---

## Connection Factory

**File:** `client/internal/dial/dial.go`

```
Connect(cfg, tokenProvider)
  │
  ├─ buildCredentials(cfg.TLS)
  │    ├─ insecure: true  → insecure.NewCredentials()
  │    ├─ ca_cert set     → custom x509 pool
  │    ├─ client cert+key → append mTLS certificate
  │    └─ otherwise       → system root CA pool (TLS 1.2 min)
  │
  ├─ resolveTokenProvider(cfg, tokenProvider)
  │    ├─ explicit provider → use it
  │    ├─ cfg.Auth.Enabled && token != "" → StaticToken(cfg.Auth.Token)
  │    └─ otherwise → nil (no auth header)
  │
  ├─ if provider != nil → grpc.WithUnaryInterceptor(auth.UnaryInterceptor(provider))
  │
  └─ grpc.NewClient(cfg.Endpoint, opts...)
```

The package is `internal/dial` so no external package can import it directly. All TLS and auth setup is funnelled through this single function, ensuring consistency across all seven service clients.

---

## Auth Package

**Files:** `client/auth/token.go`, `client/auth/interceptor.go`

### TokenProvider interface

```go
type TokenProvider interface {
    Token(ctx context.Context) (string, error)
}
```

The interface is intentionally minimal. Implementations can be:

- **`StaticToken`** — wraps a fixed string; suitable for long-lived API keys
- **Custom** — fetches a short-lived credential on each call (OAuth2 access token, SPIFFE/SVID JWT, Vault secret, etc.)

The SDK never caches tokens; the provider is responsible for any caching or renewal logic.

### UnaryInterceptor

```go
func UnaryInterceptor(provider TokenProvider) grpc.UnaryClientInterceptor
```

For each outbound unary RPC:

1. Calls `provider.Token(ctx)`.
2. If the returned token is non-empty, appends `authorization: Bearer <token>` to the outgoing metadata via `metadata.AppendToOutgoingContext`.
3. If the token is empty, proceeds without a header (no-auth path).
4. If `Token` returns an error, the RPC fails immediately with that error.

---

## Request Builder Pattern

**Files:** `requests.go` in each service package

### Motivation

Raw protobuf structs have two problems for SDK ergonomics:

1. All fields are optional — there is no compile-time enforcement of required parameters.
2. Proto oneof fields require callers to assign typed wrapper structs (e.g. `*messages.EncryptRequest_AeadParams`) — this leaks generated-code internals.

The builder pattern solves both:

```go
// Required parameters are function arguments — missing them is a compile error.
req := crypto.NewEncryptRequest("my-key", plaintext)

// Optional parameters use With* methods — omitting them is fine.
req = req.WithAeadParams(&types.AeadEncryptParams{...})
    .WithUserContext(map[string]string{"app": "billing"})

// Callers never touch the inner proto message.
resp, err := client.Encrypt(ctx, req)
```

### Structure

Every request type follows this template:

```go
type XxxRequest struct {
    inner *messages.XxxRequest  // wraps the proto message
}

func NewXxxRequest(required ...args) *XxxRequest {
    return &XxxRequest{inner: &messages.XxxRequest{Field: arg}}
}

func (r *XxxRequest) WithOptional(val type) *XxxRequest {
    r.inner.Field = val
    return r  // enables chaining
}

func (r *XxxRequest) build() *messages.XxxRequest { return r.inner }
```

`build()` is unexported. Only the client method in the same package can call it, preventing callers from extracting the raw proto.

### Proto oneof handling

Many requests have a proto oneof for algorithm selection or scope parameters. The SDK surfaces each variant as a named `With*` method:

```go
func (r *EncryptRequest) WithNoParams() *EncryptRequest
func (r *EncryptRequest) WithAeadParams(p *types.AeadEncryptParams) *EncryptRequest
func (r *EncryptRequest) WithXtsParams(p *types.XtsEncryptParams) *EncryptRequest
func (r *EncryptRequest) WithAsymmetricParams(p *types.AsymmetricEncryptParams) *EncryptRequest
func (r *EncryptRequest) WithVendorParams(p *types.VendorEncryptionParams) *EncryptRequest
```

This makes the mutual-exclusion constraint visible (callers know they should call exactly one) and eliminates the need to import the generated wrapper type.

---

## Service Clients

**Files:** `client.go` in each service package

### Dual constructors

Each client exposes two constructors:

```go
// Full path: builds gRPC connection from config + optional token provider.
func NewClientFromConfig(cfg *config.Service, tokenProvider auth.TokenProvider) (*Client, error)

// Lightweight: wraps an existing connection (used in tests and custom setups).
func NewClient(conn grpc.ClientConnInterface) *Client
```

`NewClientFromConfig` delegates to `dial.Connect` and then calls `NewClient`. Tests use `NewClient` with an in-process gRPC server, keeping tests free of config file I/O.

### Method shape

Every client method is a thin delegator:

```go
func (c *Client) CreateKey(ctx context.Context, req *CreateKeyRequest) (*messages.CreateKeyResponse, error) {
    return c.grpc.CreateKey(ctx, req.build())
}
```

No business logic lives in the client. The client is responsible solely for accepting a builder, unwrapping it to a proto message, and forwarding to the generated gRPC stub.

---

## Session Pattern

**File:** `client/streamingcrypto/session.go`

### Why sessions exist

The `StreamingCryptoService` is stateful on the server side. An `operationId` string ties Init/Update/Final calls together within a single operation. Without a session abstraction, callers would have to:

1. Call `EncryptInit`, extract the operationId from the response.
2. Pass that ID manually into every `EncryptUpdate` and `EncryptFinal` call.

Sessions encapsulate that bookkeeping:

```go
type EncryptSession struct {
    client      *Client
    operationId string
    initResp    *messages.EncryptInitResponse
}
```

`Update` and `Final` construct their request messages using the stored `operationId`, so callers only deal with data chunks.

### Two session families

**Simple streaming** (Encrypt, Decrypt, Sign, Verify, Digest, Xof):

```
NewXxxSession(ctx, initReq) → *XxxSession
  sess.Update(ctx, chunk)   → *XxxUpdateResponse   (repeat)
  sess.Final(ctx)           → *XxxFinalResponse
```

**AEAD message streaming** (EncryptMessage, DecryptMessage, SignMessage, VerifyMessage):

```
NewXxxMessageSession(ctx, initReq) → *XxxMessageSession
  sess.Begin(ctx, associatedData)  → *XxxMessageBeginResponse
  sess.Next(ctx, chunk)            → *XxxMessageNextResponse   (repeat)
  sess.Final(ctx)                  → *XxxMessageFinalResponse
```

The Begin step provides associated data (for AEAD) or initialises the message context (for signing) before any data chunks are streamed.

### Concurrency

Sessions are **not goroutine-safe**. A session represents a single ongoing operation; concurrent calls from multiple goroutines would interleave `operationId` usage on the server, producing undefined behaviour. Callers that need parallel operations should create one session per goroutine.

---

## Adding a New Service

1. Add a `*ServiceOverride` field with a YAML tag to `config.SDK` in `client/config/config.go`.
2. Create `client/<service>/client.go`:
   - Define `type Client struct { grpc services.XxxServiceClient }`.
   - Implement `NewClientFromConfig` and `NewClient`.
   - Add one method per RPC that accepts the builder and calls `req.build()`.
3. Create `client/<service>/requests.go`:
   - One request type per RPC, following the builder template above.
   - Use named `With*` methods for proto oneofs.
4. Create `client/<service>/testdata/config.yaml` (insecure TLS, auth disabled).
5. Create `client/<service>/<service>_test.go`:
   - Embed `services.UnsafeXxxServiceServer` in the mock (not `Unimplemented`).
   - Add `var _ services.XxxServiceServer = (*mockXxxServer)(nil)` compile-time check.
   - One table-driven `Test<Method>` function per client method.
