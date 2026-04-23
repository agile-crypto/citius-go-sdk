# Citius Go SDK

The Citius Go SDK provides idiomatic Go clients for the Citius cryptographic services platform. It wraps seven gRPC services behind a consistent, ergonomic API with built-in support for TLS, bearer-token authentication, and YAML-based configuration.

**Module:** `github.ibm.com/citius/go-sdk`

---

## Services

| Package | gRPC Service | Responsibility |
|---|---|---|
| `client/keymanagement` | `KeyManagementService` | Key lifecycle: create, read, list, delete, rotate, transform, migrate, import/export |
| `client/crypto` | `CryptoService` | Encrypt, decrypt, sign, verify, MAC, digest, XOF, random generation |
| `client/cryptopolicy` | `CryptoPolicyService` | Policy CRUD and evaluation (single and batch) |
| `client/discovery` | `AlgorithmDiscoveryService` | Algorithm template and scope enumeration |
| `client/keyestablishment` | `KeyEstablishmentService` | Key wrap/unwrap, derivation, key agreement, KEM encapsulation/decapsulation |
| `client/provider` | `ProviderService` | Provider type catalog and provider instance registry |
| `client/streamingcrypto` | `StreamingCryptoService` | Multi-part streaming and AEAD message operations |

---

## Installation

```sh
go get github.ibm.com/citius/go-sdk
```

---

## Configuration

The SDK is configured through a YAML file. A `default` block applies to every service; per-service blocks override individual fields.

```yaml
default:
  endpoint: "citius.example.com:443"
  tls:
    ca_cert: "/etc/citius/ca.crt"       # PEM CA certificate (omit to use system roots)
    client_cert: "/etc/citius/client.crt" # mTLS client certificate (optional)
    client_key:  "/etc/citius/client.key" # mTLS client private key (optional)
    insecure: false                       # true = skip TLS entirely (dev/test only)
  auth:
    enabled: true
    token: ""        # static bearer token; leave empty when using a TokenProvider
  timeout: "30s"

# Service-specific overrides — any omitted field is inherited from default.
key_management:
  endpoint: "kms.citius.example.com:443"

crypto: {}         # inherits everything from default

streaming_crypto:
  timeout: "120s"  # longer timeout for multi-part operations
```

Load the config and resolve a service:

```go
cfg, err := config.Load("citius.yaml")
if err != nil {
    log.Fatal(err)
}

kmsSvc := cfg.Resolve(cfg.KeyManagement) // nil if key_management not configured
if kmsSvc == nil {
    log.Fatal("key management service not configured")
}
```

---

## TLS Setup

### Server-verified TLS (production)

Supply a CA certificate in the YAML and call `NewClientFromConfig`. The SDK enforces TLS 1.2 minimum.

```yaml
default:
  endpoint: "citius.example.com:443"
  tls:
    ca_cert: "/etc/citius/ca.crt"
    insecure: false
  auth:
    enabled: false
  timeout: "30s"

key_management: {}
```

```go
package main

import (
    "context"
    "log"

    "github.ibm.com/citius/go-sdk/client/config"
    "github.ibm.com/citius/go-sdk/client/keymanagement"
)

func main() {
    cfg, err := config.Load("citius.yaml")
    if err != nil {
        log.Fatal(err)
    }

    client, err := keymanagement.NewClientFromConfig(cfg.Resolve(cfg.KeyManagement), nil)
    if err != nil {
        log.Fatal(err)
    }

    resp, err := client.ListKeys(context.Background(), keymanagement.NewListKeysRequest())
    if err != nil {
        log.Fatal(err)
    }
    _ = resp
}
```

### Mutual TLS (mTLS)

Add `client_cert` and `client_key` to the TLS block:

```yaml
default:
  endpoint: "citius.example.com:443"
  tls:
    ca_cert:     "/etc/citius/ca.crt"
    client_cert: "/etc/citius/client.crt"
    client_key:  "/etc/citius/client.key"
    insecure: false
  auth:
    enabled: false
  timeout: "30s"

crypto: {}
```

The client construction code is identical — `NewClientFromConfig` reads and applies the cert pair automatically.

### Insecure (development / testing only)

```yaml
default:
  endpoint: "localhost:50051"
  tls:
    insecure: true
  auth:
    enabled: false
  timeout: "10s"

crypto: {}
```

---

## Token Authentication

### Static token from YAML

Set `auth.enabled: true` and `auth.token` in the config file. Pass `nil` as the token provider:

```yaml
default:
  endpoint: "citius.example.com:443"
  tls:
    ca_cert: "/etc/citius/ca.crt"
  auth:
    enabled: true
    token: "eyJhbGciOi..."
  timeout: "30s"

crypto: {}
```

```go
client, err := crypto.NewClientFromConfig(cfg.Resolve(cfg.Crypto), nil)
```

The SDK injects `Authorization: Bearer <token>` on every request automatically.

### Dynamic token via `TokenProvider`

Implement the `auth.TokenProvider` interface to fetch tokens at runtime — useful for short-lived credentials (OAuth2 access tokens, SPIFFE/SVID JWTs, Vault secrets, etc.):

```go
package main

import (
    "context"
    "log"

    "github.ibm.com/citius/go-sdk/client/auth"
    "github.ibm.com/citius/go-sdk/client/config"
    "github.ibm.com/citius/go-sdk/client/crypto"
)

// vaultTokenProvider fetches a short-lived token from HashiCorp Vault.
type vaultTokenProvider struct {
    vaultAddr string
    roleID    string
}

func (p *vaultTokenProvider) Token(ctx context.Context) (string, error) {
    // Call Vault's AppRole login endpoint and return the client_token.
    // Real implementation would use the Vault SDK or HTTP client.
    return fetchVaultToken(ctx, p.vaultAddr, p.roleID)
}

func main() {
    cfg, err := config.Load("citius.yaml")
    if err != nil {
        log.Fatal(err)
    }

    provider := &vaultTokenProvider{
        vaultAddr: "https://vault.example.com",
        roleID:    "citius-role",
    }

    client, err := crypto.NewClientFromConfig(cfg.Resolve(cfg.Crypto), provider)
    if err != nil {
        log.Fatal(err)
    }

    _ = client
}
```

The provider is called once per RPC. If `Token` returns an error the call fails immediately. If it returns an empty string no `Authorization` header is sent.

For simple cases, `auth.NewStaticToken("my-token")` wraps a fixed string as a `TokenProvider`.

---

## Usage Examples

### Create a key

```go
import (
    "github.ibm.com/citius/go-sdk/client/keymanagement"
    "github.ibm.com/citius/go-sdk/gen/go/types"
)

resp, err := kmsClient.CreateKey(ctx,
    keymanagement.NewCreateKeyRequest("my-key", "default-policy").
        WithTemplateId("aes-256-gcm").
        WithProviderId("hsm-slot-0"),
)
```

### Encrypt data

```go
import (
    "github.ibm.com/citius/go-sdk/client/crypto"
    "github.ibm.com/citius/go-sdk/gen/go/types"
)

resp, err := cryptoClient.Encrypt(ctx,
    crypto.NewEncryptRequest("my-key", plaintext).
        WithAeadParams(&types.AeadEncryptParams{
            AssociatedData: []byte("context"),
        }),
)
ciphertext := resp.Ciphertext
metadata  := resp.Metadata  // pass to Decrypt later
```

### Evaluate a crypto policy

```go
import (
    "github.ibm.com/citius/go-sdk/client/cryptopolicy"
    "github.ibm.com/citius/go-sdk/gen/go/types"
)

resp, err := policyClient.EvaluatePolicy(ctx,
    cryptopolicy.NewEvaluatePolicyRequest("my-policy", types.CryptoOperation_CRYPTO_OPERATION_ENCRYPT).
        WithKeyName("my-key").
        WithTemplateId("aes-256-gcm"),
)
if !resp.Allowed {
    // operation not permitted by policy
}
```

### Multi-part streaming encryption

Use a streaming session to encrypt data in chunks without loading it all into memory:

```go
import "github.ibm.com/citius/go-sdk/client/streamingcrypto"

sess, err := streamClient.NewEncryptSession(ctx,
    streamingcrypto.NewEncryptInitRequest("my-key", "op-001").WithNoParams(),
)
if err != nil {
    return err
}

for _, chunk := range chunks {
    if _, err := sess.Update(ctx, chunk); err != nil {
        return err
    }
}

final, err := sess.Final(ctx)
if err != nil {
    return err
}
ciphertext := final.Ciphertext
```

---

## Error Handling

All methods return standard gRPC status errors. Use the `status` and `codes` packages to inspect them:

```go
import (
    "google.golang.org/grpc/codes"
    "google.golang.org/grpc/status"
)

_, err := client.CreateKey(ctx, req)
if err != nil {
    if status.Code(err) == codes.AlreadyExists {
        // key already exists
    }
    log.Fatal(err)
}
```

---

## Testing

```sh
go test ./client/...
```
