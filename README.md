# Citius Go SDK

The Citius Go SDK provides idiomatic Go clients for the Citius cryptographic services platform. It wraps seven gRPC services behind a consistent, ergonomic API with built-in support for TLS, bearer-token authentication, and YAML-based configuration.

**Module:** `github.com/agile-crypto/go-sdk`

---
## Examples

Examples are available in the `examples/`folder.

---

## Services

| Package                   | gRPC Service                | Responsibility                                                                       |
| ------------------------- | --------------------------- | ------------------------------------------------------------------------------------ |
| `client/keymanagement`    | `KeyManagementService`      | Key lifecycle: create, read, list, delete, rotate, transform, migrate, import/export |
| `client/crypto`           | `CryptoService`             | Encrypt, decrypt, sign, verify, MAC, digest, XOF, random generation                  |
| `client/cryptopolicy`     | `CryptoPolicyService`       | Policy CRUD and evaluation                                                           |
| `client/discovery`        | `AlgorithmDiscoveryService` | Algorithm template and scope enumeration                                             |
| `client/keyestablishment` | `KeyEstablishmentService`   | Key wrap/unwrap, derivation, key agreement, KEM encapsulation/decapsulation          |
| `client/provider`         | `ProviderService`           | Provider type catalog and provider instance registry                                 |
| `client/streamingcrypto`  | `StreamingCryptoService`    | Multi-part streaming operations                                                      |

---

## Installation

The module is not yet published (ie. cannot be obtained via the `go get` command). Only local cloning is available.

**Local cloning**

```sh
git clone <repo_url>
```

The import must be replaced in `go.mod` 
```
require (
	...
	github.com/agile-crypto/go-sdk // Auto-included if imported in some go file
)

replace github.com/agile-crypto/go-sdk => path/to/local/repo
```

In `.go` files:
```go
import "github.com/agile-crypto/go-sdk/client/crypto"
```

**NB**: Run `go mod tidy` to refresh your Go dependencies
### Generated files

The `proto` directory contains the Protocol Buffers definitions (types and RPC services). Go bindings (`.pb.go` files) are generated from these definitions and must be regenerated after any change by running:

```
make sdk
```

**Required dependencies** for code generation: 
- [buf](https://buf.build/docs/installation)
- `protoc-gen-go`, installation with `go install google.golang.org/protobuf/cmd/protoc-gen-go@latest`
- `protoc-gen-go-grpc`, installation with `go install google.golang.org/protobuf/cmd/protoc-gen-go-grpc@latest`

**Removing the generated files**: run `make clean` to delete the `gen/` folder

**Note**: The package dependencies may need update/cleanup after re-generation of Go code, run `go mod tidy`

---

## Configuration

The SDK is configured through a YAML file, that is loaded when a service client is created. A `default` block applies to every service, and per-service blocks override individual fields. The `default` block and the per-service blocks have the same schema. Available per-service blocks are `key_management`, `crypto`, `crypto_policy`, `discovery`, `key_establishment`, `provider`, and `streaming_crypto`, each targeting the service of same name. 

**Note:** The per-service block override is required for a service client to be created. If it has the same configuration as `default`, then it must be empty: `service_name: {}`.

The example below describes the YAML schema of the configuration file.

```yaml
default:
  endpoint: "citius.example.com:443"      # Address of the endpoint hosting the services
  tls: # TLS configuration
    ca_cert: "/etc/citius/ca.crt"        # Path to CA certificate (host's root CA set is used if not provided)
    client_cert: "/etc/citius/client.crt" # Path to client certificate (optional, for mTLS)
    client_key:  "/etc/citius/client.key" # Path to client private key (optional, for mTLS)
    insecure: false                       # If true, skip TLS entirely (dev/test only)
    server_name: "citius-tls.example.com" # Hostname of the TLS server to connect to (required when TLS is enabled)
    min_version: "1.3" # Minimum TLS version (defaults to TLS 1.2 when unset; valid values are "1.2" and "1.3")
  auth: # Authentication and authorization configuration
    enabled: true # If true, enable auth (bearer token attached to requests); either a static token or a token source must be configured
    static_token: "xyz"        # static bearer token; leave empty when using a token_source
    token_source: "/etc/citius/token.token" # Path to file containing the token; leave empty when using static token
  timeout: "30s" # Timeout for requests 

# Service-specific overrides — any omitted field is inherited from default.
key_management:
  endpoint: "kms.citius.example.com:443"

crypto: {}         # inherits everything from default

streaming_crypto:
  timeout: "120s"  # longer timeout for multi-part operations

# Other services (provider, key_establishment, crypto_policy) are not reachable
```

For each service `s`, the package `s` defines a `NewClientFromConfigFile(ctx context.Context, path string)` function that takes as argument a path to the configuration file and returns a client for service `s`, ready to send requests. Otherwise, the package `config` defines function to load configurations from file, resolve a service's configuration, and resolve a token provider instance from a config. Here, resolving means building Go objects from a YAML representation.

**Creating a client**

```go
package main

import (
	"context"
	"log"
	"github.com/agile-crypto/go-sdk/client/crypto"
)
client, err := crypto.NewClientFromConfigFile(context.Background(), "path/to/config/file.yaml")
if err != nil {
	log.Fatalf("failed to create crypto client: %v", err)
}
```
### TLS Setup

**Server-verified TLS**
Requires supplying a CA certificate in the YAML.

```yaml
default:
  endpoint: "citius.example.com:443"
  tls:
    ca_cert: "/etc/citius/ca.crt"
    server_name: "citius.tls.example.com"
  auth:
    # Auth config
  timeout: "30s"

key_management: {}
# Other service overrides
```

**Mutual TLS (mTLS)**
Requires setting `client_cert` and `client_key` in the TLS config

```yaml
default:
  endpoint: "citius.example.com:443"
  tls:
    ca_cert:     "/etc/citius/ca.crt"
    client_cert: "/etc/citius/client.crt"
    client_key:  "/etc/citius/client.key"
    server_name: "citius.tls.example.com"
  auth:
    # Auth config
  timeout: "30s"

# Service overrides
```

**Insecure (development / testing only)**

```yaml
default:
  endpoint: "localhost:50051"
  tls:
    insecure: true
  auth:
    # Auth config
  timeout: "10s"

# Service overrides
```

### Configuring authentication

When authentication is enabled, a bearer token–obtained from an instance of `auth.TokenProvider`–is attached to every request made to the server: `authorization: Bearer <token>`. The token provider can either be a static token (immutable string that is sealed in the configuration and cannot change after a client's creation) or a token source (path to a file containing the token, that can change after a client's creation). 

**Static token**

```yaml
default:
  endpoint: "citius.example.com:443"
  tls:
    # TLS config
  auth:
    enabled: true
    static_token: "eyJhbGciOi..."
  timeout: "30s"

# Service overrides
```

**Token source**

```yaml
default:
  endpoint: "citius.example.com:443"
  tls:
    # TLS config
  auth:
    enabled: true
    token_source: "path/to/token"
  timeout: "30s"

# Service overrides
```

---

## Cryptographic operations

The `crypto` client is used to execute cryptographic operations (encrypt/decrypt, sign/verify, MACs, etc) with existing key identifiers. Each operation has a well-defined associated request and response type.

### Building a request

Each operation's request has **mandatory** parameters, **scope-specific** parameters, **vendor** parameters, and a **user context**. The **mandatory** parameters are the arguments of the `New<Operation>Request`, and are required for performing the operation. Each operation is associated with a well-defined cryptographic primitive, to which belong multiple cryptographic scopes. A cryptography scope is defined as a cryptographic intent, that has a a fixed set of operational parameters. For example, the `signature_with_context` scope expects the following operational parameters:
- `keyName`, `input` (mandatory)
- `context` (scope-specific)

The **scope-specific** parameters must be set according to the scope of the key bound to `keyName` with one of the `With<ScopeParam>Params` methods. If the scope does not mandates parameters other than the mandatory parameters, no `With<ScopeParam>Params` must be called. **Vendor** parameters are optional and can be associated with any request, either as a generic `map[string]any` (must be JSON-serializable) or raw bytes, and must identify the target vendor and algorithm with their unique name. If the algorithm is not vendor-specific, then it can be omitted (nil or empty string). The vendor and algorithm must be supported by the server implementation. The **user context** of each request is optional and can be used to set optional user-defined context key-value pairs, intended for use in logging and auditing.

Requests follow a **builder pattern**. Creating requests should match the following construction: 
```go
req := crypto.New<Op>Request(<mandatory_params>).
	With<Scope>Params(<scope_params>). // omitted if scope requires no other param
	WithVendorParams(<vendor_params>). // optional
	WithUserContext(...) // optional
```

**Example**

```go
package main

import (
	"context"
	"log"
	"github.com/agile-crypto/go-sdk/client/crypto"
)

func main() {
	ctx := context.Background()
	cfgFile := "path/to/config/file.yaml"
	
	client, err := crypto.NewClientFromConfigFile(ctx, cfgFile)
	if err != nil {
		log.Fatalf("failed to create crypto client: %v", err)
	}
	
	req := crypto.NewEncryptRequest("example-key", "example-plaintext").
		WithAeadParams([]byte{"example-aad"}). // AAD is required for the AEAD scope
		WithUserContext(map[string]string{"app": "test-app"})
		
	resp, err := cryptoClient.Encrypt(ctx, req)
	if err != nil {
		log.Fatalf("encryption failed: %v", err)
	}
	
	ciphertext := resp.Ciphertext()
	metadata  := resp.Metadata()
}
	
```

---

## Key management operations

The `keymanagement` client is used for key management operations (CRUD operations, rotation, transformation, migration)

### Building a request

Each key management's operation is associated with a request type, that has mandatory and optional parameters. The mandatory parameters are set when a request is created with a `New<Op>Request` function: they are the arguments of the function. If a request has optional parameters, they can be set with builder methods of the form `With<OptionalParameter>`. Parameters are optional when they are not required to execute the key management operation. For example, a key can be created without a template because the server can find an allowed template for any scope.

**Example**

```go
package main

import (
	"context"
	"log"
	kms "github.com/agile-crypto/go-sdk/client/keymanagement"
)

func main() {
	ctx := context.Background()
	cfgFile := "path/to/config/file.yaml"
	
	client, err := kms.NewClientFromConfigFile(ctx, cfgFile)
	if err != nil {
		log.Fatalf("failed to create crypto client: %v", err)
	}
	
	req := kms.NewCreateKeyRequest("example-key", "example-policy", scope.AeadStandard).
		WithTemplateID("AES_256_GCM_96"). // Set a specific target template
		WithProviderID("software:go/crypto") // Set a specific target provider
		
	resp, err := kms.CreateKey(ctx, req)
	if err != nil {
		log.Fatalf("key creation failed: %v", err)
	}
	
	success := resp.Success // Whether creation was successful
	metadata := resp.KeyMetadata // Metadata of the newly created key
}

```

---

## Cryptographic policies operations

The `cryptopolicy` client is used for operations relating to cryptographic policies (CRUD operations, evaluation).

### Building a request

Most of the requests submitted to the `cryptopolicy` client have few or no optional parameters. CRUD operations have no associated request type. For example, the `CreatePolicy` method takes as arguments all the parameters required to create a policy: the policy name and the policy document (raw string-based content of the policy). The `ListPolicies` method takes optional arguments for filtering and pagination. They are completely optional, and any of them can be set. The only request type that exists is `EvaluatePolicyRequest`, to use with the `EvaluatePolicy` method. Evaluation requests are either performed w.r.t a key name– the policy is evaluated against the template and provider of a key– or an explicit template and provider. The builder methods `WithKeyName` must be used in the first case, while `WithTemplateID` and `WithProviderID` must be used in the second case. 

**Example**

```go
package main

import (
	"context"
	"log"
	policy "github.com/agile-crypto/go-sdk/client/cryptopolicy"
	"github.com/agile-crypto/go-sdk/gen/go/api/types"
)

func main() {
	ctx := context.Background()
	cfgFile := "path/to/config/file.yaml"
	
	client, err := policy.NewClientFromConfigFile(ctx, cfgFile)
	if err != nil {
		log.Fatalf("failed to create crypto client: %v", err)
	}
	
	// Creating a policy
	ok, msg, err := policy.CreatePolicy(ctx, "example-policy", "example-content") 
	if err != nil {
		log.Fatalf("error when creating policy: %v", err)
	}
	if !ok {
		log.Fatalf("cannot create policy: %v", msg)
	}
	
	// Evaluating a policy
	req := policy.NewEvaluatePolicyRequest("example-policy", types.CryptoOperation_CRYPTO_OPERATION_CREATE_KEY).
		WithKeyName("example-key")
	resp, err := client.EvaluatePolicy(ctx, req)
	if err != nil {
		log.Fatalf("policy evaluation failed: %v", err)
	}
}

```

---

## Other services - old SDK-style

The first version of the SDK included protobuf types defined by the API in the requests submitted to clients, and the clients for services `keyestablishement`, `provider`, `streamingcrypto`, and `discovery` have not yet been updated to have their own SDK-level types for requests parameters instead of proto-generated types. They remain usable but requests may be less straightforward to build. An update should come asap, but in the mean time, this section provides an example building a request for the `streamingcrypto` service. When requests have no associated scope or optional parameters, the builder method `WithNoParams()` must be called explicitly.

**Key wrapping**

```go
package main

import (
	"context"
	"log"
	crypto "github.com/agile-crypto/go-sdk/client/streamingcrypto"
	"github.com/agile-crypto/go-sdk/client/config"
)

ctx := context.Background()
cfgFile := "path/to/config/file.yaml"

cfg, err := config.Load(ctx, cfgFile)
// Handle err
svcCfg, err := cfg.Resolve(ctx, config.ServiceStreamingCrypto)
// Handle err
client, err := crypto.NewClientFromConfig(ctx, cfg)
if err != nil {
	log.Fatalf("failed to create streaming crypto client: %v", err)
}

// Key wrapping
req := ke.NewWrapKeyRequest("wrapped-key", "wrapping-key", types.WrapFormat_WRAP_FORMAT_PKCS8).
	WithNoParams() // No other params: must be called out explicitly
	
resp, err := ke.WrapKey(ctx, req)
if err != nil {
	log.Fatalf("key wrapping failed: %v", err)
}

wrappedBytes := resp.GetWrappedKey() // Wrapped key bytes

// Encapsulate key
resp, err := ke.WrapKey(ctx, req)
if err != nil {
	log.Fatalf("key wrapping failed: %v", err)
}
```

**Streamed encryption**

```go
package main

import (
	"context"
    crypto "github.com/agile-crypto/go-sdk/client/streamingcrypto"
    "github.com/agile-crypto/go-sdk/gen/go/types"
)

func main() {
	initReq := crypto.NewEncryptInitRequest("cipher-key", "op-id-0").
		WithAeadParams(&types.AeadEncryptParams{
			Aad: []byte("aad"),
		})
	
	ctx := context.Background()
	sess, err := crypto.NewEncryptSession(ctx, initReq)
	if err != nil {
	    log.Fatalf("starting session failed: %v", err)
	}
	
	f, err := os.Open("path/to/plaintext.txt") 
	if err != nil {
		log.Fatalf("failed to open file: %v", err)
	} 
	defer f.Close()
	
	ct := []byte{}
	buf := make([]byte, 4096) 
	for {
	    n, err := r.Read(buf)
	    if n > 0 {
		    resp, err := sess.Update(ctx, buf[:n]) 
		    if err != nil {
			    log.Fatalf("error when updating: %v", err)
		    }
		    ct = append(ct, resp.GetCiphertextChunk())
		}
		if err != nil { 
			if errors.Is(err, io.EOF) { 
				return nil 
			} 
		return err 
	}
	
	final, err := sess.Final(ctx)
	if err != nil {
	    return err
	}
	ct = append(ct, final.GetCiphertextFinal())
}
```

---
## Testing

```sh
make test
# or
make test-race
# or
make test-cover
# or custom
go test ./client/... # + options
```

---

## API Protocol Buffers

The folder `proto` contains Protocol Buffers definitions (types and RPC services) defined in the abstract crypto API repository, but also scripts used to update and modify `.proto` files. The folder structure is as follows:
```
proto/
 |-- api/     # API protos
      |-- messages/   
	  |-- services/ 
	  |-- types/
 |-- google/  # Google types 
 |-- scripts/ # Various internal scripts (see internal README)
 |-- buf.gen.yaml # buf YAML file for Go code generation
 |-- build_proto.sh
```

The `gen/` folder contains the generated Go code and has the following structure, mirroring the `proto` structure for the API protos:

```
gen/
  |-- go/
      |-- api/
		   |-- messages/
		   |-- services/
		   |-- types/
```

If the API's repository is updated, the Protocol Buffers definitions and generated Go code can be updated with the command: 

```
make proto-update-api
``` 

This will pull the content of the `proto` folder of the API repository into the `proto/api` folder of this repository, and proceed to Go code generation. The script does not delete the `gen/` folder before re-generating the Go code. Instead, it overrides files with their new version. If `proto` file has a different name or is removed, then an old `.pb.go` file may co-exist with the newly generated Go code, which may cause issues. In that case, run `make clean` before running `make proto-update-api`