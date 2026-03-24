# Go SDK Generation Tools from OpenAPI Spec

## 1. [oapi-codegen](https://github.com/oapi-codegen/oapi-codegen)
**OpenAPI v3 support: Excellent**

**Pros:**
- Best-in-class Go idiomatic output
- Supports OpenAPI 3.0 and 3.1
- Multiple server targets: Chi, Echo, Gin, Fiber, net/http
- Highly configurable via YAML config file
- Active maintenance, widely adopted

**Cons:**
- Primarily server-side; client generation is more limited
- Requires some manual wiring for complex auth flows

### Setup

```zsh
# for the binary install
go install github.com/oapi-codegen/oapi-codegen/v2/cmd/oapi-codegen@latest

# Option 1: Install as a tool
go get -tool github.com/oapi-codegen/oapi-codegen/v2/cmd/oapi-codegen@latest
# Invocation
# //go:generate go tool oapi-codegen -config cfg.yaml ../../api.yaml

# Option 2: Install as a binary
go install github.com/oapi-codegen/oapi-codegen/v2/cmd/oapi-codegen@latest
oapi-codegen -version
# Invocation: //go:generate oapi-codegen --config=config.yaml ../../api.yaml
```

### OpenAPI 3.0 spec

**Option 1: Using `grpc-ecosystem/openapiv2`**

1. Generate OpenAPI v2 Swagger spec
- Include plugin as part of the `buf.gen.yaml` file in `proto` directory
```yaml
version: v1
plugins:
  - plugin: buf.build/grpc-ecosystem/openapiv2
    out: ../gen/openapi
    opt:
      - output_format=yaml
      - allow_merge=true
      - merge_file_name=crypto_service_v2

```
- Generate using `buf generate` (output: `../gen/openapi/crypto_service_v2.swagger.yaml`)

2. Convert OpenAPIv2 Swagger to OpenAPI 3.0 with [swagger2openapi](https://github.com/Mermade/oas-kit/blob/main/packages/swagger2openapi/README.md)

```zsh
# Requires Node.js: https://nodejs.org/en/download

# install swagger2openapi (will create node-modules and package.json)
npm install swagger2openapi
# npx swagger2openapi <input_yaml> -o <output_yaml>
npx swagger2openapi ../gen/openapi/crypto_service_v2.swagger.yaml -o ../gen/openapi/crypto_service_v3.yaml
```

3. Validate OpenAPI 3.0 format
```zsh
# require: npm install swagger2openapi
npx oas-validate ../gen/openapi/crypto_service_v3.yaml
```

**Option 2: Using [gnostic](https://github.com/google/gnostic)**

- TODO

### Generating API server and client

- YAML configuration files: [`cfg.client.yaml`](./api/cfg.client.yaml), [`cfg.server.yaml`](./api/cfg.server.yaml), [`cfg.models.yaml`](./api/cfg.models.yaml)
    - Generate client, server, and model respectively
- [`doc.go`](./api/doc.go) defines the go generate commands
- Run `go generate .` within the `api` folder to generate client, server, and models code
    - Alternatively, run:
```zsh
oapi-codegen --config=cfg.models.yaml ../gen/openapi/crypto_service_v3.yaml
oapi-codegen --config=cfg.server.yaml ../gen/openapi/crypto_service_v3.yaml
oapi-codegen --config=cfg.client.yaml ../gen/openapi/crypto_service_v3.yaml
```

**Issues**

- Huge files because the all the services are grouped into a single server (resp. client) interface + boilerplate added by prefix `XXX_Service_YYY` before every methods and types for the service `XXX`
    - Temporary solution: post-process YAML with `yq -i '(.paths[][].operationId) |= sub("XXXService_"; "")' api/openapi.yaml` (replace `XXX`). [`yq`](https://github.com/mikefarah/yq) must be installed
    - Better solution: Proto annotations to override operation ID:
```proto
rpc RegisterUser(RegisterUserRequest) returns (User) {
  option (google.api.http) = {
    post: "/users"
    body: "*"
  };
  option (grpc.gateway.protoc_gen_openapiv2.options.openapiv2_operation) = {
    operation_id: "RegisterUser"   // no prefix
  };
}
```

**Makefile**

- (`/proto`) Use `make openapi-v3-gen` to build the OpenAPI 3.0 spec and generate the API client and server Go code

### SDK Generation

- `oapi` does not provide ways to generate SDKs from the client API
- Suggestion: Wrap client API in custom SDK (see [`sdk-design.md`](./sdk-design.md))

---

### 2. [OpenAPI Generator](https://github.com/OpenAPITools/openapi-generator) (`go` / `go-gin-server` templates)
**OpenAPI v3 support: Excellent**

**Pros:**
- Massive community, 50+ language targets
- Supports both client and server SDK generation
- Supports OpenAPI 3.0 and 3.1
- Highly customizable via Mustache templates

**Cons:**
- Generated Go code is often verbose and non-idiomatic
- Java runtime required to run the generator
- Template customization has a steep learning curve

---

### 3. [ogen](https://github.com/ogen-go/ogen)
**OpenAPI v3 support: Very Good**

**Pros:**
- Fully Go-native, no external runtime needed
- Generates strongly-typed, idiomatic Go code
- Excellent error handling and middleware support
- Generates both client and server
- Fast-growing community

**Cons:**
- Stricter spec validation — malformed specs will be rejected
- Less mature than oapi-codegen; some edge cases unsupported
- OpenAPI 3.1 support is partial/in-progress

---

### 4. [Speakeasy](https://www.speakeasyapi.dev/)
**OpenAPI v3 support: Very Good**

**Pros:**
- Generates idiomatic, production-quality SDKs
- Excellent documentation and usage examples in output
- Managed cloud service with CI/CD integration
- Supports OpenAPI 3.0 and 3.1

**Cons:**
- Proprietary/commercial (free tier available but limits apply)
- Less control over generated code internals
- Vendor lock-in risk

---

### 5. [libopenapi + libopenapi-validator](https://github.com/pb33f/libopenapi)
**OpenAPI v3 support: Excellent (spec-level)**

**Pros:**
- The most complete OpenAPI 3.0/3.1 parser in Go
- Spec-accurate, handles edge cases others miss
- Can be used as a foundation to build custom generators

**Cons:**
- Not a code generator by itself — requires building generation logic on top
- Much higher implementation effort
- Best suited as a library for tooling authors, not end-users

---

### Recommendation

| Use Case | Tool |
|---|---|
| Server stubs + client, idiomatic Go | **oapi-codegen** |
| Full SDK with docs, for external users | **Speakeasy** |
| Strict type safety + codegen | **ogen** |
| Multi-language / maximum flexibility | **OpenAPI Generator** |
