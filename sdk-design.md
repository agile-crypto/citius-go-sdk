# CryptoPolicyService SDK Design

## SDK Structure

```
sdk/
├── policy/
│   ├── client.go        # SDK client wrapping the generated HTTP client
│   ├── options.go       # Functional options (auth, timeout, retry)
│   ├── errors.go        # Typed error wrapping
│   └── example_test.go  # Usage examples
```

---

## `policy/client.go`

```go
package policy

import (
    "context"
    "github.ibm.com/citius/go/sdk/api"
)

// Client is the SDK client for CryptoPolicyService.
type Client struct {
    inner api.ClientInterface
}

// New creates a new policy SDK client.
func New(server string, opts ...Option) (*Client, error) {
    cfg := defaultConfig()
    for _, o := range opts {
        o(cfg)
    }

    inner, err := api.NewClient(server,
        api.WithHTTPClient(cfg.httpClient),
        api.WithRequestEditorFn(cfg.authEditor),
    )
    if err != nil {
        return nil, err
    }
    return &Client{inner: inner}, nil
}

// Create creates a new crypto policy.
func (c *Client) Create(ctx context.Context, name, document string) error {
    resp, err := c.inner.CreateCryptoPolicy(ctx, name,
        api.CreateCryptoPolicyJSONRequestBody{PolicyDocument: document},
    )
    if err != nil {
        return err
    }
    return toError(resp)
}

// Read retrieves a policy by name.
func (c *Client) Read(ctx context.Context, name string) (*Policy, error) {
    resp, err := c.inner.ReadCryptoPolicy(ctx, name)
    if err != nil {
        return nil, err
    }
    if err := toError(resp); err != nil {
        return nil, err
    }
    return parsePolicy(resp)
}

// Update replaces a policy document.
func (c *Client) Update(ctx context.Context, name, document string) error {
    resp, err := c.inner.UpdateCryptoPolicy(ctx, name,
        api.UpdateCryptoPolicyJSONRequestBody{PolicyDocument: document},
    )
    if err != nil {
        return err
    }
    return toError(resp)
}

// Delete removes a policy by name.
func (c *Client) Delete(ctx context.Context, name string) error {
    resp, err := c.inner.DeleteCryptoPolicy(ctx, name)
    if err != nil {
        return err
    }
    return toError(resp)
}

// List returns all policies, transparently handling pagination.
func (c *Client) List(ctx context.Context, opts ...ListOption) ([]*PolicySummary, error) {
    cfg := &listConfig{}
    for _, o := range opts {
        o(cfg)
    }

    var all []*PolicySummary
    pageToken := ""

    for {
        resp, err := c.inner.ListCryptoPolicies(ctx, &api.ListCryptoPoliciesParams{
            NamePrefix: cfg.namePrefix,
            PageSize:   cfg.pageSize,
            PageToken:  &pageToken,
        })
        if err != nil {
            return nil, err
        }
        if err := toError(resp); err != nil {
            return nil, err
        }
        page, next, err := parsePolicySummaries(resp)
        if err != nil {
            return nil, err
        }
        all = append(all, page...)
        if next == "" {
            break
        }
        pageToken = next
    }
    return all, nil
}

// Evaluate checks if an operation would be allowed by a policy (no crypto performed).
func (c *Client) Evaluate(ctx context.Context, req EvaluateRequest) (*EvaluateResult, error) {
    resp, err := c.inner.EvaluatePolicy(ctx, req.PolicyName,
        api.EvaluatePolicyJSONRequestBody{
            Operation: string(req.Operation),
            KeyName:   req.KeyName,
        },
    )
    if err != nil {
        return nil, err
    }
    if err := toError(resp); err != nil {
        return nil, err
    }
    return parseEvaluateResult(resp)
}

// BatchEvaluate checks multiple policy decisions in one call.
func (c *Client) BatchEvaluate(ctx context.Context, reqs []EvaluateRequest) ([]EvaluateResult, error) {
    body := make([]api.EvaluatePolicyRequest, len(reqs))
    for i, r := range reqs {
        body[i] = api.EvaluatePolicyRequest{
            PolicyName: r.PolicyName,
            Operation:  string(r.Operation),
            KeyName:    r.KeyName,
        }
    }
    resp, err := c.inner.BatchEvaluatePolicy(ctx,
        api.BatchEvaluatePolicyJSONRequestBody{Evaluations: body},
    )
    if err != nil {
        return nil, err
    }
    if err := toError(resp); err != nil {
        return nil, err
    }
    return parseBatchEvaluateResults(resp)
}
```

---

## `policy/options.go`

```go
package policy

import (
    "context"
    "net/http"
    "time"

    "github.ibm.com/citius/go/sdk/api"
)

type config struct {
    httpClient *http.Client
    authEditor api.RequestEditorFn
}

func defaultConfig() *config {
    return &config{
        httpClient: &http.Client{Timeout: 30 * time.Second},
    }
}

type Option func(*config)

// WithAPIKey sets a static API key header.
func WithAPIKey(key string) Option {
    return func(c *config) {
        c.authEditor = func(_ context.Context, req *http.Request) error {
            req.Header.Set("X-API-Key", key)
            return nil
        }
    }
}

// WithBearerToken sets a static bearer token.
func WithBearerToken(token string) Option {
    return func(c *config) {
        c.authEditor = func(_ context.Context, req *http.Request) error {
            req.Header.Set("Authorization", "Bearer "+token)
            return nil
        }
    }
}

// WithTimeout overrides the default 30s HTTP timeout.
func WithTimeout(d time.Duration) Option {
    return func(c *config) {
        c.httpClient.Timeout = d
    }
}

// List options
type listConfig struct {
    namePrefix *string
    pageSize   *int32
}
type ListOption func(*listConfig)

func WithNamePrefix(prefix string) ListOption {
    return func(c *listConfig) { c.namePrefix = &prefix }
}
func WithPageSize(n int32) ListOption {
    return func(c *listConfig) { c.pageSize = &n }
}
```

---

## `policy/errors.go`

```go
package policy

import (
    "errors"
    "fmt"
    "net/http"
)

// PolicyError is returned when the server responds with a non-2xx status.
type PolicyError struct {
    StatusCode int
    Message    string
}

func (e *PolicyError) Error() string {
    return fmt.Sprintf("policy API error %d: %s", e.StatusCode, e.Message)
}

var (
    ErrNotFound  = &PolicyError{StatusCode: http.StatusNotFound}
    ErrConflict  = &PolicyError{StatusCode: http.StatusConflict}
    ErrForbidden = &PolicyError{StatusCode: http.StatusForbidden}
)

func IsNotFound(err error) bool {
    var e *PolicyError
    return errors.As(err, &e) && e.StatusCode == http.StatusNotFound
}
```

---

## `policy/example_test.go`

```go
package policy_test

import (
    "context"
    "log"

    "github.ibm.com/citius/go/sdk/policy"
)

func Example() {
    ctx := context.Background()

    client, err := policy.New("https://api.example.com",
        policy.WithBearerToken("my-token"),
    )
    if err != nil {
        log.Fatal(err)
    }

    // Create
    err = client.Create(ctx, "fips-aes-only", `{"allowed_algorithms": ["AES-GCM"]}`)
    if err != nil {
        log.Fatal(err)
    }

    // Read
    p, err := client.Read(ctx, "fips-aes-only")
    if err != nil && policy.IsNotFound(err) {
        log.Println("policy not found")
    }
    _ = p

    // List with filter
    policies, err := client.List(ctx,
        policy.WithNamePrefix("fips-"),
        policy.WithPageSize(50),
    )
    _ = policies

    // Pre-flight check before doing crypto work
    result, err := client.Evaluate(ctx, policy.EvaluateRequest{
        PolicyName: "fips-aes-only",
        Operation:  "ENCRYPT",
        KeyName:    "my-key",
    })
    if err != nil {
        log.Fatal(err)
    }
    if !result.Allowed {
        log.Printf("denied: %s — %s", result.DenialReason, result.Message)
        return
    }

    // UI initialization: check multiple ops at once
    results, err := client.BatchEvaluate(ctx, []policy.EvaluateRequest{
        {PolicyName: "fips-aes-only", Operation: "ENCRYPT"},
        {PolicyName: "fips-aes-only", Operation: "SIGN"},
        {PolicyName: "fips-aes-only", Operation: "DERIVE_KEY"},
    })
    for _, r := range results {
        log.Printf("op allowed=%v", r.Allowed)
    }
}
```

---

## Key Design Decisions

| Decision | Rationale |
|---|---|
| Wraps `api.ClientInterface` | Allows mocking in tests — inject a fake client |
| `List` handles pagination transparently | Callers shouldn't need to manage `page_token` loops |
| Typed `PolicyError` with `IsNotFound()` helper | Avoids stringly-typed error checks |
| Functional options (`WithAPIKey`, etc.) | Clean constructor, easy to extend without breaking callers |
| `EvaluateRequest` / `EvaluateResult` domain types | Decouples SDK consumers from the raw generated types |
| `BatchEvaluate` maps to a slice, not raw proto | More idiomatic Go than passing `repeated` proto messages directly |
