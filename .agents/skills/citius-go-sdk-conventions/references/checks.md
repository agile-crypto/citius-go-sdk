# Checks and measured baseline

## What is actually enforced

Snapshot: `citius-go-sdk` main `f2551fc`.
CI is `.github/workflows/merge-gate.yml`, job `merge-gate`, on push and pull request to `main`
(`citius-go-sdk/.github/workflows/merge-gate.yml:3,10`).
It sets up Go from `go.mod`, installs golangci-lint v2.14.0, then runs two steps (`:20,29`):

- `golangci-lint run ./client/...` (`:35`)
- `go test ./client/... -race -count=1` (`:38`)

Nothing else runs in CI: no vet, no example builds, no Buf, no coverage, no secret scan.
There is no `.githooks/`, pre-commit config or `make ci`/`make hooks` target.
Branch protection and required status checks are not visible in the repository; treat them as unverified.
Core/server golden-rule enforcement must not be copied into the SDK's Enforced column.

## Exact Makefile targets

Run from the repository root with Go on PATH. `make` alone prints help (`citius-go-sdk/Makefile:6`).

| Target | Exact recipe / scope | Evidence | Audit result |
|---|---|---|---|
| `make test` | `go test ./client/... -count=1` | `citius-go-sdk/Makefile:22` | Pass |
| `make test-race` | `go test ./client/... -race -count=1` (same as CI) | `citius-go-sdk/Makefile:25` | Not run: no C compiler here |
| `make test-cover` | `go test ./client/... -coverprofile=coverage.out -count=1`; `go tool cover -html=...` | `citius-go-sdk/Makefile:28,29` | Not run; writes untracked files at the root |
| `make vet` | `go vet ./client/...` | `citius-go-sdk/Makefile:36` | Pass |
| `make lint`, `make lint-go` | `golangci-lint run ./client/...` (same as CI) | `citius-go-sdk/Makefile:38,41` | Pass, 0 issues |
| `make fmt` | `gofmt -w .`; `goimports -w .` | `citius-go-sdk/Makefile:47,48` | Not run; rewrites files |

Use `GOWORK=off GOFLAGS=-mod=readonly` locally to prevent accidental module changes.
Measured with Go 1.26.1 and golangci-lint v2.14.0 (built with Go 1.27.0).
Race detection needs cgo and a C compiler; CI runs on `ubuntu-latest` (`citius-go-sdk/.github/workflows/merge-gate.yml:12`).
The Makefile help text says "internal packages" but every recipe targets `./client/...` (`citius-go-sdk/Makefile:35,40`).

## Effective lint configuration

`.golangci.yml` is version 2 with `default: none` and `modules-download-mode: readonly` (`citius-go-sdk/.golangci.yml:1,3,5`).
Enabled linters (`:7`): cyclop, depguard, errcheck, errorlint, exhaustive, forbidigo, gocognit, gosec,
govet (enable-all except fieldalignment), ineffassign, misspell, nilerr, revive, staticcheck, unused.
Formatters: gofmt and goimports (`:93`).

| Setting | What it enforces | Evidence |
|---|---|---|
| depguard `no-test-deps-in-prod` | No testify outside `_test.go` | `citius-go-sdk/.golangci.yml:35,40` |
| forbidigo | No `fmt.Print*`, `os.Exit`, `log.Fatal*`/`log.Panic*` | `citius-go-sdk/.golangci.yml:47,49,51` |
| revive | exported, var-naming, receiver-naming, deep-exit, dot-imports, lowercase import aliases, snake_case file names | `citius-go-sdk/.golangci.yml:61,64,66,69` |
| cyclop / gocognit | Complexity 15 / 20 | `citius-go-sdk/.golangci.yml:24,54` |
| exclusion presets | `comments` hides missing-doc warnings; `std-error-handling` hides unchecked-error reports for Close/Flush/print-style calls | `citius-go-sdk/.golangci.yml:75,78` |
| test exclusions | cyclop, errcheck, forbidigo, gosec, gocognit skip `_test.go` | `citius-go-sdk/.golangci.yml:80,86` |
| path exclusions | `gen`, `vendor`, `examples` are not linted | `citius-go-sdk/.golangci.yml:88,92` |

The depguard comment explains that core layering rules were dropped (`:27`).
Lint passes although exported methods such as `crypto.(*Client).Encrypt` have no doc comment
(`citius-go-sdk/client/crypto/client.go:72`). Doc comments are review-only.

## Tests and gaps

Client tests live beside packages. They start fake gRPC servers on ephemeral ports,
capture requests and use t.Run/testify (`citius-go-sdk/client/crypto/crypto_test.go:48,129,155,224`).
Crypto auth tests exercise token injection, TLS and mTLS
(`citius-go-sdk/client/crypto/crypto_auth_test.go:186,255,443`).
The mTLS helper binds fixed `localhost:50051` (`:159`); it can clash with local services.
Dial tests cover partial mTLS pairs, bad timeouts, missing server name and bad TLS versions
(`citius-go-sdk/client/internal/dial/dial_test.go:16,22,29`).
Scope tests check that every SDK scope maps to an API enum and back
(`citius-go-sdk/client/common/scope/scope_test.go:17,24`).
`client/internal/errors` has no tests.
No live-server, KAT, cross-language conformance, generated-drift or API-coverage test exists.

## Example modules

`examples/mtls` and `examples/reference_implementation/client` are separate modules with a `replace` to the repo.
CI does not build them and lint excludes them. Measured read-only builds pass:

- `GOWORK=off GOFLAGS=-mod=readonly go -C examples/mtls build -o /dev/null ./...` — pass.
- `GOWORK=off GOFLAGS=-mod=readonly go -C examples/reference_implementation/client build -o /dev/null ./...` — pass.

They were not run against a server. They use `log.Fatalf` in `main`, which is allowed there.