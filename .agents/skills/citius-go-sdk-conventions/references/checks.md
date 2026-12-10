# Checks and measured baseline

## What is actually enforced

CI is `.github/workflows/merge-gate.yml`, job `merge-gate`, on push and pull request to `main`
(`citius-go-sdk/.github/workflows/merge-gate.yml` (`on`, `jobs.merge-gate`)).
It sets up Go from `go.mod`, installs the golangci-lint version pinned in that workflow, then runs two steps
(`citius-go-sdk/.github/workflows/merge-gate.yml` (`steps["Set up Go"]`, `steps["Install golangci-lint"].with.version`)):

- `golangci-lint run ./client/...` (`steps["Lint client"].run`)
- `go test ./client/... -race -count=1` (`steps["Run client tests"].run`)

Nothing else runs in CI: no vet, no example builds, no Buf, no coverage, no secret scan.
There is no `.githooks/`, pre-commit config or `make ci`/`make hooks` target.
Branch protection and required status checks are not visible in the repository; treat them as unverified.
Core/server golden-rule enforcement must not be copied into the SDK's Enforced column.

## Exact Makefile targets

Run from the repository root with Go on PATH. `make` alone prints help (`citius-go-sdk/Makefile`).

| Target | Exact recipe / scope | Evidence | Audit result |
|---|---|---|---|
| `make test` | `go test ./client/... -count=1` | `citius-go-sdk/Makefile` (target `test`) | Pass |
| `make test-race` | `go test ./client/... -race -count=1` (same as CI) | `citius-go-sdk/Makefile` (target `test-race`) | Not run: no C compiler here |
| `make test-cover` | `go test ./client/... -coverprofile=coverage.out -count=1`; `go tool cover -html=...` | `citius-go-sdk/Makefile` (target `test-cover`) | Not run; writes untracked files at the root |
| `make vet` | `go vet ./client/...` | `citius-go-sdk/Makefile` (target `vet`) | Pass |
| `make lint`, `make lint-go` | `golangci-lint run ./client/...` (same as CI) | `citius-go-sdk/Makefile` (targets `lint`, `lint-go`) | Pass, 0 issues |
| `make fmt` | `gofmt -w .`; `goimports -w .` | `citius-go-sdk/Makefile` (target `fmt`) | Not run; rewrites files |

Use `GOWORK=off GOFLAGS=-mod=readonly` locally to prevent accidental module changes.
Measured with the Go version in go.mod and the golangci-lint version pinned in the workflow.
Race detection needs cgo and a C compiler; CI runs on `ubuntu-latest` (`citius-go-sdk/.github/workflows/merge-gate.yml` (`jobs.merge-gate.runs-on`)).
The Makefile help text says "internal packages" but every recipe targets `./client/...` (`citius-go-sdk/Makefile` (targets `vet`, `lint-go`)).

## Effective lint configuration

`.golangci.yml` is version 2 with `default: none` and `modules-download-mode: readonly` (`citius-go-sdk/.golangci.yml` (`version`, `run.modules-download-mode`, `linters.default`)).
Enabled linters (`citius-go-sdk/.golangci.yml` (`linters.enable`)): cyclop, depguard, errcheck, errorlint, exhaustive, forbidigo, gocognit, gosec,
govet (enable-all except fieldalignment), ineffassign, misspell, nilerr, revive, staticcheck, unused.
Formatters: gofmt and goimports (`citius-go-sdk/.golangci.yml` (`formatters.enable`)).

| Setting | What it enforces | Evidence |
|---|---|---|
| depguard `no-test-deps-in-prod` | No testify outside `_test.go` | `citius-go-sdk/.golangci.yml` (`depguard.rules.no-test-deps-in-prod`, `rules.no-test-deps-in-prod.deny`) |
| forbidigo | No `fmt.Print*`, `os.Exit`, `log.Fatal*`/`log.Panic*` | `citius-go-sdk/.golangci.yml` (`settings.forbidigo.forbid`) |
| revive | exported, var-naming, receiver-naming, deep-exit, dot-imports, lowercase import aliases, snake_case file names | `citius-go-sdk/.golangci.yml` (`settings.revive.rules["exported"]`, `settings.revive.rules["deep-exit"]`, `settings.revive.rules["import-alias-naming"]`, `settings.revive.rules["filename-format"]`) |
| cyclop / gocognit | Complexity limits set in config | `citius-go-sdk/.golangci.yml` (`settings.cyclop.max-complexity`, `settings.gocognit.min-complexity`) |
| exclusion presets | `comments` hides missing-doc warnings; `std-error-handling` hides unchecked-error reports for Close/Flush/print-style calls | `citius-go-sdk/.golangci.yml` (`linters.exclusions.presets`) |
| test exclusions | cyclop, errcheck, forbidigo, gosec, gocognit skip `_test.go` | `citius-go-sdk/.golangci.yml` (`linters.exclusions.rules`, `exclusions.rules.path`) |
| path exclusions | `gen`, `vendor`, `examples` are not linted | `citius-go-sdk/.golangci.yml` (`linters.exclusions.paths`) |

The depguard comment explains that core layering rules were dropped (`citius-go-sdk/.golangci.yml` (`settings.depguard.rules`)).
Lint passes although exported methods such as `crypto.(*Client).Encrypt` have no doc comment
(`citius-go-sdk/client/crypto/client.go` (`Client.Encrypt`)). Doc comments are review-only.

## Tests and gaps

Client tests live beside packages. They start fake gRPC servers on ephemeral ports,
capture requests and use t.Run/testify (`citius-go-sdk/client/crypto/crypto_test.go` (`startServer`, `TestEncrypt`)).
Crypto auth tests exercise token injection, TLS and mTLS
(`citius-go-sdk/client/crypto/crypto_auth_test.go` (`TestTokenInjection`, `TestTLS`, `TestMutualTLS`)).
The mTLS helper binds fixed `localhost` (`localhost`); it can clash with local services.
Dial tests cover partial mTLS pairs, bad timeouts, missing server name and bad TLS versions
(`citius-go-sdk/client/internal/dial/dial_test.go` (`TestConnect_InvalidConfig`)).
Scope tests check that every SDK scope maps to an API enum and back
(`citius-go-sdk/client/common/scope/scope_test.go` (`TestScope_AllScopesHaveAProtoRepresentation`, `TestScope_AllScopesCanBeObtainedFormSomeProtoScope`)).
`client/internal/errors` has no tests.
No live-server, KAT, cross-language conformance, generated-drift or API-coverage test exists.

## Example modules

`examples/mtls` and `examples/reference_implementation/client` are separate modules with a `replace` to the repo.
CI does not build them and lint excludes them. Measured read-only builds pass:

- `GOWORK=off GOFLAGS=-mod=readonly go -C examples/mtls build -o /dev/null ./...` — pass.
- `GOWORK=off GOFLAGS=-mod=readonly go -C examples/reference_implementation/client build -o /dev/null ./...` — pass.

They were not run against a server. They use `log.Fatalf` in `main`, which is allowed there.