
.PHONY: help
.PHONY: test test-race test-cover vet lint lint-go fmt

# Default goal: print help when `make` is run with no arguments.
.DEFAULT_GOAL := help

# ---------------------------------------------------------------------------
# Help — auto-generated from `## ` comments next to each target
# ---------------------------------------------------------------------------
help: ## Show this help (list all available targets)
	@printf "\n\033[1mUsage:\033[0m make <target> [VAR=value ...]\n\n"
	@printf "\033[1mTargets:\033[0m\n"
	@awk 'BEGIN {FS = ":.*##"} \
	     /^[a-zA-Z_-]+:.*##/ { printf "  \033[36m%-14s\033[0m %s\n", $$1, $$2 }' \
	     $(MAKEFILE_LIST)

# ---------------------------------------------------------------------------
# Test
# ---------------------------------------------------------------------------
test: ## Run all unit tests (no race detector)
	go test ./client/... -count=1

test-race: ## Run all unit tests with the race detector
	go test ./client/... -race -count=1

test-cover: ## Run tests and generate HTML coverage report
	go test ./client/... -coverprofile=coverage.out -count=1
	go tool cover -html=coverage.out -o coverage.html
	@echo "Coverage report: coverage.html"

# ---------------------------------------------------------------------------
# Static analysis
# ---------------------------------------------------------------------------
vet: ## Run 'go vet' on all internal packages
	go vet ./client/...

lint: lint-go ## Run all linters

lint-go: ## Run golangci-lint on internal/...
	golangci-lint run ./client/...

# ---------------------------------------------------------------------------
# Formatting
# ---------------------------------------------------------------------------
fmt: ## Format Go source (gofmt + goimports)
	gofmt -w .
	goimports -w .
