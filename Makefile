.PHONY: proto-update-api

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

sdk: ## Generate the .pb.go files from the .proto files in proto/
	@echo "Generating protobuf files..."
	@cd proto && buf dep update && buf generate
	@echo "Done"

clean: ## Delete all the generated files in gen/
	@echo "Cleaning generated files..."
	@rm -rf gen
	@echo "Done"

API_REPO_URL := git@github.ibm.com:citius/api.git
PROTO_PACKAGES := messages,services,types
PROTO_FOLDER := proto
TMP_DIR_PROTO := tmp_proto
MODULE := github.ibm.com/citius/go-sdk

proto-update-api: ## Update the API proto definitions to match the latest version of the API specification (as defined by the main branch of the API repo)
	@bash scripts/update_api_proto.sh "$(API_REPO_URL)" "$(MODULE)" "$(PROTO_PACKAGES)" "$(PROTO_FOLDER)" "$(TMP_DIR_PROTO)"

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

lint: lint-go lint-proto ## Run all linters (Go + proto)

lint-go: ## Run golangci-lint on internal/...
	golangci-lint run ./client/...

lint-proto: ## Run 'buf lint' on the proto tree
	cd proto && buf lint
	@echo "buf lint passed"

# ---------------------------------------------------------------------------
# Formatting
# ---------------------------------------------------------------------------
fmt: ## Format Go source (gofmt + goimports)
	gofmt -w .
	goimports -w .

# ---------------------------------------------------------------------------
# CI gate — MUST pass before merge
# ---------------------------------------------------------------------------
ci: _hooks-check lint test-race  ## CI entry point: lint + test-race 

# Warn (not fail) if the git hooks have not been installed in this clone.
_hooks-check:
	@if [ "$$(git config core.hooksPath 2>/dev/null)" != ".githooks" ]; then \
	    echo " Git hooks not installed. Run 'make hooks' to block bad pushes."; \
	fi

# ---------------------------------------------------------------------------
# Git hooks — run once after cloning
# ---------------------------------------------------------------------------
hooks: ## Install .githooks/ as the local git hooks directory (run once per clone)
	git config core.hooksPath .githooks
	@echo "Git hooks installed from .githooks/"
