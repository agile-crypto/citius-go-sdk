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