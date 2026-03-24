openapi-v3:
	@echo "Generating protobuf stubs..."
	@buf generate
	@echo "Converting Swagger v2 to OpenAPI v3..."
	@npx swagger2openapi ../gen/openapi/crypto_service_v2.swagger.yaml -o ../gen/openapi/crypto_service_v3.yaml
	@echo "Stripping service prefixes from operation IDs..."
	@services="StreamingCryptoService KeyManagementService KeyEstablishmentService CryptoPolicyService ProviderService AlgorithmDiscoveryService"; \
	for value in $$services; do \
		yq -i "(.paths[][].operationId) |= sub(\"$${value}_\"; \"\")" ../gen/openapi/crypto_service_v3.yaml; \
	done
	@echo "Validating OpenAPI v3 specification..."
	@output=$$(npx oas-validate ../gen/openapi/crypto_service_v3.yaml 2>&1); \
	if [ $$? -eq 0 ]; then \
		echo "Validation passed"; \
	else \
		echo "\033[0;31mValidation failed:\033[0m"; \
		echo "$$output"; \
		exit 1; \
	fi
	@echo "Done - OpenAPI v3 specification generated: ../gen/openapi/crypto_service_v3.yaml"

openapi-v3-clean:
	@echo "Cleaning generated OpenAPI v3 specification..."
	@rm -f ../gen/openapi/crypto_service_v3.yaml
	@echo "Done - OpenAPI v3 specification removed: ../gen/openapi/crypto_service_v3.yaml"

openapi-v3-gen: openapi-v3
	@echo "Generating Go code from OpenAPI v3 specification..."
	@go generate ../api
	@echo "Done - Go code generated in api/ directory"