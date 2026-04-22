sdk:
	@echo "Generating protobuf files..."
	@cd proto && buf dep update && buf generate
	@echo "Done"

clean:
	@echo "Cleaning generated files..."
	@rm -rf gen
	@echo "Done"