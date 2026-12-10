GO ?= go
TOOL = $(GO) tool -modfile=.ci/tools/go.mod

default: help

build: ## [CI] Build the commands into the repository root
	@echo "make: Building..."
	@$(GO) build -o . ./cmd/...

ci: build fmt-check fix-check tidy-check vet lint test vuln ## Run every check CI runs

fix: ## Apply go fix and modernize
	@echo "make: Applying go fix..."
	@$(GO) fix ./...
	@echo "make: Applying modernize..."
	@$(TOOL) modernize -fix ./...

fix-check: ## [CI] Check go fix and modernize
	@echo "make: Checking go fix..."
	@$(GO) fix -diff ./... || { echo "make: To fix, run: make fix"; exit 1; }
	@echo "make: Checking modernize..."
	@$(TOOL) modernize ./... || { echo "make: To fix, run: make fix"; exit 1; }

fmt: ## Apply gofmt
	@echo "make: Applying gofmt..."
	@gofmt -w .

fmt-check: ## [CI] Check gofmt
	@echo "make: Checking gofmt..."
	@files=$$(gofmt -l .) || exit $$?; \
	if [ -n "$$files" ]; then \
		echo "make: Files need gofmt:"; echo "$$files"; \
		echo "make: To fix, run: make fmt"; exit 1; \
	fi

help: ## Display this help
	@grep -h -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "\033[36m%-12s\033[0m %s\n", $$1, $$2}'

lint: ## [CI] Run golangci-lint (gosec, depguard, and the standard set)
	@echo "make: Running golangci-lint..."
	@$(TOOL) golangci-lint run ./...

test: ## [CI] Run go test
	@echo "make: Running tests..."
	@$(GO) test -count=1 ./...

tidy: ## Apply go mod tidy to the module and the tools module
	@echo "make: Applying go mod tidy..."
	@$(GO) mod tidy
	@cd .ci/tools && $(GO) mod tidy

tidy-check: ## [CI] Check go mod tidy in both modules
	@echo "make: Checking go mod tidy..."
	@$(GO) mod tidy -diff || { echo "make: To fix, run: make tidy"; exit 1; }
	@cd .ci/tools && $(GO) mod tidy -diff || { echo "make: To fix, run: make tidy"; exit 1; }

vet: ## [CI] Run go vet
	@echo "make: Running go vet..."
	@$(GO) vet ./...

vuln: ## [CI] Run govulncheck
	@echo "make: Running govulncheck..."
	@$(TOOL) govulncheck ./...

.PHONY: build ci default fix fix-check fmt fmt-check help lint test tidy tidy-check vet vuln
