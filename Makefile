SHELL = /bin/bash

GOBIN ?= $(shell go env GOBIN)
ifeq ($(GOBIN),)
GOBIN := $(shell go env GOPATH)/bin
endif
export PATH := $(GOBIN):$(PATH)

GOLANGCI_LINT_VERSION ?= v2.16.0
GOVULNCHECK_VERSION   ?= v1.11.0
GOSEC_VERSION         ?= v2.30.0

.PHONY: help
help: ## Show targets
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "%-15s %s\n", $$1, $$2}'

.PHONY: build
build: ## Build the CLI into bin/
	go build -trimpath -o bin/license-gen ./cmd/license-gen

.PHONY: test
test: ## Run unit tests
	go test -race ./...

.PHONY: fmt
fmt: ## Format the source
	gofmt -s -w .

.PHONY: fmt-check
fmt-check: ## Fail if the source is not formatted
	@test -z "$$(gofmt -s -l .)" || { gofmt -s -l .; exit 1; }

.PHONY: vet
vet: ## Run go vet
	go vet ./...

.PHONY: lint
lint: ## Run golangci-lint
	@command -v golangci-lint >/dev/null 2>&1 || go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION)
	golangci-lint run --config .golangci.yaml ./...

.PHONY: security-code
security-code: ## Run gosec
	@command -v gosec >/dev/null 2>&1 || go install github.com/securego/gosec/v2/cmd/gosec@$(GOSEC_VERSION)
	gosec ./...

.PHONY: vulncheck
vulncheck: ## Run govulncheck and go mod verify
	@command -v govulncheck >/dev/null 2>&1 || go install golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION)
	govulncheck ./...
	go mod verify

.PHONY: quality
quality: fmt-check vet lint security-code vulncheck test ## Full gate: format, vet, lint, gosec, govulncheck, tests
