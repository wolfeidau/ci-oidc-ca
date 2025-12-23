.PHONY: build test lint lint-fix clean help e2e

# Build variables
BINARY_NAME=ci-oidc-ca
BUILD_DIR=bin
CMD_DIR=./cmd/server

# Go parameters
GOCMD=go
GOBUILD=$(GOCMD) build
GOTEST=$(GOCMD) test
GOMOD=$(GOCMD) mod
GOLINT=golangci-lint

# Default target
.DEFAULT_GOAL := help

## help: Display this help message
help:
	@echo "Available targets:"
	@echo "  build      - Build the server binary"
	@echo "  test       - Run all tests"
	@echo "  e2e        - Run end-to-end tests (requires build tag)"
	@echo "  lint       - Run linters (golangci-lint)"
	@echo "  lint-fix   - Run linters with auto-fix"
	@echo "  clean      - Remove build artifacts"
	@echo "  tidy       - Tidy and verify module dependencies"
	@echo "  all        - Run lint, test, and build"

## build: Build the server binary
build:
	@echo "Building $(BINARY_NAME)..."
	@mkdir -p $(BUILD_DIR)
	$(GOBUILD) -o $(BUILD_DIR)/$(BINARY_NAME) $(CMD_DIR)
	@echo "Binary built: $(BUILD_DIR)/$(BINARY_NAME)"

## test: Run all tests
test:
	@echo "Running tests..."
	$(GOTEST) -v -race -coverprofile=coverage.out ./...
	@echo "Test coverage:"
	$(GOCMD) tool cover -func=coverage.out

## test-short: Run tests without race detector
test-short:
	@echo "Running tests (short)..."
	$(GOTEST) -v ./...

## lint: Run linters
lint:
	@echo "Running linters..."
	$(GOLINT) run

## lint-fix: Run linters with auto-fix
lint-fix:
	@echo "Running linters with auto-fix..."
	$(GOLINT) run --fix

## tidy: Tidy and verify module dependencies
tidy:
	@echo "Tidying module dependencies..."
	$(GOMOD) tidy
	$(GOMOD) verify

## clean: Remove build artifacts
clean:
	@echo "Cleaning build artifacts..."
	@rm -rf $(BUILD_DIR)
	@rm -f coverage.out
	@echo "Clean complete"

## all: Run lint, test, and build
all: lint test build

## check: Quick check (lint + test-short)
check: lint test-short

## e2e: Run end-to-end tests
e2e:
	@echo "Running E2E tests..."
	$(GOTEST) -tags e2e -v -timeout 2m ./test/e2e/...
