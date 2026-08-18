# Set the shell to bash always
SHELL := /bin/bash

REPO ?= ghcr.io/krateo-platformops/identity-lifecycle
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)

.PHONY: help
help: ## print this help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "\033[36m%-14s\033[0m %s\n", $$1, $$2}'

.PHONY: generate
generate: ## generate deepcopy methodsets and CRD manifests
	cd apis && go generate -tags generate ./...

.PHONY: build
build: ## build all packages
	go build ./...

.PHONY: test
test: ## run unit tests
	go test -race -cover ./...

.PHONY: lint
lint: ## run go vet
	go vet ./...

.PHONY: image
image: ## build the container image
	docker build -t $(REPO):$(VERSION) .

.PHONY: run
run: ## run the controller locally against the current kubeconfig
	go run main.go -debug
