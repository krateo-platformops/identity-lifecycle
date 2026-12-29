# Set the shell to bash always
SHELL := /bin/bash

REPO ?= ghcr.io/krateo-platformops/identity-lifecycle
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)

.PHONY: help
help: ## print this help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "\033[36m%-14s\033[0m %s\n", $$1, $$2}'

.PHONY: generate
generate: ## generate deepcopy methodsets and CRD manifests (also refreshed into the identity-lifecycle-crds chart)
	cd apis && go generate -tags generate ./...
	cp crds/*.yaml helm/identity-lifecycle-crds/templates/

.PHONY: build
build: ## build all packages
	go build ./...

.PHONY: test
test: ## run unit tests
	go test -race -cover ./...

.PHONY: lint
lint: ## run go vet
	go vet ./...

.PHONY: lint-charts
lint-charts: ## helm lint and render every chart (identity-lifecycle, identity-lifecycle-crds), with CHART_VERSION set to 0.0.0
	@tmp="$$(mktemp -d)"; trap 'rm -rf "$$tmp"' EXIT; \
	  for c in helm/*/; do \
	    n="$$(basename "$$c")"; cp -R "$$c" "$$tmp/$$n"; \
	    sed -i.bak 's/CHART_VERSION/0.0.0/g' "$$tmp/$$n/Chart.yaml" "$$tmp/$$n/values.yaml"; \
	    v=""; [ "$$n" = identity-lifecycle ] && v="-f $(CURDIR)/hack/ci-values.yaml"; \
	    helm lint --strict "$$tmp/$$n" $$v && helm template "$$n" "$$tmp/$$n" $$v >/dev/null || exit 1; \
	  done

.PHONY: check-access-request-chart
check-access-request-chart: ## the AccessRequest chart objects: off by default, intake create-only, get-only Secrets
	hack/access-request-chart-check.sh

.PHONY: check-schema-global
check-schema-global: ## every closed values.schema.json declares an open `global` and renders with it injected (install-shaped)
	hack/schema-global-check.sh

.PHONY: image
image: ## build the container image
	docker build --build-arg VERSION=$(VERSION) -t $(REPO):$(VERSION) .

.PHONY: run
run: ## run the controller locally against the current kubeconfig
	go run main.go -debug
