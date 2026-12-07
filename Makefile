.PHONY: all web build test lint run dev clean tools
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X github.com/brandonatecho/sbom-hub/internal/version.Version=$(VERSION)

all: web build

web:            ## build the UI into internal/server/dist (embedded by the Go binary)
	cd web && pnpm install --frozen-lockfile && pnpm build

build:          ## build the binary (run `make web` first for the UI)
	go build -trimpath -ldflags "$(LDFLAGS)" -o dist/sbom-hub ./cmd/sbom-hub

test:
	go test -race -count=1 ./...
	cd web && pnpm lint && pnpm test

lint:
	golangci-lint run

run: build
	./dist/sbom-hub serve

dev:            ## UI on :5173 with API proxy to a locally running `sbom-hub serve`
	cd web && pnpm dev

clean:
	rm -rf dist web/node_modules
