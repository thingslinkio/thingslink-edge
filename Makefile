BINARY := thingslink-edge
VERSION ?= 0.4.0
COMMIT ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
BUILD_TIME ?= $(shell date -u +"%Y-%m-%dT%H:%M:%SZ")
MAX_BINARY_BYTES ?= 33554432
LDFLAGS := -s -w -X github.com/thingslinkio/thingslink-edge/internal/app.Version=$(VERSION) \
	-X github.com/thingslinkio/thingslink-edge/internal/app.Commit=$(COMMIT) \
	-X github.com/thingslinkio/thingslink-edge/internal/app.BuildTime=$(BUILD_TIME)

.PHONY: test test-nocgo build cross-build release-artifacts check-licenses vet fmt clean

test:
	go test -race -count=1 ./...

test-nocgo:
	CGO_ENABLED=0 go test -count=1 ./...

vet:
	CGO_ENABLED=0 go vet ./...

fmt:
	gofmt -s -w .

check-licenses:
	@bash scripts/check-licenses.sh

build:
	@mkdir -p bin
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/$(BINARY) ./cmd/thingslink-edge

cross-build:
	@mkdir -p dist
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/$(BINARY)-linux-amd64 ./cmd/thingslink-edge
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/$(BINARY)-linux-arm64 ./cmd/thingslink-edge
	CGO_ENABLED=0 GOOS=linux GOARCH=arm GOARM=7 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/$(BINARY)-linux-armv7 ./cmd/thingslink-edge

release-artifacts: vet check-licenses cross-build
	@set -eu; \
	for f in dist/$(BINARY)-linux-amd64 dist/$(BINARY)-linux-arm64 dist/$(BINARY)-linux-armv7; do \
		sz=$$(wc -c < "$$f" | tr -d ' '); \
		echo "$$f: $$sz bytes"; \
		if [ "$$sz" -gt "$(MAX_BINARY_BYTES)" ]; then \
			echo "ERROR: $$f exceeds $(MAX_BINARY_BYTES) bytes limit ($$sz)" >&2; \
			exit 1; \
		fi; \
	done; \
	if command -v sha256sum >/dev/null 2>&1; then \
		(cd dist && sha256sum $(BINARY)-linux-amd64 $(BINARY)-linux-arm64 $(BINARY)-linux-armv7 > SHA256SUMS); \
	else \
		(cd dist && shasum -a 256 $(BINARY)-linux-amd64 $(BINARY)-linux-arm64 $(BINARY)-linux-armv7 > SHA256SUMS); \
	fi; \
	cat dist/SHA256SUMS

clean:
	rm -rf bin dist
