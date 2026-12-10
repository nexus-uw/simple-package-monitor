# Simple package monitor. CGO stays off so the binaries are static and the
# agent does not link a C library.
GO ?= go
# vX.Y.Z on this commit, otherwise 0.0.0-dev+<sha>. See docs/versioning.md.
VERSION ?= $(shell sh scripts/version.sh)
GOOS ?= linux
LDFLAGS := -s -w -X github.com/nexus-uw/simple-package-monitor/internal/buildinfo.Version=$(VERSION)

.PHONY: all build build-agent build-server deb test vet clean

all: build

build: build-agent build-server

build-agent:
	CGO_ENABLED=0 GOOS=$(GOOS) $(if $(GOARCH),GOARCH=$(GOARCH),) $(GO) build -trimpath -ldflags '$(LDFLAGS)' -o bin/spm-agent ./cmd/spm-agent

build-server:
	CGO_ENABLED=0 GOOS=$(GOOS) $(if $(GOARCH),GOARCH=$(GOARCH),) $(GO) build -trimpath -ldflags '$(LDFLAGS)' -o bin/spm-server ./cmd/spm-server

# dpkg-deb packages for amd64 and arm64. Restores a host-arch agent binary.
deb:
	$(MAKE) build-agent GOARCH=amd64
	VERSION=$(VERSION) bash scripts/build-deb.sh amd64
	$(MAKE) build-agent GOARCH=arm64
	VERSION=$(VERSION) bash scripts/build-deb.sh arm64
	$(MAKE) build-agent

test:
	$(GO) test ./...

vet:
	$(GO) vet ./...

clean:
	rm -rf bin
