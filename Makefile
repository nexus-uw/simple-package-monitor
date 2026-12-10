# Simple package monitor. CGO stays off so the binaries are static and the
# agent does not link a C library.
GO ?= go
VERSION ?= 0.1.0
GOOS ?= linux
LDFLAGS := -s -w -X github.com/nexus-uw/simple-package-monitor/internal/buildinfo.Version=$(VERSION)

.PHONY: all build build-agent build-server test vet clean

all: build

build: build-agent build-server

build-agent:
	CGO_ENABLED=0 GOOS=$(GOOS) $(if $(GOARCH),GOARCH=$(GOARCH),) $(GO) build -trimpath -ldflags '$(LDFLAGS)' -o bin/spm-agent ./cmd/spm-agent

build-server:
	CGO_ENABLED=0 GOOS=$(GOOS) $(if $(GOARCH),GOARCH=$(GOARCH),) $(GO) build -trimpath -ldflags '$(LDFLAGS)' -o bin/spm-server ./cmd/spm-server

test:
	$(GO) test ./...

vet:
	$(GO) vet ./...

clean:
	rm -rf bin
