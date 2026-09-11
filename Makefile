VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
LDFLAGS := -X github.com/ku9nov/tuf-kms/internal/cli.version=$(VERSION) \
           -X github.com/ku9nov/tuf-kms/internal/cli.commit=$(COMMIT)

.PHONY: build test lint tidy clean parity

build:
	go build -ldflags "$(LDFLAGS)" -o tuf-kms .

test:
	go test ./...

lint:
	go vet ./...
	gofmt -l .

tidy:
	go mod tidy

parity:
	TUF_KMS_XCHECK_DIR=$(CURDIR)/.xcheck go test ./internal/keys/ -run CrossCheck
	python3 testdata/verify_go_output.py $(CURDIR)/.xcheck
	rm -rf $(CURDIR)/.xcheck

clean:
	rm -f tuf-kms
	rm -rf .xcheck
