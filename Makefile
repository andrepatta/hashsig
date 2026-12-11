# hashsig — top-level make targets.
#
# Go commands run from the go/ subdirectory.

.PHONY: all test vet lint build vectors check tidy clean help

GO          := go
GO_DIR      := go
GOLANGCI    := golangci-lint

all: build

help:
	@echo "Targets:"
	@echo "  build     cd go && go build ./..."
	@echo "  test      cd go && go test ./..."
	@echo "  vet       cd go && go vet ./..."
	@echo "  lint      cd go && golangci-lint run ./..."
	@echo "  tidy      cd go && go mod tidy"
	@echo "  vectors   regenerate test-vectors/*.json from the BIP reference implementation"
	@echo "  check     re-run Go tests against committed vectors"
	@echo "  clean     remove build artifacts"

build:
	cd $(GO_DIR) && $(GO) build ./...

test:
	cd $(GO_DIR) && $(GO) test ./...

vet:
	cd $(GO_DIR) && $(GO) vet ./...

lint:
	cd $(GO_DIR) && $(GOLANGCI) run ./...

tidy:
	cd $(GO_DIR) && $(GO) mod tidy

PYTHON      := python3

vectors:
	$(PYTHON) -I test-vectors/gen/gen_vectors.py

check:
	cd $(GO_DIR) && $(GO) test -count=1 ./...

clean:
	cd $(GO_DIR) && $(GO) clean ./...
