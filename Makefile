# hashsig — top-level make targets.
#
# Go commands run from the go/ subdirectory; the C++ build lives in
# cpp/build (CMake).

.PHONY: all build test check vet lint tidy vectors bench clean help \
	go-build go-test go-check cpp-configure cpp-build cpp-test cpp-check cpp-bench

GO          := go
GO_DIR      := go
GOLANGCI    := golangci-lint
PYTHON      := python3
CMAKE       := cmake
CTEST       := ctest
CPP_DIR     := cpp
CPP_BUILD   := cpp/build
CMAKE_FLAGS ?=

all: build

help:
	@echo "Targets:"
	@echo "  build     build the Go module and the C++ library, tests and benchmark"
	@echo "  test      run the Go and C++ tests"
	@echo "  check     re-run the Go and C++ tests against the committed vectors, uncached"
	@echo "  vet       cd go && go vet ./..."
	@echo "  lint      cd go && golangci-lint run ./..."
	@echo "  tidy      cd go && go mod tidy"
	@echo "  vectors   regenerate test-vectors/*.json from the BIP reference implementation"
	@echo "  bench     run the Go and C++ benchmarks"
	@echo "  clean     remove build artifacts"
	@echo "  go-build go-test go-check                 Go only"
	@echo "  cpp-build cpp-test cpp-check cpp-bench    C++ only (CMAKE_FLAGS=... to configure)"

build: go-build cpp-build

test: go-test cpp-test

check: go-check cpp-check

go-build:
	cd $(GO_DIR) && $(GO) build ./...

go-test:
	cd $(GO_DIR) && $(GO) test ./...

go-check:
	cd $(GO_DIR) && $(GO) test -count=1 ./...

vet:
	cd $(GO_DIR) && $(GO) vet ./...

lint:
	cd $(GO_DIR) && $(GOLANGCI) run ./...

tidy:
	cd $(GO_DIR) && $(GO) mod tidy

cpp-configure:
	$(CMAKE) -S $(CPP_DIR) -B $(CPP_BUILD) $(CMAKE_FLAGS)

cpp-build: cpp-configure
	$(CMAKE) --build $(CPP_BUILD) --parallel

cpp-test: cpp-build
	$(CTEST) --test-dir $(CPP_BUILD) --output-on-failure

# The C++ tests have no result cache; check re-runs them like test.
cpp-check: cpp-test

cpp-bench: cpp-build
	$(CPP_BUILD)/hashsig_bench

bench: cpp-bench
	cd $(GO_DIR) && $(GO) test -run '^$$' -bench . ./shrincs/

vectors:
	$(PYTHON) -I test-vectors/gen/gen_vectors.py

clean:
	cd $(GO_DIR) && $(GO) clean ./...
	rm -rf $(CPP_BUILD)
