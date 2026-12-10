# PQPG: build and local checks. `make` lists the targets.
#
# Tools run at pinned versions through `go run`. The first run downloads
# them, and `make vulncheck` always needs the network: behind a proxy, set
# HTTPS_PROXY first.

GO          ?= go
BIN         ?= pqpg-linux-amd64
PKGS        := ./cmd/... ./internal/...
# Our own packages: not the copied liboqs-go bindings in internal/oqs.
OURS        := $(addsuffix /...,$(addprefix ./internal/,app bigtest crypto identity openpgp-pqc packet phantom pqkey ramdir spool)) ./cmd/...

STATICCHECK := honnef.co/go/tools/cmd/staticcheck@v0.8.2
GOSEC       := github.com/securego/gosec/v2/cmd/gosec@v2.30.0
GOVULNCHECK := golang.org/x/vuln/cmd/govulncheck@v1.10.0

# Options:
#   make fuzz FUZZTIME=30s            time per fuzz target (15 targets)
#   make test-suites SEED=123         repeat a random choice of suites
#   make test-big BIG_MIB=100         file size in MiB (default 1024)
#   make test-big BIG_TMP=/mnt/disk   where the large files go
#   make test-one PKG=./internal/packet RUN=TestMessageRoundTrip
FUZZTIME    ?= 15s
SEED        ?=
BIG_MIB     ?= 1024
# Not /tmp, which is often a RAM disk.
BIG_TMP     ?= /var/tmp
PKG         ?= $(PKGS)
RUN         ?= .

BIG_ENV      = PQPG_BIG_FILES=1 PQPG_BIG_SIZE=$(BIG_MIB)
# Large-file tests run one package at a time, in a folder of their own that
# is removed afterwards, also after a failure or Ctrl-C.
define run_big
@set -e; d=$$(mktemp -d "$(BIG_TMP)/pqpg-big.XXXXXX"); \
trap 'rm -rf "$$d"' EXIT; trap 'exit 130' INT TERM; \
TMPDIR="$$d" $(BIG_ENV) $(GO) test -count=1 -v -p 1 -timeout 60m -run '$(1)' $(2)
endef

.DEFAULT_GOAL := help

.PHONY: help
help: ## list the targets
	@awk -F ':.*## ' '/^[a-z-]+:.*## /{printf "  make %-16s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

##### Build

.PHONY: build
build: ## build the program for linux/amd64
	CGO_ENABLED=1 GOOS=linux GOARCH=amd64 $(GO) build -trimpath -o $(BIN) ./cmd/messenger

.PHONY: build-nooqs
build-nooqs: ## check that it builds without liboqs (writes no file)
	CGO_ENABLED=1 $(GO) build -tags nooqs -trimpath -o /dev/null ./cmd/messenger

##### Static checks

.PHONY: fmt-check
fmt-check: ## list files gofmt would change, and fail if there are any
	@out=$$(gofmt -l cmd internal); if [ -n "$$out" ]; then echo "$$out"; exit 1; fi

.PHONY: vet
vet: ## go vet, with and without liboqs
	$(GO) vet $(OURS)
	$(GO) vet -tags nooqs $(OURS)

.PHONY: staticcheck
staticcheck: ## staticcheck
	$(GO) run $(STATICCHECK) $(OURS)

.PHONY: gosec
gosec: ## gosec
	$(GO) run $(GOSEC) -quiet -exclude-dir=liboqs -exclude-generated -exclude=G104 ./...

.PHONY: vulncheck
vulncheck: ## known vulnerabilities in the dependencies (needs the network)
	$(GO) run $(GOVULNCHECK) $(PKGS)

.PHONY: lint
lint: fmt-check vet staticcheck ## fmt-check, vet and staticcheck

##### Tests

.PHONY: test
test: ## quick tests (-short)
	$(GO) test -short -count=1 $(PKGS)

.PHONY: test-full
test-full: ## every ordinary test, including the slow ones
	$(GO) test -count=1 -timeout 30m $(PKGS)

.PHONY: test-race
test-race: ## race detector with -short (about 5 minutes)
	$(GO) test -race -short -count=1 -timeout 20m $(PKGS)

.PHONY: test-one
test-one: ## one test: PKG=./internal/packet RUN=TestName
	$(GO) test -count=1 -v -run '$(RUN)' $(PKG)

.PHONY: test-suites
test-suites: ## random suites using every algorithm once (about 2.5 minutes)
	PQPG_ALL_SUITES=1 $(if $(SEED),PQPG_SUITES_SEED=$(SEED)) $(GO) test -count=1 -v -timeout 20m -run '^TestAllSuites$$' ./internal/packet/

.PHONY: fuzz
fuzz: ## fuzz every target in turn, FUZZTIME each (default 15s: about 5 minutes)
	@set -e; for f in $$(grep -rl '^func Fuzz' --include='*_test.go' cmd internal | sort); do \
	  for name in $$(sed -n 's/^func \(Fuzz[A-Za-z0-9_]*\)(.*/\1/p' $$f); do \
	    echo "== $$(dirname $$f) $$name"; \
	    $(GO) test -run '^$$' -fuzz "^$$name\$$" -fuzztime $(FUZZTIME) -fuzzminimizetime 2s ./$$(dirname $$f); \
	  done; \
	done

##### Large files (1 GiB by default; needs about 6 times that free in BIG_TMP)

.PHONY: test-big
test-big: ## all large-file tests
	$(call run_big,BigFiles$$,./internal/packet/ ./internal/openpgp-pqc/ ./cmd/messenger/)

.PHONY: test-big-packet
test-big-packet: ## large files: messages, vaults and signatures (Core/OQS format)
	$(call run_big,BigFiles$$,./internal/packet/)

.PHONY: test-big-pgp
test-big-pgp: ## large files: the OpenPGP engine
	$(call run_big,BigFiles$$,./internal/openpgp-pqc/)

.PHONY: test-big-cli
test-big-cli: ## large files: the command line, files and pipes
	$(call run_big,BigFiles$$,./cmd/messenger/)

##### Everything

.PHONY: check
check: lint test-race ## before a commit: lint and the race tests

.PHONY: release-check
release-check: lint build-nooqs gosec vulncheck test-race test-suites fuzz test-big build ## before a release: everything above

.PHONY: clean
clean: ## remove the built program and the test cache
	rm -f $(BIN)
	$(GO) clean -testcache
