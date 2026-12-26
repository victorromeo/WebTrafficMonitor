# Web Traffic Monitor. Run "make help" for the list of targets.
# Needs Go 1.24 or later. "make dist" also needs tar and zip.

GO       ?= go
PKG      ?= ./...
RUN      ?=
FUZZTIME ?= 15s

# Never download anything: the program has no dependencies outside Go itself.
export GOPROXY     := off
export GOTOOLCHAIN := local

BIN       := wtm$(shell $(GO) env GOEXE)
PLATFORMS := windows-amd64 darwin-arm64 darwin-amd64 linux-amd64 linux-arm64
TESTFLAGS := $(if $(RUN),-run '$(RUN)')

.DEFAULT_GOAL := all
.PHONY: all help build test race fuzz bench fmt vet check demo dist clean $(PLATFORMS:%=dist-%)

all: build test ## Build the program and run the tests (the default)

help: ## Show this list
	@awk -F ':.*## ' '/^[a-z-]+:.*## / { printf "  make %-7s %s\n", $$1, $$2 }' Makefile

build: ## Build the program for this computer
	$(GO) build -trimpath -o $(BIN) .

test: ## Run the tests; narrow with PKG=./engine or RUN=TestListHistory
	$(GO) test $(TESTFLAGS) $(PKG)

race: ## Run the tests with the race detector (slow, needs a C compiler)
	CGO_ENABLED=1 $(GO) test -race $(TESTFLAGS) $(PKG)

fuzz: ## Feed random input to the log and country file readers
	$(GO) test ./parse -run '^$$' -fuzz FuzzParse -fuzztime $(FUZZTIME)
	$(GO) test ./geo -run '^$$' -fuzz FuzzMMDB -fuzztime $(FUZZTIME)

bench: ## Measure speed
	$(GO) test -run '^$$' -bench . $(PKG)

fmt: ## Format the code
	$(GO) fmt ./...

vet: ## Look for formatting problems and likely mistakes
	@l=$$(gofmt -l .); if [ -n "$$l" ]; then echo "Run 'make fmt' for:"; echo "$$l"; exit 1; fi
	$(GO) vet ./...

check: vet build test ## Everything to run before a commit

demo: build ## Start the dashboard with simulated traffic
	./$(BIN) demo

dist: $(PLATFORMS:%=dist-%) ## Build the packages for Windows, macOS and Linux in dist/

$(PLATFORMS:%=dist-%): dist-%:
	mkdir -p dist/wtm-$*
	CGO_ENABLED=0 GOOS=$(word 1,$(subst -, ,$*)) GOARCH=$(word 2,$(subst -, ,$*)) \
		$(GO) build -trimpath -ldflags "-s -w" -o dist/wtm-$*/wtm$(if $(findstring windows,$*),.exe) .
	cp README.md THIRD-PARTY.md LICENSE $(if $(findstring linux,$*),wtm.service) dist/wtm-$*/
	cd dist && $(if $(findstring windows,$*),zip -qr -FS wtm-$*.zip wtm-$*,tar czf wtm-$*.tar.gz wtm-$*)

clean: ## Remove what was built
	rm -rf dist wtm wtm.exe
