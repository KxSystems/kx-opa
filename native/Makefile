# kx.opa native binding — build the Go c-shared lib + the KDB-X binary module `kx.opa.native`.
#   make               # build both libs into lib/<arch>/
#   make install       # lay them out as shipped: <INSTALL_DIR>/kx/opa/native/
#   make sbom          # write the native layer's CycloneDX SBOM: lib/<arch>/sbom.cdx.json
#   make test-policies # opa test --bundle policies/bloomberg
#   make test-go       # go vet + go test for the engine (go/*_test.go), no q needed
#   make clean
#
# Two-stage build: (1) Go -buildmode=c-shared -> libkxopa.<ext> (+ libkxopa.h);
# (2) cc the C layer (c/kxopa_mod.c, which exports the framework's `kexport`)
# against k.h + libkxopa -> init.$(PLATFORM).so. `use`kx.opa.native`` loads the
# latter; the former is found beside it through its own @loader_path / $ORIGIN
# install name, so nothing needs DYLD_LIBRARY_PATH.
#
# No GOEXPERIMENT pin. Go >= 1.27 builds with encoding/json v2, and OPA >= 1.19 requires it, so the
# embedded engine marshals with v2. The in-process residual is what the DACS translator parses; the
# integration suite (tests/test-integration.q) checks that it still translates to the oracle's answer.
#
# The kdb+ C-API symbols (kpn/krr/kC/dl/xD) are provided by the q process at runtime:
# macOS links -bundle -undefined dynamic_lookup; Linux q exports them.
#
# A sibling Makefile fragment, native-dev.mk, adds development-only test targets (unit/integration/
# memory/latency suites) when present one level above this tree's own parent -- see the `-include` at
# the bottom of this file. `all`/`install`/`dev-install`/`test-policies` need nothing outside this tree.

UNAME_S := $(shell uname -s)
UNAME_M := $(shell uname -m)
EXT := so
ifeq ($(UNAME_S),Darwin)
  ARCH := m64
  MOD_LDFLAGS := -bundle -undefined dynamic_lookup
else
  ifeq ($(UNAME_M),aarch64)
    ARCH := l64arm
  else
    ARCH := l64
  endif
  MOD_LDFLAGS := -shared -Wl,-rpath,'$$ORIGIN'
endif

# The module framework's platform id (OS l/m/w + CPU i/a + 64), as used by `use` to find
# <module>/init.$(PLATFORM).so and by the recipe tests. Distinct from .z.o's l64/m64 above.
PLATFORM := $(if $(findstring Darwin,$(UNAME_S)),m,l)$(if $(filter x86_64,$(UNAME_M)),i,a)64

LIBDIR := lib/$(ARCH)
MODSO  := init.$(PLATFORM).$(EXT)

# `make install` lays the binaries out the way the module is shipped -- kx.opa.core and kx.opa.auth
# are PEERS (each its own directory under kx/opa/), kx.opa.native a sibling of both:
#   <INSTALL_DIR>/kx/opa/core/init.q                  (module kx.opa.core — the wrapper)
#   <INSTALL_DIR>/kx/opa/native/init.$(PLATFORM).so   (module kx.opa.native — kexport)
#   <INSTALL_DIR>/kx/opa/native/libkxopa.so           (the Go c-shared lib, beside it)
#   <INSTALL_DIR>/kx/opa/auth/init.q                  (module kx.opa.auth — the seam provider)
#   <INSTALL_DIR>/kx/opa/{LICENSE,THIRD_PARTY_NOTICES} (project and linked-code redistribution terms)
#   <INSTALL_DIR>/kx/opa/sbom.cdx.json                (what the native layer links, made by gen-sbom.sh)
# With no INSTALL_DIR that is the repo's own modules/ dir, so the dev tree IS the installed
# layout; the rattler-build recipe passes INSTALL_DIR=$PREFIX/lib/q/mod.
INSTALL_DIR ?= $(REPO)/modules
MODDIR = $(INSTALL_DIR)/kx/opa
# q's k.h, pinned to KxSystems/kdb at its last change to k.h (2025-10-08), with its hash: the recipe's source
# entry names the same file, so every build compiles the same header.
KHURL    := https://raw.githubusercontent.com/KxSystems/kdb/d1e34430725ae3468e1e6e009c43540440947897/c/c/k.h
KHSHA256 := 7da364e03c053942ab35ea52da28c6fe75dda69aba6dc25fbd7503e42a72209a
QHOME  ?= $(HOME)/.kx
# q lives at $QHOME/bin/q on a KDB-X install and at $QHOME/q on the modules tools image; fall back to
# whatever is on PATH. Override with `make Q=/path/to/q`.
Q      ?= $(firstword $(wildcard $(QHOME)/bin/q $(QHOME)/q) q)
REPO := $(abspath ..)

# REPO is public/ (this Makefile's parent) -- correct for build/install, which only ever touch this
# tree. DEV_ROOT, one level further up, is where a full dev checkout keeps its q test suites and the
# rest of its policy packs; a standalone public checkout has nothing there. dev-install and
# test-policies use it (guarded); native-dev.mk's targets use it throughout.
DEV_ROOT := $(abspath ../..)

# The DEV layout the q test harnesses load from. Deliberately NOT INSTALL_DIR: a build flow that
# exports INSTALL_DIR as an environment variable would otherwise send `make test` to install there
# and leave modules/kx/opa/native/ empty. Tests always install here.
DEV_MODDIR := $(REPO)/modules/kx/opa

all: $(LIBDIR)/$(MODSO)

# The SBOM, made from the built binary by gen-sbom.sh: the Go modules and standard library linked into
# libkxopa, and k.h. Its version is the package's when rattler-build sets PKG_VERSION, and "dev" otherwise.
# Always rewritten: it's cheap, and SBOM_VERSION isn't a file make can see change.
SBOM         := $(LIBDIR)/sbom.cdx.json
SBOM_VERSION  = $(or $(PKG_VERSION),dev)
sbom: $(LIBDIR)/$(MODSO) c/k.h
	bash gen-sbom.sh $(LIBDIR)/libkxopa.$(EXT) c/k.h $(SBOM_VERSION) $(SBOM)

# dev-install: the binaries into the repo's own modules/ tree, so the dev tree IS the installed layout
# and `use`kx.opa.native`` resolves with QPATH=$(REPO)/modules. Independent of INSTALL_DIR (see above).
dev-install: all
	mkdir -p $(DEV_MODDIR)/native
	# Replace, never overwrite: on macOS a signed binary rewritten in place keeps a stale signature and the
	# next dlopen is SIGKILLed (exit 137). A fresh inode loads.
	rm -f $(DEV_MODDIR)/native/libkxopa.$(EXT) $(DEV_MODDIR)/native/$(MODSO)
	cp $(LIBDIR)/libkxopa.$(EXT) $(LIBDIR)/$(MODSO) $(DEV_MODDIR)/native/
	@echo "dev-installed kx.opa ($(PLATFORM)) -> $(DEV_MODDIR)"

install: all sbom
	mkdir -p $(MODDIR)/native
	# Replace, never overwrite: on macOS a signed binary rewritten in place keeps a stale signature and the
	# next dlopen is SIGKILLed (exit 137). A fresh inode loads.
	rm -f $(MODDIR)/native/libkxopa.$(EXT) $(MODDIR)/native/$(MODSO)
	cp $(LIBDIR)/libkxopa.$(EXT) $(LIBDIR)/$(MODSO) $(MODDIR)/native/
	@if [ "$(abspath $(INSTALL_DIR))" != "$(abspath $(REPO)/modules)" ]; then \
	  cp $(REPO)/modules/kx/opa/README.md $(REPO)/LICENSE $(REPO)/THIRD_PARTY_NOTICES $(SBOM) $(MODDIR)/; \
	  mkdir -p $(MODDIR)/core; \
	  cp $(REPO)/modules/kx/opa/core/init.q $(REPO)/modules/kx/opa/core/README.md $(MODDIR)/core/; \
	  mkdir -p $(MODDIR)/auth; \
	  cp $(REPO)/modules/kx/opa/auth/init.q $(REPO)/modules/kx/opa/auth/README.md $(MODDIR)/auth/; fi
	@echo "installed kx.opa + kx.opa.auth ($(PLATFORM)) -> $(MODDIR)"

$(LIBDIR):
	mkdir -p $(LIBDIR)

# Downloaded to a temporary name and checked before it becomes c/k.h, so a bad download never sticks.
c/k.h:
	curl -fsSL --connect-timeout 20 --max-time 120 --retry 3 $(KHURL) -o c/k.h.part
	@got="$$( (sha256sum c/k.h.part 2>/dev/null || shasum -a 256 c/k.h.part) | cut -d' ' -f1)"; \
	  test "$$got" = "$(KHSHA256)" || { echo "k.h's SHA-256 is $$got, not $(KHSHA256)" >&2; exit 1; }
	mv c/k.h.part c/k.h

$(LIBDIR)/libkxopa.$(EXT): $(wildcard go/*.go) go/go.mod | $(LIBDIR)
	cd go && CGO_ENABLED=1 go build -buildmode=c-shared -o ../$(LIBDIR)/libkxopa.$(EXT) .
ifeq ($(UNAME_S),Darwin)
	install_name_tool -id @loader_path/libkxopa.$(EXT) $(LIBDIR)/libkxopa.$(EXT)
endif

$(LIBDIR)/$(MODSO): c/kxopa_mod.c c/k.h $(LIBDIR)/libkxopa.$(EXT)
	cc $(MOD_LDFLAGS) -fPIC -O2 -Ic -I$(LIBDIR) \
	  -o $(LIBDIR)/$(MODSO) c/kxopa_mod.c -L$(LIBDIR) -lkxopa

# Go unit tests for the engine (registry/decide/partial/envelope). Needs only the Go toolchain;
# same GOEXPERIMENT pin as the build, so the envelopes tested are the envelopes shipped.
test-go:
	cd go && CGO_ENABLED=1 go vet ./... && CGO_ENABLED=1 go test -count=1 ./...

check-third-party-notices: $(LIBDIR)/libkxopa.$(EXT)
	./check-third-party-notices.sh $(LIBDIR)/libkxopa.$(EXT) $(REPO)/THIRD_PARTY_NOTICES $(REPO)/LICENSE

# Rego unit tests. Each pack is its own bundle (a .manifest declaring its data roots), so the packs
# are loaded with --bundle rather than as one prefixed directory tree. `bloomberg` ships in this
# tree; a full dev checkout's other policy packs are added when DEV_ROOT/policies is present.
POLICY_BUNDLES_PUBLIC = $(REPO)/policies/bloomberg
test-policies:
	@bundles="$(POLICY_BUNDLES_PUBLIC)"; \
	if [ -d $(DEV_ROOT)/policies ]; then \
	  bundles="$$bundles $(DEV_ROOT)/policies/dacs $(DEV_ROOT)/policies/agent-identity $(DEV_ROOT)/policies/output-contamination $(DEV_ROOT)/policies/onetick"; \
	fi; \
	opa test --bundle $$bundles

clean:
	rm -rf lib c/k.h $(REPO)/modules/kx/opa/native

.PHONY: all sbom install dev-install check-third-party-notices test-policies test-go clean

-include $(DEV_ROOT)/native-dev.mk
