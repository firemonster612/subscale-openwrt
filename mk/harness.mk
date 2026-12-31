# Builds the Go harness, C oracle probe and integration check binaries.
# Add overlay entries or checks without a C driver here. C drivers are discovered under test/.

PROBE_SOURCES := $(wildcard test/probe/*.c) \
                 $(filter-out $(OMIT_FILES),$(wildcard test/drive/probe_*.c) test/base/probe_utf8_nfc.c) \
                 test/base/probe_resolver_files.c test/prefs/probe_prefs.c \
                 test/cli/probe_cli_parse.c $(filter-out $(OMIT_FILES),test/cli/probe_kubeconfig.c)

$(OUT)/cprobe: $(PROBE_SOURCES) $(LIBOBJECTS) $(wildcard test/probe/*.h) test/probe/probe_ops.def test/support/probe_io.h $(BUILD_STAMP) | $(OUT)
	$(BUILD_CC) $(UTS_CPPFLAGS) $(UTS_CFLAGS) $(UTS_LDFLAGS) $(filter %.c %.o,$^) $(LDLIBS) -o $@
	$(STRIP) $@

# Integration checks: test/<dir>/<name>check.c pairs with `tsharness <name>check`,
# and links any test/<dir>/<name>check_*.c parts. Adding one needs no Makefile edit.
CHECK_SOURCES := $(filter-out $(UNIT_SOURCES),$(wildcard test/*/*check.c))
CHECKS := $(basename $(notdir $(CHECK_SOURCES)))
vpath %check.c $(sort $(dir $(CHECK_SOURCES)))
# make integration runs each of these; a check with no C program is added by name.
# harness/check_registration_test.go fails when a registered check is missing.
HARNESS_CHECKS := $(CHECKS) statecheck startupcheck

# GCC overwrites the depfile for each source in a link. Collect multipart dependencies first.
# -MP covers headers only, so also give the source prerequisites empty rules.
check_sources = $(wildcard $(filter %.c,$^))
$(OUT)/%check: %check.c $$(wildcard test/*/$$*check_*.c) $(LIBOBJECTS) $(BUILD_STAMP) | $(OUT)
	$(if $(word 2,$(check_sources)),{ $(BUILD_CC) $(UTS_CPPFLAGS) $(UTS_CFLAGS) -MM -MP -MT $@ $(check_sources) && printf '%s:\n' $(check_sources); } > $@.d.tmp)
	$(BUILD_CC) $(UTS_CPPFLAGS) $(UTS_CFLAGS) $(UTS_LDFLAGS) $(if $(word 2,$(check_sources)),,-MMD -MP -MT $@ -MF $@.d.tmp) $(check_sources) $(filter %.o,$^) $(LDLIBS) -o $@
	$(STRIP) $@
	mv $@.d.tmp $@.d

$(CHECKS:%=$(OUT)/%): mk/harness.mk
-include $(wildcard $(CHECKS:%=$(OUT)/%.d))

# Observe the live filter as in the review proof, without LTO bypassing --wrap.
$(OUT)/profilecheck: test/engine/profilecheck.c $(filter-out $(OUT)/obj/engine/engine_filter.o,$(LIBOBJECTS)) $(OUT)/nolto/engine/engine_filter.o $(BUILD_STAMP)
	$(BUILD_CC) $(UTS_CPPFLAGS) $(UTS_CFLAGS) $(UTS_LDFLAGS) -MMD -MP -MT $@ -Wl,--wrap=filter_init $(filter %.c %.o,$^) $(LDLIBS) -o $@
	$(STRIP) $@

.PHONY: harness integration memory-everyday load-scenarios router-memory eco-memory
HARNESS_GO_FLAGS := -mod=mod -modfile=../build/netmap-harness.mod -overlay ../build/netmap-overlay.json

BENCH_IMPLS ?= ours ref
BENCH_ENV ?=
BENCH_RUNS ?= 5
BENCH_SECONDS ?= 10
BENCH_CPUS ?=

.PHONY: bench
bench: export BENCH_IMPLS := $(BENCH_IMPLS)
bench: export BENCH_ENV := $(BENCH_ENV)
bench: export BENCH_RUNS := $(BENCH_RUNS)
bench: export BENCH_SECONDS := $(BENCH_SECONDS)
bench: export BENCH_CPUS := $(BENCH_CPUS)
bench: $(OUT)/subscaled build/tsharness
	@OURS_BIN="$${OURS_BIN:-$(abspath $(OUT)/subscaled)}" build/tsharness bench

harness: build/tsharness $(addprefix build/x86_64-musl/,$(CHECKS))
	# overlay/ has its own go.mod: it belongs to controlclient, not to the harness packages.
	# -count=1: some tests read C sources outside the Go module, which the test cache does not watch.
	cd harness && go test -count=1 $(HARNESS_GO_FLAGS) ./...
	# -race: the testcontrol overlay tests check its locking.
	cd harness && go test -race $(HARNESS_GO_FLAGS) -run '^TestSubscale' tailscale.com/tstest/integration/testcontrol
# The overlay: each file the harness build adds to or replaces in the reference tree, as
# source=destination. build/netmap-overlay.json and tools/checks/go.sh both derive from it.
TS_SRC := /src/tailscale
TESTCONTROL := $(TS_SRC)/tstest/integration/testcontrol
XNET_VERSION := $(shell sed -n 's|^[[:space:]]*github.com/tailscale/xnet \(v[^ ]*\).*|\1|p' harness/go.mod)
OVERLAY := \
	harness/overlay/cli_ace.go=$(TS_SRC)/cmd/tailscale/subscale_ace.go \
	harness/overlay/controlclient_export.go=$(TS_SRC)/control/controlclient/subscale_oracle.go \
	harness/overlay/ipnlocal_export.go=$(TS_SRC)/ipn/ipnlocal/subscale_oracle.go \
	harness/overlay/ssh_export.go=/work/build/ssh-crypto/ssh/subscale_oracle.go \
	harness/overlay/webdav_export.go=/work/build/xnet/webdav/subscale_oracle.go \
	harness/overlay/tailssh_export.go=$(TS_SRC)/ssh/tailssh/subscale_oracle.go \
	harness/overlay/socks5_export.go=$(TS_SRC)/net/socks5/subscale_oracle.go \
	harness/overlay/vnet_acme_export.go=$(TS_SRC)/tstest/natlab/vnet/subscale_acme.go \
	harness/overlay/vnet_acme_renewal.go=$(TS_SRC)/tstest/natlab/vnet/subscale_acme_renewal.go \
	harness/overlay/testcontrol_ssh.go=$(TESTCONTROL)/subscale_ssh.go \
	harness/overlay/testcontrol_lifecycle.go=$(TESTCONTROL)/subscale_lifecycle.go \
	harness/overlay/testcontrol_oauth.go=$(TESTCONTROL)/subscale_oauth.go \
	harness/overlay/testcontrol_ping.go=$(TESTCONTROL)/subscale_ping.go \
	harness/overlay/testcontrol_tka.go=$(TESTCONTROL)/subscale_tka.go \
	harness/overlay/testcontrol_tka_admin.go=$(TESTCONTROL)/subscale_tka_admin.go \
	harness/overlay/testcontrol_rotation.go=$(TESTCONTROL)/subscale_rotation.go \
	harness/overlay/testcontrol_hold.go=$(TESTCONTROL)/subscale_hold.go \
	harness/overlay/testcontrol_extras.go=$(TESTCONTROL)/subscale_extras.go \
	harness/overlay/testcontrol_stream_ping_test.go=$(TESTCONTROL)/subscale_stream_ping_test.go \
	build/testcontrol.go=$(TESTCONTROL)/testcontrol.go
OVERLAY_SOURCES := $(foreach pair,$(OVERLAY),$(firstword $(subst =, ,$(pair))))
OVERLAY_UNLISTED := $(filter-out $(OVERLAY_SOURCES),$(wildcard harness/overlay/*.go))
ifneq ($(OVERLAY_UNLISTED),)
$(error $(OVERLAY_UNLISTED) is in no build: add it to OVERLAY in mk/harness.mk with its path in the reference tree)
endif
build/netmap-overlay.json: Makefile mk/harness.mk $(OVERLAY_SOURCES)
	mkdir -p build
	python3 -I -c 'import json, sys; print(json.dumps({"Replace": {d: "/work/" + s for s, d in (a.split("=") for a in sys.argv[1:])}}))' $(OVERLAY) > $@
# Upstream testcontrol, patched (see the script) for PingRequests and a disabled tailnet lock.
build/testcontrol.go: harness/overlay/testcontrol_patch.py $(TESTCONTROL)/testcontrol.go
	mkdir -p build
	python3 -I $^ $@
# controlclient needs additional indirect dependencies. Keep generated module
# metadata in build/ so this oracle does not edit the shared harness manifests.
build/ssh-crypto/go.mod:
	mkdir -p build
	cp -a /go/pkg/mod/golang.org/x/crypto@v0.58.0 build/ssh-crypto
build/xnet/go.mod: harness/go.mod
	mkdir -p build/xnet
	cp -a /go/pkg/mod/github.com/tailscale/xnet@$(XNET_VERSION)/. build/xnet/
	touch $@
build/netmap-harness.mod: Makefile mk/harness.mk harness/go.mod harness/go.sum build/ssh-crypto/go.mod build/xnet/go.mod
	mkdir -p build
	cp harness/go.mod $@
	cp harness/go.sum build/netmap-harness.sum
	cd harness && go mod edit -modfile=../$@ -replace=golang.org/x/crypto=/work/build/ssh-crypto \
	    -replace=github.com/tailscale/xnet=/work/build/xnet
.PHONY: harness-build
harness-build: build/netmap-overlay.json build/netmap-harness.mod
	cd harness && go build $(HARNESS_GO_FLAGS) ./...

# The stock CLI imports the ACE key-fetch dialer, but does not register the candidate hook.
build/ref-ace/tailscale: build/netmap-overlay.json harness/overlay/cli_ace.go
	mkdir -p $(@D)
	go -C $(TS_SRC) build -overlay /work/build/netmap-overlay.json -o /work/$@ ./cmd/tailscale

build/tsharness: $(wildcard harness/*.go harness/*/*.go harness/*/testdata/*/*.go harness/scenario/scripts/*.py) \
                 $(wildcard harness/check/testdata/*.json) build/netmap-overlay.json build/netmap-harness.mod | build/ref-ace/tailscale
	mkdir -p build
	cd harness && go build $(HARNESS_GO_FLAGS) -o ../$@ .

memory-everyday: build/tsharness
	@$(MAKE) --no-print-directory TARGET=x86_64 LIBC=musl PROFILE=max OMIT= MAX_PEERS= ACTIVE_PEERS= DERP_REGIONS= \
	    build/x86_64-musl/subscaled
	OURS_BIN=/work/build/x86_64-musl/subscaled build/tsharness memory-everyday $(MEMORY_EVERYDAY_FLAGS)

# Keep the two bulk transfers sequential so they do not compete for throughput.
define run_bulk_scenarios
TUN_BULK_EXTRA_PEERS=300 TUN_BULK_ACTIVE_PEERS=255 \
    build/tsharness run -scenario tun-bulk -out "$$out/tun-bulk"; \
build/tsharness run -scenario tun-bulk-path -out "$$out/tun-bulk-path"
endef

load-scenarios: build/tsharness
	@$(MAKE) --no-print-directory TARGET=x86_64 LIBC=musl PROFILE=max OMIT= MAX_PEERS= ACTIVE_PEERS= DERP_REGIONS= \
	    CRYPTO_WORKERS= build/x86_64-musl/subscaled
	@set -e; out=$$(mktemp -d build/load-scenarios.XXXXXX); echo "artifacts: $$out"; \
	export OURS_BIN=/work/build/x86_64-musl/subscaled; \
	build/tsharness run -scenario peers-1k -out "$$out/peers-1k"; \
	$(run_bulk_scenarios)

router-memory: build/tsharness
	@$(MAKE) --no-print-directory PROFILE=balanced build/x86_64-musl-balanced/subscaled
	@set -e; out=$$(mktemp -d build/router-memory.XXXXXX); echo "artifacts: $$out"; \
	export OURS_BIN=/work/build/x86_64-musl-balanced/subscaled; \
	printf '%s\n' up-status ping2 ping-subnet exit-node dns-cli ssh_accept peers-1k | \
	    xargs -P "$(SCENARIO_JOBS)" -n 1 sh -ec 'build/tsharness run -scenario "$$2" -out "$$1/$$2"' sh "$$out"; \
	$(run_bulk_scenarios); \
	build/tsharness memory-everyday $(MEMORY_EVERYDAY_FLAGS)

# Eco's routing scenarios on eco nodes alone, under its memory ceilings; check-omit-eco
# compares login, ping and DNS with the reference.
eco-memory: build/tsharness
	@$(MAKE) --no-print-directory PROFILE=eco build/x86_64-musl-eco/subscaled
	@set -e; out=$$(mktemp -d build/eco-memory.XXXXXX); echo "artifacts: $$out"; \
	export OURS_BIN=/work/build/x86_64-musl-eco/subscaled; \
	printf '%s\n' ping-subnet exit-node | \
	    xargs -P "$(SCENARIO_JOBS)" -n 1 sh -ec 'build/tsharness run -scenario "$$2" -out "$$1/$$2"' sh "$$out"

integration:
	@set -e; for c in $(HARNESS_CHECKS); do $(RUN) $$c build/tsharness $$c; done
	@$(RUN) scenarios build/tsharness all
