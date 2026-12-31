# Defines the quick and full gates, standalone checks and omission matrix.
# Add check commands or a row for each omission variant here.

# Per-module budgets use only the product compiler; CI falls back to native text.
ifneq ($(SDK_AVAILABLE),)
BUDGET_TARGET := sos-aarch64
BUDGET_CC := $(SDK_PREFIX)gcc --sysroot=$(SDK_SYSROOT) -I$(SDK_SYSROOT)/usr/include -mcpu=cortex-a53
else
BUDGET_TARGET := x86_64
endif
BUDGET_OUT := build/budget/$(BUDGET_TARGET)

SYMBOL_DIR := build/symbols/$(notdir $(OUT))
SYMBOL_OBJECTS := $(patsubst %.c,$(SYMBOL_DIR)/%.o,$(SOURCES) $(LWIP_SOURCES) $(QR_SOURCES))
ifneq ($(SDK_AVAILABLE),)
BUDGET_OBJECTS := $(patsubst %.c,$(BUDGET_OUT)/%.o,$(SOURCES))
endif
.PHONY: check all-targets quick quick-native format tidy analyze architecture headers symbols symbols-pipeline budgets go-check shell-check \
        symbol-objects budget-objects sanitize prove-checks smoke-test-check

# The flags without the max tier's stack protector and fortify. Module budgets count code as the
# eco and balanced tiers ship it, and clang declares glibc's fortified functions as overloads,
# which the tests' libc stubs (recvfrom, open) cannot redefine.
UNHARDENED_CPPFLAGS := $(filter-out -D_FORTIFY_SOURCE=%,$(UTS_CPPFLAGS))
UNHARDENED_CFLAGS := $(filter-out -fstack-protector-strong,$(NO_LTO)) -fno-stack-protector

TIDY_SOURCES := $(sort $(SOURCES) $(wildcard src/pipe/*.c)) $(wildcard test/*/*.c)
compile_commands.json: Makefile mk/build.mk mk/checks.mk tools/checks/compile_commands.py $(BUILD_STAMP) $(TIDY_SOURCES)
	python3 -I tools/checks/compile_commands.py gcc $(UNHARDENED_CPPFLAGS) $(NO_LTO) -- $(TIDY_SOURCES)

$(SYMBOL_DIR)/%.o: %.c Makefile mk/build.mk mk/checks.mk $(OMIT_STAMP) $(BUILD_STAMP)
	@mkdir -p $(@D)
	gcc $(UTS_CPPFLAGS) $(if $(filter third_party/%,$<),$(filter-out -flto=auto,$(VENDOR_CFLAGS)) -fno-lto,$(NO_LTO)) -MMD -MP -c $< -o $@

$(BUDGET_OUT)/%.o: %.c Makefile mk/build.mk mk/checks.mk $(BUILD_STAMP)
	@mkdir -p $(@D)
	$(BUDGET_CC) $(UNHARDENED_CPPFLAGS) $(UNHARDENED_CFLAGS) -MMD -MP -c $< -o $@

symbol-objects: $(SYMBOL_OBJECTS)
	@printf '%s\n' $(SYMBOL_OBJECTS) >$(SYMBOL_DIR)/objects.txt
budget-objects: $(BUDGET_OBJECTS)
format:
	@sh tools/checks/format.sh
tidy: compile_commands.json $(CLI_GENERATED)
	@python3 -I tools/checks/analyze.py tidy
analyze: $(CLI_GENERATED)
	@python3 -I tools/checks/analyze.py analyzer
architecture:
	@python3 -I tools/checks/structure.py
	@python3 -I tools/checks/pipe_shared.py
	@python3 -I tools/checks/formal_sync.py
	@python3 -I tools/checks/openwrt_depends.py
headers:
	@sh tools/checks/headers.sh
# No named profile builds the desktop tier's pipeline; its objects keep live what it calls.
symbols: $(addprefix symbols-profile-,$(PROFILES)) symbols-pipeline
	@python3 -I tools/checks/symbols.py $(foreach p,$(PROFILES) pipeline,build/symbols/$p/objects.txt)
symbols-profile-%:
	+@$(DEV_MAKE) LIBC=glibc PROFILE=$* OMIT= \
	    SYMBOL_DIR=build/symbols/$* symbol-objects
symbols-pipeline:
	+@$(DEV_MAKE) LIBC=glibc PROFILE=max OMIT= TIER=desktop OPT=size HARDEN= \
	    SYMBOL_DIR=build/symbols/pipeline symbol-objects
budgets: budget-objects
	+@$(DEV_MAKE) all
	+@$(DEV_MAKE) size
	@python3 -I tools/checks/budget.py $(BUDGET_TARGET)
go-check: build/netmap-overlay.json build/netmap-harness.mod
	+@$(DEV_MAKE) build/x86_64-musl/subscaled
	@sh tools/checks/go.sh
shell-check:
	@sh tools/checks/shell.sh
smoke-test-check:
	@sh test/packaging/smoke_test_check.sh
prove-checks:
	@$(RUN) prove-checks python3 -I tools/checks/prove.py

# The full check adds check proofs, GCC analysis, Go checks, all target builds, cross units, package and omit checks, harness tests, sanitizers, fuzzing and scenarios.
quick: quick-native
	+@$(RUN) harness-build $(DEV_MAKE) harness-build

quick-native:
	+@set -e; for c in vendor-check format tidy architecture headers shell-check symbols features budgets cli-docs-check; do \
	    $(RUN) $$c $(DEV_MAKE) $$c; done
	+@$(DEV_MAKE) UNIT_GATE=unit-native run-unit

# LeakSanitizer needs ptrace, blocked by the dev container; ASan/UBSan remain fatal.
SAN_FLAGS := -std=c11 -O1 -g -Wall -Wextra -Werror -fno-omit-frame-pointer -fno-pie -fsanitize=address,undefined
sanitize: build/tsharness
	+@UBSAN_OPTIONS=halt_on_error=1 ASAN_OPTIONS=detect_leaks=0 $(DEV_MAKE) LIBC=glibc OUT=build/sanitize STRIP=true HARDEN= \
	    UTS_CFLAGS='$(SAN_FLAGS)' UTS_LDFLAGS='-no-pie -fsanitize=address,undefined' UNIT_GATE=unit-sanitize all run-unit
	UBSAN_OPTIONS=halt_on_error=1 ASAN_OPTIONS=detect_leaks=0 build/tsharness fuzz -op all -n 500 -probe /work/build/sanitize/cprobe

# Exercise both pipeline layouts with glibc's GCC ThreadSanitizer runtime.
TSAN_WORKERS := 8
TSAN_FLAGS := -g -fno-lto -fno-omit-frame-pointer -fsanitize=thread
.PHONY: tsan
tsan: build/tsharness
	+@set -e; for profile in full router; do \
	    out=build/tsan/$$profile; tier=$$profile; tests='unit_wg_bulk unit_pipe_tx_keys'; \
	    if [ "$$profile" = full ]; then tier=desktop; tests="$$tests unit_pipe_stall"; fi; \
	    $(DEV_MAKE) LIBC=glibc TIER=$$tier PROFILE=$$profile CC=gcc HARDEN= CRYPTO_WORKERS=$(TSAN_WORKERS) \
	        OUT=$$out STRIP=true CFLAGS='$(TSAN_FLAGS)' LDFLAGS='-fno-lto -fsanitize=thread' \
	        "$$out/subscaled" $$(printf "$$out/%s " $$tests); \
	    UTS_CRYPTO_WORKERS=$(TSAN_WORKERS) sh tools/checks/tsan.sh "$$profile" "$$out" $$tests; \
	done

all-targets:
	+@$(DEV_MAKE) -j$(SCENARIO_JOBS) check-target-musl check-target-glibc check-target-product \
	    check-target-no-workers check-tiers check-target-ath79 check-target-mt7621
.PHONY: check-target-musl check-target-glibc check-target-product check-target-no-workers check-tiers
check-target-musl:
	+@$(RUN) target-musl $(DEV_MAKE) all link-smoke
	+@$(DEV_MAKE) check-static-thp
	+@$(RUN) target-small-peers $(DEV_MAKE) MAX_PEERS=100 ACTIVE_PEERS= DERP_REGIONS= \
	    build/x86_64-musl-peers100/obj/engine/engine_routes.o
	+@$(RUN) target-derp-regions $(DEV_MAKE) MAX_PEERS= ACTIVE_PEERS= DERP_REGIONS=8 \
	    build/x86_64-musl-derp8/obj/magic/magic_derp.o
# With the cipher helpers compiled out, every stub still builds and every unit still passes.
check-target-no-workers:
	+@$(DEV_MAKE) CRYPTO_WORKERS=0 UNIT_GATE=unit-no-workers all run-unit
check-target-glibc:
	+@$(RUN) target-glibc $(DEV_MAKE) LIBC=glibc all link-smoke
# The desktop tier a stranger builds (docs/BUILDING.md), with the host's gcc and clang. The
# eco tier builds in its omit check.
check-tiers:
	+@$(RUN) tier-desktop-gcc $(DEV_MAKE) TIER=desktop LIBC=glibc CC=gcc all
	+@$(RUN) tier-desktop-clang $(DEV_MAKE) TIER=desktop LIBC=glibc CC=clang all
	+@$(RUN) tier-desktop-install sh -ec '\
	    tmp=$$(mktemp -d build/tier-install.XXXXXX); \
	    trap "find \"$$tmp\" -depth -delete" EXIT; \
	    stage="$$tmp/stage root"; prefix="/opt/Tail Scale"; \
	    "$$@" TIER=desktop LIBC=glibc CC=gcc "DESTDIR=$$stage" "PREFIX=$$prefix" \
	        "SYSTEMD_UNIT_DIR=$$prefix/lib/systemd/system" install; \
	    daemon="$$stage$$prefix/sbin/tailscaled"; cli="$$stage$$prefix/bin/tailscale"; \
	    unit="$$stage$$prefix/lib/systemd/system/tailscaled.service"; \
	    test -x "$$daemon"; test -L "$$cli"; test "$$(realpath "$$cli")" = "$$(realpath "$$daemon")"; \
	    grep -Fq "ExecStart=\"$$prefix/sbin/tailscaled\" " "$$unit"; \
	    grep -Fxq "ExecStopPost=\"$$prefix/sbin/tailscaled\" --cleanup" "$$unit"; \
	    grep -Fxq "Type=notify" "$$unit"' sh $(DEV_MAKE)
check-target-product:
	+@$(RUN) target-product $(call with_sdk,$(DEV_MAKE) TARGET=sos-aarch64 all)
	+@$(RUN) firmware-links $(call with_sdk,$(DEV_MAKE) TARGET=sos-aarch64 link-smoke)

# Stock OpenWrt SDK rows: gate name, MIPS architecture, SDK mount, rootfs suffix.
# QEMU user-mode leaves the UDP_SEGMENT control data in guest byte order.
define openwrt_mips_check
MIPS_PREFIX_$(1) := $$(patsubst %gcc,%,$$(wildcard $(3)/toolchain-$(2)_24kc_gcc-*_musl/bin/$(2)-openwrt-linux-musl-gcc))
MIPS_SYSROOT_$(1) := $(3)/target-$(2)_24kc_musl
MIPS_MAKE_$(1) = $$(DEV_MAKE) CROSS_COMPILE=$$(MIPS_PREFIX_$(1)) \
    SYSROOT=$$(MIPS_SYSROOT_$(1)) CFLAGS=-march=24kc
.PHONY: check-target-$(1)
check-target-$(1):
	+@$$(RUN) target-$(1) $$(if $$(MIPS_PREFIX_$(1)),$$(MIPS_MAKE_$(1)) TIER=router all,--skip 'OpenWrt SDK absent at $(3)')
	+@$$(if $$(MIPS_PREFIX_$(1)),$$(MIPS_MAKE_$(1)) UNIT_GATE=unit-$(1) \
	    UNIT_EXEC='qemu-$(2) -cpu 24Kc -L $$(MIPS_SYSROOT_$(1))/root-$(4) $(if $(filter mips,$(2)),-E UTS_TEST_NO_UDP_GSO=1)' run-unit,\
	    $$(RUN) unit-$(1) --skip 'OpenWrt SDK absent at $(3)')
endef
$(eval $(call openwrt_mips_check,ath79,mips,/sdk-ath79,ath79))
$(eval $(call openwrt_mips_check,mt7621,mipsel,/sdk-mt7621,ramips))

.PHONY: check-groups
check:
	+@set -e; mkdir -p build/check-logs; \
	    marker=$$(mktemp build/check-logs/.check-start.XXXXXX); \
	    trap 'rm "$$marker"' EXIT; \
	    status=0; $(DEV_MAKE) check-groups || status=$$?; \
	    flaky=$$(find build/check-logs -maxdepth 1 -name '*.log' -newer "$$marker" \
	        -exec grep -h '^FLAKY  ' {} + 2>/dev/null) || :; \
	    if [ -n "$$flaky" ]; then printf 'flaky variants in this check:\n%s\n' "$$flaky"; \
	    else printf 'no flaky variants\n'; fi; \
	    find build/check-logs -maxdepth 1 -name '*.log.status' -newer "$$marker" \
	        -exec cat {} + | awk '{count[$$1]++} END {printf "Check summary: %d passed, %d failed, %d skipped\n", count["PASS"], count["FAIL"], count["SKIP"]}'; \
	    exit $$status

# The full gate builds the Go harness in its harness step.
check-groups:
	+@$(DEV_MAKE) quick-native
	+@$(DEV_MAKE) prove-checks
	+@$(RUN) gcc-analyzer $(DEV_MAKE) analyze
	+@$(RUN) go $(DEV_MAKE) go-check
	+@$(DEV_MAKE) all-targets
	+@$(DEV_MAKE) TARGET=sos-aarch64 UNIT_GATE=unit-cross run-unit
	+@$(RUN) size $(DEV_MAKE) size
	+@$(RUN) ipk $(call with_sdk,$(DEV_MAKE) ipk-check)
	+@$(RUN) smoke-test-check $(DEV_MAKE) smoke-test-check
	+@$(RUN) omit-builds $(DEV_MAKE) omit-builds
	+@$(RUN) harness $(DEV_MAKE) harness
	+@$(RUN) sanitize $(DEV_MAKE) sanitize
	@$(RUN) fuzz build/tsharness fuzz -op all
	@$(RUN) fuzz-unicode-nfc build/tsharness fuzz -op unicode_nfc -n 20000
	@$(RUN) nfc-tables sh tools/checks/nfc_tables.sh
	+@$(RUN) memory-everyday $(DEV_MAKE) memory-everyday
	+@$(RUN) load-scenarios $(DEV_MAKE) load-scenarios
	+@$(RUN) router-memory $(DEV_MAKE) router-memory
	+@$(RUN) eco-memory $(DEV_MAKE) eco-memory
	+@$(DEV_MAKE) integration
	+@$(DEV_MAKE) -j$(OMIT_PROFILE_JOBS) SCENARIO_JOBS=$(OMIT_VARIANT_JOBS) $(addprefix check-omit-,$(OMIT_PROFILES))

# Check matrix: name, build selection, scenarios, extra targets, environment prefix.
# An empty scenario field uses the omit-scenarios defaults.
define omit_check
OMIT_PROFILES += $(1)
check-omit-$(1):
	+@$$(RUN) omit-$(1) $(if $(5),$(5) )$$(DEV_MAKE) $(2) $(if $(3),OMIT_SCENARIOS=$(subst $() ,$(comma),$(3)) )omit-scenarios$(if $(4), $(4))
endef

# Entries with custom recipes below add only their names.
OMIT_PROFILES :=
define OMIT_CHECK_MATRIX
$(call omit_check,clientmetrics,OMIT=clientmetrics$(comma)syspolicy,metrics-netcheck lifecycle)
$(call omit_check,debug,OMIT=debug,debug-core debug-log)
$(call omit_check,capture,OMIT=capture,debug-capture cli-docs)
$(call omit_check,connreject,OMIT=connreject,debug-rejects)
$(call omit_check,routecheck,OMIT=routecheck,ping-subnet cli-docs)
$(call omit_check,debugportmapper,OMIT=debugportmapper,debug-core)
$(call omit_check,metrics-features,OMIT=tundevstats$(comma)portmapper$(comma)appconnectors$(comma)captiveportal,metrics-omissions)
$(call omit_check,debugeventbus,OMIT=debugeventbus,debug-core)
$(call omit_check,balanced,PROFILE=balanced,up-status whois-wait cli-docs cli-qr c2n router-contract health-legacy config-imds)
# The reference built with eco's tags fails its own ping-subnet and exit-node runs (the 100th
# subnet route, the exit path after a WAN flap); eco-memory runs those two on eco nodes alone.
$(call omit_check,eco,PROFILE=eco,up-status ping2 dns-cli)
$(call omit_check,ssh-taildrop,OMIT=ssh$(comma)taildrop)
$(call omit_check,unixsocketidentity,OMIT=unixsocketidentity,drive)
$(call omit_check,osrouter,OMIT=osrouter,omit-osrouter)
$(call omit_check,udptransport,OMIT=udptransport,up-status ping2-derp)
$(call omit_check,completion-scripts,OMIT=completion_scripts,cli-docs)
$(call omit_check,iptables,OMIT=iptables,omit-iptables)
OMIT_PROFILES += netstack
OMIT_PROFILES += serve
$(call omit_check,acme,OMIT=acme,omit-acme metrics-omissions)
$(call omit_check,outboundproxy,OMIT=outboundproxy,up-status whois-wait cli-docs cli-qr outbound-proxy)
$(call omit_check,useproxy,OMIT=useproxy)
$(call omit_check,tailnetlock,OMIT=tailnetlock,lock-filter lock-cli lock-disable lock-revoke c2n)
$(call omit_check,logtail,OMIT=logtail,logtail logtap debug-log,check-logtap-printer)
$(call omit_check,doctor,OMIT=doctor,logtap peerapi-doctor)
$(call omit_check,relayserver,OMIT=relayserver,peer-relay peer-relay-diagnostics cli-docs)
OMIT_PROFILES += gro
$(call omit_check,cachenetmap,OMIT=cachenetmap,netmap-cache netmap-cache-1k)
$(call omit_check,health,OMIT=health,up-status)
endef

# The debug row defines check-omit-debug with the command below.
#   @$(RUN) omit-debug $(DEV_MAKE) OMIT=debug OMIT_SCENARIOS=debug-core omit-scenarios
$(eval $(OMIT_CHECK_MATRIX))

check-omit-netstack:
	# Tailscale v1.104.7 ACME refresh requires ServeConfig, absent with netstack omitted.
	+@$(RUN) omit-netstack $(DEV_MAKE) OMIT=netstack,acme OMIT_SCENARIOS=omit-netstack omit-scenarios
	+@$(RUN) omit-quad100 $(DEV_MAKE) OMIT=netstack,acme OMIT_SCENARIOS=omit-quad100-tcp omit-scenarios
	+@$(RUN) omit-webclient-quad100 $(DEV_MAKE) OMIT=webclient OMIT_SCENARIOS=omit-webclient-quad100 omit-scenarios

check-omit-serve:
	# The pinned ACME refresh calls ServeConfig even when serve is omitted.
	+@$(RUN) omit-serve $(DEV_MAKE) OMIT=serve,acme OMIT_SCENARIOS=omit-serve,metrics-omissions omit-scenarios check-static-thp-omit-serve

check-omit-gro:
	# The TUN keeps its offloads under ts_omit_gro; only the knobs and the probe go.
	+@$(RUN) omit-gro $(DEV_MAKE) OMIT=gro OMIT_SCENARIOS=up-status,tun-bulk,tun-udp omit-scenarios

OMIT_PROFILE_JOBS = $(shell python3 -c 'print(min($(SCENARIO_JOBS), $(words $(OMIT_PROFILES))))')
OMIT_VARIANT_JOBS = $(shell expr $(SCENARIO_JOBS) / $(OMIT_PROFILE_JOBS))
.PHONY: $(addprefix check-omit-,$(OMIT_PROFILES))

-include $(SYMBOL_OBJECTS:.o=.d) $(BUDGET_OBJECTS:.o=.d)

.PHONY: cli-docs-check
cli-docs-check:
	+@$(DEV_MAKE) build/x86_64-musl/subscaled
	python3 -I tools/cli-docs.py --check
	python3 -I tools/daemon-usage.py --check
	python3 -I tools/checks/daemon-help.py

.PHONY: check-static-thp check-static-thp-omit-serve
check-static-thp check-static-thp-omit-serve: $(OUT)/subscaled
	@$(RUN) $(@:check-%=%) python3 -I tools/checks/static-thp.py $(OUT)/subscaled

# Bounded model checking of the pre-authentication parsers (tools/cbmc/README.md). run.sh caps
# itself at two proofs at a time and 6 GiB each, so make -j cannot overload the machine.
.PHONY: cbmc
cbmc:
	@sh tools/cbmc/run.sh
