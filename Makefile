# Build the multicall client, probes, and differential harness in tools/dev.
# docs/BUILDING.md lists every switch.
# make                         Build the native binaries.
# make PROFILE=eco             Build a resource tier: eco, balanced or max (docs/TIERS.md).
# make TIER=desktop            Build every feature for speed (desktop, router).
# make TARGET=sos-aarch64       Build for SmartOS.
# make install                 Install the build named by the same switches.
# make unit MODULE=<name>       Run one module's native tests.
# make quick                   Run the fast gate and build the Go harness.
# make check                   Run the full gate.
# make tsan                    Stress the threaded paths under ThreadSanitizer.
# make harness                 Build and test the Go harness.
# make size                    Report profile sizes and gate the eco and balanced tiers.
# make ipk                     Package the SmartOS balanced build.
# make tla                     Model-check the bulk pipeline (docs/formal/README.md).

shell_quote = '$(subst ','"'"',$(1))'

# Development gates choose their own build configuration, including in recursive makes.
DEV_TARGETS := size budgets budget-objects harness harness-build unit check-tiers ipk ipk-check quick check \
    quick-native check-groups all-targets check-target-musl check-target-glibc check-target-product \
    check-target-no-workers check-target-ath79 check-target-mt7621 memory-everyday load-scenarios router-memory eco-memory \
    format tidy analyze architecture headers symbols symbol-objects go-check shell-check sanitize tsan \
    prove-checks smoke-test-check vendor-check features omit-builds cli-docs-check integration
DEV_GOALS := $(filter $(DEV_TARGETS) symbols-profile-% check-omit-% omit-build-%,$(MAKECMDGOALS))
# The bulk pipeline's sizes, each passed to the compiler under its own name (docs/BUILDING.md).
PIPE_SWITCHES := PIPE_TX_GROUP PIPE_TX_DEPTH PIPE_LANES PIPE_RX_DEPTH
DEV_BUILD_SWITCHES := TARGET LIBC TIER LEVEL DATAPATH_PIPELINE $(PIPE_SWITCHES) PROFILE KEEP OMIT OPT MAX_PEERS ACTIVE_PEERS DERP_REGIONS CRYPTO_WORKERS STATUS_WEB SSH_EXTRAS \
    HARDEN RELRO SYSTEMD_UNIT WERROR CC STRIP CROSS_COMPILE SYSROOT CPPFLAGS CFLAGS LDFLAGS LDLIBS \
    OUT OPENWRT_VERSION UTS_CPPFLAGS UTS_CFLAGS UTS_LDFLAGS SYMBOL_DIR STAGING_DIR \
    UNIT_MODULE UNIT_GATE UNIT_EXEC OMIT_SCENARIOS OMIT_PROFILES \
    PKG_CONFIG_PATH PKG_CONFIG_LIBDIR PKG_CONFIG_SYSROOT_DIR
# What make ipk passes on from your command line or environment.
IPK_SWITCHES = $(foreach s,OMIT KEEP DATAPATH_PIPELINE $(PIPE_SWITCHES) MAX_PEERS ACTIVE_PEERS DERP_REGIONS CRYPTO_WORKERS LEVEL \
    STATUS_WEB SSH_EXTRAS HARDEN RELRO,$(if $(filter-out undefined file,$(firstword $(origin $s))),$s=$(call shell_quote,$($s))))
DEV_MAKE = env $(addprefix -u ,$(DEV_BUILD_SWITCHES)) $(MAKE) --no-print-directory \
    DEV_CONFIGURED=yes WERROR=yes TARGET=x86_64 LIBC=musl

ifeq ($(DEV_CONFIGURED),)
ifneq ($(DEV_GOALS),)
DEV_DISPATCH := yes
ifneq ($(strip $(TIER)$(OPT)),)
$(error $(firstword $(DEV_GOALS)) selects its own builds. Omit TIER and OPT)
endif
.PHONY: $(MAKECMDGOALS)
$(DEV_GOALS): private MAKEOVERRIDES :=
$(DEV_GOALS):
	+@$(DEV_MAKE) $(if $(filter unit,$@),PROFILE=$(call shell_quote,$(PROFILE))) \
	    $(if $(filter ipk ipk-check,$@),TIER=router PROFILE=$(call shell_quote,$(or $(PROFILE),balanced))) \
	    $(if $(filter ipk,$@),$(IPK_SWITCHES)) $@

# Ordinary goals in the same invocation still receive the caller's switches.
ifneq ($(filter-out $(DEV_GOALS),$(MAKECMDGOALS)),)
$(filter-out $(DEV_GOALS),$(MAKECMDGOALS)):
	+@$(MAKE) --no-print-directory $@
endif
endif
else
override MAKEOVERRIDES :=
endif

ifeq ($(DEV_DISPATCH),)
.DEFAULT_GOAL := all

.PHONY: clean daemon-usage
clean:
	rm -rf build

daemon-usage:
	python3 -I tools/daemon-usage.py

# These goals work without inspecting the compiler or its libraries.
ifneq ($(or $(filter-out clean daemon-usage,$(MAKECMDGOALS)),$(if $(MAKECMDGOALS),,all)),)
TARGET ?= x86_64
# TIER=desktop presets a desktop build; a switch you give still wins. TIER=router is the
# balanced profile with the router's send pipeline, whatever PROFILE it is given.
ifeq ($(TIER),desktop)
DATAPATH_PIPELINE ?= 1
OPT ?= speed
LIBC ?= glibc
HARDEN ?= yes
SYSTEMD_UNIT ?= yes
else ifeq ($(TIER),router)
PROFILE ?= balanced
else ifneq ($(TIER),)
$(error unsupported TIER: $(TIER); use desktop or router, or PROFILE=eco for the old lite tier)
endif
# PROFILE names a resource tier (docs/TIERS.md); router and full are its old names. Each tier
# presets its features (tools/profiles.txt), table bounds, threads and default UTS_LEVEL.
override PROFILE := $(shell python3 -I tools/features.py profile $(call shell_quote,$(PROFILE)) 2>&1)
ifneq ($(.SHELLSTATUS),0)
$(error $(PROFILE))
endif
ifeq ($(PROFILE),eco)
MAX_PEERS ?= 64
ACTIVE_PEERS ?= 8
DERP_REGIONS ?= 2
CRYPTO_WORKERS ?= 0
else ifeq ($(PROFILE),balanced)
CRYPTO_WORKERS ?= 2
else
# Max, also the default, has no size ceiling, so it pays for the stack protector and fortify
# but not PIE, whose startup relocations dirty data pages the memory budgets count.
HARDEN ?= stack
endif
# Max keeps balanced: at UTS_LEVEL=max our netlog records differ from the reference's.
LEVEL ?= $(if $(filter eco,$(PROFILE)),eco,balanced)
ifeq ($(filter eco balanced max,$(LEVEL)),)
$(error unsupported LEVEL: $(LEVEL); use eco, balanced or max)
endif
# The balanced tier is also the packaged product and the binary make size gates.
PIPELINE_TIER := $(or $(TIER),$(if $(filter balanced,$(PROFILE)),router))
ifeq ($(PIPELINE_TIER),router)
DATAPATH_PIPELINE ?= 1
PIPE_TX_GROUP ?= 48
PIPE_TX_DEPTH ?= 8
PIPE_LANES ?= 1
PIPE_RX_DEPTH ?= 0
endif
# The eco and balanced tiers leave out tailscale status --web and the SSH extras (SFTP and
# forwarding), deliberate differences (docs/parity/router.md, docs/parity/ssh.md).
# STATUS_WEB=0 and SSH_EXTRAS=0 drop them from any build.
ifneq ($(filter eco balanced,$(PROFILE)),)
STATUS_WEB ?= 0
SSH_EXTRAS ?= 0
endif
OPT ?= size
HARDEN ?=
ifneq ($(filter-out yes stack,$(HARDEN)),)
$(error unsupported HARDEN: $(HARDEN); use yes, stack, or HARDEN= for neither)
endif
RELRO ?= yes
ifneq ($(filter-out yes,$(RELRO)),)
$(error unsupported RELRO: $(RELRO); use yes, or RELRO= for none)
endif
SYSTEMD_UNIT ?=
WERROR ?=
ifneq ($(filter run-unit link-smoke omit-scenarios check-static-thp% check-logtap-printer \
    ipk-build ipk-verify ipk-staged-build,$(MAKECMDGOALS)),)
override WERROR := yes
endif
# The dev container's static musl toolchain when present, else the host's compiler and libraries.
LIBC ?= $(if $(wildcard /opt/musl-x86_64/bin/musl-gcc),musl,glibc)
ifneq ($(ACTIVE_PEERS),)
KNOWN_PEERS := $(or $(MAX_PEERS),1024)
ifeq ($(shell test $(call shell_quote,$(ACTIVE_PEERS)) -le $(call shell_quote,$(KNOWN_PEERS)) 2>/dev/null && echo yes),)
$(error ACTIVE_PEERS may not exceed MAX_PEERS (ACTIVE_PEERS=$(ACTIVE_PEERS), MAX_PEERS=$(KNOWN_PEERS)))
endif
endif
SCENARIO_JOBS ?= $(shell n=$$(nproc); echo $$((n > 1 ? n / 2 : 1)))
export SCENARIO_JOBS := $(SCENARIO_JOBS)
SDK ?= /sdk
SDK_TOOLCHAIN := $(SDK)/toolchain-aarch64_cortex-a53_gcc-14.4.0_musl
SDK_SYSROOT := $(SDK)/target-aarch64_cortex-a53_musl
SDK_ROOTFS := $(SDK_SYSROOT)/root-cascade
SDK_PREFIX := $(SDK_TOOLCHAIN)/bin/aarch64-openwrt-linux-musl-
SDK_AVAILABLE := $(wildcard $(SDK_PREFIX)gcc)
# The SmartOS product is the generic cross build pointed at the SDK, for its Cortex-A53.
ifeq ($(TARGET),sos-aarch64)
CROSS_COMPILE := $(SDK_PREFIX)
SYSROOT := $(SDK_SYSROOT)
CPU_CFLAGS := -mcpu=cortex-a53
CROSS_TARGET := sos-aarch64
endif
# OpenWrt GCC uses this for SDK paths; the mount stays read-only.
export STAGING_DIR := $(or $(SYSROOT),$(SDK_SYSROOT))

RUN := sh tools/checks/run.sh
SDK_REASON := SmartOS SDK missing at $(SDK). Set SUBSCALE_SDK to the firmware staging_dir.
with_sdk = $(if $(SDK_AVAILABLE),$(1),--skip '$(SDK_REASON)')
export CHECK_REQUIRE_NO_SKIPS

# The harness uses this list to distinguish integration drivers from unit tests.
ALL_UNIT_SOURCES := $(wildcard test/*/unit_*.c)
UNIT_SOURCES = $(filter-out $(OMIT_FILES),$(ALL_UNIT_SOURCES))

comma := ,
empty :=
space := $(empty) $(empty)

.SECONDEXPANSION:

include mk/build.mk
include mk/harness.mk
include mk/unit.mk
include mk/omit.mk
include mk/checks.mk
include mk/packaging.mk
include mk/formal.mk
endif
endif
