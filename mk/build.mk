# Configures targets and profiles and builds the multicall client.
# Add compiler options, platform settings or product build rules here.

ifeq ($(filter $(TARGET),x86_64 sos-aarch64),)
$(error unsupported TARGET: $(TARGET); use x86_64 or sos-aarch64)
endif
ifeq ($(filter $(LIBC),musl glibc),)
$(error unsupported LIBC: $(LIBC))
endif
ifeq ($(filter $(OPT),size speed),)
$(error unsupported OPT: $(OPT); use size or speed)
endif
ifeq ($(shell command -v python3),)
$(error python3 not found. Install Python 3, which the build runs to generate sources)
endif
# Who supplies the compiler and libraries: a CROSS_COMPILE toolchain with its SYSROOT, the dev
# container's static musl, or the host.
ifneq ($(CROSS_COMPILE),)
TOOLCHAIN := cross
else ifeq ($(LIBC),musl)
TOOLCHAIN := musl
else
TOOLCHAIN := host
endif
# Resolve tags during parsing to select the output path and compiler flags and validate inputs.
feature_omit = python3 -I tools/features.py $(1) $(call shell_quote,$(PROFILE)) \
    $(call shell_quote,$(OMIT)) $(call shell_quote,$(KEEP))
OMIT_TAGS := $(shell $(call feature_omit,omit) 2>&1)
ifneq ($(.SHELLSTATUS),0)
$(error $(OMIT_TAGS))
endif
# Resolve omitted files before Make expands the source and test prerequisite lists.
OMIT_FILES := $(shell python3 -I tools/features.py files '$(OMIT_TAGS)')

PROFILE_AND_TAGS := $(strip $(PROFILE) $(subst $(comma), ,$(OMIT)))
OMIT_SUFFIX := $(if $(OMIT_TAGS),-$(subst $(space),-,$(PROFILE_AND_TAGS)))
KEEP_TAGS := $(strip $(subst $(comma), ,$(KEEP)))
KEEP_SUFFIX := $(if $(KEEP_TAGS),-keep.$(subst $(space),-,$(KEEP_TAGS)))
# A limit or level you give names the directory; a tier's own presets (origin file) do not.
given = $(if $(filter-out file,$(origin $(1))),$(if $($(1)),-$(2)$($(1))))
VARIANT := $(OMIT_SUFFIX)$(KEEP_SUFFIX)$(call given,MAX_PEERS,peers)$(call given,ACTIVE_PEERS,active)
VARIANT := $(VARIANT)$(call given,DERP_REGIONS,derp)$(call given,CRYPTO_WORKERS,workers)$(call given,LEVEL,level)
VARIANT := $(VARIANT)$(call given,PIPE_TX_GROUP,txgroup)$(call given,PIPE_TX_DEPTH,txdepth)
VARIANT := $(VARIANT)$(call given,PIPE_LANES,lanes)$(call given,PIPE_RX_DEPTH,rxdepth)
VARIANT := $(VARIANT)$(call given,DATAPATH_PIPELINE,pipeline)$(call given,STATUS_WEB,web)$(call given,SSH_EXTRAS,sshextras)
# A packaged build's version, stamped as the OpenWrt packages feed stamps the reference with -X
# version.shortStamp and version.longStamp (docs/parity/router.md). OPENWRT_VERSION is the package's
# PKG_VERSION-PKG_RELEASE, such as 1.104.7+u1-1: the short version is then 1.104.7 and the long
# version 1.104.7-1 (OpenWrt; Subscale u1). Unset, the build reports what the reference does
# when built without stamps, as the harness builds it. Stamped builds get their own directory.
OPENWRT_VERSION ?=
ifneq ($(OPENWRT_VERSION),)
ifeq ($(shell printf '%s\n' '$(OPENWRT_VERSION)' | grep -Ex '[0-9]+\.[0-9]+\.[0-9]+\+u[0-9]+-[0-9]+'),)
$(error OPENWRT_VERSION=$(OPENWRT_VERSION): give PKG_VERSION-PKG_RELEASE, such as 1.104.7+u1-1)
endif
VERSION_PARTS := $(subst -, ,$(subst +, ,$(OPENWRT_VERSION)))
VERSION_SHORT := $(word 1,$(VERSION_PARTS))
VERSION_LONG := $(VERSION_SHORT)-$(word 3,$(VERSION_PARTS)) (OpenWrt; Subscale $(word 2,$(VERSION_PARTS)))
VARIANT := $(VARIANT)-openwrt
endif
# Keep the explicit compiler suffix distinct from feature and optimisation suffixes.
hardening := $(if $(filter yes,$(HARDEN)),-hardened,$(if $(filter-out file,$(origin HARDEN)),-harden.$(or $(HARDEN),none)))
tier := $(addprefix -,$(filter-out $(if $(filter balanced,$(PROFILE)),router),$(TIER)))
BUILD_VARIANT := $(VARIANT)$(addprefix -,$(filter-out size,$(OPT)))$(hardening)$(if $(RELRO),,-norelro)$(tier)
BUILD_VARIANT := $(BUILD_VARIANT)$(if $(filter environment command,$(origin CC)),-cc.$(notdir $(firstword $(CC))))
ifeq ($(TOOLCHAIN),cross)
BUILD_TARGET := $(or $(CROSS_TARGET),$(notdir $(CROSS_COMPILE:-=)))
DEFAULT_CC := $(CROSS_COMPILE)gcc
ifeq ($(TARGET):$(CROSS_COMPILE):$(SYSROOT),sos-aarch64:$(SDK_PREFIX):$(SDK_SYSROOT))
VENDOR_TOOLCHAIN := yes
STRIP := $(SDK_PREFIX)strip
STRIP_FLAGS := --strip-section-headers
else
STRIP ?= $(CROSS_COMPILE)strip
STRIP_FLAGS := $(shell $(STRIP) --help 2>/dev/null | grep -o -- --strip-section-headers)
endif
else ifeq ($(TOOLCHAIN),musl)
DEFAULT_CC := /opt/musl-x86_64/bin/musl-gcc
else
DEFAULT_CC := gcc
endif
# CC from the command line or the environment replaces the toolchain's compiler.
ifneq ($(filter default undefined,$(origin CC)),)
CC := $(DEFAULT_CC)
endif
STRIP ?= strip
BUILD_CC = $(CC) $(if $(SYSROOT),--sysroot=$(SYSROOT))
ifneq ($(TOOLCHAIN),cross)
NATIVE_MACHINE := $(TARGET)
ifeq ($(TOOLCHAIN):$(SUBSCALE_DEV),host:)
NATIVE_MACHINE := $(or $(shell $(BUILD_CC) -dumpmachine 2>/dev/null),$(TARGET))
endif
BUILD_TARGET := $(NATIVE_MACHINE)-$(LIBC)
endif
OUT := build/$(BUILD_TARGET)$(BUILD_VARIANT)
CC_MACROS := $(shell $(BUILD_CC) -dM -E -x c /dev/null 2>/dev/null | grep -E '^\#define (__clang__|__GNUC__|__mips__) ')
CC_IS_GCC := $(if $(filter __clang__,$(CC_MACROS)),,$(filter __GNUC__,$(CC_MACROS)))
# Require Expat once Taildrive has sources, so earlier builds have no runtime dependency.
DRIVE_LIB := $(if $(filter drive,$(OMIT_TAGS)),,$(if $(wildcard src/drive/*.c),expat))
SERVE_LIB := $(if $(filter serve,$(OMIT_TAGS)),,nghttp2)
KUBE_LIB := $(if $(filter kube,$(OMIT_TAGS)),,yaml)
ZLIB := $(if $(filter-out $(OMIT_TAGS),qrcodes serve),z)
# A host build finds each library's search paths through pkg-config when present.
HOST_LIBS := openssl libsodium libzstd $(if $(ZLIB),zlib) $(DRIVE_LIB) $(addprefix lib,$(SERVE_LIB)) $(if $(KUBE_LIB),yaml-0.1)
ifeq ($(TOOLCHAIN),host)
ifeq ($(CC_MACROS),)
$(error Compiler $(CC) is unavailable. Install gcc or clang, or name one with CC=)
endif
HOST_CPPFLAGS := $(foreach lib,$(HOST_LIBS),$(shell pkg-config --cflags-only-I $(lib) 2>/dev/null))
HOST_LDFLAGS := $(foreach lib,$(HOST_LIBS),$(shell pkg-config --libs-only-L $(lib) 2>/dev/null))
endif
# OPT=size builds with -Os, except the per-byte loops, which cost about 1 KB more at -O2. GCC's
# LTO keeps each function's own level; the link's level sets only data alignment.
HOT_SOURCES := src/proto/packet.c src/proto/gso.c src/proto/gro.c
# Follows every other flag, so CFLAGS=-Os does not slow the loops down.
hot_opt = $(if $(filter size,$(OPT)),$(if $(filter $(HOT_SOURCES),$<),-O2))
# The project's flags are UTS_*; your CPPFLAGS, CFLAGS and LDFLAGS follow them (below).
UTS_CFLAGS := -std=c11 $(if $(filter speed,$(OPT)),-O2,-Os) -flto=auto -Wall -Wextra $(if $(WERROR),-Werror) -ffunction-sections -fdata-sections -fno-asynchronous-unwind-tables -fno-unwind-tables
UTS_CFLAGS += $(if $(HARDEN),-fstack-protector-strong,-fno-stack-protector)
# aarch64 GCC keeps a frame record in every non-leaf function unless told otherwise (8.5 KB).
UTS_CFLAGS += -fomit-frame-pointer
# Identical const tables share storage; no code compares their addresses.
UTS_CFLAGS += -fmerge-all-constants
# Nothing outside the executable binds to its symbols.
UTS_CFLAGS += -fvisibility=hidden
ifeq ($(TOOLCHAIN),cross)
UTS_CFLAGS += $(CPU_CFLAGS) $(if $(CC_IS_GCC),-flto-partition=one)
endif
UTS_CPPFLAGS := -Isrc $(addprefix -DUTS_OMIT_,$(shell echo $(OMIT_TAGS) | tr a-z- A-Z_))
ifneq ($(OPENWRT_VERSION),)
UTS_CPPFLAGS += '-DTS_VERSION_SHORT_STAMP="$(VERSION_SHORT)"' '-DTS_VERSION_LONG_STAMP="$(VERSION_LONG)"'
endif
# Generated CLI catalogue, filtered by the omitted tags.
GEN := $(OUT)/generated
UTS_CPPFLAGS += -I$(GEN)
# The port is warning-clean; upstream sources retain their own warning policy.
UTS_CPPFLAGS += -Isrc/netstack -Ithird_party/lwip/src/include
VENDOR_CFLAGS = $(filter-out -Werror,$(UTS_CFLAGS)) -Wno-unused-parameter -Wno-unused-variable
# Objects and the catalogue rebuild when the tag set or its files change, as after a
# profiles.txt or featurefiles.txt edit.
OMIT_STAMP := $(OUT)/omit-tags
$(shell mkdir -p $(OUT) && echo '$(OMIT_TAGS) $(OMIT_FILES)' | cmp -s - $(OMIT_STAMP) || echo '$(OMIT_TAGS) $(OMIT_FILES)' > $(OMIT_STAMP))
# The most peers a netmap holds (default 1024; see src/netmap/netmap.h). Every peer-indexed
# table derives from it, and the setting gets its own build directory.
ifdef MAX_PEERS
UTS_CPPFLAGS += -DNETMAP_MAX_PEERS=$(MAX_PEERS)
endif
# Objects rebuild when the version stamp changes, as after a package version bump.
VERSION_STAMP := $(OUT)/version-stamp
$(shell echo '$(OPENWRT_VERSION)' | cmp -s - $(VERSION_STAMP) || echo '$(OPENWRT_VERSION)' > $(VERSION_STAMP))
# The most peers active at once (default up to 256; see src/wg/wg.h). WireGuard's session pool and
# magicsock's path table derive from it, and the setting gets its own build directory.
ifdef ACTIVE_PEERS
UTS_CPPFLAGS += -DWG_MAX_SESSIONS=$(ACTIVE_PEERS)
endif
# The number of concurrent DERP region connections (default 4, minimum 1).
ifdef DERP_REGIONS
UTS_CPPFLAGS += -DDERPCONN_MAX=$(DERP_REGIONS)
endif
# Both pipeline presets require the cipher helpers.
PIPELINE := $(if $(filter desktop:1 router:1,$(PIPELINE_TIER):$(DATAPATH_PIPELINE)),$(filter-out 0,$(or $(CRYPTO_WORKERS),yes)))
# A switch you give must name a value, and a pipeline switch needs a build with the pipeline.
ON_OFF_SWITCHES := DATAPATH_PIPELINE STATUS_WEB SSH_EXTRAS
user_set = $(filter-out undefined file,$(firstword $(origin $(1))))
$(foreach s,$(ON_OFF_SWITCHES) $(PIPE_SWITCHES),$(if $(call user_set,$s),$(if $($s),,$(error $s is empty; give it a value or leave it out))))
$(foreach s,$(ON_OFF_SWITCHES),$(if $(filter-out 0 1,$($s)),$(error unsupported $s: $($s); use 0 or 1)))
# The preprocessor would read a word as 0 and leave the helpers out without a message.
$(if $(filter-out 0% 1% 2% 3% 4% 5% 6% 7% 8% 9%,$(CRYPTO_WORKERS)),$(error unsupported CRYPTO_WORKERS: $(CRYPTO_WORKERS); use a whole number))
ifeq ($(PIPELINE),)
$(foreach s,$(if $(filter 1,$(DATAPATH_PIPELINE)),DATAPATH_PIPELINE) $(PIPE_SWITCHES),$(if $(call user_set,$s),$(error $s=$($s) has no effect: this build has no pipeline. Use PROFILE=balanced or TIER=desktop with cipher helpers)))
else
UTS_CPPFLAGS += -DUTS_DATAPATH_PIPELINE $(foreach s,$(PIPE_SWITCHES),$(if $($s),-D$s=$($s)))
endif
ifeq ($(STATUS_WEB),0)
UTS_CPPFLAGS += -DUTS_NO_STATUS_WEB
endif
ifeq ($(SSH_EXTRAS),0)
UTS_CPPFLAGS += -DUTS_NO_SSH_EXTRAS
endif
# The most WireGuard cipher helper threads (default in src/wg/wg_bulk.h; 0 compiles them out).
ifdef CRYPTO_WORKERS
UTS_CPPFLAGS += -DWG_CRYPTO_WORKERS=$(CRYPTO_WORKERS)
endif
# The UTS_LEVEL the daemon runs at when the environment does not set one.
UTS_CPPFLAGS += '-DWG_DEFAULT_LEVEL="$(LEVEL)"'
# 4 KiB pages: the ARM default of 64 KiB pads every binary by ~60 KB.
UTS_LDFLAGS := -flto=auto -Wl,--gc-sections -Wl,-z,max-page-size=4096 -Wl,--build-id=none
# Full RELRO: the loader binds every symbol at startup, then makes the GOT read-only.
UTS_LDFLAGS += $(if $(RELRO),-Wl$(comma)-z$(comma)relro$(comma)-z$(comma)now,-Wl$(comma)-z$(comma)norelro)
# Whole-program points-to analysis at the LTO link drops redundant loads and stores (1.4 KB).
# Clang has no such pass and rejects the option.
ifneq ($(CC_IS_GCC),)
UTS_LDFLAGS += -fipa-pta
endif
ifeq ($(TOOLCHAIN),cross)
# Pack the file without padding before writable data. LOAD segments retain the
# 4 KiB ABI alignment above; Linux maps the shared boundary page at separate VAs.
# MIPS GNU hashing emits DT_MIPS_XHASH, which musl's dynamic linker cannot read.
CROSS_HASH_STYLE := $(if $(filter __mips__,$(CC_MACROS)),sysv,gnu)
UTS_LDFLAGS += -Wl,--hash-style=$(CROSS_HASH_STYLE) -Wl,-z,common-page-size=1
ifneq ($(SYSROOT),)
UTS_CPPFLAGS += -I$(SYSROOT)/usr/include
UTS_LDFLAGS += -L$(SYSROOT)/usr/lib -Wl,-rpath-link,$(SYSROOT)/usr/lib
ifneq ($(VENDOR_TOOLCHAIN),yes)
# Stock OpenWrt splits the compiler runtime from the staged package libraries.
CROSS_LIBC := $(shell $(BUILD_CC) -print-file-name=libc.so)
ifneq ($(filter /%,$(CROSS_LIBC)),)
UTS_LDFLAGS += -Wl,-rpath-link,$(dir $(CROSS_LIBC))
endif
endif
endif
LDLIBS := -Wl,--as-needed -lssl -lcrypto -lsodium -lzstd -lm
else ifeq ($(TOOLCHAIN),musl)
UTS_LDFLAGS += -static -L/opt/musl-x86_64/lib
LDLIBS := -lssl -lcrypto -lsodium -lzstd -lm -ldl -pthread
DAEMON_START := src/app/thp_start.S
DAEMON_ENTRY := -Wl,-e,thp_start
else
LDLIBS := -lssl -lcrypto -lsodium -lzstd -lm
UTS_CPPFLAGS += $(HOST_CPPFLAGS)
UTS_LDFLAGS += $(HOST_LDFLAGS)
endif
ifneq ($(HARDEN),)
UTS_CPPFLAGS += -D_FORTIFY_SOURCE=3
# OpenWrt's musl toolchains keep fortify-headers off the default path; OpenWrt's rules.mk adds it.
ifeq ($(TOOLCHAIN),cross)
UTS_CPPFLAGS += $(addprefix -isystem ,$(wildcard $(dir $(CROSS_COMPILE))../include/fortify))
endif
# GCC diagnoses discarded glibc fortify results even at explicit (void) casts.
ifeq ($(TOOLCHAIN):$(CC_IS_GCC),host:__GNUC__)
UTS_CFLAGS += -Wno-unused-result
endif
ifeq ($(HARDEN),yes)
UTS_CFLAGS += -fPIE
UTS_LDFLAGS += -pie
endif
# glibc can only fortify an optimised build.
ifeq ($(lastword $(filter -O%,$(CFLAGS))),-O0)
UTS_CPPFLAGS += -U_FORTIFY_SOURCE
endif
endif
# Your CPPFLAGS, CFLAGS and LDFLAGS follow the project's, so they can add to or override them.
UTS_CPPFLAGS += $(CPPFLAGS)
UTS_CFLAGS += $(CFLAGS)
UTS_LDFLAGS += $(LDFLAGS)

ifeq ($(TOOLCHAIN),host)
HOST_MISSING := $(shell sh tools/host-deps.sh "$(HOST_LIBS)" \
    $(BUILD_CC) $(UTS_CPPFLAGS) $(UTS_CFLAGS) $(UTS_LDFLAGS))
ifneq ($(HOST_MISSING),)
$(error $(HOST_MISSING))
endif
endif

NO_LTO := $(filter-out -flto=auto,$(UTS_CFLAGS)) -fno-lto

# Link in basename order, not directory order: object order steers LTO partitioning and so the
# output bytes and size.
SOURCES := $(foreach n,$(sort $(notdir $(wildcard src/*/*.c))),$(wildcard src/*/$(n)))
ifeq ($(PIPELINE),)
SOURCES := $(filter-out src/pipe/%.c,$(SOURCES))
else ifeq ($(PIPE_RX_DEPTH),0)
SOURCES := $(filter-out src/pipe/pipe_rx%.c,$(SOURCES))
endif
SOURCES := $(filter-out $(OMIT_FILES),$(SOURCES))
ifeq ($(SSH_EXTRAS),0)
SOURCES := $(filter-out src/ssh/ssh_forward.c src/ssh/ssh_fwd_%.c,$(SOURCES))
endif
ifeq ($(STATUS_WEB),0)
SOURCES := $(filter-out src/cli/cli_status_web.c src/cli/cli_status_html.c,$(SOURCES))
ifeq ($(filter-out $(OMIT_TAGS),webclient acme),)
SOURCES := $(filter-out src/cli/cli_http_server.c,$(SOURCES))
endif
endif
LWIP_SOURCES := $(filter-out $(OMIT_FILES),\
    $(wildcard third_party/lwip/src/core/*.c third_party/lwip/src/core/ipv4/*.c third_party/lwip/src/core/ipv6/*.c))
QR_SOURCES := $(filter-out $(OMIT_FILES),third_party/qrcodegen/qrcodegen.c)
LDLIBS += $(addprefix -l,$(ZLIB) $(DRIVE_LIB) $(SERVE_LIB) $(KUBE_LIB))
OBJECTS := $(patsubst src/%.c,$(OUT)/obj/%.o,$(SOURCES)) \
    $(patsubst third_party/%.c,$(OUT)/obj/third_party/%.o,$(LWIP_SOURCES) $(QR_SOURCES))
LIBOBJECTS := $(filter-out $(OUT)/obj/app/main.o,$(OBJECTS))

# A change to any compile or link option invalidates the objects in this directory.
BUILD_STAMP := $(OUT)/build-command
.PHONY: force-build-stamp
$(BUILD_STAMP): force-build-stamp | $(OUT)
	@set -e; tmp=$$(mktemp "$@.XXXXXX"); \
	    printf '%s\n' $(call shell_quote,$(BUILD_CC) $(UTS_CPPFLAGS) $(UTS_CFLAGS)) \
	        $(call shell_quote,$(BUILD_CC) $(UTS_CPPFLAGS) $(VENDOR_CFLAGS)) \
	        $(call shell_quote,$(BUILD_CC) $(UTS_CPPFLAGS) $(NO_LTO)) \
	        $(call shell_quote,$(BUILD_CC) $(UTS_CFLAGS) $(UTS_LDFLAGS) $(DAEMON_ENTRY) $(LDLIBS)) \
	        $(call shell_quote,$(STRIP) $(STRIP_FLAGS)) > "$$tmp"; \
	    if cmp -s "$$tmp" "$@"; then rm "$$tmp"; else mv "$$tmp" "$@"; fi

.PHONY: all size link-smoke
ifeq ($(TARGET):$(CC_MACROS),sos-aarch64:)
PRODUCT_UNAVAILABLE := yes
all:
	@$(RUN) $@ --skip '$(SDK_REASON)'
else
# cprobe links every oracle op, so only the full build has one.
all: $(OUT)/subscaled $(if $(OMIT_TAGS),,$(OUT)/cprobe $(OUT)/bench_crypto $(OUT)/bench_system)
endif

ifeq ($(PRODUCT_UNAVAILABLE),yes)
link-smoke:
	@$(RUN) $@ --skip '$(SDK_REASON)'
else ifeq ($(TOOLCHAIN):$(VENDOR_TOOLCHAIN),cross:)
link-smoke:
	@$(RUN) $@ --skip 'No runner for the selected cross toolchain.'
else
link-smoke: $(OUT)/subscaled $(OUT)/link-smoke
ifeq ($(VENDOR_TOOLCHAIN),yes)
	python3 -I tools/checks/sdk-smoke.py $(OUT) $(SDK_ROOTFS)
else
	./$(OUT)/link-smoke
endif
endif

$(OUT)/link-smoke: tools/checks/link_smoke.c Makefile mk/build.mk $(BUILD_STAMP) | $(OUT)
	$(BUILD_CC) $(UTS_CPPFLAGS) $(UTS_CFLAGS) $(UTS_LDFLAGS) $< $(LDLIBS) -o $@
	$(STRIP) $@

$(OUT):
	mkdir -p $@

$(OUT)/obj/%.o: src/%.c Makefile mk/build.mk $(OMIT_STAMP) $(VERSION_STAMP) $(BUILD_STAMP)
	@mkdir -p $(@D)
	$(BUILD_CC) $(UTS_CPPFLAGS) $(UTS_CFLAGS) $(hot_opt) -MMD -MP -c $< -o $@

$(OUT)/obj/third_party/%.o: third_party/%.c Makefile mk/build.mk $(OMIT_STAMP) $(BUILD_STAMP) | vendor-check
	@mkdir -p $(@D)
	$(BUILD_CC) $(UTS_CPPFLAGS) $(VENDOR_CFLAGS) -MMD -MP -c $< -o $@

.PHONY: vendor-check
vendor-check:
	@python3 -I tools/checks/lwip.py
	@python3 -I tools/checks/qrcodegen.py

$(OUT)/subscaled: $(OBJECTS) $(DAEMON_START) $(BUILD_STAMP)
	$(BUILD_CC) $(UTS_CFLAGS) $(UTS_LDFLAGS) $(DAEMON_ENTRY) $(filter-out $(BUILD_STAMP),$^) $(LDLIBS) -o $@
ifeq ($(TOOLCHAIN),cross)
	cp $@ $@.unstripped
	$(STRIP) $(STRIP_FLAGS) $@
else
	$(STRIP) $@
endif
	@printf '%s\n' $(or $(PROFILE),max) > $(@D)/build-profile

# Every tier's size is reported; budget.py gates the tiers with a ceiling. The max tier
# omits nothing and builds into the plain output directory.
PROFILES := $(shell python3 -I tools/features.py profile-names)
SIZE_TARGET := $(if $(SDK_AVAILABLE),sos-aarch64,x86_64-musl)
size:
	+@set -e; for p in $(PROFILES); do \
	    $(DEV_MAKE) TARGET=$(if $(SDK_AVAILABLE),sos-aarch64,x86_64) PROFILE=$$p all; done
ifeq ($(SDK_AVAILABLE),)
	@echo 'NOTE: SDK absent; gating x86_64-musl executable text.'
endif
	@python3 -I tools/checks/budget.py --size \
	    $(foreach p,$(PROFILES),build/$(SIZE_TARGET)$(if $(filter max,$p),,-$p)/subscaled)

-include $(OBJECTS:.o=.d)

# Only refresh/check requires Go and /opt/ref; ordinary builds use committed metadata.
CLI_GENERATED := $(addprefix $(GEN)/,cli_docs.inc cli_tables.inc cli_dispatch.inc cli_completion_runes.inc)
$(CLI_GENERATED) &: docs/cli-reference.json docs/cli-omit.json tools/cli-docs.py tools/zstd_frame.py \
    $(OMIT_STAMP)
	python3 -I tools/cli-docs.py --output $(GEN)/cli_docs.inc --omit '$(OMIT_TAGS)'
src/cli/cli_catalog.c: $(GEN)/cli_docs.inc $(GEN)/cli_tables.inc
src/cli/cli_frame.c src/cli/cli_completion.c: $(GEN)/cli_dispatch.inc
src/cli/cli_completion_validate.c: $(GEN)/cli_completion_runes.inc

ifneq ($(filter src/cli/cli_configure_systray.c,$(SOURCES)),)
CLI_GENERATED += $(GEN)/systray_icons.inc
$(GEN)/systray_icons.inc: tools/systray-icons.py src/cli/assets/tailscale.svg src/cli/assets/tailscale.png
	@mkdir -p $(@D)
	python3 -I $^ > $@.tmp
	mv $@.tmp $@
src/cli/cli_configure_systray.c: $(GEN)/systray_icons.inc
endif

ifneq ($(filter src/httpfile/web_assets.c,$(SOURCES)),)
WEB_ASSETS := $(wildcard third_party/web-client-prebuilt/*.html third_party/web-client-prebuilt/*.zst third_party/web-client-prebuilt/*.woff2)
CLI_GENERATED += $(GEN)/web_assets.inc
$(GEN)/web_assets.inc: tools/web-assets.py $(WEB_ASSETS)
	@mkdir -p $(@D)
	python3 -I $^ > $@.tmp
	mv $@.tmp $@
src/httpfile/web_assets.c: $(GEN)/web_assets.inc
endif
