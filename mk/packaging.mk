# Installs the build and builds and verifies the SmartOS opkg package.
# Add install, package build or verification targets here.

# make install puts the daemon at $(PREFIX)/sbin/tailscaled and the CLI symlink at
# $(PREFIX)/bin/tailscale, as the reference's Linux packages do.
PREFIX ?= /usr/local
SBINDIR := $(PREFIX)/sbin
BINDIR := $(PREFIX)/bin
SYSTEMD_UNIT_DIR ?= $(PREFIX)/lib/systemd/system
.PHONY: install
install: $(OUT)/subscaled
	install -D -m 0755 $(call shell_quote,$(OUT)/subscaled) $(call shell_quote,$(DESTDIR)$(SBINDIR)/tailscaled)
	install -d $(call shell_quote,$(DESTDIR)$(BINDIR))
	ln -sfnT "$$(realpath -ms --relative-to=$(call shell_quote,$(BINDIR)) -- $(call shell_quote,$(SBINDIR)/tailscaled))" \
	    $(call shell_quote,$(DESTDIR)$(BINDIR)/tailscale)
ifneq ($(SYSTEMD_UNIT),)
	install -d $(call shell_quote,$(DESTDIR)$(SYSTEMD_UNIT_DIR))
	python3 -I -c 'import json, sys; print(sys.stdin.read().replace("@TAILSCALED@", json.dumps(sys.argv[1].replace("%", "%%"), ensure_ascii=False)), end="")' \
	    $(call shell_quote,$(SBINDIR)/tailscaled) <'packaging/systemd/tailscaled.service' \
	    >$(call shell_quote,$(DESTDIR)$(SYSTEMD_UNIT_DIR)/tailscaled.service)
endif

# The opkg package for the SmartOS router (docs/ROUTER.md), of the balanced tier unless PROFILE
# names another, stamped with the package version. ipk-check proves it against the firmware's
# stock tailscale package. TIER=router adds the send pipeline to max, as the OpenWrt recipe does.
IPK_FIELD = $(shell sed -n 's/^$(1):=//p' packaging/openwrt/subscale/Makefile)
.PHONY: ipk ipk-check ipk-build ipk-verify ipk-staged-build
ifeq ($(SDK_AVAILABLE),)
ipk ipk-check:
	@$(RUN) $@ --skip '$(SDK_REASON)'
else
ipk ipk-check:
	+@$(DEV_MAKE) TARGET=sos-aarch64 TIER=router PROFILE=$(PROFILE) \
	    OPENWRT_VERSION=$(call IPK_FIELD,PKG_VERSION)-$(call IPK_FIELD,PKG_RELEASE) \
	    $(if $(filter ipk,$@),$(IPK_SWITCHES) ipk-build,ipk-verify)
ipk-build: $(OUT)/subscaled
	sh tools/ipk.sh $(OUT)/subscaled build/ipk/$(PROFILE) $(PROFILE)
ipk-verify: ipk-build ipk-staged-build
	python3 -I tools/checks/budget.py --size $(OUT)/subscaled
	python3 -I tools/checks/ipk.py build/ipk/$(PROFILE) $(OUT)/subscaled $(SDK)/packages/cascade $(SDK_ROOTFS)
# Builds the vendor binary from only the paths the OpenWrt recipe's Build/Prepare stages.
# The copy's directory is named after the path list, so a path dropped from the list is gone
# from the copy.
IPK_STAGED := $(call IPK_FIELD,SUBSCALE_STAGED)
IPK_STAGE := build/ipk-staged/$(subst $(space),+,$(IPK_STAGED))
ipk-staged-build:
	mkdir -p $(IPK_STAGE)
	tar -cf - $(IPK_STAGED) | tar -C $(IPK_STAGE) --recursive-unlink -xf -
	+$(DEV_MAKE) -C $(IPK_STAGE) TARGET=sos-aarch64 TIER=router PROFILE=$(PROFILE) OMIT= \
	    SDK=$(SDK) OUT=build/openwrt build/openwrt/subscaled
endif
