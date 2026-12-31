#
# Build `tailscale` as a drop-in replacement for the packages feed's OpenWrt package: same files,
# init script options and conffiles (docs/ROUTER.md). `make ipk` in the repository root
# packs the same package without the firmware's build system, from this file's version
# and conffiles and the same files/.
#

include $(TOPDIR)/rules.mk

PKG_NAME:=subscale
# The Tailscale release whose behaviour we mirror, then our own revision of that port.
PKG_VERSION:=1.104.7+u1
PKG_RELEASE:=1

PKG_LICENSE:=BSD-3-Clause
PKG_BUILD_PARALLEL:=1

# The Subscale checkout to build. By default, the one this directory belongs to, which
# holds when the package directory is linked (not copied) into the tree or a feed.
SUBSCALE_SRC ?= $(abspath $(CURDIR)/../../..)

include $(INCLUDE_DIR)/package.mk

# The repository's Makefile already strips with --strip-section-headers, which the tree's
# strip cannot read; it would fail on the file and leave it as it is.
RSTRIP:=:

# A resource tier from tools/profiles.txt (docs/TIERS.md).
SUBSCALE_PROFILE:=$(if $(CONFIG_SUBSCALE_PROFILE_MAX),max,$(if $(CONFIG_SUBSCALE_PROFILE_ECO),eco,balanced))
SUBSCALE_OUT:=build/openwrt
PKG_CONFIG_DEPENDS:=CONFIG_SUBSCALE_PROFILE_ECO CONFIG_SUBSCALE_PROFILE_BALANCED CONFIG_SUBSCALE_PROFILE_MAX \
	CONFIG_SUBSCALE_SWITCHES

define Package/tailscale
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=VPN
  TITLE:=Tailscale client reimplemented in C (Subscale)
  DEPENDS:=+ca-bundle +kmod-tun +libopenssl +libsodium +libzstd +SUBSCALE_PROFILE_MAX:openssh-sftp-server \
	+SUBSCALE_PROFILE_MAX:zlib +SUBSCALE_PROFILE_MAX:libexpat +SUBSCALE_PROFILE_MAX:libnghttp2 +SUBSCALE_PROFILE_MAX:libyaml
  PROVIDES:=tailscaled
endef

define Package/tailscale/description
  Subscale: a C reimplementation of the Tailscale client that mirrors
  Tailscale v1.104.7. Not affiliated with Tailscale Inc.
endef

define Package/tailscale/config
	choice
		prompt "Subscale build profile"
		depends on PACKAGE_tailscale
		default SUBSCALE_PROFILE_BALANCED

		config SUBSCALE_PROFILE_ECO
			bool "eco: the smallest devices; login, routing, exit nodes and MagicDNS"

		config SUBSCALE_PROFILE_BALANCED
			bool "balanced: home and travel routers"

		config SUBSCALE_PROFILE_MAX
			bool "max: every feature"
	endchoice

	config SUBSCALE_SWITCHES
		string "Extra build switches"
		depends on PACKAGE_tailscale
		default ""
		help
		  Switches from docs/BUILDING.md that override the profile, separated by
		  spaces, such as: OMIT=ssh PIPE_TX_DEPTH=4
		  A feature added with KEEP or SSH_EXTRAS=1 may need packages this one does not
		  depend on, such as openssh-sftp-server for SFTP.
endef

define Package/tailscale/conffiles
/etc/config/tailscale
/etc/tailscale/
endef

# What Build/Prepare copies from the checkout. `make ipk-check` builds from exactly these paths.
SUBSCALE_STAGED:=Makefile mk src third_party tools docs

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
	tar -C $(SUBSCALE_SRC) -cf - $(SUBSCALE_STAGED) | tar -C $(PKG_BUILD_DIR) -xf -
endef

# OPENWRT_VERSION stamps the version `tailscale version` reports, as the packages feed's
# tailscale stamps version.shortStamp and version.longStamp. TIER=router gives max the
# router's send pipeline, which balanced has anyway; eco has no threads for one. OPT picks the
# optimisation level, so TARGET_CFLAGS' own -O is dropped.
define Build/Compile
	+$(MAKE) $(PKG_JOBS) -C $(PKG_BUILD_DIR) TIER=router PROFILE=$(SUBSCALE_PROFILE) \
		OMIT= CROSS_COMPILE="$(TARGET_CROSS)" CC="$(TARGET_CC)" SYSROOT="$(STAGING_DIR)" \
		CPPFLAGS="$(TARGET_CPPFLAGS)" CFLAGS="$(filter-out -O%,$(TARGET_CFLAGS))" LDFLAGS="$(TARGET_LDFLAGS)" \
		OUT=$(SUBSCALE_OUT) OPENWRT_VERSION=$(PKG_VERSION)-$(PKG_RELEASE) \
		$(call qstrip,$(CONFIG_SUBSCALE_SWITCHES)) $(SUBSCALE_OUT)/subscaled
endef

define Package/tailscale/install
	$(INSTALL_DIR) $(1)/usr/sbin $(1)/usr/libexec $(1)/etc/init.d $(1)/etc/config
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/$(SUBSCALE_OUT)/subscaled $(1)/usr/sbin/tailscaled
	$(LN) tailscaled $(1)/usr/sbin/tailscale
	$(INSTALL_BIN) ./files/tailscaled.wrapper $(1)/usr/libexec/tailscaled
	$(INSTALL_BIN) ./files/tailscale.init $(1)/etc/init.d/tailscale
	$(INSTALL_DATA) ./files/tailscale.conf $(1)/etc/config/tailscale
endef

$(eval $(call BuildPackage,tailscale))
