#!/bin/sh
# Pack subscaled as the SmartOS firmware's opkg package `tailscale`, the way the firmware's
# scripts/ipkg-build and include/package-pack.mk do, without its build system. The version,
# Provides, conffiles and description come from the firmware-tree package's Makefile; the
# installed files are its files/. Usage: tools/ipk.sh BINARY OUTDIR PROFILE
set -eu
binary=$1
out=$2
profile=$3
pkg=packaging/openwrt/subscale
name=tailscale
arch=aarch64_cortex-a53

# A NAME:=value line of the package Makefile, and the body of a `define Package/...` block.
field() {
    sed -n "s/^[[:space:]]*$1:=//p" "$pkg/Makefile"
}
block() {
    sed -n "\\|^define Package/$name/$1\$|,/^endef/{/^define /d;/^endef/d;p;}" "$pkg/Makefile"
}

version="$(field PKG_VERSION)-r$(field PKG_RELEASE)"
epoch=${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct)}

# The firmware package of each shared library the binary needs, after the stock Depends.
depends=$(readelf -d "$binary" | python3 -I tools/openwrt_dependencies.py "$binary" "$profile")

rm -rf "$out"
root=$out/root
control=$root/CONTROL
mkdir -p "$control" "$root/usr/sbin" "$root/usr/libexec" "$root/etc/init.d" "$root/etc/config"
install -m 0755 "$binary" "$root/usr/sbin/tailscaled"
ln -s tailscaled "$root/usr/sbin/tailscale"
install -m 0755 "$pkg/files/tailscaled.wrapper" "$root/usr/libexec/tailscaled"
install -m 0755 "$pkg/files/tailscale.init" "$root/etc/init.d/tailscale"
install -m 0644 "$pkg/files/tailscale.conf" "$root/etc/config/tailscale"

# As package-pack.mk: conffiles that are packaged files go to CONTROL/conffiles, the rest
# (directories the daemon fills) to the sysupgrade keep list.
for path in $(block conffiles); do
    if [ -f "$root$path" ]; then
        echo "$path" >>"$control/conffiles"
    else
        mkdir -p "$root/lib/upgrade/keep.d"
        echo "$path" >>"$root/lib/upgrade/keep.d/$name"
    fi
done

# The maintainer scripts package-pack.mk gives every package: /lib/functions.sh enables and
# starts the init script on install, and stops and disables it on removal.
cat >"$control/postinst" <<'EOF'
#!/bin/sh
[ "${IPKG_NO_SCRIPT}" = "1" ] && exit 0
[ -s ${IPKG_INSTROOT}/lib/functions.sh ] || exit 0
. ${IPKG_INSTROOT}/lib/functions.sh
default_postinst $0 $@
EOF
cat >"$control/prerm" <<'EOF'
#!/bin/sh
[ -s ${IPKG_INSTROOT}/lib/functions.sh ] || exit 0
. ${IPKG_INSTROOT}/lib/functions.sh
default_prerm $0 $@
EOF
chmod 0755 "$control/postinst" "$control/prerm"
find "$root" -type d -exec chmod 0755 {} +
find "$root" -type f ! -perm -u+x -exec chmod 0644 {} +

pack() {
    tar --format=gnu --numeric-owner --owner=0 --group=0 --sort=name --mtime="@$epoch" -cf - "$@" |
        gzip -9n
}
work=$out/work
mkdir -p "$work"
(cd "$root" && pack --exclude=./CONTROL .) >"$work/data.tar.gz"
{
    echo "Package: $name"
    echo "Version: $version"
    echo "Depends: $depends"
    echo "Provides: $name-any, $(field PROVIDES)"
    echo "Source: $pkg"
    echo "SourceName: $(field PKG_NAME)"
    echo "License: $(field PKG_LICENSE)"
    echo "Section: $(field SECTION)"
    echo "SourceDateEpoch: $epoch"
    echo "Architecture: $arch"
    echo "Installed-Size: $(gzip -dc "$work/data.tar.gz" | wc -c)"
    printf 'Description: '
    block description | sed -e 's,^[[:space:]]*, ,'
} >"$control/control"
chmod 0644 "$control/control"
(cd "$control" && pack .) >"$work/control.tar.gz"
echo 2.0 >"$work/debian-binary"
ipk=$out/${name}_${version}_$arch.ipk
(cd "$work" && pack ./debian-binary ./data.tar.gz ./control.tar.gz) >"$ipk"
rm -r "$work"
echo "$ipk"
