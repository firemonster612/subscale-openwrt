#!/bin/sh
# Link one program per native library and print the packages needed by the failures.
# Usage: tools/host-deps.sh '<pkg-config names>' <compiler and flags>...
libs=$1
shift
missing='' debian='' fedora=''
for lib in $libs; do
    case $lib in
    openssl)
        probe='#include <openssl/ssl.h>
#if OPENSSL_VERSION_NUMBER < 0x30000000L
#error OpenSSL 3 required
#endif
int main(void) { return TLS_method() == 0 || OpenSSL_version_num() == 0; }'
        flags='-lssl -lcrypto' deb=libssl-dev rpm=openssl-devel
        ;;
    libsodium)
        probe='#include <sodium.h>
int main(void) { return sodium_init(); }'
        flags=-lsodium deb=libsodium-dev rpm=libsodium-devel
        ;;
    libzstd)
        probe='#include <zstd.h>
int main(void) { return ZSTD_versionNumber() == 0; }'
        flags=-lzstd deb=libzstd-dev rpm=libzstd-devel
        ;;
    zlib)
        probe='#include <zlib.h>
int main(void) { return zlibVersion() == 0; }'
        flags=-lz deb=zlib1g-dev rpm=zlib-devel
        ;;
    expat)
        probe='#include <expat.h>
int main(void) { return XML_ExpatVersion() == 0; }'
        flags=-lexpat deb=libexpat1-dev rpm=expat-devel
        ;;
    yaml-0.1)
        probe='#include <yaml.h>
int main(void) { return yaml_get_version_string() == 0; }'
        flags=-lyaml deb=libyaml-dev rpm=libyaml-devel
        ;;
    libnghttp2)
        probe='#include <nghttp2/nghttp2.h>
int main(void) { return nghttp2_version(0) == 0; }'
        flags=-lnghttp2 deb=libnghttp2-dev rpm=libnghttp2-devel
        ;;
    *) echo "host-deps.sh: unknown library $lib" && exit 0 ;;
    esac
    # shellcheck disable=SC2086 # The OpenSSL probe needs two -l arguments.
    if ! printf '%s\n' "$probe" | "$@" -x c - $flags -o /dev/null >/dev/null 2>&1; then
        missing="$missing $lib" debian="$debian $deb" fedora="$fedora $rpm"
    fi
done
[ -z "$missing" ] ||
    echo "Missing development files for${missing}. Install them (Debian/Ubuntu:${debian}; Fedora:${fedora}) or point PKG_CONFIG_PATH or CPPFLAGS, CFLAGS and LDFLAGS at them."
