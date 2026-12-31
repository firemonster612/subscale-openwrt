"""Map product libraries to their SmartOS firmware packages."""
import re
import sys

STOCK_DEPENDS = ("libc", "ca-bundle", "kmod-tun")
LIBRARIES = {
    "-lssl": ("libssl.so.3", "libopenssl3"),
    "-lcrypto": ("libcrypto.so.3", "libopenssl3"),
    "-lsodium": ("libsodium.so.26", "libsodium"),
    "-lzstd": ("libzstd.so.1", "libzstd"),
    "-lz": ("libz.so.1", "zlib"),
    "-lnghttp2": ("libnghttp2.so.14", "libnghttp2-14"),
    "-lexpat": ("libexpat.so.1", "libexpat"),
    "-lyaml": ("libyaml-0.so.2", "libyaml"),
}


def runtime_dependencies(profile):
    return ("openssh-sftp-server",) if profile == "max" else ()


def dependencies(libraries, packages, subject, profile):
    result = dict.fromkeys(STOCK_DEPENDS + runtime_dependencies(profile))
    for library in libraries:
        if library not in packages:
            sys.exit(f"{subject} needs {library}: name its firmware package in tools/openwrt_dependencies.py.")
        result[packages[library]] = None
    return list(result)


def linked_packages(flags, profile):
    # Musl supplies math and libc from the same package.
    packages = {flag: package for flag, (_, package) in LIBRARIES.items()} | {"-lm": "libc"}
    return dependencies((flag for flag in flags if flag.startswith("-l")), packages, profile, profile)


def needed_packages(readelf, binary, profile):
    packages = {soname: package for soname, package in LIBRARIES.values()} | {"libc.so": "libc"}
    return dependencies(re.findall(r"\(NEEDED\).*\[(.*)\]", readelf), packages, binary, profile)


if __name__ == "__main__":
    print(", ".join(needed_packages(sys.stdin.read(), *sys.argv[1:])))
