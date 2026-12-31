#!/usr/bin/env python3
"""Check both OpenWrt dependency lists against the product link flags."""
from pathlib import Path
import re
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).parents[1]))
from openwrt_dependencies import linked_packages

OPENWRT = Path("packaging/openwrt")
PROFILES = ("eco", "balanced", "max")


def configured_depends(makefile, package_name):
    source = makefile.read_text().replace("\\\n", " ")
    package = re.search(rf"^define Package/{package_name}\n(.*?)^endef", source, re.M | re.S)
    rows = re.findall(r"^\s*DEPENDS\s*:?=\s*([^\n]+)", package[1], re.M) if package else []
    if len(rows) != 1:
        sys.exit(f"{makefile}: declare one DEPENDS row inside Package/{package_name}.")
    configured = {profile: {"libc"} for profile in PROFILES}  # Implicit OpenWrt runtime.
    for token in rows[0].split("#", 1)[0].split():
        if token.startswith("@"):
            continue
        match = re.fullmatch(r"\+(?:(SUBSCALE_PROFILE_(?:ECO|BALANCED|MAX)):)?([a-z0-9_-]+)", token)
        if not match:
            sys.exit(f"{makefile}: use +package or +SUBSCALE_PROFILE_*:package in DEPENDS, got {token!r}.")
        condition, name = match.groups()
        # OpenWrt's libopenssl make target emits the libopenssl3 package (ABI_VERSION=3).
        name = {"libopenssl": "libopenssl3", "libnghttp2": "libnghttp2-14"}.get(name, name)
        for profile in PROFILES:
            if not condition or condition == f"SUBSCALE_PROFILE_{profile.upper()}":
                configured[profile].add(name)
    return configured


def product_link_flags(profile):
    result = subprocess.run(
        ["make", "--no-print-directory", "-s", "TARGET=sos-aarch64", f"PROFILE={profile}", "OMIT=",
         "--eval", "print-link-flags: ; @printf '%s\\n' '$(LDLIBS)'", "print-link-flags"],
        check=True, capture_output=True, text=True,
    )
    return result.stdout.split()


def main():
    firmware = OPENWRT / "subscale/Makefile"
    feed = OPENWRT / "feed.mk.in"
    profiles = configured_depends(firmware, "tailscale")
    balanced = configured_depends(feed, "subscale")["balanced"]
    checks = [(firmware, profile, deps) for profile, deps in profiles.items()]
    checks.append((feed, "balanced", balanced))
    failed = False
    for makefile, profile, declared in checks:
        linked = set(linked_packages(product_link_flags(profile), profile))
        if linked != declared:
            missing = ", ".join(sorted(linked - declared)) or "none"
            extra = ", ".join(sorted(declared - linked)) or "none"
            print(f"{makefile}: {profile} DEPENDS missing {missing}, extra {extra}. "
                  "Match the firmware packages of the product link libraries.", file=sys.stderr)
            failed = True
    return failed


if __name__ == "__main__":
    sys.exit(main())
