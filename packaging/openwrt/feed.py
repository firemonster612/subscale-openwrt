#!/usr/bin/env python3
"""Build a release asset and its standalone OpenWrt packages feed entry from HEAD."""
import argparse
import hashlib
from pathlib import Path
import re
import subprocess

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("repository", help="GitHub owner/repo for the release assets")
parser.add_argument("output", type=Path)
args = parser.parse_args()
if not re.fullmatch(r"[\w.-]+/[\w.-]+", args.repository, re.ASCII):
    parser.error("expected owner/repo")


def tracked(path):
    return subprocess.check_output(["git", "show", "HEAD:packaging/openwrt/" + path], text=True)


firmware = tracked("subscale/Makefile")
stamp = re.search(r"^PKG_VERSION:=(.+)$", firmware, re.M)[1]
# apk accepts a patch suffix (_p1), while the firmware stamps the CLI with +u1.
version = stamp.replace("+u", "_p")
name = "subscale-" + version
package = args.output / "net/subscale"
package.mkdir(parents=True, exist_ok=True)
files = package / "files"
files.mkdir(exist_ok=True)
for filename in ("tailscale.conf", "tailscale.init", "tailscaled.wrapper"):
    (files / filename).write_text(tracked("subscale/files/" + filename))
archive = args.output / (name + ".tar.gz")
subprocess.run(["git", "archive", "--prefix=" + name + "/", "-o", archive, "HEAD"], check=True)
recipe = tracked("feed.mk.in").replace("@VERSION@", version)
recipe = recipe.replace("@REPO@", args.repository)
digest = hashlib.sha256(archive.read_bytes()).hexdigest()
(package / "Makefile").write_text(recipe.replace("@HASH@", digest))
print(f"{digest}  {archive}")
