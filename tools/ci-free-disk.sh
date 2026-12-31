#!/bin/sh
# Free disk on a GitHub-hosted runner: make check and the Headscale suite outgrow its default
# free space. Deletes preinstalled toolchains Subscale does not use, and unused Docker images.
set -eu
for toolchain in /usr/share/dotnet /usr/local/lib/android /opt/ghc /opt/hostedtoolcache/CodeQL; do
    if [ -d "$toolchain" ]; then sudo rm -r "$toolchain"; fi
done
docker image prune -a -f
df -h /
