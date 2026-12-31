#!/bin/sh
# Check every harness package, using the same reference overlays as its build.
set -eu
sh tools/checks/go_format.sh tools

# These commands and the Unicode generator are standalone Go programs.
go vet tools/checks/go_size.go tools/checks/go_sources.go tools/checks/go_size_test.go
go test tools/checks/go_size.go tools/checks/go_sources.go tools/checks/go_size_test.go
go vet tools/checks/go_ownership.go tools/checks/go_sources.go
go test tools/checks/go_ownership.go tools/checks/go_sources.go
go vet tools/taildrop-unicode.go
go test tools/taildrop-unicode.go

# cli-export.go is compiled only as part of the pinned CLI package via an overlay.
overlay=$(mktemp build/cli-vet-overlay.XXXXXX)
trap 'rm "$overlay"' EXIT
python3 -I tools/cli-docs.py --export-overlay >"$overlay"
go -C /src/tailscale vet -overlay "$PWD/$overlay" ./cmd/tailscale/cli
rm "$overlay"
trap - EXIT

go run tools/checks/go_size.go tools/checks/go_sources.go
python3 -I tools/checks/single_owner.py
cd harness
# Staticcheck opens package source paths itself instead of reading Go's overlay.
# Materialize the overlay (OVERLAY in mk/harness.mk, through build/netmap-overlay.json)
# in this disposable container's reference tree: the oracle fragments it adds, removed on
# exit, and the upstream files it patches, put back on exit with their timestamps so make
# does not patch a patched file later in the same container. Test files are not needed.
pairs=$(python3 -I -c '
import json, sys
for dst, src in json.load(open(sys.argv[1]))["Replace"].items():
    if not src.endswith("_test.go"):
        print(src, dst)' ../build/netmap-overlay.json)
added=$(printf '%s\n' "$pairs" | grep '^/work/harness/overlay/' | cut -d ' ' -f 2)
patched=$(printf '%s\n' "$pairs" | grep -v '^/work/harness/overlay/' | cut -d ' ' -f 2)
restore() {
    for f in $added; do
        if [ -f "$f" ]; then rm "$f"; fi
    done
    for f in $patched; do
        if [ -f "$f.upstream" ]; then mv "$f.upstream" "$f"; fi
    done
}
trap restore 0
for f in $patched; do cp -p "$f" "$f.upstream"; done
printf '%s\n' "$pairs" | while read -r src dst; do cp "$src" "$dst"; done
go vet -mod=mod -modfile=../build/netmap-harness.mod -overlay ../build/netmap-overlay.json ./... || {
    echo 'Fix go vet findings in the harness before proceeding.' >&2
    exit 1
}
GOFLAGS="-buildvcs=false -mod=mod -modfile=../build/netmap-harness.mod -overlay=../build/netmap-overlay.json" python3 -I ../tools/checks/go.py "$@" || {
    echo 'Fix staticcheck findings; use a reasoned suppression only for deliberate oracle behavior.' >&2
    exit 1
}
