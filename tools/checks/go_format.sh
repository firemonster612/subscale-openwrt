#!/bin/sh
# Check Go formatting in the supplied paths.
set -eu
files=$(gofmt -l "$@")
if [ -n "$files" ]; then
    printf '%s\nRun tools/dev sh tools/checks/format.sh --fix.\n' "$files" >&2
    exit 1
fi
