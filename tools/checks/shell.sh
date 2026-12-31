#!/bin/sh
# Analyze the container entry point, every shell helper and the router package's scripts.
set -eu
shellcheck tools/dev
find tools packaging test -type f \( -name '*.sh' -o -name '*.init' -o -name '*.wrapper' \) \
    -exec shellcheck {} + || {
    echo 'Fix the shellcheck finding; quote expansions and propagate command failures.' >&2
    exit 1
}
