#!/bin/sh
# Keep all three implementation languages formatted, including new files. With --fix, format
# them in place instead; tools/dev runs as root, so the files then go back to the owner of the
# repository.
set -eu
FIX='Run tools/dev sh tools/checks/format.sh --fix.'
# third_party/ is unmodified upstream code, excluded from formatting.
c_sources() {
    find src test tools/cbmc -type f \( -name '*.c' -o -name '*.h' \) -exec "$@" {} +
}
shell_scripts() {
    find tools packaging test -type f \( -name '*.sh' -o -name '*.init' -o -name '*.wrapper' \) \
        -exec "$@" {} + && "$@" tools/dev
}
go_sources() {
    find harness tools test -type f -name '*.go' -exec "$@" {} +
}
hand_back() {
    c_sources chown "$owner"
    shell_scripts chown "$owner"
    go_sources chown "$owner"
}
if [ "${1:-}" = --fix ]; then
    # On exit, so a formatter that fails partway leaves no file it rewrote owned by root.
    if [ "$(id -u)" = 0 ]; then
        owner=$(stat -c %u:%g .)
        trap hand_back EXIT
    fi
    c_sources clang-format -i
    gofmt -w harness tools test
    shell_scripts shfmt -w -i 4
    exit 0
fi
c_sources clang-format --dry-run --Werror || {
    echo "$FIX" >&2
    exit 1
}
sh tools/checks/go_format.sh harness tools test
shell_scripts shfmt -d -i 4 || {
    echo "$FIX" >&2
    exit 1
}
