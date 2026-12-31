# Headscale integration

Set the repository Actions variable `HEADSCALE_NIGHTLY=true` to enable scheduled runs.
The workflow runs Headscale's Docker integration suite
with the max-tier Subscale image in place of each Tailscale client version. Scheduled runs
require a default-branch commit from the last 26 hours. Manual runs always start the suite.

`skip.txt` lists tests that need separate client images or infrastructure. Tests in
`expected-failures.txt` also fail with stock Tailscale 1.104.7. A failure there is allowed.
The report flags missing results and unexpected failures, and prints flaky tests and
expected failures that passed.

## Run one test locally

Use Docker and the Go version in Headscale's `go.mod`. Run these commands from the
Subscale root to create a fresh checkout and build both images.

```sh
mkdir -p .cache/tmp .cache/hs-image
export TMPDIR="$PWD/.cache/tmp"
git clone https://github.com/juanfont/headscale .cache/headscale
git -C .cache/headscale checkout --detach 9597398856d5812bef8a4199c9733626fd07ba99
git -C .cache/headscale apply ../../tools/headscale/headscale.patch
(cd .cache/headscale && go build -o hi ./cmd/hi &&
    CGO_ENABLED=0 go build -o headscale ./cmd/headscale &&
    docker build --file Dockerfile.integration-ci --tag headscale-it:local .)
tools/dev make PROFILE=max build/x86_64-musl/subscaled
cp build/x86_64-musl/subscaled .cache/hs-image/
docker build --file tools/headscale/Dockerfile --tag subscale-hs:local .cache/hs-image
export HEADSCALE_DIR="$PWD/.cache/headscale" SUBSCALE_IMAGE=subscale-hs:local
export TESTS=TestPingAllByIP
tools/headscale/run.sh 0 1 .cache/hs-out
tools/headscale/summarize.sh .cache/hs-out/results.txt
```

Set `TESTS` to a space-separated list for a subset and use the same value for both
scripts. With `TESTS` unset, the scripts discover the full list from the checkout.

## Move the pin

Update `HEADSCALE_REV` in `.github/workflows/headscale.yml` and the checkout above.
Check that `headscale.patch` still applies to `integration/tsic/tsic.go`, run a smoke
test, and recheck both lists against the new suite.
