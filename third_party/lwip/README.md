# lwIP 2.2.1

Unmodified BSD-3-Clause sources from the release pinned in VERSION. COPYING carries
the license. The subset contains only the 22 compiled core translation units and
their headers. There are no patch files. Our options and hooks live in src/netstack/.

`make vendor-check` verifies every upstream file against SHA256SUMS, including the
complete source file set. The build checks this before compiling vendored objects.
To also check provenance, download VERSION's URL into `.cache/vendor/lwip-2.2.1.zip`
through tools/dev, then run:

```
tools/dev python3 -I tools/checks/lwip.py .cache/vendor/lwip-2.2.1.zip
```

This checks the release zip's SHA256 before comparing every vendored file byte for
byte. Keep upstream bytes unchanged on updates and regenerate SHA256SUMS from the
verified zip's selected files. A necessary future patch must be a separate file
beside this tree and listed here.
