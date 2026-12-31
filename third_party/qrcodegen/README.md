# Nayuki QR Code generator 1.8.0

Unmodified C sources from the release pinned in VERSION. The MIT license appears
in both source files and LICENSE. The SDK has an LVGL static archive containing a
modified copy, but firmware root-cascade ships no LVGL shared library.

`make vendor-check` verifies SHA256SUMS. To verify the original archive too:

```
tools/dev python3 -I tools/checks/qrcodegen.py .cache/vendor/qrcodegen-1.8.0.tar.gz
```

Format, tidy, analyzer and structure checks already exclude all of third_party/.
Our skip2 compatibility rules and terminal/PNG rendering live in src/cli/cli_qr*.
SKIP2-LICENSE preserves that library's MIT notice.
