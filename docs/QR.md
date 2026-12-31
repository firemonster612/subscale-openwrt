# CLI login QR codes

`up --qr` and `login --qr` use the unmodified Nayuki C encoder pinned in
`third_party/qrcodegen/VERSION`. The SDK's LVGL archive contains QR code symbols,
but root-cascade ships no LVGL shared library. The CLI links firmware libz for PNG
compression; native musl checks build the pinned test copy in tools/Dockerfile.

Compatibility follows Tailscale v1.104.7 and skip2/go-qrcode da1b6568686e:
Medium error correction without boosting, the first fitting version, the same
numeric/alphanumeric/byte segment choices, and the first lowest-scoring mask.
`cli_qr_matrix.c` ports skip2's segment selection and penalty rules under its MIT
license. Nayuki still performs every data encoding, error correction and matrix
construction operation. There is no local QR encoder.

Terminal output includes the four-module quiet zone, inverted display with light
modules drawn as blocks, two columns per module for ASCII/large, and paired rows
for small. The final odd small row and extra trailing newline match the reference.
Auto selects ASCII outside UTF-8 locales, small on ordinary UTF-8 terminals, and
consults the Linux console keyboard mode and font map on a console.

`up --json` includes QR without requiring --qr. The PNG is 128x128, with the
reference's nearest-module scaling and palette. Decoded pixels and dimensions
match; compressed PNG bytes differ between Go's encoder and zlib.

`OMIT=qrcodes` drops all three CLI QR sources, the vendored encoder, and libz.
The existing CLI catalogue omission removes --qr and --qr-format from up/login.
JSON omits QR, as the reference does.

Verification:

- `tools/dev build/tsharness diff -scenario cli-qr` obtains a real login URL from
  testcontrol. A LocalAPI proxy suppresses re-login and requests the daemon's
  initial pending notification so both CLIs receive exactly the same URL. It
  compares complete stdout/stderr/exit status for auto, ascii, large, small and
  JSON, allowing only PNG compression differences by comparing decoded pixels.
- `tools/dev make PROFILE=router OMIT_SCENARIOS=cli-qr omit-scenarios` compares
  with the reference built using the same omission, including mixed pairings.
- `tools/dev build/tsharness fuzz -op qr` generates URLs with mixed segments and
  lengths through the CLI's existing 511-byte notification limit, comparing PNG
  pixels with skip2. All operations also run under ASan/UBSan in `make check`.
- `tools/dev python3 -I tools/checks/qrcodegen.py .cache/vendor/qrcodegen-1.8.0.tar.gz`
  verifies release provenance as well as individual source checksums.

Memory: the QR code's storage is CLI-only `.bss` that the daemon never touches. It includes
the kernel's bounded 65535-entry console Unicode map and bounded QR work storage; segments
(`qrcodegen_Segment`) are bounded to 512 entries.
