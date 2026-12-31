# Bounded proofs of the pre-authentication parsers

`tools/dev make cbmc` runs [CBMC](https://github.com/diffblue/cbmc) on one proof per
`tools/cbmc/*.c`, two at a time, each stopped past 6 GiB of address space or 15 minutes
(`run.sh` fixes both, so `make -j` cannot overload a shared machine). It is a separate long
check, not part of `make check`.

Each proof feeds a parser every input up to a stated length and fails if any of them can read or
write out of bounds, follow a bad pointer, overflow signed arithmetic, shift past a type's width
or divide by zero, or if its own assertions about the parser's result fail. Unwinding
assertions make a loop bound that is too small a failure, never a partial proof. So a pass
means memory safety for all inputs up to the bound, and nothing past it.

`sh tools/cbmc/run.sh <proof>...` inside `tools/dev` runs single proofs. The first run downloads
the pinned CBMC release into `.cache/cbmc-<version>/` and checks its SHA-256; `run.sh` names
both.

## What is proved

The bound is in each proof's header comment, with the reason it is enough. Times and peak
memory are from one run on the dev container.

| Proof | Parser | Bound | Time | Peak memory |
| --- | --- | --- | --- | --- |
| `stun` | `stun_parse` (STUN binding responses) | 48 bytes | 6 s | 384 MiB |
| `pxp` | `portmap_pmp_parse`, `portmap_pcp_parse` | 72 bytes | under 1 s | 28 MiB |
| `disco` | `disco_envelope_parse`, `disco_parse` | 200 bytes | 28 s | 2.0 GiB |

## What is not covered yet

CBMC unrolls every loop to its bound, and the formula grows with the product of the loop
bounds and the input length. The parsers below did not reach a verdict within 6 GiB and 15
minutes at bounds big enough to mean anything. DNS name decoding is the clearest case: its
compression loop follows up to 128 pointers, each of which re-enters the label loop, and every
DNS proof inherits that cost. The HTTP, XML and DERP parsers are streaming state machines
whose loops run once per byte across several reads.

| Parser | Harness |
| --- | --- |
| `dnsmsg_name` | `pending/dnsmsg_name.c` (with the stub contract `pending/dnsmsg_name.h`) |
| `dnsmsg_answer`, `dnsmsg_skip_questions`, `dnsmsg_record` | `pending/dns_answer.c` |
| `dns_fwd_truncate_udp` | `pending/dns_fwd.c` |
| `http1_feed` | `pending/http1.c` |
| `portmap_ssdp_parse` | `pending/ssdp.c` |
| `xml_scan` | `pending/xml.c` |
| IGD description and SOAP handlers | `pending/igd.c` |
| `portmap_root_url`, `portmap_url` | `pending/url.c` |
| `derp_feed` | `pending/derp.c` |
| `control_key_feed`, `ctrlconn_key_feed` | `pending/control_key.c` |

`run.sh` does not run `pending/`. Those harnesses are starting points for loop contracts
(`goto-instrument --loop-contracts-file`, no source changes), which replace unrolling with an
inductive invariant per loop; [docs/ROADMAP.md](../../docs/ROADMAP.md) plans that work.
Until then the oracle fuzzers (`tsharness fuzz`) and the sanitizer runs in `make check` cover
these parsers with full-size messages.

## Limits

- A bound proves nothing past it. The proofs complement the oracle fuzzers and sanitizers in
  `make check`, which run full-size messages.
- CBMC treats uninitialised memory as arbitrary values, so each property holds whatever those
  bytes contain, but reading them is not itself reported. GCC's analyzer and the sanitizers
  cover that. goto-instrument's `--uninitialized-check` reports every variable set through a
  pointer (`size_t n; f(&n)`), which the parsers do throughout, so it is not used.
- Crypto and I/O functions are left without bodies: CBMC returns arbitrary values from them
  and leaves their buffers as they were, which for decryption in place means arbitrary
  plaintext.

## When a proof fails

A failure is a parser bug, never a reason to change the bound or the proof. `run.sh` prints the
command that reproduces it with a counterexample trace (`--trace`). Fix the parser and add a
unit test in `test/<module>/` with the counterexample's bytes.

To add a proof, copy `stun.c`, name its sources and flags in the header comment, and keep its
run under about five minutes. A parser that cannot meet that by unrolling waits for loop
contracts in `pending/`.
