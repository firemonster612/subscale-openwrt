# Roadmap

Reference paths are relative to Tailscale v1.104.7 at `/src/tailscale`. Size estimates are in
executable bytes. Follow the build, size and parity checks in [AGENTS.md](../AGENTS.md).

Every `partial` or `missing` row in [docs/parity/](PARITY.md) has an entry here, and every entry
here has a row there. A change that finishes an entry deletes it and updates the row.

## Next

### Diagnostics

- Add client metric series when daemon HTTPS netcheck fallback, SSH forwarding
  and SFTP, or conn25 DNS transit rewriting land. See
  [Metrics, netcheck and bugreport](parity/diagnostics.md#metrics-netcheck-and-bugreport).

## Later



## After parity

### Model checking with loop contracts

- Extend `make cbmc` to the pre-authentication parsers that do not verify by unrolling:
  `dnsmsg_name`, the DNS answer and record readers, `dns_fwd_truncate_udp`, `http1_feed`,
  `portmap_ssdp_parse`, `xml_scan`, the IGD handlers, `portmap_root_url`/`portmap_url`,
  `derp_feed` and `control_key_feed`/`ctrlconn_key_feed`. Write loop invariants and decreases
  clauses in a file per proof, passed with `goto-instrument --loop-contracts-file`, so the
  parsers' source stays unchanged. Start from the harnesses in `tools/cbmc/pending/` and move
  each into `tools/cbmc/` once it proves within the runner's caps. See
  [tools/cbmc/README.md](../tools/cbmc/README.md).
