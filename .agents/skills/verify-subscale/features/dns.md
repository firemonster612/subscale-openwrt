# MagicDNS

Resolve a peer by name and distinguish a missing name from a resolver failure.

## Sub-features

`resolver-status`, `peer-address`, `reverse-lookup`, `missing-name`.

## How to get to it (user POV)

Enable DNS with `tailscale up --accept-dns=true`. Inspect `tailscale dns status --json`,
run `tailscale dns query node1 AAAA` and query 100.100.100.100 with a DNS client.

## Driving it with $GUIDE/drive

Use [reference comparisons](README.md#reference-comparisons) for a DNS-enabled tailnet.

```sh
tools/dev build/tsharness diff -scenario dns-cli
tools/dev build/tsharness diff -scenario magicdns
```

Check `TailscaleDNS` and `MagicDNSEnabled` are true and the suffix is `tail.test`.
Check the AAAA query exits 0. Over both UDP and TCP, node1 and node1.tail.test should
return 100.64.0.2, its PTR should return node1.tail.test., and missing.tail.test
should return NXDOMAIN.

## Gotchas

The interactive lab starts with DNS disabled. Resolver ports vary. A successful CLI
exit alone cannot prove a positive DNS answer.
