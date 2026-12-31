# Serve and Funnel

Expose an HTTP backend to peers and check how it receives requests.

## Sub-features

`mounts`, `redirects`, `identity`, `public-ingress`.

## How to get to it (user POV)

Use `tailscale serve --bg --http=8081 3000` and `tailscale serve status` for tailnet access.
Use `tailscale funnel --bg 3000`, `tailscale funnel status` and `tailscale funnel reset`
for public access in the isolated scenario.

Configure a proxy with the Serve LocalAPI and request paths on
`http://node1.tail.test:8080` from another node. Try `/api/`, `/api/deep` and `/redirect`.

## Driving it with $GUIDE/drive

Run these [reference comparisons](README.md#reference-comparisons).

```sh
tools/dev build/tsharness diff -scenario serve-cli
tools/dev build/tsharness diff -scenario serve-http
tools/dev build/tsharness diff -scenario funnel
```

Check the CLI moves from no configuration to a tailnet-only URL on 8081.
The HTTP scenario posts the configuration,
starts a local backend and sends requests from a peer over IPv4 and IPv6. Check both
`serve.http` entries for mount and query handling, redirects and the rejection of
spoofed identity headers. Check `serve.http.bounds` separately for the header limit.

## Gotchas

The Funnel scenario supplies its own ingress peer and certificates. Check missing
permission and disallowed port failures, then HTTPS 200 and a 2,048-byte TCP echo.
After disabling Funnel, ingress must return 403. Reset leaves no serve configuration.
Keep these tests off a real public endpoint.
