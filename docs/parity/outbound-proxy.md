# Environment proxy

The control key fetch, the Noise upgrade, ordinary HTTP PingRequest replies, logtail
uploads (including audit and network flow logs), and DERP map connections use the
process HTTP proxy. The standalone `debug ts2021` probe uses it except on ACE
paths. HTTPS requests and DERP use HTTP CONNECT. Plain HTTP requests
use absolute-form forwarding. Both can run over TCP or TLS to the proxy, and the
origin still gets its own TLS and protocol authentication. Proxy URL credentials
use Basic authentication.

Subscale reads the lowercase variables first, as the pinned golang.org/x/net
version does, with the uppercase forms as fallbacks. The settings are cached for
the process lifetime. `NO_PROXY` and `no_proxy` support an asterisk, domain and
subdomain matching, IP literals and CIDRs, and optional ports on host rules.
Loopback destinations bypass the proxy. The CGI guard rejects HTTP proxy use
when `REQUEST_METHOD` is set.

The reference's `ts_omit_outboundproxy` disables the daemon's proxy listeners.
The router profile omits both those listeners and client proxying. The client
implementation is under `useproxy`, the tag that gates the reference's
`tshttpproxy` hook. Subscale's `OMIT=useproxy` leaves every client direct. The
reference's ordinary HTTP transports can still use Go's default proxy function
when built without that hook.

## Differences and bounds


- HTTP and HTTPS proxy URLs are supported. Proxy settings for SOCKS, platform
  proxy discovery and internationalized hostnames through Go's IDNA conversion
  are outside this Linux HTTP proxy implementation.
- The proxy URL is limited to 1,023 bytes, userinfo to 255 bytes and the exclusion
  list to 8,191 bytes. CONNECT response heads can occupy up to 8 KiB. Subscale
  omits the reference's diagnostic messages that print credentials.
- The reference also installs the hook in its signed update download and
  bootstrap DNS HTTP transports. Subscale has neither of those transports.

The `outbound-proxy` scenario blocks direct access to control, DERP and the log
sink. It checks login through CONNECT, ping via DERP, an authenticated HTTP
logtail upload, a port-scoped `NO_PROXY` bypass, and the CLI and health output
for a refused proxy.
