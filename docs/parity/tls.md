# TLS

TLS uses OpenSSL 3.5 libssl behind the existing sans-IO API, with TLS 1.3 preferred
and TLS 1.2 enabled. OpenSSL initialization skips the system configuration, as in
the shared crypto backend. Hostname checks require DNS or IP SANs, without common
name fallback. CertName, InsecureForTests and DERP certificate pins retain their
existing policies.

RSA-1024 certificate keys are a deliberate difference from Go's client. We keep
OpenSSL's default security level and reject weak leaf and intermediate keys,
where Go accepts them. The `tlscheck` cases `rsa1024-leaf` and
`rsa1024-intermediate` assert Go acceptance and C rejection. We do not lower the
process-wide security policy for compatibility with these certificates.

With same-key cross-signed roots, OpenSSL builds one certificate path while Go
searches all paths for an acceptable EKU. A chain Go accepts can therefore fail
our EKU policy when OpenSSL chooses a different path.

The ClientHello sends separate X25519 public keys for the hybrid and classic
key shares. Go reuses one X25519 key for both shares.
