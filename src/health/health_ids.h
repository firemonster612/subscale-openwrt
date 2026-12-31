/* The Warnables, one X-macro list per feature, in status order.
 * Ported from Tailscale v1.104.7 health/warnings.go and the packages that register them.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#ifndef SUBSCALE_HEALTH_IDS_H
#define SUBSCALE_HEALTH_IDS_H
#include <stdint.h>

#define HEALTH_LOGGING_REQUIRED \
    "tailnet requires logging to be enabled. Remove --no-logs-no-support from tailscaled " \
    "command line."
#define HEALTH_MAP_LIMIT_PREFIX \
    "Tailscale could not apply the latest network map: this client's limit on "
#define HEALTH_BIT(id) (UINT64_C(1) << HEALTH_##id)

enum {
    HEALTH_DERP_PROBLEM_MAX = 4096,
    HEALTH_DNS_SERVERS_MAX = 512,
    HEALTH_TLS_ERROR_MAX = 480,
    HEALTH_ARG_MAX = 3
};

/* A row is X(ID, TEXT, ARG_CAP, fields): TEXT is formatted with the argument health_set
 * stored, at most ARG_CAP bytes; the fields initialize struct health_warnable. A row depends
 * only on rows above it. */
#define HEALTH_CORE(X) \
    X(NETWORK, \
      "Tailscale cannot connect because the network is down. Check your Internet connection.", 0, \
      .code = "network-status", .title = "Network down", .severity = HEALTH_SEVERITY_MEDIUM, \
      .impacts_connectivity = 1, .visible_after_s = 5) \
    X(STORE, \
      "State store failed to initialize, Tailscale will not work until this is resolved. " \
      "See https://tailscale.com/s/state-store-init-error. Error: %s", \
      512, .code = "state-store-health", .title = "Tailscale state store failed to initialize", \
      .severity = HEALTH_SEVERITY_HIGH, .arg_name = "error", .impacts_connectivity = 1) \
    X(STOPPED, "Tailscale is stopped.", 24, .code = "wantrunning-false", .title = "Tailscale off", \
      .severity = HEALTH_SEVERITY_LOW, .arg_name = "State") \
    X(LOGIN, "You are logged out. The last login error was: %s", 640, .code = "login-state", \
      .title = "Logged out", .severity = HEALTH_SEVERITY_MEDIUM, .arg_name = "error", \
      .depends_on = HEALTH_BIT(STOPPED)) \
    X(UDP_BIND, "Tailscale couldn't listen for incoming UDP connections.", 0, \
      .code = "no-udp4-bind", .title = "NAT traversal setup failure", \
      .severity = HEALTH_SEVERITY_MEDIUM, .impacts_connectivity = 1, \
      .depends_on = HEALTH_BIT(NETWORK) | HEALTH_BIT(STOPPED)) \
    X(MAP_POLL, \
      "Unable to connect to the Tailscale coordination server to synchronize the state of " \
      "your tailnet. Peer reachability might degrade over time.", \
      0, .code = "not-in-map-poll", .title = "Out of sync", .severity = HEALTH_SEVERITY_MEDIUM, \
      .visible_after_s = 8 * 60, .depends_on = HEALTH_BIT(NETWORK) | HEALTH_BIT(STOPPED)) \
    X(MAP_TIMEOUT, "Tailscale hasn't received a network map from the coordination server in %s.", \
      32, .code = "mapresponse-timeout", .title = "Network map response timeout", \
      .severity = HEALTH_SEVERITY_MEDIUM, .arg_name = "duration", \
      .depends_on = HEALTH_BIT(NETWORK) | HEALTH_BIT(STOPPED)) \
    X(DERP_HOME, \
      "Tailscale could not connect to any relay server. Check your Internet connection.", 0, \
      .code = "no-derp-home", .title = "No home relay server", .severity = HEALTH_SEVERITY_MEDIUM, \
      .depends_on = HEALTH_BIT(NETWORK), .impacts_connectivity = 1, .visible_after_s = 10) \
    X(DERP_CONNECTION, "", 512, .code = "no-derp-connection", .title = "Relay server unavailable", \
      .severity = HEALTH_SEVERITY_MEDIUM, .arg_name = "derp-region-name\0derp-region-id", \
      .arg_count = 2, .depends_on = HEALTH_BIT(NETWORK) | HEALTH_BIT(DERP_HOME), \
      .impacts_connectivity = 1, .visible_after_s = 10) \
    X(DERP_TIMEOUT, "", 512, .code = "derp-timed-out", .title = "Relay server timed out", \
      .severity = HEALTH_SEVERITY_MEDIUM, .arg_count = 3, \
      .arg_name = "derp-region-name\0derp-region-id\0duration", \
      .depends_on = HEALTH_BIT(NETWORK) | HEALTH_BIT(DERP_CONNECTION) | HEALTH_BIT(DERP_HOME), \
      .last_dependency = HEALTH_DERP_HOME) \
    X(DERP_ERROR, "The relay server #%s is reporting an issue: %s", HEALTH_DERP_PROBLEM_MAX + 7, \
      .code = "derp-region-error", .title = "Relay server error", .severity = HEALTH_SEVERITY_LOW, \
      .arg_name = "derp-region-id\0error", .arg_count = 2, .depends_on = HEALTH_BIT(NETWORK)) \
    X(WARMING, "Tailscale is starting. Please wait.", 0, .code = "warming-up", \
      .title = "Tailscale is starting", .severity = HEALTH_SEVERITY_LOW) \
    X(ROUTER, "%s", 64, .code = "router", .title = "", .severity = HEALTH_SEVERITY_MEDIUM, \
      .arg_name = "LegacyError") \
    X(DOCKER, \
      "Stateful filtering is enabled and Docker was detected; this may prevent Docker " \
      "containers on this host from resolving DNS and connecting to Tailscale nodes. " \
      "See https://tailscale.com/s/stateful-docker", \
      0, .code = "docker-stateful-filtering", .title = "Docker with stateful filtering", \
      .severity = HEALTH_SEVERITY_MEDIUM) \
    X(SYNC, "Tailscale control plane syncing is disabled; run `tailscale set --sync` to restore", \
      0, .code = "sync-disabled", .title = "Tailscale Sync is Disabled", \
      .severity = HEALTH_SEVERITY_HIGH) \
    X(LOCAL_LOG, "The local log is misconfigured: " HEALTH_LOGGING_REQUIRED, \
      sizeof HEALTH_LOGGING_REQUIRED, .code = "local-log-config-error", \
      .title = "Local log misconfiguration", .severity = HEALTH_SEVERITY_LOW, .arg_name = "error") \
    X(FORWARDING, \
      "Subnet routing is enabled, but IP forwarding is disabled. Check that IP forwarding is " \
      "enabled on your machine.", \
      0, .code = "ip-forwarding-off", .title = "IP forwarding is off", \
      .severity = HEALTH_SEVERITY_MEDIUM, .impacts_connectivity = 1) \
    X(INVALID_FILTER, \
      "The coordination server sent an invalid packet filter permitting traffic to unlocked " \
      "nodes; rejecting all packets for safety", \
      0, .code = "invalid-packet-filter", .title = "Invalid packet filter", \
      .severity = HEALTH_SEVERITY_HIGH) \
    X(TLS_CONNECTION, "Tailscale could not establish an encrypted connection with '%s': %s", \
      256 + HEALTH_TLS_ERROR_MAX, .code = "tls-connection-failed", \
      .title = "Encrypted connection failed", .severity = HEALTH_SEVERITY_MEDIUM, \
      .depends_on = HEALTH_BIT(NETWORK), .arg_name = "server-name\0error", .arg_count = 2) \
    X(MAP_LIMIT, HEALTH_MAP_LIMIT_PREFIX "%s was exceeded", 64, .code = "subscale-netmap-limit", \
      .title = "Network map exceeds device limits", .severity = HEALTH_SEVERITY_HIGH, \
      .arg_name = "limit")

#ifndef UTS_OMIT_DNS
#define HEALTH_DNS(X) \
    X(DNS_LEGACY, "%s", 512, .code = "dns", .title = "", .severity = HEALTH_SEVERITY_MEDIUM, \
      .arg_name = "LegacyError") \
    X(DNS_READ, "Tailscale failed to fetch the DNS configuration of your device: %s", 256, \
      .code = "dns-read-os-config-failed", .title = "Failed to read system DNS configuration", \
      .severity = HEALTH_SEVERITY_LOW, .arg_name = "error", .depends_on = HEALTH_BIT(NETWORK)) \
    X(DNS_RELABEL, \
      "Failed to restore the SELinux label on /etc/resolv.conf; DNS may break when other " \
      "services manage the file. See https://github.com/tailscale/tailscale/issues/20149", \
      0, .code = "resolv-conf-relabel-failed", .title = "DNS configuration issue", \
      .severity = HEALTH_SEVERITY_MEDIUM) \
    X(DNS_OVERWRITTEN, \
      "System DNS config not ideal. /etc/resolv.conf overwritten. " \
      "See https://tailscale.com/s/dns-fight", \
      0, .code = "resolv-conf-overwritten", .title = "DNS configuration issue", \
      .severity = HEALTH_SEVERITY_MEDIUM) \
    X(DNS_EMPTY, \
      "Your device has no system DNS servers for Tailscale to forward queries to, so " \
      "Tailscale has left DNS alone. MagicDNS stays inactive until the system has DNS " \
      "servers of its own.", \
      0, .code = "dns-empty-base-config", .title = "Waiting for system DNS configuration", \
      .severity = HEALTH_SEVERITY_MEDIUM, .depends_on = HEALTH_BIT(NETWORK)) \
    X(DNS_SET, "Tailscale failed to set the DNS configuration of your device: %s", 512, \
      .code = "dns-set-os-config-failed", .title = "Failed to set system DNS configuration", \
      .severity = HEALTH_SEVERITY_MEDIUM, .arg_name = "error", .depends_on = HEALTH_BIT(NETWORK)) \
    X(DNS_FORWARD, \
      "Tailscale can't reach the configured DNS servers. Internet connectivity may be affected.", \
      HEALTH_DNS_SERVERS_MAX, .code = "dns-forward-failing", .title = "DNS unavailable", \
      .severity = HEALTH_SEVERITY_MEDIUM, .arg_name = "dns-servers", \
      .depends_on = HEALTH_BIT(NETWORK), .impacts_connectivity = 1, .visible_after_s = 15)
#else
#define HEALTH_DNS(X)
#endif

#ifndef UTS_OMIT_DEBUG
#define HEALTH_DEBUG(X) \
    X(TLS_BLOCKBLAME, \
      "Network equipment from \"%s\" may be blocking Tailscale traffic on this network. " \
      "Connect to another network, or contact your network administrator for assistance.", \
      24, .code = "blockblame-mitm-detected", .title = "Network may be blocking Tailscale", \
      .severity = HEALTH_SEVERITY_MEDIUM, .impacts_connectivity = 1, .arg_name = "manufacturer")
#else
#define HEALTH_DEBUG(X)
#endif

#ifndef UTS_OMIT_CAPTIVEPORTAL
#define HEALTH_CAPTIVEPORTAL(X) \
    X(CAPTIVE_PORTAL, "This network requires you to log in using your web browser.", 0, \
      .code = "captive-portal-detected", .title = "Captive portal detected", \
      .severity = HEALTH_SEVERITY_HIGH, .impacts_connectivity = 1)
#else
#define HEALTH_CAPTIVEPORTAL(X)
#endif

#ifndef UTS_OMIT_NETWORKMANAGER
#define HEALTH_NETWORKMANAGER(X) \
    X(DNS_MANAGER, "%s", 188, .code = "dns-manager", .title = "", \
      .severity = HEALTH_SEVERITY_MEDIUM, .arg_name = "LegacyError")
#else
#define HEALTH_NETWORKMANAGER(X)
#endif

#ifndef UTS_OMIT_SSH
#define HEALTH_SSH(X) \
    X(SSH_SELINUX, \
      "SELinux is enabled; Tailscale SSH may not work. See https://tailscale.com/s/ssh-selinux", \
      0, .code = "ssh-unavailable-selinux-enabled", .title = "Tailscale SSH and SELinux", \
      .severity = HEALTH_SEVERITY_LOW) \
    X(SSH_LIMIT, "SSH policy exceeds device limits; SSH connections are denied.", 0, \
      .code = "subscale-ssh-policy-limit", .title = "SSH policy exceeds device limits", \
      .severity = HEALTH_SEVERITY_HIGH)
#else
#define HEALTH_SSH(X)
#endif

#ifndef UTS_OMIT_ACME
#define HEALTH_ACME(X) \
    X(TLS_CERT, "Fetching TLS certificate via ACME for: %s", 256, .code = "tls-cert-pending", \
      .title = "Fetching TLS certificate", .severity = HEALTH_SEVERITY_LOW, .arg_name = "domains")
#else
#define HEALTH_ACME(X)
#endif

#ifndef UTS_OMIT_TAILNETLOCK
#define HEALTH_TAILNETLOCK(X) \
    X(TKA_LIMIT, "%s", 128, .code = "subscale-tailnet-lock-limit", \
      .title = "Tailnet Lock exceeds device limits", .severity = HEALTH_SEVERITY_HIGH, \
      .impacts_connectivity = 1) \
    X(TKA_LOCKED_OUT, "%s", 160, .code = "tailnet-lock", .title = "", \
      .severity = HEALTH_SEVERITY_MEDIUM, .arg_name = "LegacyError") \
    X(TKA_IN_MEMORY, \
      "Tailnet Lock state is only being stored in-memory. Set --statedir to store state on " \
      "disk, which is more secure. See " \
      "https://tailscale.com/kb/1226/tailnet-lock#tailnet-lock-state", \
      0, .code = "no-tailnet-lock-state-dir", .title = "No statedir for Tailnet Lock", \
      .severity = HEALTH_SEVERITY_MEDIUM)
#else
#define HEALTH_TAILNETLOCK(X)
#endif

#ifndef UTS_OMIT_ADVERTISEEXITNODE
#define HEALTH_ADVERTISEEXITNODE(X) \
    X(EXIT_SNAT, \
      "snat-subnet-routes is disabled while advertising as an exit node; internet traffic " \
      "through this exit node may not work as expected", \
      0, .code = "nosnat-with-advertised-exit-node", \
      .title = "Exit node advertising may not work correctly", .severity = HEALTH_SEVERITY_MEDIUM)
#else
#define HEALTH_ADVERTISEEXITNODE(X)
#endif

#if !defined(UTS_OMIT_POSTURE) && !defined(UTS_OMIT_C2N)
#define HEALTH_POSTURE(X) \
    X(POSTURE_SERIAL, "Could not collect device serial numbers for posture checking. (%s)", 192, \
      .code = "posture-checking-serial-collection-failed", \
      .title = "Device Posture: serial number collection failed", \
      .severity = HEALTH_SEVERITY_MEDIUM, .arg_name = "error")
#else
#define HEALTH_POSTURE(X)
#endif

/* clang-format off */
#define HEALTH_ALL(X) \
    HEALTH_CORE(X) \
    HEALTH_POSTURE(X) \
    HEALTH_DNS(X) \
    HEALTH_NETWORKMANAGER(X) \
    HEALTH_SSH(X) \
    HEALTH_ACME(X) \
    HEALTH_TAILNETLOCK(X) \
    HEALTH_ADVERTISEEXITNODE(X) \
    HEALTH_CAPTIVEPORTAL(X) \
    HEALTH_DEBUG(X)
/* clang-format on */

#define HEALTH_ID(id, text, cap, ...) HEALTH_##id,
enum health_id {
    HEALTH_ALL(HEALTH_ID) HEALTH_COUNT
};
#undef HEALTH_ID
_Static_assert(HEALTH_COUNT <= 64, "health masks are uint64_t: widen them for more Warnables");

/* The stored arguments, one buffer per Warnable, storing NUL-terminated strings. */
#define HEALTH_ARG(id, text, cap, ...) char id[(cap) + 1];
struct health_args {
    HEALTH_ALL(HEALTH_ARG)
};
#undef HEALTH_ARG
/* The longest text with its argument, and its NUL: the size health_text needs. */
#define HEALTH_TEXT(id, text, cap, ...) char id[sizeof text + (cap)];
union health_text {
    HEALTH_ALL(HEALTH_TEXT)
};
#undef HEALTH_TEXT
enum {
    HEALTH_TEXT_MAX = sizeof(union health_text)
};

/* health.Severity, in its JSON text order: low, medium, high. */
enum health_severity {
    HEALTH_SEVERITY_LOW,
    HEALTH_SEVERITY_MEDIUM,
    HEALTH_SEVERITY_HIGH
};
struct health_warnable {
    const char *code, *title, *text, *arg_name;
    uint64_t depends_on; /* HEALTH_BIT()s */
    uint16_t visible_after_s;
    uint16_t arg_at;  /* the argument's offset in struct health_args */
    uint8_t severity; /* enum health_severity */
    uint8_t impacts_connectivity;
    uint8_t arg_count;       /* zero for the ordinary single-argument rows */
    uint8_t last_dependency; /* zero for dependency list in registry order */
};
#endif
