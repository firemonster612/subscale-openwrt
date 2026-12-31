/* Dialing and authenticated upgrade shared by the daemon and standalone control probes. */
#ifndef SUBSCALE_CONTROL_DIAL_H
#define SUBSCALE_CONTROL_DIAL_H
#include "base/byte_sink.h"
#include "base/key.h"
#include "base/netaddr.h"
#include "proto/ctrlconn.h"
#include "proto/tls.h"
#include <stddef.h>
#include <stdint.h>

enum {
    CONTROL_AUTHORITY_CAP = 262,
    CONTROL_HTTPS_FALLBACK_MS = 500
};
struct control_url {
    char authority[CONTROL_AUTHORITY_CAP], host[254];
    uint16_t port;
    int https;
};
/* Accepts http and https, an LDH name or bracketed IPv6, optional port and empty path or "/". */
int control_url_parse(struct control_url *out, const char *url);
void control_dial_authority(char *out, size_t cap, const char *host, uint16_t port);
/* Interleave IPv6 and IPv4 in resolver order. Index must be below n4 + n6. */
struct resolve_result;
struct netaddr control_dial_address(const struct resolve_result *r, unsigned index, uint16_t port);
void control_dial_connect_error(char *out, size_t cap, const struct netaddr *addr, int error,
                                const char *prefix);
struct tls_options control_key_tls(const char *host);
struct tls_options control_noise_tls(const char *host);
/* Generate a fresh ephemeral and send the upgrade at the current Noise capability version. */
int control_dial_upgrade(struct ctrlconn *c, const char *authority,
                         const struct machine_private *machine, const struct machine_public *server,
                         byte_sink_fn *write, void *ctx);
#endif
