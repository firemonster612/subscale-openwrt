/* Headless /key and /machine/whoami exchanges for the TS2021 diagnostic. */
#ifndef SUBSCALE_CONTROL_PROBE_H
#define SUBSCALE_CONTROL_PROBE_H
#include "base/key.h"
#include "base/netaddr.h"
#include "control/control_dial.h"
#include <stddef.h>
#include <stdint.h>

enum {
    CONTROL_PROBE_CANDIDATES = 16,
    CONTROL_PROBE_BODY_MAX = 65536
};
struct control_probe {
    struct control_url url;
    const char *ace, *connect_ip;
    struct machine_private machine;
    struct machine_public server;
    int64_t version;
    uint16_t force_port;
    int verbose;
};
struct control_probe_candidate {
    char ace[254];
    struct netaddr ip;
    uint32_t delay_ms, timeout_ms;
};
struct control_probe_plan {
    struct control_probe_candidate candidates[CONTROL_PROBE_CANDIDATES];
    unsigned count;
};
struct control_probe_result {
    unsigned status;
    int invalid_key;
    const uint8_t *body; /* borrowed until the next exchange */
    size_t body_len;
    char status_text[128], error[768];
};
/* Run in a standalone process. A successful fetch installs the server key in p. */
int control_probe_fetch(struct control_probe *p, struct control_probe_result *result);
int control_probe_whoami(const struct control_probe *p, const struct control_probe_plan *plan,
                         struct control_probe_result *result);
void control_probe_log(const char *format, ...) __attribute__((format(printf, 1, 2)));
void control_probe_log_time(void);
#endif
