/* Count raw Serve transport bytes per VIP service for Prometheus.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "metrics/metrics_serve.h"
#include "base/flag_quote.h"
#include "base/fmt.h"
#include "base/log.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/types.h>

enum {
    METRICS_SERVE_SERIES_MAX = 64,
    METRICS_SERVE_LABEL_MAX = 256
};
static struct service_series {
    char name[METRICS_SERVE_LABEL_MAX];
    uint64_t bytes[2];
} service_series[METRICS_SERVE_SERIES_MAX];
static size_t service_series_end;
static int (*metrics_serve_configured)(const char *service);

void metrics_serve_retain(int (*configured)(const char *service))
{
    metrics_serve_configured = configured;
    for (size_t i = 0; i < service_series_end; i++) {
        struct service_series *s = &service_series[i];
        if (*s->name && !configured(s->name)) {
            s->name[0] = 0;
            s->bytes[0] = s->bytes[1] = 0;
        }
    }
    while (service_series_end && !*service_series[service_series_end - 1].name)
        service_series_end--;
}

void metrics_serve_count(const char *service, enum metrics_serve_direction dir, ssize_t bytes)
{
    if (!service || !*service || bytes <= 0 || strlen(service) >= METRICS_SERVE_LABEL_MAX)
        return;
    struct service_series *free = NULL;
    for (size_t i = 0; i < service_series_end; i++) {
        struct service_series *s = &service_series[i];
        if (!strcmp(s->name, service)) {
            s->bytes[dir] += (uint64_t)bytes;
            return;
        }
        if (!*s->name && !free)
            free = s;
    }
    if (!metrics_serve_configured || !metrics_serve_configured(service))
        return;
    if (!free && service_series_end < METRICS_SERVE_SERIES_MAX)
        free = &service_series[service_series_end++];
    if (free) {
        fmt_copy(free->name, sizeof free->name, service);
        free->bytes[dir] = (uint64_t)bytes;
        return;
    }
    static int limit_logged;
    if (!limit_logged) {
        log_printf("serve: service metrics limit reached (%u)", METRICS_SERVE_SERIES_MAX);
        limit_logged = 1;
    }
}

static size_t write_metric(char *out, size_t cap, enum metrics_serve_direction dir,
                           const char *direction, const char *verb)
{
    size_t n = fmt(out, cap,
                   "# TYPE tailscaled_serve_%s_bytes_total counter\n"
                   "# HELP tailscaled_serve_%s_bytes_total Bytes %s peers on Serve connections "
                   "for Tailscale Services, labeled by Tailscale Service name.\n",
                   direction, direction, verb);
    for (size_t i = 0; n < cap && i < service_series_end; i++) {
        const struct service_series *s = &service_series[i];
        if (!s->bytes[dir])
            continue;
        char name[4 * METRICS_SERVE_LABEL_MAX + 3];
        flag_quote(name, sizeof name, s->name);
        n += fmt(out + n, cap - n, "tailscaled_serve_%s_bytes_total{service=%s} %llu\n", direction,
                 name, (unsigned long long)s->bytes[dir]);
    }
    return n;
}

size_t metrics_serve_write(char *out, size_t cap)
{
    size_t n = write_metric(out, cap, METRICS_SERVE_INBOUND, "inbound", "received from");
    if (n < cap)
        n += write_metric(out + n, cap - n, METRICS_SERVE_OUTBOUND, "outbound", "sent to");
    return n;
}
