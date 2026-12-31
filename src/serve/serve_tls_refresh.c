/* Refresh configured serve certificates serially at startup and once an hour. */
#include "acme/acme.h"
#include "base/log.h"
#include "base/loop.h"
#include "netmap/netmap.h"
#include "serve/serve_internal.h"
#include "serve/serve_tls.h"
#include "serveconfig/serve_config.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

enum {
    /* A configured name and its NUL. */
    SERVE_DOMAIN_SIZE = 256,
    /* How long to wait for ACME when another order holds it. */
    SERVE_REFRESH_BUSY_MS = 1000,
    /* The interval between the starts of consecutive passes. */
    SERVE_REFRESH_PASS_MS = 3600000
};
static struct {
    struct loop_timer timer;
    uint64_t next_pass;
    char domain[SERVE_DOMAIN_SIZE];
    uint8_t enabled;
} serve_refresh;

/* Keep in best the smallest name that sorts after after. */
static void consider(char best[SERVE_DOMAIN_SIZE], const char *name, const char *after)
{
    if (strlen(name) < SERVE_DOMAIN_SIZE && strcmp(name, after) > 0 &&
        (!*best || strcmp(name, best) < 0))
        memcpy(best, name, strlen(name) + 1);
}
static void domains(struct serve_view cfg, char best[SERVE_DOMAIN_SIZE], const char *after)
{
    size_t cursor = 0;
    char key[SERVE_KEY_MAX], name[SERVE_STRING_MAX + 1];
    struct serve_view h, web = serve_config_member(cfg, SERVE_FIELD_WEB);
    while (serve_config_next(web, &cursor, key).json) {
        char *colon = strrchr(key, ':');
        if (colon) {
            *colon = 0;
            consider(best, key, after);
        }
    }
    cursor = 0;
    struct serve_view tcp = serve_config_member(cfg, SERVE_FIELD_TCP);
    while ((h = serve_config_next(tcp, &cursor, NULL)).json) {
        size_t len;
        if (!serve_config_string(serve_config_member(h, SERVE_FIELD_TERMINATE_TLS), name, &len) &&
            len)
            consider(best, name, after);
    }
}
/* The first configured domain after after, or "" when none is left. */
static void next_domain(struct serve_view config, char best[SERVE_DOMAIN_SIZE], const char *after)
{
    best[0] = 0;
    domains(config, best, after);
    size_t cursor = 0;
    struct serve_view fg = serve_config_member(config, SERVE_FIELD_FOREGROUND), child;
    while ((child = serve_config_next(fg, &cursor, NULL)).json)
        domains(child, best, after);
    cursor = 0;
    struct serve_view services = serve_config_member(config, SERVE_FIELD_SERVICES);
    while ((child = serve_config_next(services, &cursor, NULL)).json)
        domains(child, best, after);
}
static void obtained(void *ctx, const struct acme_result *result)
{
    (void)ctx;
    if (result->error)
        log_printf("cert refresh: %s: %s", serve_refresh.domain, result->error);
    loop_timer_set(&serve_refresh.timer, 0);
}
static void work(struct loop_timer *timer)
{
    uint64_t now = loop_now();
    if (!serve_refresh.next_pass)
        serve_refresh.next_pass = now + SERVE_REFRESH_PASS_MS;
    struct serve_view config;
    const struct netmap *map = serve_current(&config);
    char next[SERVE_DOMAIN_SIZE];
    next_domain(config, next, serve_refresh.domain);
    if (!*next) {
        serve_refresh.domain[0] = 0;
        loop_timer_set(timer, serve_refresh.next_pass > now ? serve_refresh.next_pass - now : 0);
        serve_refresh.next_pass = 0;
        return;
    }
    if (acme_busy()) {
        loop_timer_set(timer, SERVE_REFRESH_BUSY_MS);
        return;
    }
    memcpy(serve_refresh.domain, next, strlen(next) + 1);
    const struct acme_request req = {map, config, next, 0};
    acme_get(&req, obtained, &serve_refresh);
}
static void stop(void)
{
    if (!serve_refresh.enabled)
        return;
    acme_cancel(&serve_refresh);
    loop_timer_stop(&serve_refresh.timer);
    serve_refresh.enabled = 0;
    serve_refresh.next_pass = 0;
    serve_refresh.domain[0] = 0;
}
void serve_tls_refresh(void)
{
    struct serve_view config;
    if (!serve_current(&config)) {
        stop();
        return;
    }
    char first[SERVE_DOMAIN_SIZE];
    next_domain(config, first, "");
    if (!*first) {
        stop();
        return;
    }
    if (!serve_refresh.enabled) {
        serve_refresh.enabled = 1;
        serve_refresh.timer.cb = work;
        loop_timer_set(&serve_refresh.timer, 0);
    }
}
