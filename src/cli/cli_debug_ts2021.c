/* Standalone TS2021 diagnostic flags, dial-plan JSON and transcript.
 * After Tailscale v1.104.7. Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "cli/cli_debug_ts2021.h"
#include "base/ascii.h"
#include "base/feature.h"
#include "base/flag_quote.h"
#include "base/fmt.h"
#include "base/go_errno.h"
#include "base/netaddr.h"
#include "base/random.h"
#include "cli/cli.h"
#include "cli/cli_frame.h"
#include "cli/cli_scratch.h"
#include "control/control_dial.h"
#include "control/control_probe.h"
#include "crypto/crypto.h"
#include "outproxy/outproxy.h"
#include "proto/json.h"
#include "tailcfg/tailcfg.h"
#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

enum {
    PLAN_BYTES_MAX = 65536
};
enum plan_field {
    FIELD_OTHER,
    FIELD_IP,
    FIELD_ACE,
    FIELD_DELAY,
    FIELD_TIMEOUT
};
struct plan_reader {
    struct json_parser json;
    struct control_probe_plan *plan;
    int candidates_key, in_candidates, in_candidate;
    enum plan_field field;
};
static enum plan_field plan_field(const char *text)
{
    if (!strcmp(text, "ip"))
        return FIELD_IP;
    if (!strcmp(text, "acehost"))
        return FIELD_ACE;
    if (!strcmp(text, "dialstartdelaysec"))
        return FIELD_DELAY;
    if (!strcmp(text, "dialtimeoutsec"))
        return FIELD_TIMEOUT;
    return FIELD_OTHER;
}
/* JSON has validated the decimal grammar. Shift the decimal point three places
 * and keep the integer part. Saturation is past the dialer's absolute deadline. */
static uint32_t plan_seconds_ms(const char *s)
{
    if (*s == '-')
        return 0;
    uint64_t value = 0;
    int scale = 3, fractional = 0;
    for (; *s && *s != 'e' && *s != 'E'; s++) {
        if (*s == '.') {
            fractional = 1;
            continue;
        }
        scale -= fractional;
        if (value <= (UINT64_MAX - 9) / 10)
            value = value * 10 + (unsigned)(*s - '0');
        else
            scale++;
    }
    if (*s) {
        s++;
        int sign = *s == '-' ? -1 : 1;
        s += *s == '+' || *s == '-';
        int exponent = 0;
        while (*s && exponent < 512)
            exponent = exponent * 10 + (*s++ - '0');
        scale += sign * exponent;
    }
    while (value && scale < 0) {
        value /= 10;
        scale++;
    }
    while (value && value <= UINT32_MAX && scale > 0) {
        value *= 10;
        scale--;
    }
    return value > UINT32_MAX ? UINT32_MAX : (uint32_t)value;
}
static int plan_value(struct control_probe_candidate *c, enum plan_field field, enum json_tok t,
                      const char *s)
{
    if (t == JSON_NULL)
        return 0;
    if (field == FIELD_IP)
        return t != JSON_STR || (*s && netaddr_parse(&c->ip, s));
    if (field == FIELD_ACE) {
        if (t != JSON_STR || strlen(s) >= sizeof c->ace || strpbrk(s, " \t\r\n/"))
            return -1;
        fmt_copy(c->ace, sizeof c->ace, s);
        return 0;
    }
    if (t != JSON_NUM)
        return -1;
    uint32_t ms = plan_seconds_ms(s);
    if (field == FIELD_DELAY)
        c->delay_ms = ms;
    else
        c->timeout_ms = ms;
    return 0;
}
static int plan_candidates(struct plan_reader *r, enum json_tok t, unsigned depth)
{
    if (t == JSON_ARR_END && depth == 1) {
        r->in_candidates = 0;
        return 0;
    }
    if (depth == 2 || (depth == 3 && (t == JSON_ARR || t == JSON_OBJ))) {
        if (t == JSON_OBJ_END)
            r->in_candidate = 0;
        else if (t == JSON_OBJ || t == JSON_NULL) {
            if (r->plan->count == CONTROL_PROBE_CANDIDATES)
                return -1;
            r->plan->candidates[r->plan->count++] = (struct control_probe_candidate){0};
            r->in_candidate = t == JSON_OBJ;
            r->field = FIELD_OTHER;
        } else
            return -1;
    }
    return 0;
}
static int plan_token(void *ctx, enum json_tok t, const char *text, size_t n, int truncated)
{
    struct plan_reader *r = ctx;
    unsigned depth = r->json.depth;
    if (!depth)
        return t != JSON_OBJ_END && t != JSON_NULL;
    if (depth == 1 && t == JSON_ARR)
        return -1;
    char value[254];
    int string = !truncated && n < sizeof value && text && !memchr(text, 0, n);
    if (string) {
        memcpy(value, text, n);
        value[n] = 0;
    }
    if (t == JSON_KEY && depth == 1) {
        if (string)
            ascii_lower_in_place(value);
        r->candidates_key = string && !strcmp(value, "candidates");
        return 0;
    }
    if (!r->in_candidates && r->candidates_key) {
        r->candidates_key = 0;
        if (t == JSON_ARR || t == JSON_NULL) {
            r->plan->count = 0;
            r->in_candidates = t == JSON_ARR;
            return 0;
        }
        return -1;
    }
    if (!r->in_candidates)
        return 0;
    if (!r->in_candidate || (t == JSON_OBJ_END && depth == 2))
        return plan_candidates(r, t, depth);
    if (t == JSON_KEY && depth == 3) {
        if (string)
            ascii_lower_in_place(value);
        r->field = string ? plan_field(value) : FIELD_OTHER;
        return 0;
    }
    if (r->field == FIELD_OTHER)
        return 0;
    const enum plan_field field = r->field;
    r->field = FIELD_OTHER;
    if (t == JSON_NULL)
        return 0;
    if (!string)
        return -1;
    return plan_value(&r->plan->candidates[r->plan->count - 1], field, t, value);
}
static int read_plan(int fd, struct control_probe_plan *plan)
{
    struct plan_reader r = {.plan = plan};
    char token[254];
    json_init(&r.json, token, sizeof token, plan_token, &r);
    size_t total = 0;
    uint8_t input[2048];
    for (;;) {
        ssize_t n = read(fd, input, sizeof input);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0)
            return cli_fail("reading dial plan JSON file: %s", go_errno_text(errno));
        total += (size_t)n;
        if (total > PLAN_BYTES_MAX)
            return cli_fail("reading dial plan JSON file: file too large");
        int rc = json_feed(&r.json, input, (size_t)n);
        if (rc == JSON_ABORT)
            return cli_fail("unmarshaling dial plan JSON file: invalid control dial plan");
        if (rc < 0) {
            char error[128];
            json_go_error(&r.json, error, sizeof error);
            return cli_fail("unmarshaling dial plan JSON file: %s", error);
        }
        if (!n)
            return 0;
    }
}
static int configure_plan(const char *path, const char *ace, struct control_probe_plan *plan)
{
    if (*path) {
        int fd = open(path, O_RDONLY | O_CLOEXEC);
        if (fd < 0)
            return cli_fail("reading dial plan JSON file: open %s: %s", path, go_errno_text(errno));
        int rc = read_plan(fd, plan);
        close(fd);
        return rc;
    }
    if (*ace) {
        plan->count = 1;
        fmt_copy(plan->candidates[0].ace, sizeof plan->candidates[0].ace, ace);
        plan->candidates[0].timeout_ms = 10000;
    }
    return 0;
}
static int fetch_keys(struct control_probe *p, const char *url)
{
    control_probe_log("Fetching keys from %s/key?v=%lld ...", url, (long long)p->version);
    struct control_probe_result result;
    if (control_probe_fetch(p, &result)) {
        if (result.invalid_key) {
            control_probe_log("JSON: %s", result.error);
            return cli_fail("decoding /keys JSON: %s", result.error);
        }
        if (result.status && result.status != 200 && !result.error[0]) {
            control_probe_log("Status: %s", result.status_text);
            return cli_fail("%s", result.status_text);
        }
        control_probe_log("Do: %s", result.error);
        return cli_fail("%s", result.error);
    }
    if (p->verbose) {
        char key[70];
        fmt_key(key, "mkey:", p->server.b);
        control_probe_log("got public key: %s", key);
    }
    return 0;
}
static void whoami(const struct control_probe *p, const char *url,
                   const struct control_probe_plan *plan)
{
    enum {
        TRIES = 2
    };
    for (unsigned attempt = 1; attempt <= TRIES; attempt++) {
        struct control_probe_result result;
        if (control_probe_whoami(p, plan, &result)) {
            control_probe_log(
                "error on attempt %u/%u: RoundTrip whoami request: Get \"%s/machine/whoami\": %s",
                attempt, (unsigned)TRIES, url, result.error);
            continue;
        }
        if (result.status != 200)
            control_probe_log("whoami request returned status %s", result.status_text);
        else {
            char *quoted = cli_scratch_take();
            flag_quote_bytes(quoted, CLI_SCRATCH_MAX, result.body, result.body_len);
            control_probe_log_time();
            fd_printf_stdout("whoami response: ");
            write_all(1, quoted, strlen(quoted));
            write_all(1, "\n", 1);
            cli_scratch_give();
        }
        return;
    }
}
static void log_environment_proxy(const struct control_url *url)
{
    const struct outproxy *proxy;
    const char *error = outproxy_select(url->host, url->port, OUTPROXY_HTTPS, &proxy);
    if (!proxy) {
        control_probe_log("tshttpproxy.ProxyFromEnvironment = (<nil>, %s)",
                          error ? error : "<nil>");
        return;
    }
    char authority[CONTROL_AUTHORITY_CAP];
    control_dial_authority(authority, sizeof authority, proxy->host, proxy->port);
    control_probe_log("tshttpproxy.ProxyFromEnvironment = (%s://%s, <nil>)",
                      proxy->https ? "https" : "http", authority);
}
int cli_debug_ts2021_run(uint16_t port)
{
    struct control_probe p = {.ace = cli_flag_str("ace", ""),
                              .connect_ip = cli_flag_str("connect-ip", ""),
                              .version = cli_flag_int("version", TS_CAP_VERSION_NUM),
                              .force_port = port,
                              .verbose = cli_flag_bool("verbose", 0)};
    const char *host = cli_flag_str("host", "controlplane.tailscale.com");
    char url[sizeof p.url.authority + sizeof "https://"];
    if (fmt(url, sizeof url, "https://%s", host) >= sizeof url || control_url_parse(&p.url, url))
        return cli_fail("invalid control host: %s", host);
    if (*p.ace) {
        if (strlen(p.ace) >= sizeof p.url.host || strpbrk(p.ace, " \t\r\n/"))
            return cli_fail("invalid ACE host: %s", p.ace);
        char quoted[sizeof p.url.host * 2 + 3];
        flag_quote(quoted, sizeof quoted, p.ace);
        control_probe_log("using ACE server %s", quoted);
    }
    if (UTS_HAS_USEPROXY && p.verbose)
        log_environment_proxy(&p.url);
    random_bytes(p.machine.b, sizeof p.machine.b);
    struct control_probe_plan plan = {0};
    int rc = fetch_keys(&p, url);
    if (!rc)
        rc = configure_plan(cli_flag_str("dial-plan", ""), p.ace, &plan);
    if (!rc)
        whoami(&p, url, &plan);
    crypto_wipe(&p.machine, sizeof p.machine);
    return rc;
}
