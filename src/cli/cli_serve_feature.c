/* Check the status netmap capabilities and drive interactive feature enablement.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/fmt.h"
#include "base/lit.h"
#include "base/parse.h"
#include "base/url.h"
#include "cli/cli.h"
#include "cli/cli_http.h"
#include "cli/cli_json.h"
#include "cli/cli_out.h"
#include "cli/cli_scratch.h"
#include "cli/cli_serve_internal.h"
#include "cli/cli_status.h"
#include "cli/cli_target.h"
#include "cli/cli_watch.h"
#include "proto/json_value.h"
#include "serveconfig/serve_config.h"
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

static int has_caps(struct cli_json_view self, enum cli_serve_product product)
{
    struct cli_json_view caps = cli_json_get(self, "CapMap");
    return cli_json_get(caps, "https").json &&
        (product == CLI_PRODUCT_SERVE || cli_json_get(caps, "funnel").json);
}
static int status_self(struct cli_json_view *self)
{
    struct lc_response r;
    if (lc_get(cli_status_path(CLI_STATUS_WITHOUT_PEERS), &r))
        return cli_fail("getting client status: %s", cli_error_text());
    char state[32];
    cli_json_text(lc_json(&r), "BackendState", state, sizeof state);
    if (!cli_backend_usable(cli_state_parse(state))) {
        const struct cli_status *st = cli_get_status(CLI_STATUS_WITHOUT_PEERS);
        if (st)
            cli_running(st);
        return 1;
    }
    *self = cli_json_get(cli_json_object(r.body, r.len), "Self");
    return !self->json || *self->json == 'n' ? cli_fail("no self node") : 0;
}
static int funnel_port(struct cli_json_view self)
{
    const char *prefix = "https://tailscale.com/cap/funnel-ports";
    struct cli_json_view caps = cli_json_get(self, "CapMap");
    size_t cursor = 0;
    char key[SERVE_KEY_MAX], allowed[SERVE_KEY_MAX] = "";
    while (cli_json_next(caps, &cursor, key, sizeof key).json) {
        if (strncmp(key, prefix, strlen(prefix)) != 0)
            continue;
        const char *q = strchr(key, '?');
        if (!q || (size_t)(q - key) != strlen(prefix) ||
            !url_query(q + 1, "ports", allowed, sizeof allowed))
            return cli_fail("port 443 is not allowed for funnel");
        break;
    }
    for (const char *p = allowed; *p;) {
        size_t n = strcspn(p, ",");
        char range[32];
        fmt(range, sizeof range, "%.*s", (int)n, p);
        char *dash = strchr(range, '-');
        uint64_t first, last;
        if (dash) {
            *dash++ = 0;
            if (!parse_u64(range, strlen(range), 10, &first) &&
                !parse_u64(dash, strlen(dash), 10, &last) && first <= 443 && last >= 443 &&
                last <= 65535)
                return 0;
        } else if (!strcmp(range, "443"))
            return 0;
        p += n;
        if (*p)
            p++;
    }
    return *allowed ? cli_fail("port 443 is not allowed for funnel; allowed ports are: %s", allowed)
                    : cli_fail("port 443 is not allowed for funnel");
}
struct feature_wait {
    enum cli_serve_product product;
    int enabled;
};
static void feature_line(void *ctx, const char *text, size_t len)
{
    struct feature_wait *w = ctx;
    struct cli_json_view self = cli_json_get(cli_json_object(text, len), "SelfChange");
    if (self.json && has_caps(self, w->product))
        w->enabled = 1;
}
static int64_t feature_next(void *ctx)
{
    return ((const struct feature_wait *)ctx)->enabled ? CLI_WATCH_STOP : 0;
}
static void feature_counter(enum cli_serve_product product, const char *suffix)
{
    char body[192];
    fmt(body, sizeof body, "[{\"Name\":\"%s_%s\",\"Type\":\"counter\",\"Value\":1,\"Op\":\"add\"}]",
        cli_serve_product_name(product), suffix);
    struct lc_response r;
    if (lc_post("/localapi/v0/upload-client-metrics", body, strlen(body), 200, &r))
        cli_clear_error();
}
static void print_instruction(struct cli_json_view value, const char *prefix, const char *suffix)
{
    if (!value.json)
        return;
    char *text = cli_scratch_take();
    size_t len;
    if (!json_value_string_n(value.json, value.len, text, CLI_SCRATCH_MAX, &len) && len) {
        cli_out(prefix, strlen(prefix));
        cli_out(text, len);
        cli_out(suffix, strlen(suffix));
    }
    cli_scratch_give();
}
/* Enables product's feature; *instructed is set when it printed how to enable the feature and
 * the command should exit 0 without waiting. 0, or cli_fail's 1. */
static int enable_feature(enum cli_serve_product product, bool *instructed)
{
    *instructed = false;
    struct cli_json_view self = {0};
    if (status_self(&self))
        return 1;
    if (has_caps(self, product))
        return 0;
    char path[80];
    fmt(path, sizeof path, "/localapi/v0/query-feature?feature=%s",
        cli_serve_product_name(product));
    struct lc_response r;
    if (lc_post(path, NULL, 0, 200, &r))
        return cli_fail("error %s: ", cli_error_text());
    struct cli_json_view info = cli_json_object(r.body, r.len);
    if (cli_json_true(cli_json_get(info, "Complete")))
        return 0;
    print_instruction(cli_json_get(info, "Text"), "\n", "\n");
    print_instruction(cli_json_get(info, "URL"), "\n         ", "\n\n");
    if (!cli_json_true(cli_json_get(info, "ShouldWait"))) {
        feature_counter(product, "not_awaiting_enablement");
        *instructed = true;
        return 0;
    }
    feature_counter(product, "awaiting_enablement");
    struct feature_wait wait = {.product = product};
    const struct cli_watch watch = {.line = feature_line, .next = feature_next, .ctx = &wait};
    cli_watch(&watch);
    if (!wait.enabled)
        return cli_fail("lost connection to tailscaled: %s", cli_error_text());
    feature_counter(product, "enabled");
    cli_out(LIT("Success.\n"));
    return 0;
}
int cli_serve_feature(enum cli_serve_product product, bool *instructed)
{
    int rc = enable_feature(product, instructed);
    if (product == CLI_PRODUCT_SERVE || *instructed)
        return rc;
    struct cli_json_view self = {0};
    if (status_self(&self))
        return 1;
    if (rc) {
        struct cli_json_view caps = cli_json_get(self, "CapMap");
        if (!cli_json_get(caps, "https").json)
            return cli_fail(
                "Funnel not available; HTTPS must be enabled. See https://tailscale.com/s/https.");
        if (!cli_json_get(caps, "funnel").json)
            return cli_fail("Funnel not available; \"funnel\" node attribute not set. See "
                            "https://tailscale.com/s/no-funnel.");
    }
    rc = funnel_port(self);
    if (!rc)
        cli_clear_error();
    return rc;
}
