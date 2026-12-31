/* Read Tailnet web UI grants and write their JSON representation.
 * After Tailscale v1.104.7 client/web/auth.go.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "proto/web_ui.h"
#include "base/feature.h"
#include "base/flag_env.h"
#include "proto/json.h"
#include "proto/json_write.h"
#include <stdint.h>
#include <string.h>
#include <strings.h>

static const char *const cap_names[] = {"*", "account", "exitnodes", "ssh", "subnets"};

struct web_cap_reader {
    struct json_parser parser;
    unsigned caps, rule_caps;
    int can_edit;
};

static int cap_token(void *ctx, enum json_tok tok, const char *text, size_t len, int truncated)
{
    struct web_cap_reader *r = ctx;
    const unsigned depth = r->parser.depth;
    if (depth == 1) {
        if (tok == JSON_OBJ_END) {
            r->caps |= r->rule_caps;
            r->rule_caps = 0;
            r->can_edit = 0;
        } else {
            return tok != JSON_ARR && tok != JSON_NULL;
        }
    } else if (depth == 2 && tok == JSON_KEY) {
        r->can_edit =
            !truncated && len == sizeof "canEdit" - 1 && !strncasecmp(text, "canEdit", len);
    } else if (r->can_edit) {
        if (depth == 2 && tok != JSON_ARR_END) {
            if (tok != JSON_NULL)
                return 1;
            r->rule_caps = 0;
        } else if (depth == 3) {
            if (tok == JSON_ARR)
                r->rule_caps = 0;
            else if (tok == JSON_STR) {
                for (unsigned k = 0; !truncated && k < sizeof cap_names / sizeof cap_names[0]; k++)
                    if (strlen(cap_names[k]) == len && !strncasecmp(text, cap_names[k], len))
                        r->rule_caps |= 1u << k;
            } else if (tok != JSON_NULL) {
                return 1;
            }
        } else if (depth > 3) {
            return 1;
        }
    }
    return 0;
}

int web_ui_caps_parse(const char *grants, size_t len, unsigned *caps)
{
    struct web_cap_reader r = {0};
    char token[sizeof "exitnodes"];
    json_init(&r.parser, token, sizeof token, cap_token, &r);
    if (json_feed(&r.parser, (const uint8_t *)grants, len) < 0 ||
        json_feed(&r.parser, NULL, 0) != JSON_DONE)
        return -1;
    *caps = r.caps;
    return 0;
}

void web_ui_caps_write(struct json_w *w, unsigned caps)
{
    json_key(w, "capabilities");
    json_obj(w);
    for (unsigned i = 0; i < sizeof cap_names / sizeof cap_names[0]; i++)
        if (caps & (1u << i))
            json_key_bool(w, cap_names[i], 1);
    json_obj_end(w);
}

void web_ui_features_write(struct json_w *w)
{
    json_key(w, "Features");
    json_obj(w);
    json_key_bool(w, "advertise-exit-node", 1);
    json_key_bool(w, "advertise-routes", 1);
    json_key_bool(w, "auto-update", 0);
    json_key_bool(w, "ssh", UTS_HAS_SSH && !flag_env_bool("TS_DISABLE_SSH_SERVER"));
    json_key_bool(w, "use-exit-node", UTS_HAS_USEEXITNODE);
    json_obj_end(w);
}
