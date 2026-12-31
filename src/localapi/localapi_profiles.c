/* Profile management, after ipn/localapi. Copyright Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#include "base/url.h"
#include "ipn/ipn.h"
#include "localapi/localapi_handlers.h"
#include "localapi/localapi_internal.h"
#include "proto/json_write.h"
#include <string.h>

static void reply_profile(struct localapi_req *r, const char *id)
{
    struct json_w w;
    localapi_json_init(&w);
    if (!id) {
        struct ipn_profile profile = {0};
        json_arr(&w);
        while ((profile = ipn_profile_next(profile)).json)
            json_raw(&w, profile.json, profile.len);
        json_arr_end(&w);
    } else if (!*id) {
        static const char empty[] =
            "{\"ID\":\"\",\"Name\":\"\",\"NetworkProfile\":{\"MagicDNSName\":\"\",\"DomainName\":"
            "\"\",\"DisplayName\":\"\"},\"Key\":\"\",\"UserProfile\":{\"ID\":0,\"LoginName\":\"\","
            "\"DisplayName\":\"\"},\"NodeID\":\"\",\"LocalUserID\":\"\",\"ControlURL\":\"\"}";
        json_raw(&w, empty, sizeof empty - 1);
    } else {
        struct ipn_profile profile = ipn_profile_get(id);
        if (!profile.json) {
            localapi_reply_error(r, 404, "Profile not found");
            return;
        }
        json_raw(&w, profile.json, profile.len);
    }
    localapi_reply_json(r, 200, &w);
}

void localapi_serve_profiles(struct localapi_req *r)
{
    const char *suffix = localapi_path_rest(r);
    const char *method = localapi_method(r), *err = NULL;
    char id[256];
    if (url_unescape(id, sizeof id, suffix)) {
        localapi_reply_error(r, 400, "bad profile ID");
        return;
    }
    if (!*suffix) {
        if (!strcmp(method, "GET")) {
            reply_profile(r, NULL);
            return;
        }
        if (strcmp(method, "PUT") != 0) {
            localapi_reply_error(r, 405, "use GET or PUT");
            return;
        }
        err = ipn_new_profile();
    } else if (!strcmp(method, "GET")) {
        reply_profile(r, !strcmp(id, "current") ? ipn_current_profile_id() : id);
        return;
    } else if (!strcmp(id, "current")) {
        localapi_reply_error(r, 405, "use GET");
        return;
    } else if (!strcmp(method, "POST"))
        err = ipn_switch_profile(id);
    else if (!strcmp(method, "DELETE"))
        err = ipn_delete_profile(id);
    else {
        localapi_reply_error(r, 405, "use POST or DELETE");
        return;
    }
    if (err)
        localapi_reply_error(r, 500, err);
    else if (!*suffix)
        localapi_reply_bytes(r, 201, NULL, NULL, 0);
    else
        localapi_reply_no_content(r);
}

void localapi_serve_reset_auth(struct localapi_req *r)
{
    const char *err = ipn_reset_auth();
    if (err)
        localapi_reply_error(r, 500, err);
    else
        localapi_reply_no_content(r);
}
