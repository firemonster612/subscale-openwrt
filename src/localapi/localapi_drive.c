/* Taildrive share mutations, using the identity on the LocalAPI socket.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _POSIX_C_SOURCE 200809L
#include "base/ascii.h"
#include "base/base64.h"
#include "base/feature.h"
#include "base/fmt.h"
#include "base/go_errno.h"
#include "base/path.h"
#include "ipn/ipn.h"
#include "ipn/ipn_drive.h"
#include "localapi/localapi_handlers.h"
#include "localapi/localapi_internal.h"
#include "prefs/ipn_prefs.h"
#include "prefs/ipn_prefs_drive.h"
#include "proto/json.h"
#include "proto/json_value.h"
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/stat.h>

static void edit_share(struct localapi_req *r, const struct ipn_drive_edit *edit)
{
    switch (ipn_drive_edit(edit)) {
    case IPN_DRIVE_OK:
        if (edit->path)
            localapi_reply_bytes(r, 201, NULL, "", 0);
        else
            localapi_reply_no_content(r);
        break;
    case IPN_DRIVE_INVALID_NAME:
        if (!edit->path && !edit->new_name)
            localapi_reply_error(r, 500,
                                 "Share names may only contain the letters a-z, underscore _, "
                                 "parentheses (), or spaces");
        else
            localapi_reply_error(r, 400, "invalid share name");
        break;
    case IPN_DRIVE_NAME_USED:
        localapi_reply_error(r, 400, "share name already used");
        break;
    case IPN_DRIVE_NOT_FOUND:
        localapi_reply_error(r, 404, "share not found");
        break;
    case IPN_DRIVE_TOO_LARGE:
        localapi_reply_error(r, 500, "share preferences exceed the storage limit");
        break;
    case IPN_DRIVE_SAVE_FAILED:
        localapi_reply_error(r, 500, "failed to save share preferences");
        break;
    }
}

/* json.Decoder decodes the first value. Keep the slice for the field readers. */
static const char *decode(struct localapi_req *r, char open, const char *type, size_t *len)
{
    const char *body = localapi_body(r, len);
    while (*len && ascii_is_json_space((unsigned char)*body)) {
        body++;
        (*len)--;
    }
    char error[160];
    size_t n = json_value_end(body, *len, 0);
    const char *message = error;
    if (!*len)
        message = "EOF";
    else if (!json_go_error_valid(body, n ? n : *len, error, sizeof error)) {
        if (!strcmp(error, "unexpected end of JSON input"))
            message = "unexpected EOF";
    } else if (*body != open && !json_value_is_null(body, n))
        fmt(error, sizeof error, "json: cannot unmarshal %s into Go value of type %s",
            json_value_kind(body), type);
    else {
        *len = n;
        return body;
    }
    localapi_reply_error(r, 400, message);
    return NULL;
}

static int text_value(const char *value, size_t n, char *out, size_t cap)
{
    size_t decoded = 0;
    *out = 0;
    return value && !json_value_is_null(value, n) &&
        (json_value_string_n(value, n, out, cap, &decoded) || memchr(out, 0, decoded));
}

static int text_field(const char *body, size_t len, const char *key, char *out, size_t cap)
{
    size_t n = 0;
    const char *value = json_value_member(body, len, key, &n);
    return text_value(value, n, out, cap);
}

static int share_path(struct localapi_req *r, char *path)
{
    path_clean(path);
    struct stat st;
    if (stat(path, &st)) {
        char error[IPN_DRIVE_SHARES_CAP + 64];
        fmt(error, sizeof error, "stat %s: %s", path, go_errno_text(errno));
        localapi_reply_error(r, 400, error);
        return -1;
    }
    if (!S_ISDIR(st.st_mode)) {
        localapi_reply_error(r, 400, "not a directory");
        return -1;
    }
    return 0;
}

static int bookmark_value(char bookmark[IPN_DRIVE_SHARES_CAP])
{
    uint8_t decoded[(IPN_DRIVE_SHARES_CAP - 1) / 4 * 3];
    size_t n;
    if (base64_decode(decoded, sizeof decoded, bookmark, strlen(bookmark), &n))
        return -1;
    base64_encode(bookmark, decoded, n);
    return 0;
}

static void put_share(struct localapi_req *r)
{
    size_t len;
    const char *body = decode(r, '{', "drive.Share", &len);
    if (!body)
        return;
    char name[IPN_DRIVE_SHARES_CAP], path[IPN_DRIVE_SHARES_CAP], bookmark[IPN_DRIVE_SHARES_CAP];
    char who[256];
    if (text_field(body, len, "name", name, sizeof name) ||
        text_field(body, len, "path", path, sizeof path) ||
        text_field(body, len, "who", who, sizeof who) ||
        text_field(body, len, "bookmarkData", bookmark, sizeof bookmark) ||
        bookmark_value(bookmark)) {
        localapi_reply_error(r, 400, "invalid share JSON");
        return;
    }
    if (share_path(r, path))
        return;
    if (!UTS_HAS_UNIXSOCKETIDENTITY) {
        localapi_reply_error(r, 500, "peer credentials not implemented on this OS");
        return;
    }
    if (localapi_user_name(localapi_uid(r), who)) {
        char error[100];
        fmt(error, sizeof error, "lookup user: user: unknown userid %u", (unsigned)localapi_uid(r));
        localapi_reply_error(r, 500, error);
        return;
    }
    edit_share(
        r, &(struct ipn_drive_edit){.name = name, .path = path, .who = who, .bookmark = bookmark});
}

static void rename_share(struct localapi_req *r)
{
    size_t len, cursor = 0, n = 0;
    const char *body = decode(r, '[', "[2]string", &len);
    if (!body)
        return;
    char names[2][IPN_DRIVE_SHARES_CAP];
    for (size_t i = 0; i < 2; i++) {
        const char *value = json_value_item(body, len, &cursor, &n);
        if (text_value(value, n, names[i], sizeof names[i])) {
            localapi_reply_error(r, 400, "invalid share names JSON");
            return;
        }
    }
    edit_share(r, &(struct ipn_drive_edit){.name = names[0], .new_name = names[1]});
}

void localapi_serve_drive_shares(struct localapi_req *r)
{
    if (!ipn_drive_sharing_enabled(ipn_netmap())) {
        localapi_reply_error(r, 403,
                             "taildrive sharing not enabled, please add the attribute "
                             "\"drive:share\" to this node in your ACLs' \"nodeAttrs\" section");
        return;
    }
    const char *method = localapi_method(r);
    if (!strcmp(method, "PUT"))
        put_share(r);
    else if (!strcmp(method, "POST"))
        rename_share(r);
    else if (!strcmp(method, "DELETE")) {
        size_t size;
        const char *body = localapi_body(r, &size);
        char name[IPN_DRIVE_SHARES_CAP] = "";
        if (size < sizeof name && !memchr(body, 0, size)) {
            memcpy(name, body, size);
            name[size] = 0;
        }
        edit_share(r, &(struct ipn_drive_edit){.name = name});
    } else if (!strcmp(method, "GET")) {
        const char *shares = ipn_prefs_drive_shares(ipn_current_prefs());
        char body[IPN_DRIVE_SHARES_CAP + 1];
        size_t n = fmt(body, sizeof body, "%s\n", shares);
        localapi_reply_bytes(r, 200, "text/plain; charset=utf-8", body, n);
    } else
        localapi_reply_error(r, 405, "unsupported method");
}

void localapi_serve_drive_address(struct localapi_req *r)
{
    /* Linux always uses per-user children. The externally supplied address is
     * only consulted on platforms without that mode. */
    if (!strcmp(localapi_method(r), "PUT"))
        localapi_reply_bytes(r, 201, NULL, "", 0);
    else
        localapi_reply_error(r, 405, "only PUT allowed");
}
