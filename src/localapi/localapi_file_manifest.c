/* Stream the reference's []ipn.OutgoingFile JSON into a bounded filename index.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "localapi/localapi_file_manifest.h"
#include "base/fmt.h"
#include "base/gotime.h"
#include "localapi/localapi_file_progress.h"
#include "proto/json.h"
#include <stdint.h>
#include <string.h>
#include <strings.h>

enum field {
    FIELD_IGNORED,
    FIELD_NAME,
    FIELD_SIZE,
    FIELD_ID,
    FIELD_PEER,
    FIELD_STARTED,
    FIELD_SENT,
    FIELD_FINISHED,
    FIELD_SUCCEEDED
};
static const char *const field_names[] = {
    [FIELD_NAME] = "Name",         [FIELD_SIZE] = "DeclaredSize",   [FIELD_ID] = "ID",
    [FIELD_PEER] = "PeerID",       [FIELD_STARTED] = "Started",     [FIELD_SENT] = "Sent",
    [FIELD_FINISHED] = "Finished", [FIELD_SUCCEEDED] = "Succeeded",
};
static const char *value_type(enum json_tok t)
{
    switch (t) {
    case JSON_OBJ:
        return "object";
    case JSON_ARR:
        return "array";
    case JSON_STR:
        return "string";
    case JSON_NUM:
        return "number";
    default:
        return "bool";
    }
}
static void type_error(struct file_manifest *m, enum json_tok t, const char *type,
                       const char *field)
{
    if (m->error[0])
        return;
    if (field)
        fmt(m->error, sizeof m->error,
            "json: cannot unmarshal %s into Go struct field "
            "OutgoingFile.%s of type %s",
            value_type(t), field, type);
    else
        fmt(m->error, sizeof m->error, "json: cannot unmarshal %s into Go value of type %s",
            value_type(t), type);
}
static void clear_entry(struct file_manifest *m)
{
    m->name[0] = m->id[0] = m->peer[0] = 0;
    m->status = (struct localapi_file_status){0};
}
static void store_entry(struct file_manifest *m)
{
    size_t id = strlen(m->id) + 1, peer = strlen(m->peer) + 1, name = strlen(m->name) + 1;
    if (sizeof m->status + id + peer + name > sizeof m->entries - m->used) {
        if (!m->error[0])
            fmt_copy(m->error, sizeof m->error, "manifest too large");
        return;
    }
    uint8_t *out = m->entries + m->used;
    memcpy(out, &m->status, sizeof m->status);
    out += sizeof m->status;
    memcpy(out, m->id, id);
    memcpy(out + id, m->peer, peer);
    memcpy(out + id + peer, m->name, name);
    m->used += sizeof m->status + id + peer + name;
}
static void string_field(struct file_manifest *m, const char *s, size_t n, int cut)
{
    char *dst = m->key == FIELD_ID ? m->id : m->peer;
    if (m->key == FIELD_NAME)
        dst = m->name;
    size_t cap = m->key == FIELD_NAME ? sizeof m->name : sizeof m->id;
    if (cut || n >= cap || memchr(s, 0, n)) {
        if (!m->error[0])
            fmt_copy(m->error, sizeof m->error,
                     m->key == FIELD_NAME ? "invalid filename" : "invalid transfer ID");
        return;
    }
    memcpy(dst, s, n);
    dst[n] = 0;
}
static void manifest_field(struct file_manifest *m, enum json_tok t, const char *s, size_t n,
                           int cut)
{
    if (t == JSON_NULL)
        return;
    const char *field = field_names[m->key];
    switch (m->key) {
    case FIELD_NAME:
    case FIELD_ID:
    case FIELD_PEER:
        if (t != JSON_STR)
            type_error(m, t, "string", field);
        else
            string_field(m, s, n, cut);
        break;
    case FIELD_SIZE:
    case FIELD_SENT: {
        int64_t value;
        if (t != JSON_NUM)
            type_error(m, t, "int64", field);
        else if (cut || json_parse_i64(s, n, &value)) {
            if (!m->error[0])
                fmt(m->error, sizeof m->error,
                    "json: cannot unmarshal number %.*s into Go struct field OutgoingFile.%s of "
                    "type int64",
                    (int)n, s, field);
        } else if (m->key == FIELD_SIZE)
            m->status.length = value;
        else
            m->status.sent = value;
        break;
    }
    case FIELD_STARTED: {
        if (!m->error[0] && (t != JSON_STR || cut || gotime_parse(&m->status.started, s, n)))
            fmt_copy(m->error, sizeof m->error,
                     t == JSON_STR ? "invalid time"
                                   : "Time.UnmarshalJSON: input is not a JSON string");
        break;
    }
    case FIELD_FINISHED:
    case FIELD_SUCCEEDED:
        if (t != JSON_TRUE && t != JSON_FALSE)
            type_error(m, t, "bool", field);
        else if (m->key == FIELD_FINISHED)
            m->status.finished = t == JSON_TRUE;
        else
            m->status.succeeded = t == JSON_TRUE;
        break;
    default:
        break;
    }
}
static int manifest_token(void *ctx, enum json_tok t, const char *s, size_t n, int cut)
{
    struct file_manifest *m = ctx;
    unsigned depth = m->json.depth;
    if (!m->seen) {
        m->seen = 1;
        m->array = t == JSON_ARR;
        if (!m->array && t != JSON_NULL)
            type_error(m, t, "[]ipn.OutgoingFile", NULL);
        return 0;
    }
    if (!m->array || t == JSON_ARR_END)
        return 0;
    if (depth == 1) {
        if (t == JSON_OBJ_END)
            store_entry(m);
        else if (t == JSON_NULL || t == JSON_STR || t == JSON_NUM || t == JSON_TRUE ||
                 t == JSON_FALSE) {
            if (t != JSON_NULL)
                type_error(m, t, "ipn.OutgoingFile", NULL);
            else {
                clear_entry(m);
                store_entry(m);
            }
        }
    } else if (depth == 2 && t == JSON_OBJ) {
        clear_entry(m);
        m->key = FIELD_IGNORED;
    } else if (depth == 2 && t == JSON_ARR)
        type_error(m, t, "ipn.OutgoingFile", NULL);
    else if (depth == 2 && t == JSON_KEY) {
        m->key = FIELD_IGNORED;
        for (unsigned i = FIELD_NAME; !cut && i <= FIELD_SUCCEEDED; i++)
            if (n == strlen(field_names[i]) && !strncasecmp(s, field_names[i], n)) {
                m->key = (uint8_t)i;
                break;
            }
    } else if ((depth == 2 && t != JSON_OBJ_END) ||
               (depth == 3 && (t == JSON_OBJ || t == JSON_ARR)))
        manifest_field(m, t, s, n, cut);
    return 0;
}
void localapi_file_manifest_init(struct file_manifest *m)
{
    m->used = m->taken = m->seen = m->done = m->array = 0;
    m->error[0] = 0;
    json_init(&m->json, m->token, sizeof m->token, manifest_token, m);
}
void localapi_file_manifest_feed(struct file_manifest *m, const uint8_t *data, size_t len)
{
    for (size_t i = 0; i < len && !m->done; i++) {
        int rc = json_feed(&m->json, data + i, 1);
        if (rc == JSON_INVALID)
            json_go_error(&m->json, m->error, sizeof m->error);
        if (rc != JSON_MORE)
            m->done = 1;
    }
}
const char *localapi_file_manifest_error(struct file_manifest *m)
{
    if (!m->done && !m->json.depth && m->json.mode == JSON_MODE_NUMBER &&
        json_feed(&m->json, NULL, 0) == JSON_DONE)
        m->done = 1;
    if (m->done)
        return m->error[0] ? m->error : NULL;
    return m->seen || m->json.mode != JSON_MODE_IDLE ? "unexpected EOF" : "EOF";
}
static int manifest_next(const struct file_manifest *m, size_t *cursor,
                         struct localapi_outgoing_file *file)
{
    if (*cursor >= m->used)
        return 0;
    const uint8_t *entry = m->entries + *cursor;
    memcpy(&file->status, entry, sizeof file->status);
    file->id = (const char *)entry + sizeof file->status;
    file->peer = file->id + strlen(file->id) + 1;
    file->peer_len = strlen(file->peer);
    file->name = file->peer + file->peer_len + 1;
    *cursor = (size_t)(file->name + strlen(file->name) + 1 - (const char *)m->entries);
    return 1;
}
int localapi_file_manifest_take(struct file_manifest *m, struct localapi_outgoing_file *file)
{
    return manifest_next(m, &m->taken, file);
}
void localapi_file_manifest_find(const struct file_manifest *m, const char *name,
                                 struct localapi_outgoing_file *file)
{
    *file = (struct localapi_outgoing_file){.id = "", .peer = "", .name = ""};
    struct localapi_outgoing_file entry;
    size_t cursor = 0;
    while (manifest_next(m, &cursor, &entry))
        if (!strcmp(entry.name, name))
            *file = entry;
}
