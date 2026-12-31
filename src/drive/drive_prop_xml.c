/* Decode WebDAV property requests and find entries in a cached response.
 * Copyright 2014 The Go Authors. All rights reserved.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "drive/drive_prop_xml.h"
#include "base/path.h"
#include "base/url.h"
#include "base/utf8_nfc.h"
#include "drive/drive_collection.h"
#include "drive/drive_xml.h"
#include "drive/drive_xml_in.h"
#include <expat.h>
#include <stdint.h>
#include <string.h>

/* Expat 2.9 introduced the 64-bit accessors. Older SDKs still use the legacy names. */
#if XML_MAJOR_VERSION == 2 && XML_MINOR_VERSION < 9
#define XML_GetCurrentByteIndex64 XML_GetCurrentByteIndex
#define XML_GetCurrentByteCount64 XML_GetCurrentByteCount
#endif

enum {
    FIND_INCLUDE = 16
};
#define DAV_XML DRIVE_DAV_NS "\x1f"

int drive_propfind_key(char *out, size_t cap, const char *path)
{
    path += strspn(path, "/");
    size_t len = strlen(path);
    while (len && path[len - 1] == '/')
        len--;
    size_t n = utf8_nfc((uint8_t *)out, cap - 1, (const uint8_t *)path, len);
    if (n == SIZE_MAX)
        return -1;
    out[n] = 0;
    return 0;
}

struct propfind_scan {
    struct drive_xml_in input;
    struct drive_propfind_item *item;
    const char *key;
    size_t response, used;
    unsigned depth;
    int in_response, in_href, match;
    char href[1024];
};

static size_t xml_index(const struct propfind_scan *s)
{
    return (size_t)XML_GetCurrentByteIndex64(s->input.parser);
}

static size_t xml_token_end(const struct propfind_scan *s)
{
    return xml_index(s) + (size_t)XML_GetCurrentByteCount64(s->input.parser);
}

static void response_start(void *ctx, const char *name, const char **attributes)
{
    struct propfind_scan *s = ctx;
    (void)attributes;
    s->depth++;
    if (s->depth > DRIVE_XML_DEPTH_MAX || s->in_href ||
        (s->depth == 1 && strcmp(name, DAV_XML "multistatus") != 0)) {
        drive_xml_in_reject(&s->input);
        return;
    }
    if (s->depth == 1)
        s->item->head = xml_token_end(s);
    else if (s->depth == 2) {
        s->in_response = !strcmp(name, DAV_XML "response");
        s->response = xml_index(s);
        s->match = 0;
    } else if (s->depth == 3 && s->in_response && !strcmp(name, DAV_XML "href")) {
        s->in_href = 1;
        s->used = 0;
    }
}

static void response_text(void *ctx, const char *text, int len)
{
    struct propfind_scan *s = ctx;
    if (!s->in_href)
        return;
    if ((size_t)len >= sizeof s->href - s->used) {
        drive_xml_in_reject(&s->input);
        return;
    }
    memcpy(s->href + s->used, text, (size_t)len);
    s->used += (size_t)len;
}

static void response_end(void *ctx, const char *name)
{
    struct propfind_scan *s = ctx;
    (void)name;
    if (s->in_href) {
        char decoded[sizeof s->href];
        s->href[s->used] = 0;
        s->in_href = 0;
        if (url_unescape(decoded, sizeof decoded, s->href)) {
            drive_xml_in_reject(&s->input);
            return;
        }
        path_clean(decoded);
        if (drive_propfind_key(s->href, sizeof s->href, decoded)) {
            drive_xml_in_reject(&s->input);
            return;
        }
        s->match = !strcmp(s->href, s->key);
    } else if (s->depth == 2 && s->match && !s->item->end) {
        s->item->start = s->response;
        s->item->end = xml_token_end(s);
    } else if (s->depth == 1) {
        s->item->tail = xml_index(s);
    }
    s->depth--;
}

int drive_propfind_item(struct drive_propfind_item *item, const char *doc, size_t len,
                        const char *key)
{
    static const struct drive_xml_handlers handlers = {
        response_start,
        response_end,
        response_text,
        NULL,
    };
    struct propfind_scan s = {.item = item, .key = key};
    *item = (struct drive_propfind_item){0};
    if (drive_xml_in_begin(&s.input, &handlers))
        return -1;
    int error = drive_xml_in_feed(&s.input, doc, len) || drive_xml_in_finish(&s.input);
    drive_xml_in_close(&s.input);
    return error ? -1 : item->end != 0;
}

static int add_name(struct drive_prop_xml *p, const char *name)
{
    const char *separator = strchr(name, DRIVE_XML_NS_SEP);
    const char *local = separator ? separator + 1 : name;
    size_t space_len = separator ? (size_t)(separator - name) : 0;
    size_t local_len = strlen(local) + 1;
    if (p->count == DRIVE_PROP_COUNT_MAX ||
        space_len + 1 + local_len > DRIVE_PROP_NAMES_CAP - p->names_used)
        return -1;

    unsigned at = p->names_used;
    struct drive_prop_name *out = &p->names[p->count++];
    out->space = (uint16_t)at;
    memcpy(p->text + at, name, space_len);
    p->text[at + space_len] = 0;
    at += (unsigned)space_len + 1;
    out->local = (uint16_t)at;
    memcpy(p->text + at, local, local_len);
    p->names_used = at + (unsigned)local_len;
    return 0;
}

static void find_element(struct drive_prop_xml *p, const char *name)
{
    if (p->depth == 2) {
        if (!strcmp(name, DAV_XML "allprop"))
            p->seen |= DRIVE_PROP_ALL;
        else if (!strcmp(name, DAV_XML "propname"))
            p->seen |= DRIVE_PROP_NAMES;
        else if (!strcmp(name, DAV_XML "prop"))
            p->group = DRIVE_PROP_NAMED;
        else if (!strcmp(name, DAV_XML "include"))
            p->group = FIND_INCLUDE;
        p->seen |= p->group;
    } else if (p->group && (p->depth != 3 || add_name(p, name))) {
        drive_xml_in_reject(&p->input);
    }
}

static void patch_element(struct drive_prop_xml *p, const char *name)
{
    if (p->depth == 2) {
        p->operation_start = p->count;
        p->remove = !strcmp(name, DAV_XML "remove");
        if (!p->remove && strcmp(name, DAV_XML "set") != 0)
            drive_xml_in_reject(&p->input);
    } else if (p->depth == 3) {
        p->group = !strcmp(name, DAV_XML "prop");
    } else if (p->group && (p->depth == 4 ? add_name(p, name) : p->remove)) {
        drive_xml_in_reject(&p->input);
    }
}

static void find_start(void *ctx, const char *name, const char **attributes)
{
    struct drive_prop_xml *p = ctx;
    (void)attributes;
    p->depth++;
    if (p->depth > DRIVE_XML_DEPTH_MAX || (p->depth == 1 && strcmp(name, DAV_XML "propfind") != 0))
        drive_xml_in_reject(&p->input);
    else if (p->depth > 1)
        find_element(p, name);
}

static void find_end(void *ctx, const char *name)
{
    struct drive_prop_xml *p = ctx;
    (void)name;
    if (p->group && p->depth == 2) {
        if (!p->count)
            drive_xml_in_reject(&p->input);
        p->group = 0;
    }
    p->depth--;
}

static void find_chars(void *ctx, const char *s, int len)
{
    struct drive_prop_xml *p = ctx;
    (void)s;
    (void)len;
    if (p->group && p->depth == 3)
        drive_xml_in_reject(&p->input);
}

static void find_cdata(void *ctx)
{
    find_chars(ctx, NULL, 0);
}

static void patch_start(void *ctx, const char *name, const char **attributes)
{
    struct drive_prop_xml *p = ctx;
    (void)attributes;
    p->depth++;
    if (p->depth > DRIVE_XML_DEPTH_MAX ||
        (p->depth == 1 && strcmp(name, DAV_XML "propertyupdate") != 0))
        drive_xml_in_reject(&p->input);
    else if (p->depth > 1)
        patch_element(p, name);
}

static void patch_end(void *ctx, const char *name)
{
    struct drive_prop_xml *p = ctx;
    (void)name;
    if (p->group && p->depth == 3) {
        if (p->count == p->operation_start)
            drive_xml_in_reject(&p->input);
        p->group = 0;
    }
    p->depth--;
}

static void patch_chars(void *ctx, const char *s, int len)
{
    struct drive_prop_xml *p = ctx;
    (void)s;
    (void)len;
    if (p->group && p->depth == 4 && p->remove)
        drive_xml_in_reject(&p->input);
}

int drive_prop_xml_begin(struct drive_prop_xml *p, enum drive_prop_kind kind)
{
    static const struct drive_xml_handlers find = {find_start, find_end, find_chars, find_cdata};
    static const struct drive_xml_handlers patch = {patch_start, patch_end, patch_chars, NULL};
    p->kind = kind;
    p->depth = p->seen = p->group = p->count = p->names_used = p->operation_start = 0;
    return drive_xml_in_begin(&p->input, kind == DRIVE_PROP_PATCH ? &patch : &find);
}

int drive_prop_xml_finish(struct drive_prop_xml *p)
{
    if (p->kind == DRIVE_PROP_PATCH)
        return drive_xml_in_finish(&p->input);
    if (!p->input.bytes) {
        p->kind = DRIVE_PROP_ALL;
        return 0;
    }
    if (drive_xml_in_finish(&p->input))
        return -1;
    unsigned mode = p->seen;
    if (mode == (DRIVE_PROP_ALL | FIND_INCLUDE))
        mode = DRIVE_PROP_ALL;
    if (mode != DRIVE_PROP_ALL && mode != DRIVE_PROP_NAMES && mode != DRIVE_PROP_NAMED)
        return -1;
    p->kind = (enum drive_prop_kind)mode;
    return 0;
}
