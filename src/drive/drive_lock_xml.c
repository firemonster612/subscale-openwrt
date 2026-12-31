/* Decode a lockinfo body using the WebDAV fork's local-name grammar.
 * Copyright 2014 The Go Authors. All rights reserved.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "drive/drive_lock_xml.h"
#include "drive/drive_lock.h"
#include "drive/drive_xml_in.h"
#include <expat.h>
#include <stddef.h>
#include <string.h>

enum {
    SCOPE = 1,
    TYPE,
    OWNER,
};

enum {
    EXCLUSIVE = 1,
    SHARED = 2,
    WRITE = 4,
};

static void raw(void *ctx, const char *s, int len)
{
    struct drive_lock_xml *p = ctx;
    if (p->group != OWNER)
        return;
    if ((unsigned)len > DRIVE_LOCK_OWNER_MAX - p->owner_used) {
        drive_xml_in_reject(&p->input);
        return;
    }
    memcpy(p->details.owner + p->owner_used, s, (size_t)len);
    p->owner_used += (unsigned)len;
    p->details.owner[p->owner_used] = 0;
}

static void lock_start(void *ctx, const char *name, const char **attributes)
{
    struct drive_lock_xml *p = ctx;
    (void)attributes;
    const char *ns = strchr(name, DRIVE_XML_NS_SEP);
    if (ns)
        name = ns + 1;
    p->depth++;
    if (p->depth > DRIVE_XML_DEPTH_MAX || (p->depth == 1 && strcmp(name, "lockinfo") != 0)) {
        drive_xml_in_reject(&p->input);
    } else if (p->depth == 2) {
        if (!strcmp(name, "lockscope"))
            p->group = SCOPE;
        else if (!strcmp(name, "locktype"))
            p->group = TYPE;
        else if (!strcmp(name, "owner")) {
            p->group = OWNER;
            p->owner_used = 0;
            p->details.owner[0] = 0;
        }
    } else if (p->group == OWNER) {
        XML_DefaultCurrent(p->input.parser);
    } else if (p->depth == 3) {
        if (p->group == SCOPE && !strcmp(name, "exclusive"))
            p->seen |= EXCLUSIVE;
        if (p->group == SCOPE && !strcmp(name, "shared"))
            p->seen |= SHARED;
        if (p->group == TYPE && !strcmp(name, "write"))
            p->seen |= WRITE;
    }
}

static void lock_end(void *ctx, const char *name)
{
    struct drive_lock_xml *p = ctx;
    (void)name;
    if (p->depth == 2)
        p->group = 0;
    else if (p->group == OWNER)
        XML_DefaultCurrent(p->input.parser);
    p->depth--;
}

static void lock_chars(void *ctx, const char *s, int len)
{
    struct drive_lock_xml *p = ctx;
    (void)s;
    (void)len;
    if (p->group == OWNER)
        XML_DefaultCurrent(p->input.parser);
}

int drive_lock_xml_begin(struct drive_lock_xml *p)
{
    static const struct drive_xml_handlers handlers = {lock_start, lock_end, lock_chars, NULL};
    p->depth = p->group = p->seen = p->owner_used = 0;
    p->details.owner[0] = 0;
    if (drive_xml_in_begin(&p->input, &handlers))
        return -1;
    XML_SetDefaultHandlerExpand(p->input.parser, raw);
    return 0;
}

int drive_lock_xml_finish(struct drive_lock_xml *p, unsigned *status)
{
    *status = 0;
    if (!p->input.bytes)
        return 1;
    if (drive_xml_in_finish(&p->input))
        *status = 400;
    else if (p->seen != (EXCLUSIVE | WRITE))
        *status = 501;
    return 0;
}
