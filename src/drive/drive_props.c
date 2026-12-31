/* Serve live property queries and reject property changes as the WebDAV fork does.
 * Copyright 2014, 2015 The Go Authors. All rights reserved.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "base/byte_sink.h"
#include "base/fmt.h"
#include "base/lit.h"
#include "drive/drive_collection.h"
#include "drive/drive_internal.h"
#include "drive/drive_lock.h"
#include "drive/drive_multistatus.h"
#include "drive/drive_prop_xml.h"
#include "drive/drive_xml.h"
#include "drive/drive_xml_in.h"
#include "drive/drive_xml_out.h"
#include "httpfile/httpfile.h"
#include "proto/http_date.h"
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

enum {
    FIND_INFINITY = -1,
    FIND_BAD_DEPTH = -2,
};

enum live_id {
    UNKNOWN,
    RESOURCETYPE,
    CONTENTLENGTH,
    LASTMODIFIED,
    ETAG,
    DISPLAYNAME,
    CREATIONDATE,
    CONTENTTYPE,
    SUPPORTEDLOCK,
    CONTENTLANGUAGE,
    LOCKDISCOVERY,
};

/* This iteration order occurs in the fork's randomized liveProps map. */
static const struct live_prop {
    const char *name;
    int collection;
} live_props[] = {
    [RESOURCETYPE] = {"resourcetype", 1},
    [CONTENTLENGTH] = {"getcontentlength", 0},
    [LASTMODIFIED] = {"getlastmodified", 1},
    [ETAG] = {"getetag", 0},
    [DISPLAYNAME] = {"displayname", 1},
    [CREATIONDATE] = {"creationdate", 1},
    [CONTENTTYPE] = {"getcontenttype", 0},
    [SUPPORTEDLOCK] = {"supportedlock", 1},
    [CONTENTLANGUAGE] = {"getcontentlanguage", 0},
    [LOCKDISCOVERY] = {"lockdiscovery", 0},
};

struct drive_resource {
    const char *name, *type;
    const struct stat *st;
    int virtual_dir;
};

static unsigned prop_id(const char *space, const char *name)
{
    if (!strcmp(space, DRIVE_DAV_NS)) {
        for (unsigned i = RESOURCETYPE; i < sizeof live_props / sizeof *live_props; i++)
            if (!strcmp(name, live_props[i].name))
                return i;
    }
    return UNKNOWN;
}

static int advertised(unsigned id, int collection)
{
    return id >= RESOURCETYPE && id <= SUPPORTEDLOCK && (!collection || live_props[id].collection);
}

static int available(unsigned id, const struct drive_resource *resource)
{
    return (id != CREATIONDATE || resource->virtual_dir) &&
        advertised(id, S_ISDIR(resource->st->st_mode));
}

static void property_value(struct drive_multistatus *out, unsigned id,
                           const struct drive_resource *resource)
{
    char text[HTTPFILE_TYPE_MAX];
    const struct stat *st = resource->st;
    switch (id) {
    case RESOURCETYPE:
        if (S_ISDIR(st->st_mode))
            drive_xml_out_write(&out->xml, LIT("<D:collection xmlns:D=\"" DRIVE_DAV_NS "\"/>"));
        return;
    case DISPLAYNAME:
        drive_xml_out_escape(&out->xml, resource->name);
        return;
    case CONTENTLENGTH:
        fmt(text, sizeof text, "%lld", (long long)st->st_size);
        break;
    case CREATIONDATE:
    case LASTMODIFIED:
        if (http_date_format(text, st->st_mtime))
            return;
        break;
    case ETAG:
        drive_etag(text, st);
        break;
    case CONTENTTYPE:
        drive_xml_out_write(&out->xml, resource->type, strlen(resource->type));
        return;
    case SUPPORTEDLOCK:
        drive_xml_out_write(&out->xml,
                            LIT("<D:lockentry xmlns:D=\"" DRIVE_DAV_NS "\">"
                                "<D:lockscope><D:exclusive/></D:lockscope>"
                                "<D:locktype><D:write/></D:locktype></D:lockentry>"));
        return;
    default:
        return;
    }
    drive_xml_out_write(&out->xml, text, strlen(text));
}

static void property(struct drive_multistatus *out, const char *space, const char *name,
                     unsigned id, const struct drive_resource *resource)
{
    drive_multistatus_propstat_begin(out);
    drive_multistatus_prop_open(out, space, name);
    if (id)
        property_value(out, id, resource);
    drive_multistatus_prop_close(out, space, name);
}

static void find_propstat(struct drive_multistatus *out, const struct drive_prop_xml *p,
                          const struct drive_resource *resource, unsigned status)
{
    int collection = S_ISDIR(resource->st->st_mode);
    int values = p->kind != DRIVE_PROP_NAMES && status == 200;
    if (p->kind != DRIVE_PROP_NAMED) {
        for (unsigned i = RESOURCETYPE; i <= SUPPORTEDLOCK; i++) {
            if (!advertised(i, collection) ||
                (p->kind != DRIVE_PROP_NAMES && (available(i, resource) != (status == 200))))
                continue;
            property(out, DRIVE_DAV_NS, live_props[i].name, values ? i : UNKNOWN, resource);
        }
    }
    /* The fork passes Prop, rather than Include, to allprop. */
    if (p->kind == DRIVE_PROP_NAMED) {
        for (unsigned i = 0; i < p->count; i++) {
            const char *space = drive_prop_space(p, i), *name = drive_prop_local(p, i);
            unsigned id = prop_id(space, name);
            if (available(id, resource) != (status == 200))
                continue;
            property(out, space, name, values ? id : UNKNOWN, resource);
        }
    }
    drive_multistatus_propstat_end(out, status, NULL);
}

static int wants_property(const struct drive_prop_xml *p, unsigned id)
{
    if (p->kind == DRIVE_PROP_NAMED) {
        for (unsigned i = 0; i < p->count; i++)
            if (prop_id(drive_prop_space(p, i), drive_prop_local(p, i)) == id)
                return 1;
        return 0;
    }
    return p->kind == DRIVE_PROP_ALL && id == CONTENTTYPE;
}

static int write_entry(struct drive_multistatus *out, const struct drive_prop_xml *p,
                       const char *path, const struct drive_resource *resource)
{
    drive_multistatus_response(out, path, S_ISDIR(resource->st->st_mode));
    find_propstat(out, p, resource, 200);
    if (p->kind != DRIVE_PROP_NAMES)
        find_propstat(out, p, resource, 404);
    drive_xml_out_write(&out->xml, LIT("</D:response>"));
    return out->xml.error;
}

static int find_entry(void *ctx, const char *path, const char *name, int fd, const struct stat *st)
{
    struct drive_multistatus *out = ctx;
    const struct drive_prop_xml *p = &out->xml.request->work->find.props;
    struct drive_resource resource = {.name = name, .type = "", .st = st};
    int collection = S_ISDIR(st->st_mode);
    char mime[HTTPFILE_TYPE_MAX];
    if (!collection && wants_property(p, CONTENTTYPE)) {
        const char *slash = strrchr(path, '/');
        resource.type = httpfile_type(slash ? slash + 1 : path, fd, mime);
        if (!resource.type)
            return 0;
    }
    return write_entry(out, p, path, &resource);
}

static int find_depth(const struct drive_request *r)
{
    const char *depth = drive_header(r, DRIVE_DEPTH);
    if (!*depth || !strcmp(depth, "infinity"))
        return FIND_INFINITY;
    if (!strcmp(depth, "0"))
        return 0;
    return !strcmp(depth, "1") ? 1 : FIND_BAD_DEPTH;
}

static int propfind(struct drive_request *r)
{
    struct drive_multistatus out = {.xml.request = r};
    if (drive_walk_find(r, find_depth(r), find_entry, &out))
        return out.xml.head ? -1 : drive_dav_status(r, 500);
    return drive_multistatus_finish(&out);
}

static void patch_propstat(struct drive_multistatus *out, const struct drive_prop_xml *p,
                           unsigned status, int protected)
{
    if (status == 403)
        drive_multistatus_propstat_begin(out);
    for (unsigned i = 0; i < p->count; i++) {
        const char *space = drive_prop_space(p, i), *name = drive_prop_local(p, i);
        int live = prop_id(space, name) != UNKNOWN;
        if (protected && live != (status == 403))
            continue;
        property(out, space, name, UNKNOWN, NULL);
    }
    const char *error = protected && status == 403
        ? "<D:cannot-modify-protected-property xmlns:D=\"" DRIVE_DAV_NS "\"/>"
        : NULL;
    drive_multistatus_propstat_end(out, status, error);
}

static int patch_has_live(const struct drive_prop_xml *p)
{
    for (unsigned i = 0; i < p->count; i++)
        if (prop_id(drive_prop_space(p, i), drive_prop_local(p, i)) != UNKNOWN)
            return 1;
    return 0;
}

static void write_patch(struct drive_multistatus *out, const struct drive_prop_xml *p,
                        const char *path, int protected)
{
    drive_multistatus_response(out, path, 0);
    patch_propstat(out, p, 403, protected);
    if (protected)
        patch_propstat(out, p, 424, protected);
    drive_xml_out_write(&out->xml, LIT("</D:response>"));
}

static int proppatch(struct drive_request *r)
{
    const struct drive_prop_xml *p = &r->work->find.props;
    int protected = patch_has_live(p);
    if (!protected) {
        drive_resolve_disk(r->root, r->relative, r->disk);
        int fd = open(r->disk, O_RDWR | O_CLOEXEC | O_NONBLOCK | O_NOCTTY);
        if (fd < 0)
            return drive_dav_status(r, 500);
        close(fd);
    }
    struct drive_multistatus out = {.xml.request = r};
    write_patch(&out, p, r->relative, protected);
    return drive_multistatus_finish(&out);
}

unsigned drive_prop_prepare(struct drive_request *r, enum drive_prop_kind kind)
{
    if (kind == DRIVE_PROP_PATCH) {
        unsigned status = drive_lock_request(r, r->relative, NULL);
        if (status)
            return status;
    }
    struct stat st;
    drive_resolve_disk(r->root, r->relative, r->disk);
    if (stat(r->disk, &st))
        return errno == ENOENT ? 404 : 405;
    if (kind != DRIVE_PROP_PATCH && find_depth(r) == FIND_BAD_DEPTH)
        return 400;
    if (r->parser.remaining > DRIVE_XML_BODY_MAX ||
        drive_prop_xml_begin(&r->work->find.props, kind))
        return 400;
    return 0;
}

int drive_prop_response(struct drive_request *r)
{
    struct drive_prop_xml *p = &r->work->find.props;
    int invalid = drive_prop_xml_finish(p);
    drive_xml_in_close(&p->input);
    if (invalid)
        return drive_dav_status(r, 400);
    return p->kind == DRIVE_PROP_PATCH ? proppatch(r) : propfind(r);
}

struct drive_collection {
    struct drive_prop_xml props;
    struct drive_multistatus out;
};

static struct drive_collection drive_collections[DRIVE_COLLECTION_LIMIT];

struct drive_collection *drive_collection_open(byte_sink_fn *write, void *ctx,
                                               enum drive_collection_op op)
{
    for (unsigned i = 0; i < DRIVE_COLLECTION_LIMIT; i++) {
        struct drive_collection *c = &drive_collections[i];
        if (c->out.xml.sink)
            continue;
        if (drive_prop_xml_begin(
                &c->props, op == DRIVE_COLLECTION_PATCH ? DRIVE_PROP_PATCH : DRIVE_PROP_NAMED))
            return NULL;
        c->out = (struct drive_multistatus){.xml = {.sink = write, .sink_ctx = ctx}};
        return c;
    }
    return NULL;
}

void drive_collection_close(struct drive_collection *c)
{
    if (c) {
        drive_xml_in_close(&c->props.input);
        c->out.xml.sink = NULL;
    }
}

int drive_collection_body(struct drive_collection *c, const void *data, size_t len)
{
    return drive_xml_in_feed(&c->props.input, data, len);
}

int drive_collection_ready(struct drive_collection *c)
{
    int status = drive_prop_xml_finish(&c->props);
    drive_xml_in_close(&c->props.input);
    return status;
}

int drive_collection_entry(struct drive_collection *c, const char *path, time_t now)
{
    if (c->props.kind == DRIVE_PROP_PATCH) {
        write_patch(&c->out, &c->props, path, patch_has_live(&c->props));
        return c->out.xml.error;
    }
    struct stat st = {.st_mode = S_IFDIR | 0555, .st_mtim.tv_sec = now};
    const char *base = strrchr(path, '/');
    const struct drive_resource resource = {
        .name = base ? base + 1 : path,
        .type = "",
        .st = &st,
        .virtual_dir = 1,
    };
    return write_entry(&c->out, &c->props, path, &resource);
}

int drive_collection_finish(struct drive_collection *c)
{
    return drive_multistatus_finish(&c->out);
}
