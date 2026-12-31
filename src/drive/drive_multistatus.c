/* Stream the fork's multistatus format, using the worker's HTTP scratch.
 * Copyright 2014 The Go Authors. All rights reserved.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "drive/drive_multistatus.h"
#include "base/ascii.h"
#include "base/fmt.h"
#include "base/hex.h"
#include "drive/drive_internal.h"
#include "drive/drive_xml.h"
#include "drive/drive_xml_out.h"
#include "proto/http1.h"
#include <string.h>

static void write_text(struct drive_multistatus *out, const char *s)
{
    drive_xml_out_write(&out->xml, s, strlen(s));
}

static void href(struct drive_multistatus *out, const char *path)
{
    for (; *path; path++) {
        unsigned c = (unsigned char)*path;
        if (c == '&')
            write_text(out, "&amp;");
        else if (ascii_is_alnum(c) || strchr("-_.~$+,:;=@/", (int)c))
            drive_xml_out_write(&out->xml, path, 1);
        else
            drive_xml_out_write(&out->xml, (char[]){'%', hex_upper[c >> 4], hex_upper[c & 15]}, 3);
    }
}

void drive_multistatus_response(struct drive_multistatus *out, const char *path, int collection)
{
    static const struct drive_xml_head head = {
        .status = 207,
        .root = "multistatus",
        .content_type = "text/xml; charset=utf-8",
        .declaration_suffix = "UTF-8\"?>",
    };
    if (!out->xml.head)
        drive_xml_out_begin(&out->xml, &head);
    write_text(out, "<D:response><D:href>");
    const char *share = out->xml.request ? drive_proxy_share(out->xml.request) : NULL;
    if (share) {
        write_text(out, "/");
        drive_xml_out_escape(&out->xml, share);
    }
    href(out, *path ? path : "/");
    if (*path && collection)
        write_text(out, "/");
    write_text(out, "</D:href>");
}

static const char *prefix(const char *space)
{
    if (!strcmp(space, DRIVE_DAV_NS))
        return "D:";
    return !strcmp(space, "http://www.w3.org/XML/1998/namespace") ? "xml:" : "";
}

void drive_multistatus_prop_open(struct drive_multistatus *out, const char *space,
                                 const char *local)
{
    const char *ns_prefix = prefix(space);
    write_text(out, "<");
    write_text(out, ns_prefix);
    write_text(out, local);
    if (*space && strcmp(space, DRIVE_DAV_NS) != 0) {
        write_text(out, " xmlns=\"");
        drive_xml_out_escape(&out->xml, space);
        write_text(out, "\"");
    }
    write_text(out, ">");
}

void drive_multistatus_prop_close(struct drive_multistatus *out, const char *space,
                                  const char *local)
{
    write_text(out, "</");
    write_text(out, prefix(space));
    write_text(out, local);
    write_text(out, ">");
}

void drive_multistatus_propstat_begin(struct drive_multistatus *out)
{
    if (!out->propstat)
        write_text(out, "<D:propstat><D:prop>");
    out->propstat = 1;
}

void drive_multistatus_propstat_end(struct drive_multistatus *out, unsigned status,
                                    const char *error)
{
    if (!out->propstat)
        return;
    out->propstat = 0;
    char line[64];
    fmt(line, sizeof line, "HTTP/1.1 %u %s", status, http1_reason(status));
    write_text(out, "</D:prop><D:status>");
    write_text(out, line);
    write_text(out, "</D:status>");
    if (error) {
        write_text(out, "<D:error>");
        write_text(out, error);
        write_text(out, "</D:error>");
    }
    write_text(out, "</D:propstat>");
}

int drive_multistatus_finish(struct drive_multistatus *out)
{
    if (!out->xml.head)
        return drive_text(out->xml.request, 200, "");
    return drive_xml_out_finish(&out->xml);
}
