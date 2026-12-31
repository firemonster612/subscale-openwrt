/* Stream a DAV XML document, using the worker's HTTP scratch.
 * Copyright 2014 The Go Authors. All rights reserved.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "drive/drive_xml_out.h"
#include "base/utf8.h"
#include "drive/drive_internal.h"
#include "drive/drive_xml.h"
#include "proto/http1.h"
#include <stdint.h>
#include <string.h>

enum {
    DRIVE_XML_CHUNK = DRIVE_IO_CAP - 8,
    DRIVE_XML_BUFFER = 2048, /* net/http buffers small responses before writing headers. */
};

static void write_head(struct drive_xml_out *out, uint64_t length)
{
    const struct drive_xml_head *head = out->head;
    struct http1_header headers[] = {{"Content-Type", head->content_type}, {0}};
    if (head->extra)
        headers[1] = *head->extra;
    out->error =
        drive_reply(out->request, head->status, headers, sizeof headers / sizeof *headers, length);
}

static void drive_xml_out_flush(struct drive_xml_out *out)
{
    if (out->error || !out->used)
        return;
    struct drive_request *r = out->request;
    size_t len = out->used;
    if (r->parser.minor)
        len = http1_chunk_frame(r->scratch, len, DRIVE_IO_CAP);
    if (drive_send(r, r->scratch, len))
        out->error = -1;
    out->used = 0;
}

void drive_xml_out_write(struct drive_xml_out *out, const char *text, size_t len)
{
    if (out->sink) {
        if (!out->error)
            out->error = out->sink(out->sink_ctx, (const uint8_t *)text, len);
        return;
    }
    if (!out->error && !out->streaming && len > DRIVE_XML_BUFFER - out->used) {
        out->streaming = 1;
        write_head(out, DRIVE_STREAM_LENGTH);
    }
    while (len && !out->error) {
        size_t room = DRIVE_XML_CHUNK - out->used;
        size_t count = len < room ? len : room;
        memcpy(out->request->scratch + out->used, text, count);
        out->used += count;
        text += count;
        len -= count;
        if (out->used == DRIVE_XML_CHUNK)
            drive_xml_out_flush(out);
    }
}

static void write_text(struct drive_xml_out *out, const char *s)
{
    drive_xml_out_write(out, s, strlen(s));
}

static const char *const xml_escapes['>' + 1] = {
    ['"'] = "&#34;", ['\''] = "&#39;", ['&'] = "&amp;",  ['<'] = "&lt;",
    ['>'] = "&gt;",  ['\t'] = "&#x9;", ['\n'] = "&#xA;", ['\r'] = "&#xD;",
};

void drive_xml_out_escape(struct drive_xml_out *out, const char *s)
{
    size_t left = strlen(s);
    while (left) {
        uint32_t rune;
        unsigned width = utf8_decode((const uint8_t *)s, left, &rune);
        if (!utf8_valid(width, rune) || (rune < 32 && !xml_escapes[rune]) || rune == 0xfffe ||
            rune == 0xffff)
            write_text(out, "\xef\xbf\xbd");
        else if (rune < sizeof xml_escapes / sizeof *xml_escapes && xml_escapes[rune])
            write_text(out, xml_escapes[rune]);
        else
            drive_xml_out_write(out, s, width);
        width = width ? width : 1;
        left -= width;
        s += width;
    }
}

void drive_xml_out_begin(struct drive_xml_out *out, const struct drive_xml_head *head)
{
    out->head = head;
    write_text(out, "<?xml version=\"1.0\" encoding=\"");
    write_text(out, head->declaration_suffix);
    write_text(out, "<D:");
    write_text(out, head->root);
    write_text(out, " xmlns:D=\"" DRIVE_DAV_NS "\">");
}

int drive_xml_out_finish(struct drive_xml_out *out)
{
    write_text(out, "</D:");
    write_text(out, out->head->root);
    write_text(out, ">");
    if (out->sink)
        return out->error;
    if (!out->streaming) {
        write_head(out, out->used);
        if (!out->error)
            out->error = drive_send(out->request, out->request->scratch, out->used);
        return out->error;
    }
    drive_xml_out_flush(out);
    if (!out->error && out->request->parser.minor)
        out->error = drive_send(out->request, "0\r\n\r\n", 5);
    return out->error;
}
