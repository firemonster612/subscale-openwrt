/* Prefix DAV response hrefs and lock roots without buffering the multistatus.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/lit.h"
#include "peerapi/peerapi_drive_internal.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

static const char response_href[] = "<D:response><D:href>";
static const char lockroot_href[] = "<D:lockroot><D:href>";
_Static_assert(sizeof response_href == sizeof lockroot_href, "DAV markers have equal length");

int peerapi_drive_href_prefix(char *out, size_t cap, const char *path)
{
    size_t used = 0;
    out[used++] = '/';
    for (; *path; path++) {
        const char *entity;
        switch (*path) {
        case '&':
            entity = "&amp;";
            break;
        case '<':
            entity = "&lt;";
            break;
        case '>':
            entity = "&gt;";
            break;
        case '"':
            entity = "&#34;";
            break;
        case '\'':
            entity = "&#39;";
            break;
        case '\t':
            entity = "&#x9;";
            break;
        case '\n':
            entity = "&#xA;";
            break;
        case '\r':
            entity = "&#xD;";
            break;
        default:
            entity = NULL;
            break;
        }
        size_t n = entity ? strlen(entity) : 1;
        if (n >= cap - used)
            return -1;
        memcpy(out + used, entity ? entity : path, n);
        used += n;
    }
    out[used] = 0;
    return 0;
}

size_t peerapi_drive_href_read_size(const struct peerapi_drive *d)
{
    size_t prefix = strlen(d->peer->path) + 1;
    /* A marker carried across reads can complete with the first new byte. Each
     * additional prefix costs at least one complete marker in this read. */
    return (DRIVE_PROXY_IO - prefix - sizeof response_href) /
        (1 + (prefix + sizeof response_href - 2) / (sizeof response_href - 1));
}

int peerapi_drive_href_body(struct peerapi_drive *d, const uint8_t *data, size_t len)
{
    struct drive_proxy_queue *q = &d->download;
    while (len) {
        if (d->href_slash) {
            d->href_slash = 0;
            if (*data == '/') {
                data++;
                len--;
                continue;
            }
        }
        if (!d->href_match) {
            const uint8_t *tag = memchr(data, '<', len);
            size_t run = tag ? (size_t)(tag - data) : len;
            if (peerapi_drive_queue_push(q, data, run))
                return -1;
            if (run == len)
                return 0;
            data += run + 1;
            len -= run + 1;
            d->href_match = 1;
            d->href_lock = 0;
            continue;
        }
        if (d->href_match == 3)
            d->href_lock = *data == 'l';
        const char *marker = d->href_lock ? lockroot_href : response_href;
        if (*data != (uint8_t)marker[d->href_match]) {
            if (peerapi_drive_queue_push(q, marker, d->href_match))
                return -1;
            d->href_match = 0;
            continue;
        }
        data++;
        len--;
        if (++d->href_match == sizeof response_href - 1) {
            d->href_match = 0;
            d->href_slash = 1;
            if (peerapi_drive_queue_push(q, marker, sizeof response_href - 1) ||
                peerapi_drive_queue_push(q, d->peer->path, strlen(d->peer->path)) ||
                peerapi_drive_queue_push(q, LIT("/")))
                return -1;
        }
    }
    return 0;
}

int peerapi_drive_href_finish(struct peerapi_drive *d)
{
    return peerapi_drive_queue_push(&d->download, d->href_lock ? lockroot_href : response_href,
                                    d->href_match);
}
