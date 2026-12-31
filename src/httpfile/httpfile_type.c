/* Infer Go-compatible file media types from extensions or a 512-byte prefix.
 * Copyright 2009 The Go Authors. All rights reserved. SPDX-License-Identifier: BSD-3-Clause */
#define _POSIX_C_SOURCE 200809L
#include "httpfile/httpfile.h"
#include "httpfile/httpfile_internal.h"
#include "proto/sniff.h"
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <strings.h>
#include <sys/types.h>
#include <unistd.h>

static const struct httpfile_mime {
    const char *extension, *type;
} httpfile_mime_types[] = {{".avif", "image/avif"},
                           {".css", "text/css; charset=utf-8"},
                           {".gif", "image/gif"},
                           {".htm", "text/html; charset=utf-8"},
                           {".html", "text/html; charset=utf-8"},
                           {".jpeg", "image/jpeg"},
                           {".jpg", "image/jpeg"},
                           {".js", "text/javascript; charset=utf-8"},
                           {".json", "application/json"},
                           {".mjs", "text/javascript; charset=utf-8"},
                           {".pdf", "application/pdf"},
                           {".png", "image/png"},
                           {".svg", "image/svg+xml"},
                           {".wasm", "application/wasm"},
                           {".webp", "image/webp"},
                           {".xml", "text/xml; charset=utf-8"}};

const char *httpfile_type(const char *name, int fd, char result[HTTPFILE_TYPE_MAX])
{
    const char *extension = strrchr(name, '.'), *builtin = NULL;
    for (size_t i = 0; extension && i < sizeof httpfile_mime_types / sizeof *httpfile_mime_types;
         i++)
        if (!strcasecmp(extension, httpfile_mime_types[i].extension)) {
            builtin = httpfile_mime_types[i].type;
            break;
        }
    const char *mime = httpfile_mime(extension, builtin, result);
    if (mime)
        return mime;
    uint8_t sniff[SNIFF_LEN];
    size_t used = 0;
    while (used < sizeof sniff) {
        ssize_t count = pread(fd, sniff + used, sizeof sniff - used, (off_t)used);
        if (count < 0) {
            if (errno == EINTR)
                continue;
            return NULL;
        }
        if (!count)
            break;
        used += (size_t)count;
    }
    return sniff_content_type(sniff, used);
}
