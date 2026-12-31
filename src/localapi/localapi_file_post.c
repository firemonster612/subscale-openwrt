/* Decode Taildrop multipart framing and feed each file part to the upload relay.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "localapi/localapi_file_post.h"
#include "base/ascii.h"
#include "base/flag_quote.h"
#include "base/fmt.h"
#include "base/hex.h"
#include "localapi/localapi_file_manifest.h"
#include "localapi/localapi_file_mime.h"
#include "localapi/localapi_internal.h"
#include <stdint.h>
#include <string.h>
#include <strings.h>

enum {
    POST_BOUNDARY,
    POST_HEADERS,
    POST_BODY
};
enum {
    MIME_HEADERS_MAX = 10000,
    MIME_HEADERS_BYTES = 10 << 20,
    MIME_INITIAL_ERROR_LINE = 80,
    MIME_TYPE = 1,
    MIME_DISPOSITION = 2,
    MIME_ENCODING = 4
};
static enum file_post_event framing_error(struct file_post *p, const char *why)
{
    fmt(p->error, sizeof p->error, "failed to decode multipart/form-data: %s", why);
    return FILE_POST_INVALID;
}
static enum file_post_event invalid_manifest(struct file_post *p, const char *why)
{
    fmt(p->error, sizeof p->error, "invalid manifest: %s", why);
    return FILE_POST_INVALID;
}
static enum file_post_event quoted_framing_error(struct file_post *p, const char *why,
                                                 const uint8_t *s, size_t len)
{
    char line[FILE_POST_ERROR], quoted[FILE_POST_ERROR];
    fmt(line, sizeof line, "%.*s", (int)len, (const char *)s);
    flag_quote(quoted, sizeof quoted, line);
    fmt(p->error, sizeof p->error, "failed to decode multipart/form-data: %s: %s", why, quoted);
    return FILE_POST_INVALID;
}
void localapi_file_post_init(struct file_post *p, const char *boundary)
{
    p->start = p->end = 0;
    p->state = POST_BOUNDARY;
    p->eof = p->lf = p->manifest_ready = 0;
    p->first = 1;
    localapi_file_manifest_init(&p->manifest);
    p->marker_len = fmt(p->marker, sizeof p->marker, "\r\n--%s", boundary);
    p->error[0] = 0;
}
int localapi_file_post_feed(struct file_post *p, const uint8_t *data, size_t len)
{
    if (!data) {
        p->eof = 1;
        return 0;
    }
    size_t left = p->end - p->start;
    if (len > sizeof p->raw - left)
        return -1;
    memmove(p->raw, p->raw + p->start, left);
    memcpy(p->raw + left, data, len);
    p->start = 0;
    p->end = left + len;
    return 0;
}
/* Returns a full line (or the tail at EOF), with its line terminator included. */
static size_t raw_line(const struct file_post *p)
{
    const uint8_t *s = p->raw + p->start;
    const uint8_t *lf = memchr(s, '\n', p->end - p->start);
    if (lf)
        return (size_t)(lf - s) + 1;
    return p->eof ? p->end - p->start : 0;
}
static unsigned newline(const uint8_t *s, size_t n)
{
    if (!n || s[n - 1] != '\n')
        return 0;
    return n > 1 && s[n - 2] == '\r' ? 2 : 1;
}
static int boundary_kind(struct file_post *p, const uint8_t *s, size_t len)
{
    size_t prefix = p->marker_len - 2;
    if (len < prefix || memcmp(s, p->marker + 2, prefix) != 0)
        return 0;
    unsigned nl = newline(s, len);
    const uint8_t *rest = s + prefix;
    const uint8_t *end = s + len - nl;
    int final = end - rest >= 2 && rest[0] == '-' && rest[1] == '-';
    if (final)
        rest += 2;
    while (rest < end && ascii_is_blank(*rest))
        rest++;
    if (rest != end)
        return 0;
    if (final)
        return !nl || nl == (p->lf ? 1u : 2u) ? 2 : 0;
    if (p->first && nl == 1)
        p->lf = 1;
    return nl == (p->lf ? 1u : 2u) ? 1 : 0;
}
static enum file_post_event next_boundary(struct file_post *p)
{
    if (p->marker_len == sizeof "\r\n--" - 1)
        return framing_error(p, "multipart: boundary is empty");
    size_t len = raw_line(p);
    if (len > FILE_POST_LINE || (!len && p->end - p->start >= FILE_POST_LINE))
        return framing_error(p, "multipart: NextPart: bufio: buffer full");
    if (!len)
        return p->eof ? framing_error(p, "multipart: NextPart: EOF") : FILE_POST_WAIT;
    const uint8_t *s = p->raw + p->start;
    p->start += len;
    int kind = boundary_kind(p, s, len);
    if (kind == 2)
        return FILE_POST_DONE;
    if (!kind) {
        if (!newline(s, len))
            return framing_error(p, "multipart: NextPart: EOF");
        if (p->first)
            return FILE_POST_WAIT;
        return quoted_framing_error(p, "multipart: expecting a new Part; got line", s, len);
    }
    p->state = POST_HEADERS;
    p->header_used = p->mime_bytes = p->mime_count = 0;
    p->seen_headers = p->quoted_printable = p->body_started = p->json_type = 0;
    p->filename[0] = 0;
    return FILE_POST_WAIT;
}
static const char *header_field(struct file_post *p)
{
    if (!p->header_used)
        return NULL;
    char *colon = strchr(p->header, ':');
    if (!colon)
        return "malformed MIME header: missing colon";
    if (colon == p->header)
        return "malformed MIME header line";
    for (const char *s = p->header; s < colon; s++)
        if (!ascii_is_alnum((unsigned char)*s) && !strchr(" !#$%&'*+-.^_`|~", *s))
            return "malformed MIME header line";
    for (const unsigned char *s = (const unsigned char *)colon + 1; *s; s++)
        if ((*s < ' ' && *s != '\t') || *s == 127)
            return "malformed MIME header line";
    *colon = 0;
    const char *value = colon + 1;
    size_t len = ascii_trim_space(&value, strlen(value));
    p->header[(size_t)(value - p->header) + len] = 0;
    if (!strcasecmp(p->header, "Content-Type") && !(p->seen_headers & MIME_TYPE)) {
        p->seen_headers |= MIME_TYPE;
        p->json_type = strcmp(value, "application/json") == 0;
    } else if (!strcasecmp(p->header, "Content-Disposition") &&
               !(p->seen_headers & MIME_DISPOSITION)) {
        p->seen_headers |= MIME_DISPOSITION;
        if (localapi_file_mime_parameter(value, "filename", p->filename, sizeof p->filename))
            p->filename[0] = 0;
    } else if (!strcasecmp(p->header, "Content-Transfer-Encoding") &&
               !(p->seen_headers & MIME_ENCODING)) {
        p->seen_headers |= MIME_ENCODING;
        p->quoted_printable = strcasecmp(value, "quoted-printable") == 0;
    }
    return NULL;
}
static const char *base_name(char *name)
{
    size_t len = strlen(name);
    while (len > 1 && name[len - 1] == '/')
        name[--len] = 0;
    const char *slash = strrchr(name, '/');
    return slash && slash[1] ? slash + 1 : name;
}
static enum file_post_event start_part(struct file_post *p)
{
    p->state = POST_BODY;
    if (p->first) {
        if (!p->json_type) {
            fmt_copy(p->error, sizeof p->error,
                     "first MIME part must be a JSON map of filename -> size");
            return FILE_POST_INVALID;
        }
        return FILE_POST_WAIT;
    }
    const char *name = base_name(p->filename);
    memmove(p->filename, name, strlen(name) + 1);
    return FILE_POST_FILE;
}
static enum file_post_event next_header(struct file_post *p)
{
    size_t len = raw_line(p);
    if (len > FILE_POST_LINE || (!len && p->end - p->start >= FILE_POST_LINE))
        return framing_error(p, "multipart: message too large");
    if (!len)
        return p->eof ? framing_error(p, "EOF") : FILE_POST_WAIT;
    const uint8_t *line = p->raw + p->start;
    unsigned nl = newline(line, len);
    if (!nl)
        return framing_error(p, "EOF");
    p->start += len;
    p->mime_bytes += len;
    len -= nl;
    int continuation = len && ascii_is_blank(*line);
    if (!continuation) {
        const char *error = header_field(p);
        if (error)
            return quoted_framing_error(p, error, (const uint8_t *)p->header, p->header_used);
        if (!len)
            return start_part(p);
        p->header_used = 0;
        p->mime_count++;
    } else if (!p->header_used) {
        if (len > MIME_INITIAL_ERROR_LINE)
            return framing_error(p, "multipart: message too large");
        fmt(p->error, sizeof p->error,
            "failed to decode multipart/form-data: malformed MIME header initial line: %.*s",
            (int)len, (const char *)line);
        return FILE_POST_INVALID;
    }
    const char *s = (const char *)line;
    len = ascii_trim_space(&s, len);
    if (p->mime_count > MIME_HEADERS_MAX || p->mime_bytes > MIME_HEADERS_BYTES ||
        len + (unsigned)continuation >= sizeof p->header - p->header_used)
        return framing_error(p, "multipart: message too large");
    if (continuation)
        p->header[p->header_used++] = ' ';
    memcpy(p->header + p->header_used, s, len);
    p->header_used += len;
    p->header[p->header_used] = 0;
    return FILE_POST_WAIT;
}
/* -1 rejects a false marker, 0 needs more lookahead, 1 begins a delimiter line. */
static int marker_at(const struct file_post *p, size_t at, unsigned skip)
{
    size_t len = p->marker_len - skip, avail = p->end - at;
    const uint8_t *s = p->raw + at;
    if (memcmp(s, p->marker + skip, avail < len ? avail : len) != 0)
        return -1;
    if (avail < len)
        return p->eof ? -1 : 0;
    if (avail == len)
        return p->eof ? 1 : 0;
    if (ascii_is_blank(s[len]) || s[len] == '\r' || s[len] == '\n')
        return 1;
    if (s[len] != '-')
        return -1;
    if (avail == len + 1)
        return p->eof ? -1 : 0;
    return s[len + 1] == '-' ? 1 : -1;
}
static size_t body_span(const struct file_post *p, int *boundary)
{
    *boundary = -1;
    if (p->start == p->end)
        return 0;
    if (!p->body_started) {
        *boundary = marker_at(p, p->start, 2);
        if (*boundary >= 0)
            return 0;
    }
    for (size_t at = p->start; at < p->end;) {
        const uint8_t *s = memchr(p->raw + at, p->marker[p->lf], p->end - at);
        if (!s)
            break;
        at = (size_t)(s - p->raw);
        *boundary = marker_at(p, at, p->lf);
        if (*boundary >= 0)
            return at - p->start;
        at++;
    }
    return p->end - p->start;
}
static const char *quoted_bytes(const uint8_t *s, size_t n, uint8_t *out, size_t *len)
{
    unsigned nl = newline(s, n);
    size_t text = n, used = 0;
    while (text && (ascii_is_blank(s[text - 1]) || s[text - 1] == '\r' || s[text - 1] == '\n'))
        text--;
    int soft = text && s[text - 1] == '=';
    text -= (unsigned)soft;
    for (size_t i = 0; i < text; i++) {
        if (s[i] == '=' && text - i >= 3 && hex_digit(s[i + 1]) >= 0 && hex_digit(s[i + 2]) >= 0) {
            out[used++] = (uint8_t)(hex_digit(s[i + 1]) * 16 + hex_digit(s[i + 2]));
            i += 2;
        } else if (s[i] < ' ' && s[i] != '\t' && s[i] != '\r' && s[i] != '\n')
            return "quotedprintable: invalid unescaped byte in body";
        else
            out[used++] = s[i];
    }
    if (!soft && nl) {
        memcpy(out + used, s + n - nl, nl);
        used += nl;
    }
    *len = used;
    return NULL;
}
/* The reference reports the manifest once its JSON value is decoded, before the part ends. */
static enum file_post_event report_manifest(struct file_post *p)
{
    if (p->manifest_ready)
        return FILE_POST_WAIT;
    p->manifest_ready = 1;
    return FILE_POST_MANIFEST;
}
static enum file_post_event end_part(struct file_post *p)
{
    if (p->raw[p->start] != '-')
        p->start += 2u - p->lf;
    p->state = POST_BOUNDARY;
    if (!p->first)
        return FILE_POST_FILE_END;
    const char *error = localapi_file_manifest_error(&p->manifest);
    if (error)
        return invalid_manifest(p, error);
    p->first = 0;
    return report_manifest(p);
}
static enum file_post_event next_body(struct file_post *p, uint8_t *out, size_t *len)
{
    int marker;
    size_t n = body_span(p, &marker);
    if (!n) {
        if (marker == 1)
            return end_part(p);
        if (!p->eof)
            return FILE_POST_WAIT;
        if (!p->first)
            return FILE_POST_BROKEN;
        return p->manifest.done ? framing_error(p, "multipart: NextPart: EOF")
                                : invalid_manifest(p, "unexpected EOF");
    }
    const uint8_t *s = p->raw + p->start;
    if (p->quoted_printable) {
        const uint8_t *lf = memchr(s, '\n', n);
        if (lf)
            n = (size_t)(lf - s) + 1;
        else if (marker != 1 && !p->eof && n < LOCALAPI_RECEIVE_BATCH)
            return FILE_POST_WAIT;
        if (n > LOCALAPI_RECEIVE_BATCH)
            return p->first ? framing_error(p, "bufio: buffer full") : FILE_POST_BROKEN;
        const char *error = quoted_bytes(s, n, out, len);
        if (error)
            return p->first ? invalid_manifest(p, error) : FILE_POST_BROKEN;
    } else {
        if (n > LOCALAPI_RECEIVE_BATCH)
            n = LOCALAPI_RECEIVE_BATCH;
        memcpy(out, s, n);
        *len = n;
    }
    p->body_started = 1;
    p->start += n;
    if (!p->first)
        return *len ? FILE_POST_DATA : FILE_POST_WAIT;
    localapi_file_manifest_feed(&p->manifest, out, *len);
    if (p->manifest.done) {
        const char *error = localapi_file_manifest_error(&p->manifest);
        if (error)
            return invalid_manifest(p, error);
        return report_manifest(p);
    }
    return FILE_POST_WAIT;
}
enum file_post_event localapi_file_post_next(struct file_post *p, uint8_t *out, size_t *len)
{
#if defined(__mips__)
    /* GCC 13 LTO can miss the length store on FILE_POST_DATA. */
    *len = 0;
#endif
    for (;;) {
        size_t before = p->start;
        unsigned state = p->state;
        enum file_post_event event;
        switch (p->state) {
        case POST_BOUNDARY:
            event = next_boundary(p);
            break;
        case POST_HEADERS:
            event = next_header(p);
            break;
        default:
            event = next_body(p, out, len);
            break;
        }
        if (event != FILE_POST_WAIT || (p->start == before && p->state == state))
            return event;
    }
}
