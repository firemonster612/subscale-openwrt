/* Extract multipart boundary and filename parameters as mime.ParseMediaType does.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "localapi/localapi_file_mime.h"
#include "base/ascii.h"
#include "base/fmt.h"
#include "base/url.h"
#include "localapi/localapi_file_manifest.h"
#include <string.h>
#include <strings.h>

static int mime_special(unsigned char c)
{
    return c && strchr("()<>@,;:\\\"/[]?=", c) != NULL;
}
static size_t mime_token(const char *s)
{
    size_t n = 0;
    while ((unsigned char)s[n] > ' ' && (unsigned char)s[n] < 127 &&
           !mime_special((unsigned char)s[n]))
        n++;
    return n;
}
static const char *skip_space(const char *s)
{
    while (ascii_is_space((unsigned char)*s))
        s++;
    return s;
}
static const char *media_type(const char *s, size_t len)
{
    size_t token = mime_token(s);
    if (!token)
        return "mime: no media type";
    if (token == len)
        return NULL;
    if (s[token++] != '/')
        return "mime: expected slash after first token";
    size_t subtype = mime_token(s + token);
    if (!subtype)
        return "mime: expected token after slash";
    return token + subtype == len ? NULL : "mime: unexpected content after media subtype";
}
static const char *read_value(const char *s, char *out, size_t cap)
{
    if (*s != '"') {
        size_t len = mime_token(s);
        if (!len || (out && len >= cap))
            return NULL;
        if (out)
            fmt(out, cap, "%.*s", (int)len, s);
        return s + len;
    }
    size_t len = 0;
    for (s++; *s && *s != '\r' && *s != '\n'; s++) {
        if (*s == '"') {
            if (out)
                out[len] = 0;
            return s + 1;
        }
        if (*s == '\\' && mime_special((unsigned char)s[1]))
            s++;
        if (out) {
            if (len + 1 == cap)
                return NULL;
            out[len++] = *s;
        }
    }
    return NULL;
}
static void extended_value(const char *s, char *out, size_t cap)
{
    const char *lang = strchr(s, '\'');
    if (!lang)
        return;
    size_t n = (size_t)(lang - s);
    if (!((n == 5 && !strncasecmp(s, "utf-8", n)) || (n == 8 && !strncasecmp(s, "us-ascii", n))))
        return;
    const char *value = strchr(lang + 1, '\'');
    char decoded[FILE_MANIFEST_NAME];
    if (value && !url_unescape(decoded, sizeof decoded, value + 1) && strlen(decoded) < cap)
        fmt_copy(out, cap, decoded);
}
const char *localapi_file_mime_parameter(const char *text, const char *name, char *out, size_t cap)
{
    const char *s = text;
    size_t type_len = ascii_trim_space(&s, strcspn(s, ";"));
    const char *error = media_type(s, type_len);
    if (error)
        return error;
    s = skip_space(s + type_len);
    size_t wanted = strlen(name);
    int regular = 0, extended = 0;
    char value[FILE_MANIFEST_NAME], star[FILE_MANIFEST_NAME];
    out[0] = 0;
    while (*s) {
        if (*s++ != ';')
            return "mime: invalid media parameter";
        s = skip_space(s);
        if (!*s)
            break;
        size_t len = mime_token(s);
        int is_regular = len == wanted && !strncasecmp(s, name, wanted);
        int is_extended = len == wanted + 1 && s[wanted] == '*' && !strncasecmp(s, name, wanted);
        s = skip_space(s + len);
        if (!len || *s != '=')
            return "mime: invalid media parameter";
        s = read_value(skip_space(s + 1), is_regular || is_extended ? value : NULL, sizeof value);
        if (!s)
            return "mime: invalid media parameter";
        s = skip_space(s);
        if (is_regular) {
            if (regular && strcmp(out, value) != 0)
                return "mime: duplicate parameter name";
            if (strlen(value) >= cap)
                return "mime: invalid media parameter";
            fmt_copy(out, cap, value);
            regular = 1;
        } else if (is_extended) {
            if (extended && strcmp(star, value) != 0)
                return "mime: duplicate parameter name";
            fmt_copy(star, sizeof star, value);
            extended = 1;
        }
    }
    if (extended)
        extended_value(star, out, cap);
    return NULL;
}
