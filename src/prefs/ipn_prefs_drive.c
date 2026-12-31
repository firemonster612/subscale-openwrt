/* Edit the name-sorted drive.Share list, leaving other prefs alone.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "prefs/ipn_prefs_drive.h"
#include "base/ascii.h"
#include "base/utf8.h"
#include "prefs/ipn_prefs.h"
#include "proto/json_value.h"
#include "proto/json_write.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

static int normalize(const char *name, char out[IPN_DRIVE_SHARES_CAP])
{
    size_t size = strlen(name), first = size, end = 0;
    for (size_t i = 0; i < size;) {
        uint32_t cp;
        unsigned width = utf8_decode((const uint8_t *)name + i, size - i, &cp);
        if (!width)
            return -1;
        if (!utf8_is_space(cp)) {
            if (first == size)
                first = i;
            end = i + width;
        }
        i += width;
    }
    size_t n = 0;
    while (first < end) {
        uint32_t cp;
        first += utf8_decode((const uint8_t *)name + first, end - first, &cp);
        /* These two non-ASCII runes lowercase to ASCII in Go's Unicode tables. */
        if (cp == 0x212a)
            cp = 'k';
        if (cp == 0x130)
            cp = 'i';
        if ((!ascii_is_alnum(cp) && cp != '_' && cp != '(' && cp != ')' && cp != ' ') ||
            n == IPN_DRIVE_SHARES_CAP - 1)
            return -1;
        out[n++] = ascii_to_lower((char)cp);
    }
    out[n] = 0;
    return n ? 0 : -1;
}

const char *ipn_prefs_drive_shares(const struct ipn_prefs *p)
{
    return *p->raw_drive_shares ? p->raw_drive_shares : "null";
}

static void item_name(const char *item, size_t len, char name[IPN_DRIVE_SHARES_CAP])
{
    size_t n = 0;
    const char *value = json_value_member(item, len, "name", &n);
    if (value)
        (void)json_value_string(value, n, name, IPN_DRIVE_SHARES_CAP);
    else
        *name = 0;
}

static void write_share(struct json_w *w, const char *name, const struct ipn_drive_edit *edit,
                        const char *old, size_t old_len)
{
    json_obj(w);
    json_key_str(w, "name", name);
    if (old) {
        static const char *const fields[] = {"path", "who", "bookmarkData"};
        for (size_t i = 0; i < sizeof fields / sizeof fields[0]; i++) {
            size_t n = 0;
            const char *value = json_value_member(old, old_len, fields[i], &n);
            if (value && *value == '"' && n > 2) {
                json_key(w, fields[i]);
                json_raw(w, value, n);
            }
        }
    } else {
        json_key_str(w, "path", edit->path);
        if (edit->who && *edit->who)
            json_key_str(w, "who", edit->who);
        if (edit->bookmark && *edit->bookmark)
            json_key_str(w, "bookmarkData", edit->bookmark);
    }
    json_obj_end(w);
}

static enum ipn_drive_result write_shares(struct json_w *w, const char *shares,
                                          const struct ipn_drive_edit *edit, const char *name)
{
    size_t total = strlen(shares), cursor = 0, n, old_len = 0;
    const char *item, *old = NULL;
    char current[IPN_DRIVE_SHARES_CAP];
    const char *remove = edit->new_name ? edit->name : name;
    if (!edit->path) {
        while ((item = json_value_item(shares, total, &cursor, &n))) {
            item_name(item, n, current);
            if (edit->new_name && !strcmp(current, name))
                return IPN_DRIVE_NAME_USED;
            if (!strcmp(current, remove)) {
                old = item;
                old_len = n;
            }
        }
        if (!old)
            return IPN_DRIVE_NOT_FOUND;
    }
    const char *insert = edit->path || edit->new_name ? name : NULL;
    cursor = 0;
    json_arr(w);
    while ((item = json_value_item(shares, total, &cursor, &n))) {
        item_name(item, n, current);
        if (insert && strcmp(current, insert) >= 0) {
            write_share(w, insert, edit, old, old_len);
            insert = NULL;
        }
        if (strcmp(current, remove) != 0)
            json_raw(w, item, n);
    }
    if (insert)
        write_share(w, insert, edit, old, old_len);
    json_arr_end(w);
    return w->overflow ? IPN_DRIVE_TOO_LARGE : IPN_DRIVE_OK;
}

enum ipn_drive_result ipn_prefs_drive_edit(struct ipn_prefs *dst, const struct ipn_prefs *src,
                                           const struct ipn_drive_edit *edit)
{
    char name[IPN_DRIVE_SHARES_CAP];
    if (normalize(edit->new_name ? edit->new_name : edit->name, name))
        return IPN_DRIVE_INVALID_NAME;
    char out[IPN_DRIVE_SHARES_CAP];
    struct json_w w;
    json_w_init(&w, out, sizeof out - 1);
    const char *shares = ipn_prefs_drive_shares(src);
    enum ipn_drive_result result = write_shares(&w, *shares == '[' ? shares : "", edit, name);
    if (result == IPN_DRIVE_OK) {
        size_t n = w.len == 2 ? 0 : w.len;
        memcpy(dst->raw_drive_shares, out, n);
        dst->raw_drive_shares[n] = 0;
    }
    return result;
}
