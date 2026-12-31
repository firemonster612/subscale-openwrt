/* Taildrop inbox listing, long polling, streaming retrieval and deletion.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/fmt.h"
#include "base/log.h"
#include "base/loop.h"
#include "base/parse.h"
#include "base/url.h"
#include "localapi/localapi_handlers.h"
#include "localapi/localapi_internal.h"
#include "proto/json_write.h"
#include "taildrop/taildrop.h"
#include "taildrop/taildrop_http.h"
#include <stdint.h>
#include <string.h>

struct file_waiter {
    struct loop_timer timer;
    struct localapi_req *request;
    uint64_t deadline;
};
static struct file_waiter localapi_file_waiters[LOCALAPI_FILE_WAITERS];

enum {
    FILE_POLL_MS = 50
};

static int wait_duration(const char *text, uint64_t *ms)
{
    *ms = 0;
    if (!text || !*text)
        return 0;
    int negative = *text == '-';
    if (negative || *text == '+')
        text++;
    uint64_t magnitude;
    if (parse_u64(text, strlen(text), 10, &magnitude) ||
        magnitude > (uint64_t)INTPTR_MAX + negative)
        return -1;
    /* Go multiplies the signed int by one second in a wrapping int64 duration. */
    uint64_t ns = magnitude * UINT64_C(1000000000);
    if (negative)
        ns = 0 - ns;
    if (ns <= INT64_MAX)
        *ms = (ns + 999999) / 1000000;
    return 0;
}

/* apitype.WaitingFile of the received file named after `after`. */
static int next_file(struct json_w *w, const char *after, char key[LOCALAPI_ARRAY_KEY_MAX])
{
    fmt_copy(key, LOCALAPI_ARRAY_KEY_MAX, after);
    int64_t size;
    enum taildrop_listed listed = taildrop_list(key, &size);
    if (listed != TAILDROP_LIST_ENTRY)
        return listed == TAILDROP_LIST_END ? 0 : -1;
    json_obj(w);
    json_key_str(w, "Name", key);
    json_key_i64(w, "Size", size);
    json_obj_end(w);
    return 1;
}
static size_t files_piece(struct localapi_req *r, char *out, size_t cap)
{
    return localapi_array_piece(r, out, cap, next_file, "null\n");
}
static void files_reply(struct localapi_req *r)
{
    localapi_stream(r, files_piece);
}
static void cancel_wait(void *ctx)
{
    for (unsigned i = 0; i < LOCALAPI_FILE_WAITERS; i++)
        if (localapi_file_waiters[i].request == ctx) {
            loop_timer_stop(&localapi_file_waiters[i].timer);
            localapi_file_waiters[i].request = NULL;
        }
}
static void wait_tick(struct loop_timer *timer)
{
    struct file_waiter *w = container_of(timer, struct file_waiter, timer);
    char cursor[TAILDROP_NAME_SIZE] = "";
    int64_t size;
    uint64_t now = loop_now();
    if (taildrop_list(cursor, &size) != TAILDROP_LIST_END || now >= w->deadline) {
        struct localapi_req *r = w->request;
        w->request = NULL;
        files_reply(r);
    } else {
        uint64_t left = w->deadline - now;
        loop_timer_set(timer, left < FILE_POLL_MS ? left : FILE_POLL_MS);
    }
}
static void list_files(struct localapi_req *r)
{
    if (strcmp(localapi_method(r), "GET") != 0) {
        localapi_reply_error(r, 400, "want GET to list files");
        return;
    }
    char text[LOCALAPI_QUERY_MAX], cursor[TAILDROP_NAME_SIZE] = "";
    const char *wait = localapi_query(r, "waitsec", text);
    uint64_t ms;
    int64_t size;
    if (wait_duration(wait, &ms)) {
        localapi_reply_error(r, 400, "invalid waitsec");
        return;
    }
    uint64_t now = loop_now(), deadline = localapi_deadline(r);
    if (deadline <= now)
        ms = 0;
    else if (ms > deadline - now)
        ms = deadline - now;
    if (!ms || taildrop_list(cursor, &size) != TAILDROP_LIST_END) {
        files_reply(r);
        return;
    }
    for (unsigned i = 0; i < LOCALAPI_FILE_WAITERS; i++) {
        struct file_waiter *w = &localapi_file_waiters[i];
        if (w->request)
            continue;
        w->request = r;
        w->deadline = now + ms;
        w->timer.cb = wait_tick;
        loop_timer_set(&w->timer, ms < FILE_POLL_MS ? ms : FILE_POLL_MS);
        localapi_defer(r, cancel_wait);
        return;
    }
    static int logged;
    if (!logged) {
        log_printf("localapi: Taildrop reached %u file waiters", (unsigned)LOCALAPI_FILE_WAITERS);
        logged = 1;
    }
    localapi_reply_error(r, 503, "too many file waiters");
}
void localapi_serve_files(struct localapi_req *r)
{
    if (!taildrop_has_storage()) {
        localapi_reply_error(r, 500, TAILDROP_NO_STORAGE_TEXT);
        return;
    }
    const char *suffix = localapi_path_rest(r);
    if (!*suffix) {
        list_files(r);
        return;
    }
    char name[256];
    if (url_unescape(name, sizeof name, suffix)) {
        localapi_reply_error(r, 400, "bad filename");
        return;
    }
    char error[TAILDROP_ERROR_SIZE];
    if (!strcmp(localapi_method(r), "DELETE")) {
        enum taildrop_result rc = taildrop_delete(name, error);
        if (rc)
            localapi_reply_error(r, taildrop_http_status(rc), error);
        else
            localapi_reply_no_content(r);
        return;
    }
    int fd;
    int64_t size;
    enum taildrop_result rc = taildrop_open(name, &fd, &size, error);
    if (rc)
        localapi_reply_error(r, taildrop_http_status(rc), error);
    else
        localapi_send_file(r, fd, size);
}
