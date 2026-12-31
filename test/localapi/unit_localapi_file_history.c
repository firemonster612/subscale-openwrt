/* Completed Taildrop transfers survive the next upload, with a bounded history. */
#include "../support/check.h"
#include "base/fmt.h"
#include "ipn/ipn.h"
#include "localapi/localapi.h"
#include "localapi/localapi_file_manifest.h"
#include "localapi/localapi_file_progress.h"
#include "prefs/ipn_prefs.h"
#include "proto/json_value.h"
#include "proto/json_write.h"
#include <string.h>

static char body[32768];

static size_t history_count(const char **first, const char **last)
{
    struct json_w w;
    json_w_init(&w, body, sizeof body - 1);
    json_obj(&w);
    localapi_file_notify_outgoing(&w, "OutgoingFiles", &(struct ipn_notify){.outgoing_files = 1});
    json_obj_end(&w);
    CHECK(!w.overflow);
    body[w.len] = 0;
    *first = strstr(body, "file-0000");
    *last = strstr(body, "file-1024");
    size_t len, cursor = 0, n, count = 0;
    const char *files = json_value_member(body, w.len, "OutgoingFiles", &len);
    while (json_value_item(files, len, &cursor, &n))
        count++;
    return count;
}

static void overlapping_id(void)
{
    const char *first, *last;
    static struct file_manifest manifest;
    localapi_file_manifest_init(&manifest);
    struct localapi_outgoing_file file = {.id = "shared", .peer = "", .name = "first-request"};
    struct localapi_file_progress *a = localapi_file_progress_part(&manifest, &file);
    file.name = "second-request";
    struct localapi_file_progress *b = localapi_file_progress_part(&manifest, &file);
    CHECK(a && b);
    CHECK(history_count(&first, &last) == 1);
    CHECK(strstr(body, "second-request") && !strstr(body, "first-request"));
    localapi_file_progress_finish(a, 1);
    CHECK(history_count(&first, &last) == 1);
    CHECK(strstr(body, "first-request") && strstr(body, "\"Finished\":true"));
    localapi_file_progress_finish(b, 1);
    CHECK(history_count(&first, &last) == 1);
    CHECK(strstr(body, "second-request") && strstr(body, "\"Finished\":true"));
}

static void signed_in(struct ipn_prefs *prefs, int64_t user, const char *node)
{
    prefs->persist.user_profile.id = user;
    fmt_copy(prefs->persist.user_profile.login_name, sizeof prefs->persist.user_profile.login_name,
             "user@example.com");
    fmt_copy(prefs->persist.node_id, sizeof prefs->persist.node_id, node);
}

/* Another signed-in profile must not see this one's file names. */
static void profile_switch(void)
{
    static struct ipn_prefs a, b;
    const char *first, *last;
    signed_in(&a, 1, "nodeA");
    signed_in(&b, 2, "nodeB");
    localapi_taildrop_profile(&a);
    localapi_file_progress_finish(localapi_file_progress_start("peer/profile-a", 1), 1);
    localapi_taildrop_profile(&a);
    CHECK(history_count(&first, &last) == 1);
    localapi_taildrop_profile(&b);
    CHECK(history_count(&first, &last) == 0);
}

int main(void)
{
    const char *first, *last;
    for (unsigned i = 0; i <= 1024; i++) {
        char path[32];
        fmt(path, sizeof path, "peer/file-%04u", i);
        struct localapi_file_progress *p = localapi_file_progress_start(path, 1);
        CHECK(p);
        localapi_file_progress_sent(p, 1);
        localapi_file_progress_finish(p, 1);
        if (i == 1) {
            CHECK(history_count(&first, &last) == 2);
            CHECK(first);
        }
    }
    /* More than the old 128-entry bound, but only the newest that fit the watcher's buffer. */
    size_t shown = history_count(&first, &last);
    CHECK(shown > 128 && shown < 1024 && !first && last);
    CHECK(strlen(body) < 28 * 1024 + 64);
    localapi_taildrop_profile(NULL);
    CHECK(history_count(&first, &last) == 0);
    overlapping_id();
    profile_switch();
}
