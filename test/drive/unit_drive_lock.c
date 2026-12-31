/* Check persistent and request-scoped WebDAV locks with a synthetic expiry clock. */
#include "../support/check.h"
#include "base/fmt.h"
#include "base/lit.h"
#include "base/loop.h"
#include "drive/drive_internal.h"
#include "drive/drive_lock.h"
#include "drive/drive_lock_xml.h"
#include "drive/drive_xml_in.h"
#include <stdint.h>
#include <string.h>

static const unsigned share = 1;
static const uint64_t second = UINT64_C(1000000000);

static void lifecycle(void)
{
    struct drive_lock_details d = {
        .seconds = 2,
        .path = "/dir",
        .owner = "<D:href>Jane &amp; Jo</D:href>",
    };
    uint64_t now = 30 * second;
    CHECK(!drive_lock_create(share, now, &d) && d.token == 1001);
    CHECK(drive_lock_remove(2, now, d.token) == 409);

    struct drive_lock_details found = {.token = d.token, .seconds = 7};
    CHECK(!drive_lock_refresh(share, now + second, &found));
    CHECK(found.seconds == 7 && found.token == d.token && !strcmp(found.owner, d.owner) &&
          !strcmp(found.path, d.path));
    CHECK(drive_lock_refresh(share, now + 8 * second, &found) == 412);
    CHECK(drive_lock_remove(share, now + 8 * second, d.token) == 409);
}

static void conflicts(void)
{
    uint64_t now = loop_now_ns();
    struct drive_lock_details d = {.seconds = 20, .path = "/dir", .owner = "Jane"};
    const struct drive_lock_details ancestor = {.path = "/", .seconds = DRIVE_LOCK_INFINITE};
    struct drive_lock_details next = ancestor;
    CHECK(!drive_lock_create(share, now, &d));
    CHECK(drive_lock_create(share, now, &next) == 423);
    next.zero_depth = 1;
    CHECK(!drive_lock_create(share, now, &next));
    CHECK(drive_lock_remove(share, now, next.token) == 204);

    static struct drive_request r = {.share = share};
    static struct drive_request other = {.share = share};
    CHECK(drive_lock_request(&r, "/dir/file", NULL) == 423);
    CHECK(drive_lock_request(&r, "/free", "/dir/file") == 423);
    CHECK(!drive_lock_request(&r, "/free", NULL));
    drive_unlock_request(&r);

    r.headers[DRIVE_IF] = 1;
    fmt_copy(r.head, sizeof r.head, "(<bad>)");
    CHECK(drive_lock_request(&r, "/dir/file", NULL) == 412);
    CHECK(!drive_lock_request(&r, "/free", NULL));
    fmt(r.head, sizeof r.head, "(<%llu>) (", (unsigned long long)d.token);
    CHECK(drive_lock_request(&r, "/dir/file", NULL) == 400);
    fmt(r.head, sizeof r.head, "</dir/> (<bad>) (Not <%llu> [etag])", (unsigned long long)d.token);
    CHECK(!drive_lock_request(&r, "/dir/file", "/dir/another"));

    other.headers[DRIVE_IF] = 1;
    fmt_copy(other.head, sizeof other.head, r.head);
    CHECK(drive_lock_request(&other, "/dir/file", NULL) == 412);
    uint64_t later = now + 21 * second;
    CHECK(drive_lock_remove(share, later, d.token) == 423);
    CHECK(drive_lock_refresh(share, later, &d) == 500);
    drive_unlock_request(&r);
    CHECK(drive_lock_remove(share, later, d.token) == 409);
}

static void capacity(void)
{
    struct drive_lock_details d = {.seconds = DRIVE_LOCK_INFINITE, .zero_depth = 1};
    uint64_t tokens[DRIVE_LOCK_MAX];
    uint64_t now = loop_now_ns();
    for (unsigned i = 0; i < DRIVE_LOCK_MAX; i++) {
        fmt(d.path, sizeof d.path, "/%u", i);
        CHECK(!drive_lock_create(share, now, &d));
        tokens[i] = d.token;
    }
    static struct drive_request r = {.share = share};
    CHECK(!drive_lock_request(&r, "/free", "/other"));
    drive_unlock_request(&r);
    fmt_copy(d.path, sizeof d.path, "/free");
    CHECK(drive_lock_create(share, now, &d) == 507);
    CHECK(drive_lock_remove(share, now, tokens[0]) == 204);
    d.seconds = 0;
    CHECK(!drive_lock_create(share, now, &d));
    CHECK(drive_lock_remove(share, now, d.token) == 409);
    d.seconds = DRIVE_LOCK_INFINITE;
    CHECK(!drive_lock_create(share, now, &d));
}

/* Infinite locks lapse after DRIVE_LOCK_LIFETIME_MAX, so a full table frees itself. Infinite
 * still reports Second-0; a longer Second-N reports the clamped lifetime. */
static void lifetime(void)
{
    struct drive_lock_details d = {.seconds = DRIVE_LOCK_INFINITE, .zero_depth = 1};
    uint64_t now = 30 * second;
    for (unsigned i = 0; i < DRIVE_LOCK_MAX; i++) {
        fmt(d.path, sizeof d.path, "/%u", i);
        CHECK(!drive_lock_create(share, now, &d) && d.seconds == DRIVE_LOCK_INFINITE);
    }
    struct drive_lock_details next = {.seconds = 2 * DRIVE_LOCK_LIFETIME_MAX, .path = "/next"};
    CHECK(drive_lock_create(share, now, &next) == 507);
    uint64_t later = now + DRIVE_LOCK_LIFETIME_MAX * second;
    CHECK(!drive_lock_create(share, later, &next) && next.seconds == DRIVE_LOCK_LIFETIME_MAX);
    next.seconds = DRIVE_LOCK_INFINITE;
    CHECK(!drive_lock_refresh(share, later, &next) && next.seconds == DRIVE_LOCK_INFINITE);
    CHECK(drive_lock_remove(share, later + DRIVE_LOCK_LIFETIME_MAX * second, next.token) == 409);
}

static void owner_limit(void)
{
    struct drive_lock_xml p;
    static char owner[DRIVE_LOCK_OWNER_MAX + 1];
    memset(owner, 'x', sizeof owner);
    CHECK(!drive_lock_xml_begin(&p));
    CHECK(!drive_xml_in_feed(&p.input, LIT("<lockinfo><owner>")));
    CHECK(!drive_xml_in_feed(&p.input, owner, DRIVE_LOCK_OWNER_MAX));
    CHECK(drive_xml_in_feed(&p.input, owner, 1));
    drive_xml_in_close(&p.input);
}

int main(void)
{
    static uint64_t generations[2];
    drive_lock_init(generations, 2, 1000);
    lifecycle();
    drive_lock_init(generations, 2, 1000);
    conflicts();
    drive_lock_init(generations, 2, 1000);
    capacity();
    drive_lock_init(generations, 2, 1000);
    lifetime();
    owner_limit();
    return 0;
}
