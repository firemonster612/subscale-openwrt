/* logtail_wait_room: room is granted at once while uploads are off or n entries fit;
 * otherwise one waiter is armed and the upload starts, a second waiter is refused, and the
 * armed one runs once an upload succeeds. */
#include "base/fmt.h"
#include "base/log.h"
#include "base/loop.h"
#include "logtail_held_fixture.h"
#include "proto/json_write.h"
#include <errno.h>
#include <string.h>

static unsigned woken[2];
static void ready0(void)
{
    woken[0]++;
}
static void ready1(void)
{
    woken[1]++;
}
static void ignore(const char *text)
{
    (void)text;
}

enum {
    LARGE_RECORD = 256 * 1024 - 64
};
static char payload[LARGE_RECORD];
static unsigned seen;

static void write_large(struct json_w *w)
{
    json_obj(w);
    json_key(w, "Peers");
    json_str_plain(w, payload, sizeof payload);
    json_obj_end(w);
}

static void watch_large(void *ctx, const char *entry, size_t n)
{
    (void)ctx;
    size_t len;
    const char *record = json_value_member(entry, n, "TailnetLock", &len);
    CHECK(record && len > sizeof payload && json_valid(record, len));
    seen++;
}

static void large_record_delivered(void)
{
    memset(payload, 'x', sizeof payload);
    CHECK(!logtail_watch(watch_large, NULL));
    logtail_record(1, "TailnetLock", write_large);
    logtail_unwatch(NULL);
    CHECK(seen == 1);
    logtail_flush();
    CHECK(logtail_held && logtail_held->len > sizeof payload);
    watch_large(NULL, (const char *)logtail_held->data + 1, logtail_held->len - 2);
    CHECK(logtail_held_release(ignore));
}

static size_t queued;
static void count_entry(void *ctx, const char *entry, size_t n)
{
    (void)ctx;
    (void)entry;
    queued += n + LOGTAIL_ENTRY_PREFIX;
}

int main(void)
{
    CHECK(!logtail_wait_room(15, ready0)); /* uploads are off until logtail_start */
    CHECK(!loop_init());
    logtail_start("http://127.0.0.1:1");
    CHECK(!logtail_wait_room(15, ready0));
    CHECK(!logtail_watch(count_entry, NULL));
    for (unsigned i = 0; queued < LOGTAIL_PACED_RING_SIZE; i++) {
        char line[320];
        size_t n = fmt(line, sizeof line, "room line %u %0250d\n", i, 0);
        log_printf_relay(line, n);
    }
    logtail_unwatch(NULL);
    /* The upload takes up to 16 KiB out of the ring: still not room for nine paced entries. */
    CHECK(logtail_wait_room(9, ready0) == EAGAIN && logtail_held);
    CHECK(logtail_wait_room(9, ready1) == EBUSY);
    CHECK(logtail_wait_room(9, ready0) == EAGAIN);
    CHECK(logtail_held_release(ignore) && woken[0] == 1 && !woken[1]);
    CHECK(logtail_wait_room(9, ready1) == EAGAIN);
    CHECK(logtail_held_release(ignore) && woken[0] == 1 && woken[1] == 1);
    CHECK(!logtail_wait_room(9, ready1));
    while (logtail_held_release(ignore)) {
    }
    CHECK(woken[0] == 1 && woken[1] == 1);
    large_record_delivered();
    return 0;
}
