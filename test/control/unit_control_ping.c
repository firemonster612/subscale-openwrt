/* PingRequests that arrive while the previous c2n reply is still sending each reach
 * ipn once, in order; past CONTROL_PING_QUEUE waiting, the newest is dropped. */
#include "../support/loop_drive.h"
#include "base/base64.h"
#include "base/feature.h"
#include "base/fmt.h"
#include "base/loop.h"
#include "control/control.h"
#include "control/control_internal.h"
#include "control_fixture.h"
#include <string.h>

/* A MapResponse arrives carrying a c2n PingRequest to url with payload, base64 text. */
static void feed_ping(const char *url, const char *payload)
{
    enum {
        PING_MAP_MAX = 4 * ((CONTROL_PING_PAYLOAD + 3) / 3) + 128
    };
    char json[PING_MAP_MAX];
    CHECK(fmt(json, sizeof json,
              "{\"KeepAlive\":true,\"PingRequest\":{\"URL\":\"%s\",\"Types\":\"c2n\",\"Payload\":"
              "\"%s\"}}",
              url, payload) < sizeof json);
    uint8_t frame[sizeof json + 14];
    size_t n = control_test_map_frame(frame, json);
    control_map_data(frame, n);
    CHECK(!control_failure());
}
static void arrive(const char *url)
{
    feed_ping(url, "");
}

/* ipn's side: one reply buffer, busy until its POST finishes. */
static char answered[16][8];
static unsigned answers;
static int sending;
static int ping(void *ctx, const struct control_ping *pr)
{
    (void)ctx;
    if (sending)
        return 1;
    CHECK(answers < 16 && strlen(pr->url) < sizeof *answered);
    if (!strcmp(pr->url, "/large"))
        CHECK(pr->payload_len == (UTS_HAS_C2N && UTS_HAS_DEBUG ? CONTROL_PING_PAYLOAD + 1 : 0));
    strcpy(answered[answers++], pr->url);
    sending = 1;
    return 0;
}
static void posted(void)
{
    sending = 0;
    control_ping_resume();
    loop_drive(1);
}
static void expect(const char *const *urls)
{
    for (unsigned i = 0; urls[i]; i++)
        CHECK(i < answers && !strcmp(answered[i], urls[i]));
}

static void oversized_payload(void)
{
    static uint8_t payload[CONTROL_PING_PAYLOAD + 1];
    static char encoded[4 * ((sizeof payload + 2) / 3) + 1];
    base64_encode(encoded, payload, sizeof payload);
    feed_ping("/large", encoded);
    posted();
    CHECK(answers == 11 && !strcmp(answered[10], "/large"));
}

static void start(void)
{
    control_test_logged_in(&(const struct control_cb){
        .status = control_test_status, .ping = ping, .login_keys = control_test_keys});
}
static void identity_changes(void)
{
    control_shutdown();
    start();
    for (unsigned action = 0; action < 3; action++) {
        const char *urls[] = {"/old", "/again", "/next"};
        const char *url = urls[action];
        unsigned before = answers;
        sending = 1;
        arrive(url);
        if (action == 0) {
            control_logout();
        } else if (action == 1) {
            control_login(CONTROL_LOGIN_INTERACTIVE, NULL);
        } else {
            /* The queued ping also stays behind a busy callback, without an armed timer. */
            loop_drive(0);
            control_shutdown();
            start();
        }
        control_unschedule();
        posted();
        CHECK(answers == before);
        /* A login that completes, and a map response on its poll. */
        control_login(0, NULL);
        control_test_complete_login(control_test_discard);
        arrive(url);
        loop_drive(0);
        CHECK(answers == before + 1 && !strcmp(answered[before], url));
    }
    control_shutdown();
}

int main(void)
{
    start();

    /* Two in one dispatch: the second waits for the first reply. */
    arrive("/a");
    arrive("/b");
    uint8_t frame[64];
    size_t n = control_test_map_frame(frame, "{\"KeepAlive\":true}");
    control_map_data(frame, n - 1);
    loop_drive(1);
    CHECK(answers == !UTS_HAS_C2N);
    control_map_data(frame + n - 1, 1);
    loop_drive(1);
    CHECK(answers == 1);
    posted();
    CHECK(answers == 2);
    posted();

    /* Three, the last two while the first reply is still sending; a repeat is not new. */
    arrive("/c");
    loop_drive(1);
    arrive("/d");
    arrive("/e");
    arrive("/e");
    loop_drive(1);
    CHECK(answers == 3);
    posted();
    posted();
    posted();
    expect((const char *const[]){"/a", "/b", "/c", "/d", "/e", NULL});
    CHECK(answers == 5);

    /* One sending and CONTROL_PING_QUEUE waiting: the next is dropped. */
    arrive("/f");
    loop_drive(1);
    const char *waiting[] = {"/g", "/h", "/i", "/j", "/k"};
    for (unsigned i = 0; i < 5; i++)
        arrive(waiting[i]);
    for (unsigned i = 0; i < 5; i++)
        posted();
    expect((const char *const[]){"/a", "/b", "/c", "/d", "/e", "/f", "/g", "/h", "/i", "/j", NULL});
    CHECK(answers == 10);
    oversized_payload();
    identity_changes();
    return 0;
}
