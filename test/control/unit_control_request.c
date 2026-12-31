/* Inspect the requests emitted by the control session. */
#include "../support/loop_drive.h"
#include "../support/wrap.h"
#include "base/feature.h"
#include "base/fmt.h"
#include "base/lit.h"
#include "base/log.h"
#include "base/loop.h"
#include "control/control.h"
#include "control/control_internal.h"
#include "control_fixture.h"
#include "proto/h2.h"
#include "proto/hpack.h"
#include "proto/json_write.h"
#include <stdint.h>
#include <string.h>

static char body[CONTROL_REQUEST_CAP + 1];
static uint8_t header_block[1024];
static size_t header_len, body_len, request_padding;
static int use_old_key, use_signature;
static struct control_status observed;

void __real_json_w_init(struct json_w *w, char *buf, size_t cap);
void __wrap_json_w_init(struct json_w *w, char *buf, size_t cap)
{
    __real_json_w_init(w, buf, cap);
    CHECK(request_padding <= cap);
    memset(buf, ' ', request_padding);
    w->len = request_padding;
}
WRAP_STUB(json_w_init);

static int write_frame(void *ctx, const uint8_t *p, size_t n)
{
    (void)ctx;
    struct h2_wire_frame f = h2_wire_frame(p, n);
    if (f.head.type == H2_WIRE_HEADERS) {
        body_len = 0;
        body[0] = 0;
        header_len = f.len;
        CHECK(header_len <= sizeof header_block && (f.head.flags & H2_WIRE_END_HEADERS));
        memcpy(header_block, f.payload, header_len);
    }
    if (f.head.type == H2_WIRE_DATA) {
        CHECK(f.len < sizeof body - body_len);
        memcpy(body + body_len, f.payload, f.len);
        body_len += f.len;
        body[body_len] = 0;
    }
    return 0;
}

static void status(void *ctx, const struct control_status *s)
{
    (void)ctx;
    observed = *s;
}

static int keys(void *ctx, const struct control_login_attempt *a, struct control_login_keys *k)
{
    (void)ctx;
    (void)a;
    k->node.b[0] = 1;
    if (use_old_key)
        k->old.b[0] = 2;
    if (use_signature) {
        memset(k->nks, 0xff, k->nks_cap);
        k->nks_len = k->nks_cap;
    }
    return CONTROL_KEYS_SEND;
}

static const struct control_cb callbacks = {.status = status, .login_keys = keys};
static void start_with(const struct control_opts *o)
{
    CHECK(!loop_init());
    CHECK(!control_start(o, &callbacks, NULL));
    control_test_session(write_frame);
}
static void start(const char *hostinfo)
{
    const struct control_opts o = control_test_opts("http://control.test:8443", hostinfo);
    start_with(&o);
}

static unsigned invalid_logs;

static void count_invalid(const char *line, size_t n)
{
    static const char prefix[] = "control: invalid Hostinfo";
    if (n >= sizeof prefix - 1 && !memcmp(line, prefix, sizeof prefix - 1))
        invalid_logs++;
}

static void invalid_hostinfo(void)
{
    char hostinfo[64] = "{}";
    start(hostinfo);
    strcpy(hostinfo, "{\"Hostname\":\"last-good\"}");
    control_set_hostinfo(hostinfo);
    CHECK(control_request(CONTROL_KIND_LITE) == 0);
    control_end(NULL, control_request_stream(CONTROL_KIND_LITE), 0);
    CHECK(!control_lite_due());
    if (UTS_HAS_LOGTAIL)
        log_printf_tap(count_invalid);
    hostinfo[0] = 0;
    control_set_hostinfo(hostinfo);
    control_set_hostinfo("[]");
    control_set_hostinfo("{broken}");
    CHECK(!control_lite_due());
    if (UTS_HAS_LOGTAIL) {
        log_printf_tap(NULL);
        CHECK(invalid_logs == 1);
    }
    CHECK(!control_request(CONTROL_KIND_REGISTER));
    CHECK(strstr(body, "\"Hostinfo\":{\"Hostname\":\"last-good\"}"));
    control_shutdown();
}

static void fill(char *str, size_t cap, char c)
{
    memset(str, c, cap - 1);
    str[cap - 1] = 0;
}

static void max_map_inputs(void)
{
    struct tailcfg_endpoint eps[TAILCFG_MAX_ENDPOINTS];
    for (size_t i = 0; i < TAILCFG_MAX_ENDPOINTS; i++) {
        eps[i] = (struct tailcfg_endpoint){
            .addr = {.family = AF_INET6,
                     .ip = {0x20, 1, 0xab, 0xcd, 0xab, 0xcd, 0xab, 0xcd, 0xab, 0xcd, 0xab, 0xcd,
                            0xab, 0xcd, 0xab, 0xcd},
                     .port = (uint16_t)(UINT16_MAX - i)},
            .type = UINT8_MAX};
    }
    control_set_endpoints(eps, TAILCFG_MAX_ENDPOINTS);
    char flags[CONTROL_WARNABLE_FLAGS][CONTROL_WARNABLE_FLAG_SIZE];
    const char *flag_ptrs[CONTROL_WARNABLE_FLAGS];
    for (size_t i = 0; i < CONTROL_WARNABLE_FLAGS; i++) {
        fill(flags[i], sizeof flags[i], '&');
        flags[i][i] = '<';
        flag_ptrs[i] = flags[i];
    }
    control_set_health_flags(1, flag_ptrs, CONTROL_WARNABLE_FLAGS);
    char head[CONTROL_TKA_HEAD_SIZE];
    fill(head, sizeof head, '&');
    control_set_tka_head(head);
}

static void credit_large_requests(unsigned requests)
{
    CHECK(!control_test_receive_setting(H2_WIRE_SETTINGS_INITIAL_WINDOW_SIZE, CONTROL_REQUEST_CAP));
    CHECK(!control_test_receive_credit(0, requests * CONTROL_REQUEST_CAP));
}

static void max_requests(void)
{
    static char hi[CONTROL_HOSTINFO_MAX], authkey[CONTROL_AUTHKEY_MAX];
    fill(hi, sizeof hi, ' ');
    hi[0] = '{';
    hi[sizeof hi - 2] = '}';
    struct control_opts o = control_test_opts("http://control.test:8443", hi);
    o.userspace = 1; /* the largest DebugFlags */
    start_with(&o);

    fill(authkey, sizeof authkey, '&');
    control_login(0, authkey);
    control_test_register(write_frame);
    credit_large_requests(3);
    control_work(NULL);
    CHECK(!control_request_sending());
    /* The longest AuthURL a RegisterResponse may carry, which the next registration follows
     * up with the old key and the longest NodeKeySignature. */
    static char url[CONTROL_AUTH_URL_CAP], reply[CONTROL_AUTH_URL_CAP + 16];
    fill(url, sizeof url, '&');
    memcpy(url, LIT("https://control.test/auth?"));
    fmt(reply, sizeof reply, "{\"AuthURL\":\"%s\"}", url);
    control_test_register_reply(control_request_stream(CONTROL_KIND_REGISTER), reply);
    use_old_key = use_signature = 1;
    control_work(NULL);
    use_old_key = use_signature = 0;
    CHECK(control_request_stream(CONTROL_KIND_REGISTER) && !control_request_sending());
    CHECK(strstr(body, hi) && strstr(body, "\"AuthKey\":\"\\u0026"));
    CHECK(strstr(body, "\"Followup\":\"https://control.test/auth?\\u0026"));
    CHECK(strstr(body, "\"NodeKeySignature\":\"////") && body_len > 36 * 1024);

    max_map_inputs();
    CHECK(!control_request(CONTROL_KIND_LITE) && !control_request_sending());
    CHECK(strstr(body, hi) && strstr(body, "[2001:abcd:abcd:abcd:abcd:abcd:abcd:abcd]:65535"));
    CHECK(strstr(body, "\"EndpointTypes\":[255,") && strstr(body, ",255]"));
    control_shutdown();
}

static void request_overflow(void)
{
    start("{}");
    CHECK(!control_request(CONTROL_KIND_LITE) && body_len < CONTROL_REQUEST_CAP);

    /* Legal fields cannot overflow. Pad with JSON whitespace to test the byte boundary. */
    request_padding = CONTROL_REQUEST_CAP - body_len;
    credit_large_requests(1);
    CHECK(!control_request(CONTROL_KIND_LITE) && !control_request_sending() &&
          body_len == CONTROL_REQUEST_CAP);
    /* One more byte at the same boundary, with credit for the full body. */
    control_shutdown();
    start("{}");
    request_padding++;
    header_len = body_len = 0;
    CHECK(control_request(CONTROL_KIND_LITE) == -1);
    CHECK(control_failure() && !strcmp(control_failure(), "control request exceeds its buffer"));
    CHECK(!header_len && !body_len && !control_request_sending());
    request_padding = 0;
    control_shutdown();
}

/* A registration the server refuses: its status, retry-after (NULL for none) and body, and
 * the error the session reports, which the user sees when user_visible. */
struct registration_case {
    unsigned status;
    const char *retry, *reply, *want;
    int user_visible;
};
static void registration_error(const struct registration_case *c)
{
    start("{}");
    CHECK(!control_request(CONTROL_KIND_REGISTER));
    uint32_t sid = control_request_stream(CONTROL_KIND_REGISTER);
    CHECK(!control_test_receive_status(sid, H2_WIRE_END_HEADERS, c->status, c->retry));
    for (size_t i = 0; c->reply[i]; i++)
        CHECK(!control_test_receive(H2_WIRE_DATA, 0, sid, c->reply + i, 1));
    CHECK(!control_test_receive(H2_WIRE_DATA, H2_WIRE_END_STREAM, sid, NULL, 0));
    control_work(NULL);
    CHECK(observed.err && !strcmp(observed.err, c->want));
    CHECK(observed.err_user_visible == c->user_visible);
    control_shutdown();
}

static void register_rejections(void)
{
    static const struct registration_case cases[] = {
        {.status = 429,
         .retry = "1",
         .reply = "slow down",
         .want = "node registration rate limited; will retry after 1s",
         .user_visible = 1},
        {.status = 503,
         .retry = "601",
         .reply = "slow down",
         .want = "node registration rate limited; will retry after 10m1s",
         .user_visible = 1},
        {.status = 503,
         .retry = "",
         .reply = "\r\n temporarily unavailable \t",
         .want = "register request: http 503: temporarily unavailable"},
    };
    for (size_t i = 0; i < sizeof cases / sizeof *cases; i++)
        registration_error(&cases[i]);

    static const char prefix[] = "register request: http 403: ";
    char reply[300], want[sizeof prefix + 200];
    memset(reply, 'x', sizeof reply - 1);
    reply[0] = '\n';
    reply[sizeof reply - 1] = 0;
    memcpy(want, prefix, sizeof prefix - 1);
    memset(want + sizeof prefix - 1, 'x', 200);
    want[sizeof want - 1] = 0;
    registration_error(
        &(const struct registration_case){.status = 403, .reply = reply, .want = want});
}

static int expect_header(void *ctx, const char *name, size_t nl, const char *v, size_t vl)
{
    const char *const **next = ctx;
    const char *const *want = *next;
    CHECK(want[0] && strlen(want[0]) == nl && !memcmp(name, want[0], nl));
    CHECK(strlen(want[1]) == vl && !memcmp(v, want[1], vl));
    *next += 2;
    return 0;
}

static void check_headers(const char *const *want)
{
    struct hpack decoder;
    uint8_t scratch[1024];
    hpack_init(&decoder, NULL, 0);
    const struct hpack_buf buf = {.p = scratch, .cap = sizeof scratch};
    CHECK(!hpack_decode(&decoder, header_block, header_len, &buf, expect_header, &want));
    CHECK(!*want);
}

static void rpc_reply(void *ctx, unsigned code, const char *reply, size_t n)
{
    (void)ctx;
    (void)code;
    (void)reply;
    (void)n;
}

static void rpc_headers(const char *key)
{
    const struct control_rpc attrs = {.method = "PATCH",
                                      .path = "/machine/set-device-attr",
                                      .body = "{}",
                                      .len = 2,
                                      .style = CONTROL_REQUEST_JSON};
    const struct control_rpc token = {.method = "POST",
                                      .path = "/machine/id-token",
                                      .body = "{}",
                                      .len = 2,
                                      .style = CONTROL_REQUEST_RAW};
    const struct control_rpc ping = {.method = "HEAD",
                                     .path = "http://reply.test:80/ping?q=1",
                                     .body = NULL,
                                     .len = 0,
                                     .style = CONTROL_REQUEST_RAW};
    CHECK(!control_noise_request(&attrs, rpc_reply, NULL));
    loop_drive(1);
    check_headers((const char *const[]){":method", "PATCH", ":scheme", "https", ":path",
                                        "/machine/set-device-attr", ":authority", "127.0.0.1",
                                        "ts-lb", key, "content-type", "application/json", NULL});
    control_noise_cancel(NULL);
    CHECK(!control_noise_request(&token, rpc_reply, NULL));
    loop_drive(1);
    check_headers((const char *const[]){":method", "POST", ":scheme", "https", ":path",
                                        "/machine/id-token", ":authority", "unused", NULL});
    control_noise_cancel(NULL);
    CHECK(!control_noise_request(&ping, rpc_reply, NULL));
    loop_drive(1);
    check_headers((const char *const[]){":method", "HEAD", ":scheme", "http", ":path", "/ping?q=1",
                                        ":authority", "reply.test:80", NULL});
    control_noise_cancel(NULL);
}

static void request_headers(void)
{
    static const char key[] =
        "nodekey:0100000000000000000000000000000000000000000000000000000000000000";
    static const char old[] =
        "nodekey:0200000000000000000000000000000000000000000000000000000000000000";
    start("{}");
    CHECK(!control_request(CONTROL_KIND_REGISTER));
    check_headers((const char *const[]){":method", "POST", ":scheme", "https", ":path",
                                        "/machine/register", ":authority", "control.test:8443",
                                        "ts-lb", key, NULL});
    use_old_key = 1;
    CHECK(!control_request(CONTROL_KIND_REGISTER));
    use_old_key = 0;
    check_headers((const char *const[]){":method", "POST", ":scheme", "https", ":path",
                                        "/machine/register", ":authority", "control.test:8443",
                                        "ts-lb", old, "ts-lb", key, NULL});
    for (enum control_request_kind kind = CONTROL_KIND_POLL; kind <= CONTROL_KIND_LITE; kind++) {
        CHECK(!control_request(kind));
        check_headers((const char *const[]){":method", "POST", ":scheme", "https", ":path",
                                            "/machine/map", ":authority", "control.test:8443",
                                            "ts-lb", key, NULL});
    }
    control_shutdown();
    /* Fetches start once logged in. JSON requests name the host, without the port. */
    const struct control_opts o = control_test_opts("http://127.0.0.1:8443", "{}");
    control_test_login(&o, &callbacks);
    control_test_session(write_frame);
    rpc_headers(key);
    control_shutdown();
}

static void health_debug_flags(void)
{
    struct control_opts o = control_test_opts("http://127.0.0.1", "{}");
    o.userspace = 1;
    control_test_login(&o, &callbacks);
    control_test_session(write_frame);
    const char *flags[] = {"warn-z", "warn-ip-forwarding-off", "warn-z"};
    const char *ordered[] = {"warn-ip-forwarding-off", "warn-z"};
    static const char expected[] = "\"DebugFlags\":[\"netstack\",\"warn-router-unhealthy\",\"warn-"
                                   "ip-forwarding-off\",\"warn-z\"]";
    control_set_health_flags(1, flags, 3);
    CHECK(!control_request(CONTROL_KIND_POLL) && strstr(body, expected));
    control_work(NULL);
    CHECK(control_request_stream(CONTROL_KIND_LITE) && strstr(body, "\"OmitPeers\":true") &&
          strstr(body, expected));
    control_end(NULL, control_request_stream(CONTROL_KIND_LITE), 0);
    control_set_health_flags(1, ordered, 2);
    control_work(NULL);
    CHECK(!control_request_stream(CONTROL_KIND_LITE));
    control_set_health_flags(0, NULL, 0);
    control_work(NULL);
    CHECK(control_request_stream(CONTROL_KIND_LITE) &&
          strstr(body, "\"DebugFlags\":[\"netstack\"]"));
    control_shutdown();
}

/* Logged in, with the fixture's callbacks and an HTTP/2 session. */
static void logged_in_session(void)
{
    control_test_logged_in(
        &(const struct control_cb){.status = control_test_status, .login_keys = control_test_keys});
    control_test_session(write_frame);
}
/* A register request without a reply trips the watchdog; with one, the map poll starts. */
static void register_deadline(void)
{
    for (int reply = 0; reply <= 1; reply++) {
        logged_in_session();
        control_login(0, NULL);
        control_test_register(write_frame);
        uint32_t sid = control_request_stream(CONTROL_KIND_REGISTER);
        CHECK(sid && control_test_watchdog());
        control_watchdog_set(0);
        if (!reply) {
            control_test_expire_watchdog();
        } else {
            control_test_register_reply(sid, "{}");
            loop_drive(0);
            CHECK(control_test_report()->logged_in && control_request_stream(CONTROL_KIND_POLL) &&
                  !control_failure());
        }
    }
}
/* RegisterResponse.MachineAuthorized must be a bool, as for Go's decoder, though only the
 * reference's log reads it. */
static void machine_authorized_is_a_bool(void)
{
    static const char *const replies[] = {"{\"MachineAuthorized\":true}",
                                          "{\"MachineAuthorized\":\"yes\"}"};
    for (unsigned i = 0; i < 2; i++) {
        logged_in_session();
        control_login(0, NULL);
        control_test_register(write_frame);
        control_test_register_reply(control_request_stream(CONTROL_KIND_REGISTER), replies[i]);
        if (i) {
            CHECK(control_failure() &&
                  !strcmp(control_failure(), "register request: invalid JSON response"));
        } else {
            control_work(NULL);
            CHECK(!control_failure() && control_test_report()->logged_in);
        }
    }
}
/* The NodeKey the last request sent, as its JSON text. */
static const char *sent_node_key(char out[80])
{
    static const char member[] = "\"NodeKey\":\"";
    const char *key = strstr(body, member);
    CHECK(key);
    key += sizeof member - 1;
    size_t n = strcspn(key, "\"");
    CHECK(n < 80);
    memcpy(out, key, n);
    out[n] = 0;
    return out;
}
/* After a relogin with a new node key, the unchanged update generation goes out again as
 * one lite update. */
static void relogin_lite(void)
{
    logged_in_session();
    control_login(0, NULL);
    control_test_complete_login(write_frame);
    CHECK(control_request_stream(CONTROL_KIND_LITE));
    control_headers(NULL, control_request_stream(CONTROL_KIND_LITE), 200,
                    &(const struct h2_field){.name = "", .value = ""});
    control_end(NULL, control_request_stream(CONTROL_KIND_LITE), 0);
    CHECK(!control_lite_due());
    char old_node[80];
    sent_node_key(old_node);

    control_login(CONTROL_LOGIN_INTERACTIVE, NULL);
    control_test_key[0]++;
    control_test_register(write_frame);
    control_test_key[0]--;
    char new_node[80];
    CHECK(strcmp(old_node, sent_node_key(new_node)));
    control_test_register_reply(control_request_stream(CONTROL_KIND_REGISTER), "{}");
    control_work(NULL);
    CHECK(control_request_stream(CONTROL_KIND_LITE));
    control_headers(NULL, control_request_stream(CONTROL_KIND_LITE), 200,
                    &(const struct h2_field){.name = "", .value = ""});
    control_end(NULL, control_request_stream(CONTROL_KIND_LITE), 0);
    control_work(NULL);
    CHECK(!control_lite_due() && !control_request_stream(CONTROL_KIND_LITE));
}

int main(void)
{
    invalid_hostinfo();
    max_requests();
    request_overflow();
    register_rejections();
    request_headers();
    health_debug_flags();
    register_deadline();
    relogin_lite();
    machine_authorized_is_a_bool();
    control_shutdown();
    return 0;
}
