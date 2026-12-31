/* Drive the public control API against the real Go control server, and, with
 * --unsaved-key-logout, a logout through ipn whose node key was never saved. */
#define _POSIX_C_SOURCE 200809L
#include "../support/loop_drive.h"
#include "../support/memory.h"
#include "base/bytes.h"
#include "base/hex.h"
#include "base/loop.h"
#include "base/resolve.h"
#include "control/control.h"
#include "control/control_internal.h"
#include "control_fixture.h"
#include "crypto/crypto.h"
#include "health/health.h"
#include "health/health_ids.h"
#include "ipn/ipn.h"
#include "proto/json_write.h"
#include <fcntl.h>
#include <signal.h>
#include <string.h>
#include <unistd.h>

static uint8_t memory[128 * 1024];
static char hostinfo[65536], updated[65536];
static struct loop_fd input;
static int failed;
static void status(void *ctx, const struct control_status *s)
{
    (void)ctx;
    unsigned peers = 0;
    const struct nm_node *self = NULL;
    if (s->nm) {
        const struct nm_state *st = netmap_state(s->nm);
        self = netmap_at(s->nm, st->self);
        for (const struct nm_node *p = netmap_first(s->nm, st->peers); p;
             p = netmap_next(s->nm, p)) {
            peers++;
        }
    }
    struct json_w w;
    char line[4096];
    json_w_init(&w, line, sizeof line);
    json_obj(&w);
    json_key(&w, "logged_in");
    json_bool(&w, s->logged_in);
    json_key(&w, "poll");
    json_bool(&w, s->in_map_poll);
    json_key(&w, "peers");
    json_u64(&w, peers);
    json_key(&w, "peer_keys");
    json_arr(&w);
    if (s->nm)
        for (const struct nm_node *p = netmap_first(s->nm, netmap_state(s->nm)->peers); p;
             p = netmap_next(s->nm, p)) {
            char key[73] = "nodekey:";
            hex_encode(key + 8, p->key, 32);
            json_str(&w, key, 72);
        }
    json_arr_end(&w);
    json_key(&w, "authorized");
    json_bool(&w, self && self->machine_authorized);
    json_key(&w, "time");
    json_u64(&w, loop_now());
    json_key(&w, "addresses");
    json_arr(&w);
    if (self)
        for (const struct nm_prefix *p = netmap_first(s->nm, self->addresses); p;
             p = netmap_next(s->nm, p)) {
            char ip[NETADDR_TEXT_MAX];
            struct netaddr a = {.family = p->prefix.family};
            memcpy(a.ip, p->prefix.ip, 16);
            if (netaddr_format(&a, ip, sizeof ip) < 0) {
                failed = 1;
                loop_stop();
                break;
            }
            json_str(&w, ip, strlen(ip));
        }
    json_arr_end(&w);
    if (s->auth_url) {
        json_key(&w, "auth_url");
        json_str(&w, s->auth_url, strlen(s->auth_url));
    }
    if (s->err) {
        json_key(&w, "error");
        json_str(&w, s->err, strlen(s->err));
    }
    json_obj_end(&w);
    if (w.overflow || write(STDOUT_FILENO, line, w.len) != (ssize_t)w.len ||
        write(STDOUT_FILENO, "\n", 1) != 1) {
        failed = 1;
        loop_stop();
    }
}
static void command(struct loop_fd *f, uint32_t events)
{
    (void)events;
    char c;
    if (read(f->fd, &c, 1) != 1) {
        loop_stop();
        return;
    }
    if (c == 'l')
        control_logout();
    if (c == 'h') {
        strcpy(hostinfo, updated);
        control_set_hostinfo(hostinfo);
    }
    if (c == 'p')
        control_set_paused(1);
    if (c == 'r')
        control_set_paused(0);
    if (c == 'q')
        loop_stop();
}
static uint8_t node[32];
static int keys(void *ctx, const struct control_login_attempt *a, struct control_login_keys *k)
{
    (void)ctx;
    (void)a;
    crypto_x25519_base(k->node.b, node);
    return CONTROL_KEYS_SEND;
}
static void logout_done(void *ctx, const char *err)
{
    CHECK(!err);
    *(int *)ctx = 1;
}

/* The request bodies the session sends. */
static char sent[CONTROL_REQUEST_CAP];
static size_t sent_len;
static int record_request(void *ctx, const uint8_t *p, size_t n)
{
    (void)ctx;
    struct h2_wire_frame f = h2_wire_frame(p, n);
    if (f.head.type == H2_WIRE_DATA && f.len && sent_len + f.len < sizeof sent) {
        memcpy(sent + sent_len, f.payload, f.len);
        sent_len += f.len;
    }
    return 0;
}

/* Registration was accepted, but no map fit so the node key was not saved: the logout still
 * goes to control. */
static void unsaved_key_logout(void)
{
    CHECK(!loop_init());
    CHECK(!ipn_init("mem:", 0, NULL));
    struct ipn_prefs prefs;
    ipn_prefs_default(&prefs, IPN_ROUTES_INPUT);
    prefs.want_running = 1;
    CHECK(!ipn_start(&prefs, NULL) && control_running());
    ipn_login_interactive();
    control_test_complete_login(control_test_discard);

    static uint8_t arena[1024];
    control_map_init(arena, sizeof arena);
    control_map_poll_started();
    control_test_feed_map("{\"Node\":{\"ID\":1},\"Peers\":[{\"ID\":2}]}");
    control_work(NULL);
    CHECK(health_visible() & HEALTH_BIT(MAP_LIMIT) && !ipn_netmap() && !ipn_have_node_key());
    uint64_t retry = control_test_next_step();
    CHECK(retry > loop_now());

    int done = 0;
    ipn_logout(logout_done, &done);
    CHECK(!done && control_test_next_step() < retry);
    control_test_register(record_request);
    CHECK(strstr(sent, "\"Expiry\":\"1970-01-01T00:02:03Z\""));
    ipn_shutdown();
}

int main(int argc, char **argv)
{
    if (argc == 2 && !strcmp(argv[1], "--unsaved-key-logout")) {
        unsaved_key_logout();
        return 0;
    }
    if (argc != 5)
        return 2;
    int fd = open(argv[2], O_RDONLY);
    if (fd < 0)
        return 2;
    ssize_t n = read(fd, hostinfo, sizeof hostinfo - 1);
    close(fd);
    if (n <= 0 || (size_t)n == sizeof hostinfo - 1)
        return 2;
    hostinfo[n] = 0;
    /* One observable Hostinfo change, retained for the client's borrowed input. */
    if (hostinfo[n - 1] != '}' || (size_t)n + 23 >= sizeof updated)
        return 2;
    memcpy(updated, hostinfo, (size_t)n - 1);
    memcpy(updated + n - 1, ",\"ShieldsUp\":true}", sizeof ",\"ShieldsUp\":true}");
    uint8_t machine[32], disco[32];
    for (unsigned i = 0; i < 32; i++) {
        machine[i] = (uint8_t)(i + 1);
        node[i] = (uint8_t)(i + 65);
        disco[i] = (uint8_t)(i + 97);
    }
    signal(SIGPIPE, SIG_IGN);
    if (loop_init() || resolve_init(NULL, NULL))
        return 2;
    const struct control_opts o = {.server_url = argv[1],
                                   .machine_key = KEY_AT(struct machine_private, machine),
                                   .disco_pub = KEY_AT(struct disco_public, disco),
                                   .hostinfo_json = hostinfo,
                                   .netmap_mem = memory,
                                   .netmap_memlen = sizeof memory};
    const struct control_cb cb = {.status = status, .login_keys = keys};
    int started = control_start(&o, &cb, NULL);
    if (!strcmp(argv[4], "reject"))
        return started < 0 ? 0 : 1;
    if (started)
        return 1;
    input = (struct loop_fd){.fd = STDIN_FILENO, .events = EPOLLIN, .cb = command};
    if (loop_add(&input))
        return 2;
    control_login(!strcmp(argv[4], "interactive")     ? CONTROL_LOGIN_INTERACTIVE
                      : !strcmp(argv[4], "ephemeral") ? CONTROL_LOGIN_EPHEMERAL
                                                      : 0,
                  *argv[3] ? argv[3] : NULL);
    loop_drive_run(45000);
    control_shutdown();
    if (test_memory_report())
        return 2;
    return failed;
}
