/* Hold a live HTTPS control poll and four DERP clients for the harness sampler. */
#define _POSIX_C_SOURCE 200809L
#include "../support/loop_drive.h"
#include "base/fmt.h"
#include "base/log.h"
#include "base/loop.h"
#include "base/resolve.h"
#include "control/control.h"
#include "derp/derpconn.h"
#include "proto/tls.h"
#include <signal.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static struct derpconn relays[DERPCONN_MAX];
static struct derp_node relay_node;
static uint8_t netmap_mem[128 * 1024], machine[32], node[32], disco[32];
static unsigned connected;
static int started, failed;

static void relay_state(void *ctx, int live, struct derpconn_error error)
{
    (void)ctx;
    if (!live) {
        log_printf("tlsmemorycheck DERP error=%d\n", derpconn_error_code(error));
        failed = 1;
        loop_stop();
        return;
    }
    if (++connected == DERPCONN_MAX)
        loop_stop();
}
static void status(void *ctx, const struct control_status *s)
{
    (void)ctx;
    if (s->err) {
        log_printf("tlsmemorycheck control error=%s\n", s->err);
        failed = 1;
        loop_stop();
        return;
    }
    if (!s->in_map_poll || started)
        return;
    started = 1;
    static const struct derpconn_cb cb = {.state = relay_state};
    for (unsigned i = 0; i < DERPCONN_MAX; i++) {
        struct node_private key;
        memset(&key, (int)i + 1, sizeof key);
        if (derpconn_start(&relays[i], &relay_node, &key, &cb, NULL)) {
            failed = 1;
            loop_stop();
        }
    }
}
static int keys(void *ctx, const struct control_login_attempt *a, struct control_login_keys *k)
{
    (void)ctx;
    (void)a;
    memcpy(k->node.b, node, sizeof node);
    return CONTROL_KEYS_SEND;
}
int main(int argc, char **argv)
{
    if (argc != 3)
        return 2;
    signal(SIGPIPE, SIG_IGN);
    alarm(30);
    if (loop_init() || resolve_init(NULL, NULL))
        return 2;
    relay_node = (struct derp_node){.hostname = "127.0.0.1",
                                    .ipv4 = "127.0.0.1",
                                    .ipv6 = "none",
                                    .port = (uint16_t)atoi(argv[2]),
                                    .insecure_for_tests = 1};
    memset(machine, 1, sizeof machine);
    memset(node, 2, sizeof node);
    memset(disco, 3, sizeof disco);
    const struct control_opts options = {.server_url = argv[1],
                                         .machine_key = KEY_AT(struct machine_private, machine),
                                         .disco_pub = KEY_AT(struct disco_public, disco),
                                         .hostinfo_json =
                                             "{\"Hostname\":\"tls-memory\",\"OS\":\"linux\"}",
                                         .netmap_mem = netmap_mem,
                                         .netmap_memlen = sizeof netmap_mem};
    const struct control_cb cb = {.status = status, .login_keys = keys};
    if (control_start(&options, &cb, NULL))
        return 2;
    control_login(0, NULL);
    loop_drive_run(20000);
    if (!failed && connected == DERPCONN_MAX) {
        fd_printf(1, "tlsmemorycheck ready sizeof_tls=%zu sizeof_derp=%zu buffer=%u\n",
                  sizeof(struct tls_conn), sizeof(struct derpconn), TLS_BUFFER_SIZE);
        /* Keep all five connections allocated until the parent takes its final sample. */
        char ack;
        if (read(STDIN_FILENO, &ack, 1) != 1 || ack != 'q')
            failed = 1;
    }
    for (unsigned i = 0; i < DERPCONN_MAX; i++)
        derpconn_close(&relays[i]);
    control_shutdown();
    return failed || connected != DERPCONN_MAX;
}
