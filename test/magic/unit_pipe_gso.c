/* The sender's GSO fallback disables segmentation on the loop's socket as well. */
#define _GNU_SOURCE
#include "../pipe/pipe_fixture.h"
#include "../support/wrap.h"
#include "base/feature.h"
#include "base/log.h"
#include "base/loop.h"
#include "base/udp_batch.h"
#include "magic/magic_internal.h"
#include "magic/magic_net_internal.h"
#include <errno.h>
#include <string.h>

static unsigned segmented, unsegmented, disabled_logs;

int __wrap_udp_batch_send(int fd, struct udp_batch *batch, unsigned start);
int __wrap_udp_batch_send(int fd, struct udp_batch *batch, unsigned start)
{
    (void)fd;
    CHECK(!start);
    if (batch->gso && ++segmented == 1) {
        errno = EIO;
        return -1;
    }
    unsegmented += !batch->gso;
    return batch->n;
}
WRAP_STUB(udp_batch_send);

static void keep_log(const char *line, size_t n)
{
    static const char prefix[] = "magicsock: disabled UDP GSO";
    if (n >= sizeof prefix - 1 && !memcmp(line, prefix, sizeof prefix - 1))
        disabled_logs++;
}
int main(void)
{
    CHECK(!loop_init());
    CHECK(!magic_socket_open(0));
    wg_pair_handshake();
    pipe_fixture_configure();
    log_printf_tap(keep_log);

    struct magic_pipe_target to = {.addr = {.family = AF_INET, .port = 1, .ip = {127, 0, 0, 1}}};
    CHECK(magic_udp_pipe_target(&to) && to.gso);
    CHECK(pipe_fixture_send(0, &to));
    CHECK(pipe_fixture_send(1, &to));
    CHECK(wg_lease_send_ready(&to.peer, NULL));
    CHECK_INT(segmented, 1);
    CHECK(magic_udp_pipe_target(&to) && !to.gso);
    CHECK(pipe_fixture_send(2, &to));
    CHECK(wg_lease_send_ready(&to.peer, NULL));
    CHECK_INT(unsegmented, 3);
    CHECK_INT(disabled_logs, UTS_HAS_LOGTAIL);
    log_printf_tap(NULL);
    pipe_stop();
    wg_close(&wg_pair_a.wg);
    wg_close(&wg_pair_b.wg);
    magic_socket_close_all();
    return 0;
}
