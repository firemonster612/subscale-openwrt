/* Engine TUN read dispatch keeps a bounded batch even for oversized frames. */
#define _GNU_SOURCE
#include "../os/tun_fixture.h"
#include "base/feature.h"
#include "base/fmt.h"
#include "engine/engine_internal.h"
#include "metrics/metrics.h"
#include "proto/vnet.h"
#include <string.h>
#include <unistd.h>

static void test_oversized_read_batch(void)
{
    int packets[2];
    tun_fixture_open_vnet_tun(packets);
    unsigned char frame[VNET_HDR_LEN + TUN_MTU + 1] = {[VNET_HDR_LEN] = 0x45};
    for (unsigned i = 0; i < 49; i++)
        CHECK(write(packets[0], frame, sizeof frame) == sizeof frame);
    struct loop_fd fd = {.fd = packets[1]};
    engine_tun_ready(&fd, EPOLLIN);
    CHECK(read(packets[1], frame, sizeof frame) == sizeof frame);
    CHECK(read(packets[1], frame, sizeof frame) == -1 && errno == EAGAIN);
    if (UTS_HAS_CLIENTMETRICS) {
        static char scrape[65536];
        CHECK(metrics_client(scrape, sizeof scrape) < sizeof scrape);
        CHECK(strstr(scrape, "tstun_out_to_wg 0\n"));
    }
    tun_close();
    close(packets[0]);
}

int main(void)
{
    test_oversized_read_batch();
    return 0;
}
