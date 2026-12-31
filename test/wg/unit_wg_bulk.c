/* Run ordered cipher groups across rekey, peer removal, and helper shutdown. */
#define _GNU_SOURCE
#include "wg/wg_bulk.h"
#if WG_CRYPTO_WORKERS
#include "../support/wrap.h"
#include "base/loop.h"
#include "wg_pair.h"
#include <dirent.h>
#include <openssl/evp.h>
#include <sched.h>
#include <stdlib.h>
#include <sys/types.h>

enum {
    PACKETS = 11
};
static uint8_t frame[PACKETS][WG_PACKET_SIZE];
static struct wg_work slots[PACKETS];
static unsigned affinity_cpus = 1;
int __wrap_sched_getaffinity(pid_t pid, size_t size, cpu_set_t *set)
{
    CHECK(pid == 0 && size == sizeof *set);
    CPU_ZERO(set);
    for (unsigned i = 0; i < affinity_cpus; i++)
        CPU_SET(i, set);
    return 0;
}
WRAP_STUB(sched_getaffinity);

static unsigned threads(void)
{
    unsigned count = 0;
    DIR *dir = opendir("/proc/self/task");
    CHECK(dir);
    for (struct dirent *e; (e = readdir(dir));)
        count += e->d_name[0] != '.';
    closedir(dir);
    return count;
}
static void send_frame(void)
{
    for (unsigned i = 0; i < PACKETS; i++) {
        uint8_t *ip = frame[i] + WG_HEADER_SIZE;
        ip[0] = 0x45;
        uint16_t len = (uint16_t)(WG_MTU - i);
        put_be16(ip + 2, len);
        ip[len - 1] = (uint8_t)i;
        slots[i] = (struct wg_work){frame[i], len, 0};
    }
    wg_send_run(&wg_pair_a.wg, wg_pair_a.peers, slots, PACKETS);
    CHECK(wg_pair_a.tail - wg_pair_a.head == PACKETS);
    for (unsigned i = 0; i < PACKETS; i++) {
        size_t index = wg_pair_a.head++ % 16;
        CHECK(wg_pair_a.sizes[index] == WG_PACKET_SIZE);
        memcpy(frame[i], wg_pair_a.wire[index], WG_PACKET_SIZE);
    }
}
static unsigned received;
static void ordered(void *ctx, struct wg_peer *p, uint8_t *ip, size_t n)
{
    (void)ctx;
    (void)p;
    CHECK(n == WG_MTU - received && ip[n - 1] == received++);
}
static unsigned freed_contexts;
void __real_EVP_CIPHER_CTX_free(EVP_CIPHER_CTX *ctx);
void __wrap_EVP_CIPHER_CTX_free(EVP_CIPHER_CTX *ctx)
{
    if (ctx)
        freed_contexts++;
    __real_EVP_CIPHER_CTX_free(ctx);
}
WRAP_STUB(EVP_CIPHER_CTX_free);

static void remove_on_delivery(void *ctx, struct wg_peer *p, uint8_t *ip, size_t n)
{
    ordered(ctx, p, ip, n);
    unsigned before = freed_contexts;
    wg_remove(&wg_pair_b.wg, p);
    CHECK(freed_contexts == before + 1);
}
static void open_frame(void)
{
    uint32_t source = 123;
    received = 0;
    CHECK(wg_open_train(&wg_pair_b.wg, frame[0], sizeof frame, WG_PACKET_SIZE,
                        wg_pair_endpoint(&source)));
}
int main(void)
{
    CHECK(!loop_init());
    CHECK(!setenv("UTS_CRYPTO_WORKERS", "2", 1));
    wg_workers_init();
    wg_pair_handshake();
    unsigned idle = threads();
    struct wg_cb cb = wg_pair_cb;
    cb.deliver = ordered;
    wg_pair_b.wg.cb = &cb;
    send_frame();
    CHECK(threads() == idle);
    for (unsigned i = 0; i < PACKETS; i++)
        CHECK(!wg_pair_feed(&wg_pair_b, frame[i], WG_PACKET_SIZE));
    CHECK(received == PACKETS);

    affinity_cpus = 2;
    wg_workers_init();
    send_frame();
    CHECK(threads() > idle);
    uint8_t original[WG_PACKET_SIZE];
    memcpy(original, frame[PACKETS - 1], sizeof original);
    frame[PACKETS - 1][WG_PACKET_SIZE - 1] ^= 1;
    open_frame();
    CHECK(received == PACKETS - 1);
    CHECK(!wg_pair_feed(&wg_pair_b, original, sizeof original));
    CHECK(received == PACKETS);
    CHECK(wg_pair_feed(&wg_pair_b, original, sizeof original) < 0);
    wg_pair_b.wg.cb = &wg_pair_cb;
    uint32_t old_receiver = le32(frame[0] + WG_MSG_RECEIVER);
    wg_tick(&wg_pair_a.wg, WG_REKEY_AFTER_TIME + 1);
    wg_tick(&wg_pair_b.wg, WG_REKEY_AFTER_TIME + 1);
    wg_pair_send_packet(&wg_pair_a, 1280);
    wg_pair_pump();
    wg_workers_close();
    wg_workers_init();
    send_frame();
    CHECK(le32(frame[0] + WG_MSG_RECEIVER) != old_receiver);
    cb.deliver = remove_on_delivery;
    wg_pair_b.wg.cb = &cb;
    open_frame();
    CHECK(received == 1 && !wg_live_peers(&wg_pair_b.wg));
    wg_workers_close();
    CHECK(!wg_workers_enabled());
    wg_close(&wg_pair_a.wg);
    wg_close(&wg_pair_b.wg);
    return 0;
}
#else
int main(void)
{
    return 0;
}
#endif
