/* No copy of a stream's receive key stays in the receive ring or its lanes once the stream ends,
 * once the pipeline idles, or once a stalled lane is abandoned. */
#define _GNU_SOURCE
#include "../support/loop_drive.h"
#include "../support/wrap.h"
#include "base/sock.h"
#include "base/udp_batch.h"
#include "crypto/crypto.h"
#include "pipe/pipe_ring.h"
#include "pipe_fixture.h"
#include "wg/wg_lease.h"
#include <openssl/evp.h>
#include <openssl/types.h>
#include <stdatomic.h>
#include <string.h>
#include <unistd.h>

static _Atomic int stall_open;
static struct loop_fd socket_watch;
static unsigned delivered, want;
static const struct pipe_rx_ring *ring; /* the receive ring, as its threads start */
static const struct pipe_crew *crew;

int __real_wg_lease_open(EVP_CIPHER_CTX *ctx, const struct wg_lease *l, uint8_t *pkt, size_t n);
int __wrap_wg_lease_open(EVP_CIPHER_CTX *ctx, const struct wg_lease *l, uint8_t *pkt, size_t n);
int __wrap_wg_lease_open(EVP_CIPHER_CTX *ctx, const struct wg_lease *l, uint8_t *pkt, size_t n)
{
    pipe_fixture_hold(&stall_open, 0);
    return __real_wg_lease_open(ctx, l, pkt, n);
}
WRAP_STUB(wg_lease_open);
int __real_pipe_crew_start(struct pipe_crew *c, void *r, void *(*lane)(void *),
                           void *(*ordered)(void *));
int __wrap_pipe_crew_start(struct pipe_crew *c, void *r, void *(*lane)(void *),
                           void *(*ordered)(void *));
int __wrap_pipe_crew_start(struct pipe_crew *c, void *r, void *(*lane)(void *),
                           void *(*ordered)(void *))
{
    if (ordered == pipe_rx_read) {
        ring = r;
        crew = c;
    }
    return __real_pipe_crew_start(c, r, lane, ordered);
}
WRAP_STUB(pipe_crew_start);
/* magicsock, as the pipeline sees it: the test's socket is the peer's direct path. */
struct loop_fd *__wrap_magic_pipe_watch(const struct netaddr *addr)
{
    (void)addr;
    return &socket_watch;
}
WRAP_STUB(magic_pipe_watch);
int __wrap_magic_pipe_lend(struct loop_fd *socket)
{
    (void)socket;
    return 0;
}
WRAP_STUB(magic_pipe_lend);
void __wrap_magic_pipe_give_back(struct loop_fd *socket)
{
    (void)socket;
}
WRAP_STUB(magic_pipe_give_back);
int __wrap_magic_pipe_direct(const struct wg_peer *p, const struct netaddr *src)
{
    return p == wg_pair_b.peers && src->port;
}
WRAP_STUB(magic_pipe_direct);

/* Whether cipher, keyed earlier, opens a block sealed with key. */
static int cipher_opens(EVP_CIPHER_CTX *cipher, const uint8_t key[WG_KEY_SIZE])
{
    enum {
        TAG = 16
    };
    uint8_t box[2 * TAG] = {0}, nonce[WG_NONCE_SIZE] = {0};
    crypto_aead_seal(box, key, nonce, (struct crypto_bytes){box, TAG}, (struct crypto_bytes){0});
    int n;
    return EVP_DecryptInit_ex2(cipher, NULL, NULL, nonce, NULL) &&
        EVP_CIPHER_CTX_ctrl(cipher, EVP_CTRL_AEAD_SET_TAG, TAG, box + TAG) &&
        EVP_DecryptUpdate(cipher, box, &n, box, TAG) && EVP_DecryptFinal_ex(cipher, box, &n);
}
/* Whether the receive ring holds key, or a running lane's cipher opens with it. Call it only
 * with no stream running, while the lanes wait. */
static int holds_key(const uint8_t key[WG_KEY_SIZE])
{
    CHECK(ring && crew);
    uint8_t copy[WG_KEY_SIZE];
    for (size_t i = 0; i < WG_KEY_SIZE / sizeof(uintptr_t); i++) {
        uintptr_t word = atomic_load(&ring->key[i]);
        memcpy(copy + i * sizeof word, &word, sizeof word);
    }
    if (!memcmp(copy, key, sizeof copy))
        return 1;
    for (unsigned i = 0; i < PIPE_LANES; i++)
        if (crew->lane[i].state == PIPE_THREAD_LIVE && cipher_opens(crew->lane[i].cipher, key))
            return 1;
    return 0;
}
static void deliver(void *ctx, struct wg_peer *p, uint8_t *buf, size_t n)
{
    (void)ctx;
    (void)p;
    (void)buf;
    (void)n;
    delivered++;
}
static int all_delivered(void)
{
    return delivered == want;
}
/* Send group and start a stream with it, as magicsock would on reading it. */
static void start(int fd, const struct magic_pipe_target *to, unsigned group)
{
    static uint8_t train[UDP_BATCH_TRAIN];
    struct netaddr from;
    size_t stride;
    CHECK(pipe_fixture_send(group, to));
    CHECK(wg_lease_send_ready(&to->peer, NULL));
    ssize_t n = udp_batch_recv(fd, train, sizeof train, &from, &stride, NULL);
    CHECK(n > 0);
    CHECK(pipe_receive(&from, train, (size_t)n, stride));
}
/* Start a stream with group and wait until its packets arrive. */
static void stream(int fd, const struct magic_pipe_target *to, unsigned group)
{
    start(fd, to, group);
    want += PIPE_FIXTURE_PACKETS;
    loop_drive_until(all_delivered, 600);
}
int main(void)
{
    CHECK(!loop_init());
    wg_pair_handshake();
    struct wg_cb cb = wg_pair_cb;
    cb.deliver = deliver;
    wg_pair_b.wg.cb = &cb;
    uint16_t port;
    int fd = sock_udp_open(AF_INET, 0, &port);
    CHECK(fd >= 0 && !udp_batch_gro_enable(fd, 1));
    socket_watch.fd = fd;
    struct magic_pipe_target to = {
        .fd = fd, .gso = 1, .addr = {.family = AF_INET, .port = port, .ip = {127, 0, 0, 1}}};
    pipe_fixture_configure();
    struct wg_session *session = wg_pair_b.peers->session;
    uint8_t key[WG_KEY_SIZE];
    memcpy(key, wg_slot_key(session, session->current)->receive, sizeof key);

    stream(fd, &to, 0);
    CHECK(holds_key(key)); /* the scan finds a stream's key */
    pipe_drain();
    CHECK(!holds_key(key));

    stream(fd, &to, 1);
    loop_drive(2 * PIPE_IDLE_MS + 4 * PIPE_GROUP_MS);
    CHECK(crew->ordered.state == PIPE_THREAD_NONE);
    CHECK(!memmem(ring, sizeof *ring, key, sizeof key));
    CHECK(!holds_key(key));

    atomic_store(&stall_open, 1);
    start(fd, &to, 2);
    loop_drive(PIPE_IDLE_MS + 4 * PIPE_GROUP_MS + 4 * PIPE_JOIN_MS);
    CHECK(!wg_lease_holds(fd));
    CHECK(!holds_key(key));
    atomic_store(&stall_open, 0);
    loop_drive(20);

    pipe_stop();
    wg_workers_close();
    wg_close(&wg_pair_a.wg);
    wg_close(&wg_pair_b.wg);
    close(fd);
    return 0;
}
