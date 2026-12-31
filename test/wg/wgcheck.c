/* UDP and fake-TUN adapter for the production WireGuard byte interface. */
#define _POSIX_C_SOURCE 200809L
#include "../support/memory.h"
#include "base/bytes.h"
#include "base/fmt.h"
#include "base/hex.h"
#include "wg/wg.h"
#include <arpa/inet.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static struct wg wg;
static struct wg_peer peers[1];
static struct sockaddr_in remote;
static int sock, failed;
static unsigned delivered;
static uint8_t rx[WG_PACKET_SIZE], tx[WG_PACKET_SIZE];
static uint64_t now_ms(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000 + (uint64_t)t.tv_nsec / 1000000;
}
static void timestamp(void *ctx, uint8_t out[12])
{
    (void)ctx;
    struct timespec t;
    clock_gettime(CLOCK_REALTIME, &t);
    uint64_t sec = UINT64_C(0x400000000000000a) + (uint64_t)t.tv_sec;
    put_be32(out, (uint32_t)(sec >> 32));
    put_be32(out + 4, (uint32_t)sec);
    put_be32(out + 8, (uint32_t)t.tv_nsec & ~UINT32_C(0xffffff));
}
static void output(void *ctx, struct wg_peer *p, const uint8_t *buf, size_t n)
{
    (void)ctx;
    (void)p;
    if (sendto(sock, buf, n, 0, (struct sockaddr *)&remote, sizeof remote) != (ssize_t)n)
        failed = 1;
}
/* wgcheck's endpoints are the sources recvfrom reports. */
struct wg_endpoint {
    struct sockaddr_in addr;
};
static void roam(void *ctx, struct wg_peer *p, const struct wg_endpoint *ep)
{
    (void)ctx;
    (void)p;
    memcpy(&remote, ep, sizeof remote);
}
static void deliver(void *ctx, struct wg_peer *p, uint8_t *pkt, size_t n)
{
    (void)ctx;
    if (n < 28) {
        failed = 1;
        return;
    }
    delivered++;
    if (pkt[20] == 0) {
        memcpy(tx + 16, pkt, n);
        tx[36] = 1;
        memcpy(tx + 28, pkt + 16, 4);
        memcpy(tx + 32, pkt + 12, 4);
        if (wg_send(&wg, p, tx, n, sizeof tx))
            failed = 1;
    } else if (pkt[20] == 3) {
        fd_printf(1, "D %u %zu\n", le32(pkt + 24), n);
    } else
        failed = 1;
}
static const struct wg_cb cb = {
    .output = output, .deliver = deliver, .endpoint = roam, .timestamp = timestamp};
static int send_packet(size_t n, uint32_t id)
{
    if (n < 28 || n > WG_MTU)
        return -1;
    memset(tx, 0, sizeof tx);
    uint8_t *pkt = tx + 16;
    pkt[0] = 0x45;
    put_be16(pkt + 2, (uint16_t)n);
    pkt[8] = 64;
    pkt[9] = 1;
    pkt[12] = 100;
    pkt[13] = 64;
    pkt[15] = 2;
    pkt[16] = 100;
    pkt[17] = 64;
    pkt[19] = 1;
    pkt[20] = 2;
    put_le32(pkt + 24, id);
    uint32_t random = id + 1;
    for (size_t i = 28; i < n; i++) {
        random = random * 1664525u + 1013904223u;
        pkt[i] = (uint8_t)(random >> 24);
    }
    return wg_send(&wg, peers, tx, n, sizeof tx);
}
int main(int argc, char **argv)
{
    if (argc != 4)
        return 2;
    struct node_private priv;
    struct node_public pub;
    if (strlen(argv[2]) != 64 || strlen(argv[3]) != 64 || hex_decode(priv.b, argv[2], 64) ||
        hex_decode(pub.b, argv[3], 64))
        return 2;
    char *end;
    unsigned long port = strtoul(argv[1], &end, 10);
    if (*end || !port || port > 65535)
        return 2;
    remote.sin_family = AF_INET;
    remote.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    remote.sin_port = htons((uint16_t)port);
    sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (sock < 0)
        return 1;
    struct sockaddr_in local = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    if (bind(sock, (struct sockaddr *)&local, sizeof local))
        return 1;
    socklen_t alen = sizeof local;
    if (getsockname(sock, (struct sockaddr *)&local, &alen))
        return 1;
    wg_init(&wg, &priv, peers, 1, &cb, 0);
    crypto_wipe(&priv, sizeof priv);
    if (!wg_add(&wg, &pub))
        return 1;
    wg_tick(&wg, now_ms());
    fd_printf(1, "READY %u peer=%zu device=%zu\n", ntohs(local.sin_port), sizeof peers[0],
              sizeof wg);
    char command[96];
    size_t used = 0;
    while (!failed) {
        wg_tick(&wg, now_ms());
        fd_set fds;
        FD_ZERO(&fds);
        FD_SET(sock, &fds);
        FD_SET(STDIN_FILENO, &fds);
        uint64_t now = now_ms(), deadline = wg_next_deadline(&wg);
        uint64_t wait = deadline <= now ? 0 : deadline - now;
        if (wait > 100)
            wait = 100;
        struct timeval timeout = {(time_t)(wait / 1000), (suseconds_t)(wait % 1000) * 1000};
        int r = select(sock + 1, &fds, 0, 0, &timeout);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        wg_tick(&wg, now_ms());
        if (FD_ISSET(sock, &fds)) {
            struct wg_endpoint source;
            socklen_t len = sizeof source.addr;
            /* MSG_TRUNC prevents accepting an oversized datagram's prefix. */
            ssize_t n =
                recvfrom(sock, rx, sizeof rx, MSG_TRUNC, (struct sockaddr *)&source.addr, &len);
            if (n > 0 && (size_t)n <= sizeof rx)
                (void)wg_input(&wg, rx, (size_t)n, &source);
        }
        if (FD_ISSET(STDIN_FILENO, &fds)) {
            char c;
            if (read(STDIN_FILENO, &c, 1) != 1)
                break;
            if (c == '\n') {
                command[used] = 0;
                used = 0;
                if (!strcmp(command, "Q"))
                    break;
                if (!strcmp(command, "COUNT")) {
                    fd_printf(1, "COUNT %u\n", delivered);
                    continue;
                }
                size_t n;
                unsigned id;
                if (sscanf(command, "S %zu %u", &n, &id) != 2 || send_packet(n, id))
                    failed = 1;
            } else if (used + 1 < sizeof command)
                command[used++] = c;
            else
                failed = 1;
        }
    }
    (void)test_memory_report();
    close(sock);
    crypto_wipe(&wg, sizeof wg);
    return failed ? 1 : 0;
}
