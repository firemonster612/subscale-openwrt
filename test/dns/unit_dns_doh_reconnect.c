/* Reuse a plain PeerAPI DoH connection after a close, with a split response. */
#define _GNU_SOURCE
#include "../support/check.h"
#include "../support/listener.h"
#include "../support/loop_drive.h"
#include "base/fmt.h"
#include "base/loop.h"
#include "base/sock.h"
#include "dns/dns_doh.h"
#include "dns/dns_fwd.h"
#include <errno.h>
#include <sched.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static const uint8_t wire[12] = {0x12, 0x34, 1};
static struct loop_fd listener, client;
static struct loop_timer body_timer;
static unsigned requests, replies;
static size_t received;
static char input[1024];
static void send_body(struct loop_timer *t)
{
    (void)t;
    uint8_t answer[sizeof wire];
    memcpy(answer, wire, sizeof answer);
    answer[2] |= 128;
    CHECK(send(client.fd, answer, sizeof answer, MSG_NOSIGNAL) == sizeof answer);
    loop_del(&client);
    close(client.fd);
}
static void read_request(struct loop_fd *fd, uint32_t events)
{
    (void)events;
    ssize_t n = recv(fd->fd, input + received, sizeof input - received - 1, 0);
    if (n < 0 && (errno == EAGAIN || errno == EINTR))
        return;
    CHECK(n > 0);
    received += (size_t)n;
    input[received] = 0;
    char *body = strstr(input, "\r\n\r\n");
    if (!body || received < (size_t)(body + 4 - input) + sizeof wire)
        return;
    static const char headers[] = "HTTP/1.1 200 OK\r\nConnection: close\r\n"
                                  "Content-Type: application/dns-message\r\n"
                                  "Content-Length: 12\r\n\r\n";
    CHECK(send(fd->fd, headers, sizeof headers - 1, MSG_NOSIGNAL) == sizeof headers - 1);
    loop_del(fd);
    /* The second headers must reach the client before its body. */
    loop_timer_set(&body_timer, ++requests == 1 ? 0 : 50);
}
static void accept_request(struct loop_fd *fd, uint32_t events)
{
    (void)events;
    client = (struct loop_fd){.fd = accept4(fd->fd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC),
                              .events = EPOLLIN,
                              .cb = read_request};
    CHECK(client.fd >= 0 && !loop_add(&client));
    received = 0;
}
static void done(void *ctx, const uint8_t *p, size_t n)
{
    (void)ctx;
    CHECK(n == sizeof wire && p[0] == 0x12 && p[1] == 0x34 && p[2] == 0x81);
    if (++replies == 2)
        loop_stop();
}
int main(void)
{
    CHECK(!unshare(CLONE_NEWNET));
    CHECK(!system("ip link set lo up && ip addr add 100.64.0.2/32 dev lo"));
    CHECK(!loop_init());
    struct netaddr at;
    CHECK(!netaddr_parse(&at, "100.64.0.2"));
    listener = (struct loop_fd){.fd = listener_open(&at, SOCK_NONBLOCK | SOCK_CLOEXEC),
                                .events = EPOLLIN,
                                .cb = accept_request};
    CHECK(!loop_add(&listener));
    uint8_t mem[1024], answer[2][DNS_FWD_PACKET];
    struct dns_config c;
    CHECK(!dns_config_init(&c, mem, sizeof mem));
    char url[96];
    fmt(url, sizeof url, "http://100.64.0.2:%u/dns-query", at.port);
    CHECK(!dns_config_set_resolver(&c, url));
    const struct dns_resolver *r = dns_at(&c, c.defaults);
    for (unsigned i = 0; i < 2; i++) {
        const struct dns_doh_request request = {
            .query = wire, .len = sizeof wire, .answer = answer[i], .done = done, .ctx = NULL};
        CHECK(!dns_doh_start(&c, r, &request));
    }
    body_timer.cb = send_body;
    loop_drive_run(3000);
    CHECK_INT(replies, 2);
    CHECK_INT(requests, 2);
    dns_doh_close_all();
    loop_del(&listener);
    close(listener.fd);
    return 0;
}
