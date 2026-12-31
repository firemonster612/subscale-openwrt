/* A DoH completion that submits or cancels cannot release the connection delivering it. */
#define _GNU_SOURCE
#include "../support/check.h"
#include "../support/listener.h"
#include "../support/loop_drive.h"
#include "../support/wrap.h"
#include "base/fmt.h"
#include "base/loop.h"
#include "base/sock.h"
#include "dns/dns_doh.h"
#include "dns/dns_fwd.h"
#include <errno.h>
#include <sched.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

enum {
    BUSY = 3, /* With the answered connection, every one of the four slots is taken. */
    SUBMITTED = BUSY + 1,
    QUEUED = BUSY + 2,
    MAPPINGS = 32
};
static const uint8_t wire[12] = {0x12, 0x34, 1};
static struct loop_fd answering, silent, client;
static uint8_t mem[1024], answer[QUEUED + 1][DNS_FWD_PACKET];
static struct dns_config config;
static int answered_ctx, busy_ctx[BUSY], keep_alive;
static unsigned completions;

/* Each connection is one mapping (linked with --wrap=mmap,--wrap=munmap), so the test
 * tells connections apart by the order they were mapped, not by address. */
static struct {
    void *addr;
    uint8_t live;
} mappings[MAPPINGS];
static unsigned mapped, answered_mapping;
void *__real_mmap(void *addr, size_t len, int prot, int flags, int fd, off_t off);
int __real_munmap(void *addr, size_t len);
void *__wrap_mmap(void *addr, size_t len, int prot, int flags, int fd, off_t off)
{
    void *p = __real_mmap(addr, len, prot, flags, fd, off);
    if (p != MAP_FAILED) {
        CHECK(mapped < MAPPINGS);
        mappings[mapped].addr = p;
        mappings[mapped++].live = 1;
    }
    return p;
}
WRAP_STUB(mmap);
int __wrap_munmap(void *addr, size_t len)
{
    for (unsigned i = 0; i < mapped; i++)
        if (mappings[i].live && mappings[i].addr == addr)
            mappings[i].live = 0;
    return __real_munmap(addr, len);
}
WRAP_STUB(munmap);

/* Every URL is a distinct upstream, so each takes its own connection. */
static int start(const struct loop_fd *server, const char *path, unsigned slot, dns_reply_cb done,
                 void *ctx)
{
    struct sockaddr_in addr;
    socklen_t len = sizeof addr;
    CHECK(!getsockname(server->fd, (struct sockaddr *)&addr, &len));
    char url[96];
    fmt(url, sizeof url, "http://100.64.0.2:%u/%s", ntohs(addr.sin_port), path);
    CHECK(!dns_config_init(&config, mem, sizeof mem));
    CHECK(!dns_config_set_resolver(&config, url));
    const struct dns_doh_request request = {
        .query = wire, .len = sizeof wire, .answer = answer[slot], .done = done, .ctx = ctx};
    return dns_doh_start(&config, dns_at(&config, config.defaults), &request);
}
/* The request read so far on the accepted connection. The client sends the head and the
 * body separately, so they may arrive in different reads. */
static struct {
    char data[1024];
    size_t len;
} received;
/* Answer one request; unless keep_alive, ask the client to close the connection after it. */
static void read_request(struct loop_fd *fd, uint32_t events)
{
    (void)events;
    ssize_t n =
        recv(fd->fd, received.data + received.len, sizeof received.data - 1 - received.len, 0);
    if (n < 0 && (errno == EAGAIN || errno == EINTR))
        return;
    CHECK(n > 0);
    received.len += (size_t)n;
    received.data[received.len] = 0;
    char *body = strstr(received.data, "\r\n\r\n");
    size_t whole = body ? (size_t)(body + 4 - received.data) + sizeof wire : sizeof received.data;
    if (received.len < whole)
        return;
    CHECK(received.len == whole);
    char reply[256];
    size_t head = fmt(reply, sizeof reply,
                      "HTTP/1.1 200 OK\r\n%sContent-Type: application/dns-message\r\n"
                      "Content-Length: 12\r\n\r\n",
                      keep_alive ? "" : "Connection: close\r\n");
    memcpy(reply + head, wire, sizeof wire);
    reply[head + 2] |= (char)128;
    CHECK(send(fd->fd, reply, head + sizeof wire, MSG_NOSIGNAL) == (ssize_t)(head + sizeof wire));
    loop_del(fd);
}
static void accept_request(struct loop_fd *fd, uint32_t events)
{
    (void)events;
    if (client.fd > 0)
        close(client.fd);
    received.len = 0;
    client = (struct loop_fd){.fd = accept4(fd->fd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC),
                              .events = EPOLLIN,
                              .cb = read_request};
    CHECK(client.fd >= 0 && !loop_add(&client));
}
static void unexpected(void *ctx, const uint8_t *p, size_t n)
{
    (void)ctx;
    (void)p;
    (void)n;
    CHECK(!"canceled or busy DoH query completed");
}
static struct loop_fd listen_on(void (*cb)(struct loop_fd *, uint32_t))
{
    struct netaddr at;
    CHECK(!netaddr_parse(&at, "100.64.0.2"));
    return (struct loop_fd){
        .fd = listener_open(&at, SOCK_NONBLOCK | SOCK_CLOEXEC), .events = EPOLLIN, .cb = cb};
}
/* Fill the pool: one connection gets an answer, three never do. With keep_alive the
 * answered connection stays healthy and holds a second, queued query. */
static void run_case(dns_reply_cb answered_done)
{
    answered_mapping = mapped;
    CHECK(!start(&answering, "answered", 0, answered_done, &answered_ctx));
    CHECK(mapped == answered_mapping + 1);
    if (keep_alive)
        CHECK(!start(&answering, "answered", QUEUED, unexpected, &answered_ctx));
    for (unsigned i = 0; i < BUSY; i++) {
        char path[8];
        fmt(path, sizeof path, "busy%u", i);
        CHECK(!start(&silent, path, i + 1, unexpected, &busy_ctx[i]));
    }
    completions = 0;
    loop_drive_run(3000);
}

/* The closing connection's mapping ended when its delivery returned, not before. */
static void resubmitted(void *ctx, const uint8_t *p, size_t n)
{
    (void)ctx;
    CHECK(n == sizeof wire && p[2] == 0x81 && !mappings[answered_mapping].live);
    completions++;
    loop_stop();
}
/* proxy_resolve submits the AAAA lookup to the same resolver from the A completion. */
static void resubmit(void *ctx, const uint8_t *p, size_t n)
{
    CHECK(ctx == &answered_ctx && n == sizeof wire && p[2] == 0x81);
    unsigned before = mapped;
    CHECK(!start(&answering, "answered", SUBMITTED, resubmitted, NULL));
    /* A new connection took the evicted slot; the delivering one is still mapped. */
    CHECK(mapped == before + 1 && mappings[answered_mapping].live);
    completions++;
}
/* The forwarder cancels its other races from a completion; reconfiguration cancels all. */
static void cancel(void *ctx, const uint8_t *p, size_t n)
{
    CHECK(ctx == &answered_ctx && n == sizeof wire && p[2] == 0x81);
    dns_doh_cancel(ctx);
    dns_doh_cancel(&busy_ctx[0]);
    dns_doh_close_all();
    loop_stop();
}
/* Nothing is evictable: the others are busy and the delivering one still has a query. */
static void submit_when_full(void *ctx, const uint8_t *p, size_t n)
{
    (void)ctx;
    CHECK(n == sizeof wire && p[2] == 0x81);
    CHECK(start(&silent, "fifth", SUBMITTED, unexpected, NULL) == -1);
    loop_stop();
}

int main(void)
{
    CHECK(!unshare(CLONE_NEWNET));
    CHECK(!system("ip link set lo up && ip addr add 100.64.0.2/32 dev lo"));
    CHECK(!loop_init());
    answering = listen_on(accept_request);
    silent = listen_on(NULL);
    CHECK(!loop_add(&answering));

    run_case(resubmit);
    CHECK(completions == 2);
    dns_doh_close_all();
    run_case(cancel);
    keep_alive = 1;
    run_case(submit_when_full);
    dns_doh_close_all();

    loop_del(&answering);
    close(answering.fd);
    close(silent.fd);
    close(client.fd);
    return 0;
}
