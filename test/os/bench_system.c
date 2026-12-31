/* System costs under the data path, for comparing CPUs and kernels: UDP on loopback per
 * 1,420-byte datagram (one call per datagram, sendmmsg/recvmmsg batches, UDP_SEGMENT trains
 * received with UDP_GRO), memcpy, clock_gettime, and the CPU. Not a test: run it by hand on
 * the device. `bench_system [milliseconds per row]`, default 300. Unprivileged and changes
 * nothing: it only reads /proc/cpuinfo and binds sockets to 127.0.0.1. */
#define _GNU_SOURCE // NOLINT(cert-dcl37-c) -- a feature-test macro: sendmmsg, recvmmsg
#include "../support/bench.h"
#include "base/fmt.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/udp.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/utsname.h>
#include <unistd.h>
#ifndef UDP_SEGMENT
#define UDP_SEGMENT 103
#endif
#ifndef UDP_GRO
#define UDP_GRO 104
#endif

#define DATAGRAM 1420
#define MAX_BATCH 64
#define TRAIN (44 * DATAGRAM) /* the largest train under 64 KiB */
static uint8_t tx_buf[TRAIN], rx_buf[MAX_BATCH][2048], train_rx[65536];
static uint8_t copy_src[65536], copy_dst[65536];

/* Two sockets on 127.0.0.1; tx sends to rx's address. */
struct udp {
    int tx, rx;
    struct sockaddr_in to;
    unsigned batch;
    uint64_t sends, recvs, lost;
};
static int udp_socket(void)
{
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    int buffer = 4 << 20;
    struct timeval timeout = {0, 100000};
    if (fd < 0 || bind(fd, (struct sockaddr *)&a, sizeof a) ||
        setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &buffer, sizeof buffer) ||
        setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &buffer, sizeof buffer) ||
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout)) {
        perror("udp socket");
        _exit(1);
    }
    return fd;
}
static void udp_open(struct udp *u, unsigned batch)
{
    socklen_t len = sizeof u->to;
    memset(u, 0, sizeof *u);
    u->batch = batch;
    u->rx = udp_socket();
    u->tx = udp_socket();
    if (getsockname(u->rx, (struct sockaddr *)&u->to, &len)) {
        perror("getsockname");
        _exit(1);
    }
}
static void udp_close(struct udp *u)
{
    close(u->tx);
    close(u->rx);
}
static uint64_t single_step(void *ctx)
{
    struct udp *u = ctx;
    uint64_t got = 0;
    for (unsigned k = 0; k < 32; k++) {
        if (sendto(u->tx, tx_buf, DATAGRAM, 0, (struct sockaddr *)&u->to, sizeof u->to) < 0)
            return 0;
        u->sends++;
        u->recvs++;
        if (recvfrom(u->rx, rx_buf[0], sizeof rx_buf[0], 0, NULL, NULL) == DATAGRAM)
            got++;
        else
            u->lost++;
    }
    return got;
}
static uint64_t mmsg_step(void *ctx)
{
    struct udp *u = ctx;
    struct mmsghdr out[MAX_BATCH], in[MAX_BATCH];
    struct iovec tx_iov = {tx_buf, DATAGRAM}, rx_iov[MAX_BATCH];
    memset(out, 0, sizeof out);
    memset(in, 0, sizeof in);
    for (unsigned k = 0; k < u->batch; k++) {
        out[k].msg_hdr = (struct msghdr){
            .msg_name = &u->to, .msg_namelen = sizeof u->to, .msg_iov = &tx_iov, .msg_iovlen = 1};
        rx_iov[k] = (struct iovec){rx_buf[k], sizeof rx_buf[k]};
        in[k].msg_hdr = (struct msghdr){.msg_iov = rx_iov + k, .msg_iovlen = 1};
    }
    int sent = sendmmsg(u->tx, out, u->batch, 0);
    if (sent <= 0)
        return 0;
    u->sends++;
    int got = 0;
    while (got < sent) {
        int n = recvmmsg(u->rx, in + got, (unsigned)(sent - got), MSG_WAITFORONE, NULL);
        u->recvs++;
        if (n <= 0)
            break;
        got += n;
    }
    u->lost += (uint64_t)(sent - got);
    return (uint64_t)got;
}
/* Datagrams in one read: a GRO read carries its segment size in a control message. */
static uint64_t gro_read(struct udp *u)
{
    char control[CMSG_SPACE(sizeof(int))];
    struct iovec iov = {train_rx, sizeof train_rx};
    struct msghdr m = {
        .msg_iov = &iov, .msg_iovlen = 1, .msg_control = control, .msg_controllen = sizeof control};
    ssize_t n = recvmsg(u->rx, &m, 0);
    u->recvs++;
    if (n <= 0)
        return 0;
    for (struct cmsghdr *c = CMSG_FIRSTHDR(&m); c; c = CMSG_NXTHDR(&m, c))
        if (c->cmsg_level == SOL_UDP && c->cmsg_type == UDP_GRO) {
            int size;
            memcpy(&size, CMSG_DATA(c), sizeof size);
            return size > 0 ? ((uint64_t)n + (uint64_t)size - 1) / (uint64_t)size : 1;
        }
    return 1;
}
static uint64_t gso_step(void *ctx)
{
    struct udp *u = ctx;
    char control[CMSG_SPACE(sizeof(uint16_t))] = {0};
    struct iovec iov = {tx_buf, (size_t)u->batch * DATAGRAM};
    struct msghdr m = {.msg_name = &u->to,
                       .msg_namelen = sizeof u->to,
                       .msg_iov = &iov,
                       .msg_iovlen = 1,
                       .msg_control = control,
                       .msg_controllen = sizeof control};
    struct cmsghdr *c = CMSG_FIRSTHDR(&m);
    uint16_t size = DATAGRAM;
    c->cmsg_level = SOL_UDP;
    c->cmsg_type = UDP_SEGMENT;
    c->cmsg_len = CMSG_LEN(sizeof size);
    memcpy(CMSG_DATA(c), &size, sizeof size);
    if (sendmsg(u->tx, &m, 0) < 0)
        return 0;
    u->sends++;
    uint64_t got = 0, n = 1;
    while (got < u->batch && n)
        got += n = gro_read(u);
    u->lost += u->batch - got;
    return got;
}
static void udp_row(const char *mode, unsigned batch, uint64_t (*step)(void *), uint64_t row_ns)
{
    struct udp u;
    udp_open(&u, batch);
    int on = 1;
    if (step == gso_step)
        (void)setsockopt(u.rx, SOL_UDP, UDP_GRO, &on, sizeof on);
    struct bench_result r = bench_run(row_ns, step, &u);
    if (!r.units)
        fd_printf(1, "| %s | %u | send rejected: %s | | | | |\n", mode, batch, strerror(errno));
    else
        printf("| %s | %u | %.1f | %.1f | %.0f | %.1f | %llu |\n", mode, batch,
               (double)(r.units + u.lost) / (double)u.sends, (double)r.units / (double)u.recvs,
               bench_ns_per_unit(r), (double)r.units * DATAGRAM * 1e3 / (double)r.ns,
               (unsigned long long)u.lost);
    udp_close(&u);
}
/* Whether the kernel takes a UDP socket option, as printed before the table. */
static void udp_option(const char *name, int option, int value)
{
    int fd = udp_socket();
    if (setsockopt(fd, SOL_UDP, option, &value, sizeof value))
        fd_printf(1, "%s: rejected (%s)\n", name, strerror(errno));
    else
        fd_printf(1, "%s: accepted\n", name);
    close(fd);
}
static void udp_rows(uint64_t row_ns)
{
    static const unsigned batches[] = {8, 32, 64}, trains[] = {8, 32, 44};
    fd_printf(1, "\n");
    udp_option("UDP_SEGMENT", UDP_SEGMENT, DATAGRAM);
    udp_option("UDP_GRO", UDP_GRO, 1);
    fd_printf(
        1,
        "\n| UDP on loopback, %d B | batch | datagrams/send | datagrams/receive | ns/datagram "
        "| MB/s | lost |\n|---|---:|---:|---:|---:|---:|---:|\n",
        DATAGRAM);
    udp_row("sendto + recvfrom", 1, single_step, row_ns);
    for (size_t k = 0; k < 3; k++)
        udp_row("sendmmsg + recvmmsg", batches[k], mmsg_step, row_ns);
    for (size_t k = 0; k < 3; k++)
        udp_row("UDP_SEGMENT + UDP_GRO", trains[k], gso_step, row_ns);
}

struct copy {
    void *(*volatile fn)(void *, const void *, size_t);
    size_t len;
};
static uint64_t copy_step(void *ctx)
{
    struct copy *c = ctx;
    for (unsigned k = 0; k < 16; k++)
        c->fn(copy_dst, copy_src, c->len);
    return 16;
}
static uint64_t clock_step(void *ctx)
{
    struct timespec ts;
    (void)ctx;
    for (unsigned k = 0; k < 64; k++)
        clock_gettime(CLOCK_MONOTONIC, &ts);
    return 64;
}
static void cpu_rows(uint64_t row_ns)
{
    static const size_t sizes[] = {DATAGRAM, sizeof copy_src};
    fd_printf(1, "\n| op | bytes | MB/s | ns/op |\n|---|---:|---:|---:|\n");
    memset(copy_src, 0x5a, sizeof copy_src);
    for (size_t k = 0; k < 2; k++) {
        struct copy c = {memcpy, sizes[k]};
        struct bench_result r = bench_run(row_ns, copy_step, &c);
        double ns = bench_ns_per_unit(r);
        printf("| memcpy | %zu | %.1f | %.0f |\n", sizes[k], (double)sizes[k] * 1e3 / ns, ns);
    }
    struct bench_result r = bench_run(row_ns, clock_step, NULL);
    printf("| clock_gettime(CLOCK_MONOTONIC) | | | %.1f |\n", bench_ns_per_unit(r));
}

/* The value of a "name : value" line's first occurrence, or NULL. */
static const char *cpuinfo_field(const char *info, const char *name, int *len)
{
    size_t n = strlen(name);
    for (const char *line = info; *line;) {
        const char *colon = strchr(line, ':'), *end = line + strcspn(line, "\n");
        if (!strncmp(line, name, n) && strchr(" \t:", line[n]) && colon && colon < end) {
            const char *value = colon + 1 + strspn(colon + 1, " \t");
            *len = (int)(end - value);
            return value;
        }
        line = *end ? end + 1 : end;
    }
    return NULL;
}
static void cpu_line(void)
{
    static const char *const fields[] = {"model name",  "CPU implementer", "CPU architecture",
                                         "CPU variant", "CPU part",        "CPU revision",
                                         "Features"};
    static char info[65536];
    struct utsname u;
    int fd = open("/proc/cpuinfo", O_RDONLY | O_CLOEXEC);
    ssize_t n = fd < 0 ? -1 : read(fd, info, sizeof info - 1);
    if (fd >= 0)
        close(fd);
    info[n > 0 ? n : 0] = 0;
    fd_printf(1, "cpu:");
    for (size_t k = 0; k < sizeof fields / sizeof fields[0]; k++) {
        int len;
        const char *value = cpuinfo_field(info, fields[k], &len);
        if (value)
            fd_printf(1, " %s=%.*s;", fields[k], len, value);
    }
    fd_printf(1, " online=%ld; kernel=%s\n", sysconf(_SC_NPROCESSORS_ONLN),
              uname(&u) ? "?" : u.release);
}
int main(int argc, char **argv)
{
    /* Keep the floating-point rows in order with fd_printf on the same fd. */
    setvbuf(stdout, NULL, _IONBF, 0);
    uint64_t row_ns = bench_row_ns(argc, argv);
    cpu_line();
    cpu_rows(row_ns);
    udp_rows(row_ns);
    return 0;
}
