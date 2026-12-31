/* Verify subnet ping admission, bounded children, cancellation and TUN isolation. */
#define _GNU_SOURCE
#include "../support/check.h"
#include "../support/loop_drive.h"
#include "../support/scratch.h"
#include "base/loop.h"
#include "conn/conn.h"
#include "engine/engine_internal.h"
#include "proto/packet.h"
#include "tailcfg/tailcfg.h"
#include <fcntl.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static unsigned children(void)
{
    int fd = open("/proc/thread-self/children", O_RDONLY | O_CLOEXEC);
    CHECK(fd >= 0);
    char data[1024];
    ssize_t n = read(fd, data, sizeof data);
    CHECK(n >= 0 && n < (ssize_t)sizeof data);
    close(fd);
    unsigned count = 0;
    for (ssize_t i = 0; i < n; i++)
        if (data[i] == ' ')
            count++;
    return count;
}
static int no_children(void)
{
    return !children();
}
static void child_outcomes(const struct packet *q)
{
    char dir[64], path[96];
    scratch_dir(dir, sizeof dir, "subnet-ping");
    fmt(path, sizeof path, "%s/ping", dir);
    CHECK(!setenv("PATH", dir, 1));
    const char *scripts[] = {"#!/bin/sh\nexit 0\n", "#!/bin/sh\nkill -9 $$\n"};
    for (unsigned i = 0; i < sizeof scripts / sizeof scripts[0]; i++) {
        write_file(path, scripts[i]);
        CHECK(!chmod(path, 0755));
        CHECK(engine_subnet_ping_input(q) && children() == 1);
        loop_drive_until(no_children, 5000);
    }
    write_file(path, "#!/bin/sh\nexec /bin/sleep 30\n");
    CHECK(engine_subnet_ping_input(q) && children() == 1);
    loop_drive(50);
    CHECK(engine_subnet_ping_input(q) && children() == 2);
    loop_drive_until(no_children, 5000);
    uint8_t *checksum = engine_ip_buffer() + q->offset + 2;
    *checksum ^= 1;
    CHECK(engine_subnet_ping_input(q) && !children());
    *checksum ^= 1;
    scratch_remove(dir);
    CHECK(engine_subnet_ping_input(q) && !children());
}
static void via_icmp(void)
{
    struct netaddr src, dst;
    CHECK(!netaddr_parse(&src, "fd7a:115c:a1e0::2"));
    CHECK(!netaddr_parse(&dst, "fd7a:115c:a1e0:b1a:0:2a:7f00:1"));
    const struct engine_ip header = {
        .family = AF_INET6, .src = src.ip, .dst = dst.ip, .proto = PROTO_ICMP6};
    const uint8_t too_big[] = {2, 0, 0, 0, 0, 0, 5, 0};
    uint8_t *ip = engine_ip_buffer();
    size_t n = engine_build_ip(&header, too_big, sizeof too_big);
    struct packet q;
    CHECK(!packet_parse(&q, ip, n));
    CHECK(!engine_subnet_ping_input(&q) && !engine_subnet_ping_local(&q));
    const uint8_t echo[] = {PACKET_ICMP6_ECHO_REQUEST, 0, 0, 0, 0x12, 0x34, 0, 1};
    CHECK(engine_build_ip(&header, echo, sizeof echo) == n);
    CHECK(engine_subnet_ping_input(&q) && engine_subnet_ping_local(&q));
    CHECK(!children());
}
int main(void)
{
    CHECK(!loop_init());
    conn_init(NULL);
    const uint8_t src[4] = {100, 64, 0, 2}, dst[4] = {127, 0, 0, 1};
    const uint8_t echo[8] = {8, 0, 0, 0, 0x12, 0x34, 0, 1};
    size_t n = engine_build_ip(
        &(struct engine_ip){.family = AF_INET, .src = src, .dst = dst, .proto = PROTO_ICMP4}, echo,
        sizeof echo);
    struct packet q;
    CHECK(!packet_parse(&q, engine_ip_buffer(), n));
    CHECK(!children());
    for (unsigned i = 0; i < 25; i++)
        CHECK(engine_subnet_ping_input(&q));
    CHECK(children() == 20);
    engine_subnet_ping_clear();
    CHECK(!children());
    CHECK(engine_subnet_ping_input(&q));
    CHECK(children() == 1);
    engine_subnet_ping_clear();
    child_outcomes(&q);
    q.proto = PROTO_ICMP6;
    CHECK(engine_subnet_ping_input(&q));
    CHECK(!children());
    conn_init("ts0");
    CHECK(!engine_subnet_ping_input(&q));
    via_icmp();
    return 0;
}
