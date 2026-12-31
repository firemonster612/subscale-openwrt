/* A wildcard host sshd keeps port 22 while SSH binds private tailnet-only ports. */
#define _GNU_SOURCE
#include "../netmap/netmap_fixture.h"
#include "../support/listener.h"
#include "../support/loop_drive.h"
#include "../support/wrap.h"
#include "base/bytes.h"
#include "base/fmt.h"
#include "base/loop.h"
#include "base/sock.h"
#include "conn/conn.h"
#include "engine/engine_ssh.h"
#include "netmap/netmap.h"
#include "os/hostinfo.h"
#include "prefs/ipn_prefs.h"
#include "proto/packet.h"
#include "ssh/ssh_server.h"
#include <errno.h>
#include <netinet/in.h>
#include <sched.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

/* The fixture's client sockets share a process with the listener. A forked
 * SELinux probe could keep those sockets open after the test closes them. */
void __wrap_hostinfo_selinux_probe(void (*done)(int))
{
    if (done)
        done(0);
}
WRAP_STUB(hostinfo_selinux_probe);

static int dial(const union sockaddr_inet *addr, socklen_t len)
{
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    CHECK(fd >= 0 && !connect(fd, &addr->sa, len));
    return fd;
}
static void banner(int fd)
{
    char version[19];
    CHECK(loop_drive_recv(fd, version, sizeof version) == sizeof version);
    CHECK(!memcmp(version, "SSH-2.0-Tailscale\r\n", sizeof version));
    CHECK(recv(fd, version, 1, MSG_DONTWAIT) < 0 && errno == EAGAIN);
}
static void turnover(const union sockaddr_inet *addr, socklen_t len)
{
    enum {
        HELD_AND_PROBE = 5
    };
    int held[HELD_AND_PROBE];
    for (unsigned i = 0; i < HELD_AND_PROBE; i++) {
        held[i] = dial(addr, len);
        banner(held[i]);
    }
    int next = dial(addr, len);
    for (unsigned i = 0; i < HELD_AND_PROBE; i++)
        close(held[i]);
    banner(next);
    close(next);
}
int main(void)
{
    CHECK(!unshare(CLONE_NEWNET));
    CHECK(!system("ip link set lo up && ip addr add 100.64.0.1/32 dev lo"));
    CHECK(!loop_init());
    struct netaddr wildcard;
    CHECK(!netaddr_parse(&wildcard, "0.0.0.0"));
    wildcard.port = 22;
    int host = listener_open(&wildcard, SOCK_CLOEXEC);
    static struct netmap map;
    static uint8_t arena[8192];
    const char json[] = "{\"Node\":{\"ID\":1,\"Addresses\":[\"100.64.0.1/32\"]}}";
    netmap_fixture(&map, arena, sizeof arena, json, sizeof json - 1);
    conn_init("lo");
    ssh_server_init("", "mem:");
    struct ipn_prefs prefs = {.run_ssh = 1};
    ssh_server_reconfig(&map, &prefs);
    uint8_t ip[40] = {0x45};
    put_be16(ip + 2, sizeof ip);
    ip[9] = PROTO_TCP;
    memcpy(ip + 16, (uint8_t[]){100, 64, 0, 1}, 4);
    put_be16(ip + 22, 22);
    struct packet packet;
    CHECK(!packet_parse(&packet, ip, sizeof ip));
    CHECK(!conn_uses_netstack(&packet.dst));
    CHECK(engine_ssh_dnat(ip, &packet) && packet.dst.port != 22);
    /* SSH's private listener stays behind the packet filter. */
    CHECK(!conn_unfiltered(&packet.dst));
    union sockaddr_inet addr;
    socklen_t len = netaddr_sockaddr(&packet.dst, &addr);
    int client = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    CHECK(client >= 0 && !connect(client, &addr.sa, len));
    banner(client);
    close(client);
    loop_drive(2);
    turnover(&addr, len);
    prefs.run_ssh = 0;
    ssh_server_reconfig(&map, &prefs);
    put_be16(ip + 22, 22);
    CHECK(!packet_parse(&packet, ip, sizeof ip));
    CHECK(!engine_ssh_dnat(ip, &packet));
    packet.dst.port = 22;
    len = netaddr_sockaddr(&packet.dst, &addr);
    client = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    CHECK(client >= 0 && !connect(client, &addr.sa, len));
    int accepted = accept(host, NULL, NULL);
    CHECK(accepted >= 0);
    close(accepted);
    close(client);
    close(host);
    return 0;
}
