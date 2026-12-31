/* The TSMP disco key advertisement: its bytes, the one the engine hands WireGuard for a new
 * session, and the one it takes in only through the advertising peer's own session. TSMP
 * read from the TUN never reaches a peer. */
#define _GNU_SOURCE
#include "../netmap/netmap_fixture.h"
#include "base/fmt.h"
#include "base/loop.h"
#include "base/sock.h"
#include "crypto/crypto.h"
#include "engine/engine.h"
#include "engine/engine_internal.h"
#include "engine/engine_testing.h"
#include "engine/engine_tsmp.h"
#include "engine_fixture.h"
#include "magic/magic_debug.h"
#include "magic/magicsock.h"
#include "os/tun.h"
#include "prefs/ipn_prefs.h"
#include "proto/disco.h"
#include "proto/packet.h"
#include "wg/wg.h"
#include <fcntl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <stdarg.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <unistd.h>

/* The TUN device tun_open finds: one end of a datagram pair, without a virtio-net header. */
static int device_fd = -1;
int open(const char *path, int flags, ...)
{
    va_list ap;
    va_start(ap, flags);
    int mode = va_arg(ap, int);
    va_end(ap);
    if (!strcmp(path, "/dev/net/tun"))
        return device_fd;
    return (int)syscall(SYS_openat, AT_FDCWD, path, flags, mode);
}
#ifdef __GLIBC__
int ioctl(int fd, unsigned long request, ...)
#else
int ioctl(int fd, int request, ...)
#endif
{
    va_list ap;
    va_start(ap, request);
    void *arg = va_arg(ap, void *);
    va_end(ap);
    /* TUNSETIFF and SIOCSIFMTU succeed; TUNGETIFF reports no virtio-net header. */
    if ((unsigned)request == _IOR('T', 210, int))
        ((struct ifreq *)arg)->ifr_flags = 0;
    if (fd == device_fd || (unsigned)request == SIOCSIFMTU)
        return 0;
    return (int)syscall(SYS_ioctl, fd, request, arg);
}

/* TestTSMPDiscoKeyAdvertisementMarshal (net/packet/tsmp_test.go) checks Marshal against
 * these: 1.2.3.4 to 4.3.2.1, and 2001:db8::1 to 2001:db8::2, each advertising 32 'a's. */
static void reference_bytes(void)
{
    static const uint8_t v4[20] = {0x45, 0,    0, 0x35, 0, 0, 0, 0, 0x40, 0x63,
                                   0x70, 0x5d, 1, 2,    3, 4, 4, 3, 2,    1};
    static const uint8_t v6[8] = {0x60, 0, 0, 0, 0, 0x21, 0x63, 0x40};
    struct disco_public key;
    uint8_t src[16] = {0x20, 0x01, 0x0d, 0xb8, [15] = 1}, dst[16];
    memset(&key, 'a', sizeof key);
    memcpy(dst, src, 16);
    dst[15] = 2;
    const uint8_t *ip = engine_ip_buffer();
    CHECK(engine_tsmp_disco_key(AF_INET, v4 + 12, v4 + 16, &key) == 53);
    CHECK(!memcmp(ip, v4, 20) && ip[20] == 'a' && !memcmp(ip + 21, key.b, 32));
    CHECK(engine_tsmp_disco_key(AF_INET6, src, dst, &key) == 73);
    CHECK(!memcmp(ip, v6, 8) && !memcmp(ip + 8, src, 16) && !memcmp(ip + 24, dst, 16));
    CHECK(ip[40] == 'a' && !memcmp(ip + 41, key.b, 32));
}

static struct netmap nm;
static uint8_t arena[16384], disco_priv[2][32];
static struct node_private priv = {{1}};
static struct node_public peer_pub[3];
static struct disco_public disco_pub[2];
/* Self, peer 0 with disco key 0 and an endpoint at port, peer 1 first addressed over IPv6,
 * and a WireGuard-only peer 2. */
static void configure(unsigned port)
{
    char key[3][73], disco[74], json[2048];
    for (unsigned i = 0; i < 3; i++) {
        struct node_private p = {{(uint8_t)(8 * (i + 1))}};
        engine_fixture_node_key(&p, &peer_pub[i], key[i]);
    }
    key_disco_text(disco, &disco_pub[0]);
    struct node_public self;
    char self_key[73];
    engine_fixture_node_key(&priv, &self, self_key);
    fmt(json, sizeof json,
        "{\"Node\":{\"ID\":1,\"Key\":\"%s\",\"Addresses\":[\"100.64.0.1/32\","
        "\"fd7a:115c:a1e0::1/128\"]},\"Peers\":["
        "{\"ID\":2,\"Key\":\"%s\",\"DiscoKey\":\"%s\",\"Addresses\":[\"100.64.0.2/32\"],"
        "\"AllowedIPs\":[\"100.64.0.2/32\"],\"Endpoints\":[\"127.0.0.1:%u\"]},"
        "{\"ID\":3,\"Key\":\"%s\",\"HomeDERP\":1,\"Addresses\":[\"fd7a:115c:a1e0::3/"
        "128\",\"100.64.0.3/32\"],"
        "\"AllowedIPs\":[\"fd7a:115c:a1e0::3/128\",\"100.64.0.3/32\"]},"
        "{\"ID\":4,\"Key\":\"%s\",\"IsWireGuardOnly\":true,\"Addresses\":[\"100.64.0.4/32\"],"
        "\"AllowedIPs\":[\"100.64.0.4/32\"]}]}",
        self_key, key[0], disco, port, key[1], key[2]);
    netmap_fixture(&nm, arena, sizeof arena, json, strlen(json));
    engine_reconfig(&nm, &priv, &(struct ipn_prefs){0});
}
/* PriorityMessageForPeer: from our address of the family of the peer's first address. */
static void priority(void)
{
    static const uint8_t v4[8] = {100, 64, 0, 1, 100, 64, 0, 2};
    uint8_t ip[WG_PRIORITY_SIZE], v6[16] = {0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0, [15] = 1};
    CHECK(engine_test_priority(&peer_pub[0], ip, sizeof ip) == 53);
    CHECK(!memcmp(ip + 12, v4, 8) && ip[9] == PROTO_TSMP && ip[20] == 'a');
    CHECK(!memcmp(ip + 21, magic_disco_public(), 32));
    CHECK(engine_test_priority(&peer_pub[1], ip, sizeof ip) == 73);
    CHECK(!memcmp(ip + 8, v6, 16) && ip[6] == PROTO_TSMP && ip[40] == 'a');
    CHECK(!engine_test_priority(&peer_pub[0], ip, 52));
    CHECK(!engine_test_priority(&peer_pub[2], ip, sizeof ip));
}
/* Deliver, as WireGuard does after decrypting from peer, an advertisement of disco key 1
 * from src. */
static void advertise(unsigned peer, const uint8_t src[4])
{
    static const uint8_t us[4] = {100, 64, 0, 1};
    size_t n = engine_tsmp_disco_key(AF_INET, src, us, &disco_pub[1]);
    uint8_t ip[128];
    memcpy(ip, engine_ip_buffer(), n);
    engine_test_deliver(&peer_pub[peer], ip, n);
}
/* The disco key that opens the CLI ping magicsock sends peer 0's endpoint at fd. */
static int pinged_key(int fd)
{
    uint8_t pkt[512];
    struct disco_shared shared;
    struct disco_msg m;
    magic_ping(&peer_pub[0], 0, NULL, NULL);
    ssize_t n = recv(fd, pkt, sizeof pkt, 0);
    CHECK(n > 0);
    for (int i = 0; i < 2; i++) {
        CHECK(!crypto_box_beforenm(shared.b, magic_disco_public()->b, disco_priv[i]));
        if (!disco_open(&m, pkt, (size_t)n, &shared))
            return i;
    }
    return -1;
}
/* Another peer's session cannot speak for peer 0; peer 0's own session can. */
static void receive(int fd)
{
    static const uint8_t peer0[4] = {100, 64, 0, 2};
    CHECK(pinged_key(fd) == 0);
    advertise(1, peer0);
    CHECK(pinged_key(fd) == 0);
    advertise(0, peer0);
    CHECK(pinged_key(fd) == 1);
}
/* RotateDiscoKey (magicsock.go:1254-1270) replaces our key and the secrets shared under it;
 * peer 0 keeps the key it advertised. */
static void rotate(int fd)
{
    uint8_t old[32];
    memcpy(old, magic_disco_public(), 32);
    CHECK(!magic_debug_action("rotate-disco-key", 0));
    CHECK(memcmp(old, magic_disco_public(), 32) != 0);
    CHECK(pinged_key(fd) == 1);
}
/* The newest packet staged for peer 0, which has no WireGuard keys, and the count in *n. */
static const struct wg_staged *staged(unsigned *n)
{
    return engine_test_staged(&peer_pub[0], n);
}
static void write_ip(int fd, size_t n)
{
    CHECK(write(fd, engine_ip_buffer(), n) == (ssize_t)n);
}
/* tstun drops TSMP read from the TUN (net/tstun/wrap.go:771-776), and the rest of the batch
 * still goes out; the engine's own TSMP ping still leaves. */
static void tun_tsmp(void)
{
    static const uint8_t us[4] = {100, 64, 0, 1}, them[4] = {100, 64, 0, 2};
    uint8_t udp[9] = {0, 1, 0, 2, 0, 9, 0, 0, 'x'}, ping[9] = {'p'};
    int tun[2];
    CHECK(!socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK, 0, tun));
    write_ip(tun[0], engine_tsmp_disco_key(AF_INET, us, them, &disco_pub[1]));
    write_ip(tun[0],
             engine_build_ip(
                 &(struct engine_ip){.family = AF_INET, .src = us, .dst = them, .proto = PROTO_UDP},
                 udp, sizeof udp));
    write_ip(
        tun[0],
        engine_build_ip(
            &(struct engine_ip){.family = AF_INET, .src = us, .dst = them, .proto = PROTO_TSMP},
            ping, sizeof ping));
    udp[8] = 'y';
    size_t n = engine_build_ip(
        &(struct engine_ip){.family = AF_INET, .src = us, .dst = them, .proto = PROTO_UDP}, udp,
        sizeof udp);
    write_ip(tun[0], n);
    uint8_t last[64];
    memcpy(last, engine_ip_buffer(), n);
    unsigned before, after;
    (void)staged(&before);
    device_fd = tun[1];
    CHECK(tun_open(NULL) == tun[1]);
    engine_tun_ready(&(struct loop_fd){.fd = tun[1]}, 0);
    const struct wg_staged *q = staged(&after);
    CHECK(after == before + 2 && q->len == n && !memcmp(q->packet + 16, last, n));
    struct netaddr peer = {.family = AF_INET};
    memcpy(peer.ip, them, 4);
    engine_ping(&nm, &peer, ENGINE_PING_TSMP, 0, engine_fixture_ping_done, NULL);
    q = staged(&after);
    CHECK(after == before + 3 && q->packet[16 + 9] == PROTO_TSMP && q->packet[16 + 20] == 'p');
    engine_ping_cancel(NULL);
    close(tun[0]);
    tun_close();
    device_fd = -1;
}
int main(void)
{
    engine_fixture_init(NULL);
    for (int i = 0; i < 2; i++) {
        disco_priv[i][0] = (uint8_t)(16 + 8 * i);
        crypto_x25519_base(disco_pub[i].b, disco_priv[i]);
    }
    int fd = sock_udp_bind(AF_INET, 0);
    CHECK(fd >= 0);
    struct sockaddr_in a;
    socklen_t len = sizeof a;
    CHECK(!getsockname(fd, (struct sockaddr *)&a, &len));
    struct timeval timeout = {.tv_sec = 1};
    CHECK(!setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout));
    reference_bytes();
    configure(ntohs(a.sin_port));
    priority();
    receive(fd);
    rotate(fd);
    tun_tsmp();
    close(fd);
    engine_close();
    return 0;
}
