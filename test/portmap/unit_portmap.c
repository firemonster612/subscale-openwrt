/* Drive the NAT-PMP and PCP mapper through its diagnostic interface against an in-process
 * gateway: the packets it sends, the replies it accepts, its trace lines and how it stops. */
#define _GNU_SOURCE
#include "../support/check.h"
#include "../support/clock.h"
#include "base/bytes.h"
#include "base/fmt.h"
#include "base/hex.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "portmap/portmap.h"
#include <errno.h>
#include <netinet/in.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>

enum {
    LOCAL_PORT = 41641,
    PXP = 5351,
    SENT_MAX = 16
};
static const uint8_t gateway_ip[4] = {192, 168, 1, 1}, self_ip[4] = {192, 168, 1, 2};

/* The mapper's UDP socket is one end of a datagram pair; the test is the gateway at the other. */
static int gateway = -1;
static uint16_t reply_port = PXP;
static struct {
    uint16_t port;
    size_t n;
    uint8_t b[64];
} sent[SENT_MAX];
static unsigned nsent;

int socket(int family, int type, int protocol)
{
    if (family != AF_INET || (type & 0xf) != SOCK_DGRAM)
        return (int)syscall(SYS_socket, family, type, protocol);
    int pair[2];
    CHECK(!socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, pair));
    if (gateway >= 0)
        close(gateway);
    gateway = pair[1];
    return pair[0];
}
int bind(int fd, const struct sockaddr *addr, socklen_t len)
{
    if (addr->sa_family == AF_INET)
        return 0;
    return (int)syscall(SYS_bind, fd, addr, len);
}
ssize_t sendto(int fd, const void *data, size_t n, int flags, const struct sockaddr *addr,
               socklen_t len)
{
    if (!addr || addr->sa_family != AF_INET)
        return (ssize_t)syscall(SYS_sendto, fd, data, n, flags, addr, len);
    const struct sockaddr_in *to = (const void *)addr;
    CHECK(!memcmp(&to->sin_addr, gateway_ip, 4));
    CHECK(nsent < SENT_MAX && n <= sizeof sent[0].b);
    sent[nsent].port = ntohs(to->sin_port);
    sent[nsent].n = n;
    memcpy(sent[nsent++].b, data, n);
    return (ssize_t)n;
}
ssize_t recvfrom(int fd, void *buf, size_t n, int flags, struct sockaddr *src, socklen_t *len)
{
    ssize_t got = (ssize_t)syscall(SYS_recvfrom, fd, buf, n, flags, NULL, NULL);
    if (got >= 0 && src) {
        struct sockaddr_in from = {.sin_family = AF_INET, .sin_port = htons(reply_port)};
        memcpy(&from.sin_addr, gateway_ip, 4);
        memcpy(src, &from, sizeof from);
        *len = sizeof from;
    }
    return got;
}

static char log_text[8192];
static size_t log_len;
static int probed = -1, mapped_error = -1, mapped_calls;
static struct portmap_probe probe_result;
static struct netaddr external;
static const char *stop_on; /* stop the mapper from inside the log line containing this */

static void on_log(void *ctx, const char *text, size_t n)
{
    (void)ctx;
    CHECK(log_len + n < sizeof log_text);
    memcpy(log_text + log_len, text, n);
    log_len += n;
    log_text[log_len] = 0;
    if (stop_on && strstr(log_text, stop_on)) {
        stop_on = NULL;
        portmap_diagnostic_stop(NULL);
    }
}
static void on_probe(void *ctx, int error, struct portmap_probe result)
{
    (void)ctx;
    probed = error;
    probe_result = result;
}
static void on_mapped(void *ctx, int error, const struct netaddr *address)
{
    (void)ctx;
    mapped_error = error;
    mapped_calls++;
    external = address ? *address : (struct netaddr){0};
}

static void start(void)
{
    static struct portmap_diagnostic options = {
        .protocols = PORTMAP_PMP | PORTMAP_PCP,
        .log = on_log,
        .probe = on_probe,
        .mapped = on_mapped,
    };
    options.gateway = (struct netaddr){.family = AF_INET};
    memcpy(options.gateway.ip, gateway_ip, 4);
    options.self = (struct netaddr){.family = AF_INET};
    memcpy(options.self.ip, self_ip, 4);
    nsent = 0;
    log_len = 0;
    log_text[0] = 0;
    probed = mapped_error = -1;
    mapped_calls = 0;
    reply_port = PXP;
    CHECK(!portmap_diagnostic_start(LOCAL_PORT, &options));
}
static void reply(const uint8_t *b, size_t n)
{
    CHECK_INT(send(gateway, b, n, 0), n);
    loop_drive(1);
}
static void stop(void)
{
    portmap_diagnostic_stop(NULL);
    loop_drive(1);
    CHECK_INT(mapped_error, ECANCELED);
}

/* Discovery sends a NAT-PMP address request, then a PCP ANNOUNCE naming our address. */
static void check_probes(void)
{
    static const uint8_t pmp[2], pcp[24] = {2, [18] = 255, 255, 192, 168, 1, 2};
    CHECK_INT(nsent, 2);
    CHECK_INT(sent[0].port, PXP);
    CHECK_INT(sent[0].n, sizeof pmp);
    CHECK(!memcmp(sent[0].b, pmp, sizeof pmp));
    CHECK_INT(sent[1].port, PXP);
    CHECK_INT(sent[1].n, sizeof pcp);
    CHECK(!memcmp(sent[1].b, pcp, sizeof pcp));
}
static void announce_reply(uint32_t epoch)
{
    uint8_t b[24] = {2, 128};
    put_be32(b + 8, epoch);
    reply(b, sizeof b);
}
/* A PCP MAP request for LOCAL_PORT suggesting port, with its nonce copied to nonce. */
static void check_pcp_map(unsigned i, uint32_t lifetime, uint16_t port, uint8_t nonce[12])
{
    CHECK_INT(sent[i].port, PXP);
    CHECK_INT(sent[i].n, 60);
    const uint8_t *b = sent[i].b;
    CHECK_INT(b[0], 2);
    CHECK_INT(b[1], 1);
    CHECK_INT(be32(b + 4), lifetime);
    CHECK_INT(b[18], 255);
    CHECK_INT(b[19], 255);
    CHECK(!memcmp(b + 20, self_ip, 4));
    CHECK_INT(b[36], IPPROTO_UDP);
    CHECK_INT(be16(b + 40), LOCAL_PORT);
    CHECK_INT(be16(b + 42), port);
    CHECK_INT(b[54], 255);
    CHECK_INT(b[55], 255);
    static const uint8_t zero[60];
    CHECK(!memcmp(b + 2, zero, 2) && !memcmp(b + 8, zero, 10) && !memcmp(b + 37, zero, 3) &&
          !memcmp(b + 44, zero, 10) && !memcmp(b + 56, zero, 4));
    memcpy(nonce, b + 24, 12);
}
static void map_reply(const uint8_t nonce[12], uint8_t result, uint32_t lifetime)
{
    uint8_t b[60] = {2, 129, 0, result};
    put_be32(b + 4, lifetime);
    put_be32(b + 8, 9);
    memcpy(b + 24, nonce, 12);
    b[36] = IPPROTO_UDP;
    put_be16(b + 40, LOCAL_PORT);
    put_be16(b + 42, 5000);
    b[54] = b[55] = 255;
    memcpy(b + 56, (const uint8_t[]){1, 2, 3, 4}, 4);
    reply(b, sizeof b);
}
static void check_external(void)
{
    char text[NETADDR_PORT_TEXT_MAX];
    netaddr_format_port(&external, text, sizeof text);
    CHECK_STR(text, "1.2.3.4:5000");
}

static void test_pcp_map_renew_and_release(void)
{
    start();
    check_probes();
    announce_reply(7);
    CHECK(strstr(log_text, "portmapper: [v1] Got PCP response: epoch: 7\n"));
    loop_drive(250);
    CHECK_INT(probed, 0);
    CHECK(probe_result.protocols == PORTMAP_PCP);
    CHECK_INT(nsent, 3);
    uint8_t nonce[12];
    check_pcp_map(2, 7200, 0, nonce);

    uint8_t wrong[12];
    memcpy(wrong, nonce, sizeof wrong);
    wrong[0] ^= 1;
    map_reply(wrong, 0, 7200);
    CHECK_INT(mapped_calls, 0);
    map_reply(nonce, 0, 7200);
    CHECK_INT(mapped_error, 0);
    check_external();
    char hex[25], line[160];
    hex_encode(hex, nonce, sizeof nonce);
    fmt(line, sizeof line, ", nonce:%s}\n", hex);
    CHECK(strstr(log_text, line));
    CHECK(strstr(log_text,
                 " external=1.2.3.4:5000 type=pcp mapping=pcpMapping{gw:192.168.1.1:5351, "
                 "external:1.2.3.4:5000, internal:192.168.1.2:41641, renewAfter:"));

    /* Renewal at half the lifetime probes again and keeps the nonce and the port. */
    nsent = 0;
    loop_drive(3600 * 1000);
    check_probes();
    announce_reply(10);
    loop_drive(250);
    uint8_t renewed[12];
    check_pcp_map(2, 7200, 5000, renewed);
    CHECK(!memcmp(renewed, nonce, sizeof nonce));
    map_reply(nonce, 0, 7200);
    CHECK_INT(mapped_calls, 2);

    nsent = 0;
    stop();
    CHECK(strstr(log_text, "portmapper: releasing pcp mapping\n"));
    CHECK_INT(nsent, 1);
    uint8_t released[12];
    check_pcp_map(0, 0, 0, released);
    CHECK(!memcmp(released, nonce, sizeof nonce));
}

static void test_pcp_error_result(void)
{
    start();
    announce_reply(7);
    loop_drive(250);
    uint8_t nonce[12];
    check_pcp_map(2, 7200, 0, nonce);
    map_reply(nonce, 2, 0); /* NOT_AUTHORIZED */
    CHECK_INT(mapped_error, ENOENT);
    stop();
}

static void test_pmp_map(void)
{
    start();
    uint8_t address[12] = {0, 128};
    put_be32(address + 4, 3);
    memcpy(address + 8, (const uint8_t[]){1, 2, 3, 4}, 4);
    reply(address, sizeof address);
    CHECK(strstr(log_text, "portmapper: [v1] Got PMP response; IP: 1.2.3.4, epoch: 3\n"));
    loop_drive(250);
    CHECK((probe_result.protocols & (PORTMAP_PMP | PORTMAP_PCP)) == PORTMAP_PMP);
    CHECK_INT(nsent, 3);
    uint8_t request[12] = {0, 1};
    put_be16(request + 4, LOCAL_PORT);
    put_be32(request + 8, 7200);
    CHECK_INT(sent[2].n, sizeof request);
    CHECK(!memcmp(sent[2].b, request, sizeof request));

    uint8_t mapping[16] = {0, 129};
    put_be32(mapping + 4, 3);
    put_be16(mapping + 8, LOCAL_PORT);
    put_be16(mapping + 10, 5000);
    put_be32(mapping + 12, 7200);
    reply(mapping, sizeof mapping);
    CHECK_INT(mapped_error, 0);
    check_external();
    CHECK(strstr(log_text,
                 " type=pmp mapping=pmpMapping{gw:192.168.1.1:5351, "
                 "external:1.2.3.4:5000, internal:192.168.1.2:41641, renewAfter:"));
    CHECK(strstr(log_text, ", epoch:3}\n"));

    nsent = 0;
    stop();
    uint8_t release[12] = {0, 1};
    put_be16(release + 4, LOCAL_PORT);
    put_be16(release + 6, 5000);
    CHECK_INT(nsent, 1);
    CHECK_INT(sent[0].n, sizeof release);
    CHECK(!memcmp(sent[0].b, release, sizeof release));
}

/* Without a NAT-PMP or PCP answer, and with UPnP off, the attempt fails and retries later. */
static void test_no_gateway_service(void)
{
    start();
    reply((const uint8_t[]){0, 128, 0, 1}, 4); /* short: ignored */
    loop_drive(250);
    CHECK_INT(probed, 0);
    CHECK(!(probe_result.protocols & (PORTMAP_PMP | PORTMAP_PCP)));
    CHECK_INT(mapped_error, ENOENT);
    CHECK_INT(nsent, 2);
    loop_drive(5000);
    CHECK_INT(nsent, 4); /* the retry probes again */
    stop();
}

/* A renewal that fails keeps the live lease without a callback until the lease expires,
 * which withdraws it; stop still releases the expired mapping. */
static void test_failed_renewal_keeps_lease(void)
{
    start();
    announce_reply(7);
    loop_drive(250);
    uint8_t nonce[12];
    check_pcp_map(2, 7200, 0, nonce);
    map_reply(nonce, 0, 10); /* renewed after 5 s, expiring after 10 s */
    CHECK_INT(mapped_error, 0);
    loop_drive(9900); /* the renewal's probe and map request go unanswered */
    CHECK_INT(mapped_calls, 1);
    loop_drive(100);
    CHECK_INT(mapped_calls, 2);
    CHECK_INT(mapped_error, ENETRESET);
    stop();
    CHECK(strstr(log_text, "portmapper: releasing pcp mapping\n"));
}

/* A subscriber may stop the mapper from its log callback: nothing more goes on the wire for
 * the attempt in progress, and the stop completes on the next loop pass. */
static void test_stop_from_probe_trace(void)
{
    start();
    stop_on = "Got PCP response";
    announce_reply(7);
    CHECK_INT(mapped_calls, 1);
    CHECK_INT(mapped_error, ECANCELED);
    CHECK_INT(probed, ECANCELED);
    loop_drive(1000);
    CHECK_INT(nsent, 2);
    CHECK_INT(mapped_calls, 1);
}

static void test_stop_from_mapping_trace(void)
{
    start();
    announce_reply(7);
    loop_drive(250);
    uint8_t nonce[12];
    check_pcp_map(2, 7200, 0, nonce);
    stop_on = "successfully obtained mapping";
    map_reply(nonce, 0, 7200);
    CHECK_INT(mapped_calls, 1);
    CHECK_INT(mapped_error, ECANCELED);
    CHECK(strstr(log_text, "portmapper: releasing pcp mapping\n"));
    CHECK_INT(nsent, 4);
    uint8_t released[12];
    check_pcp_map(3, 0, 0, released);
    loop_drive(1000);
    CHECK_INT(nsent, 4);
}

int main(void)
{
    CHECK(!loop_init());
    test_pcp_map_renew_and_release();
    test_pcp_error_result();
    test_pmp_map();
    test_no_gateway_service();
    test_failed_renewal_keeps_lease();
    test_stop_from_probe_trace();
    test_stop_from_mapping_trace();
    return 0;
}
