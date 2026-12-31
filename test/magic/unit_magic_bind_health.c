/* An IPv4 transport bind warns only after all port choices fail. */
#include "../support/check.h"
#include "../support/wrap.h"
#include "base/loop.h"
#include "base/sock.h"
#include "health/health.h"
#include "magic/magic_internal.h"
#include "magic/magic_net_internal.h"
#include <errno.h>
#include <netinet/in.h>
#include <stdint.h>

static unsigned blocked;

int __real_sock_udp_open(int family, uint16_t port, uint16_t *bound_port);
int __wrap_sock_udp_open(int family, uint16_t port, uint16_t *bound_port)
{
    if (family == AF_INET && blocked) {
        blocked--;
        errno = EADDRINUSE;
        return -1;
    }
    return __real_sock_udp_open(family, port, bound_port);
}
WRAP_STUB(sock_udp_open);

int main(void)
{
    if (!MAGIC_UDP_ENABLED)
        return 0;
    CHECK(!loop_init());
    blocked = 1;
    CHECK(!magic_socket_open(48001));
    CHECK(!blocked && !health_visible());

    blocked = 3;
    magic_socket_rebind();
    CHECK(health_visible() & HEALTH_BIT(UDP_BIND));
    blocked = 0;
    magic_socket_rebind();
    CHECK(!health_visible());
    magic_socket_close_all();
    return 0;
}
