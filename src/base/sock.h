/* Nonblocking Linux sockets, without name service. */
#ifndef SUBSCALE_SOCK_H
#define SUBSCALE_SOCK_H
#include "base/netaddr.h"
#include <netinet/in.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>
union sockaddr_inet {
    struct sockaddr sa;
    struct sockaddr_in v4;
    struct sockaddr_in6 v6;
};
/* The socket address for a's IP and port; returns its length. */
socklen_t netaddr_sockaddr(const struct netaddr *a, union sockaddr_inet *out);
/* The inverse: an AF_INET or AF_INET6 socket address as IP and port. */
struct netaddr netaddr_from_sockaddr(const union sockaddr_inet *a);
/* tsconst.LinuxBypassMark and its mask: the router's policy rules send packets
 * with this fwmark to the main table, past Tailscale's routes. Go's netns marks
 * the daemon's own transport (magicsock, DERP, control, port mapping, bootstrap
 * DNS) this way; DNS forwarding stays unmarked, so it follows Tailscale's routes
 * as Go's UserDial does. */
enum {
    SOCK_BYPASS_MARK = 0x80000,
    SOCK_BYPASS_MASK = 0xff0000
};
enum {
    SOCK_RX_SIZE = 2048
};
/* Loop-owned scratch for copying WireGuard packets that arrive in read-only buffers.
 * A borrower is done with it before its loop callback returns. */
uint8_t *sock_rx_borrow(void);
/* TCP fds are nonblocking, close-on-exec and have TCP_NODELAY. Connect may be pending. */
int sock_tcp_connect(const struct sockaddr *addr, socklen_t len);
/* sock_tcp_connect with SOCK_BYPASS_MARK set before connecting, when the process may. */
int sock_tcp_connect_bypass(const struct sockaddr *addr, socklen_t len);
int sock_tcp_accept(int listener, union sockaddr_inet *peer);
/* Returns SO_ERROR (0 on success), or errno if getsockopt fails. */
int sock_connect_result(int fd);
int sock_udp_bind(int family, uint16_t port);
/* sock_udp_bind for the daemon's own UDP transport (magicsock, the peer relay server):
 * SOCK_BYPASS_MARK, 1 MiB buffers, and the port the kernel bound in *bound. */
int sock_udp_open(int family, uint16_t port, uint16_t *bound);
struct sockaddr_un;
/* A Unix socket name starting with @ is in Linux's abstract namespace: no file, and one
 * byte longer than a path may be. SOCK_UNIX_PATH_MAX holds either with its NUL. */
enum {
    SOCK_UNIX_PATH_MAX = 109
};
static inline int sock_unix_abstract(const char *path)
{
    return path[0] == '@';
}
/* Build a Unix address for a path or an @ name. Zero on error. */
socklen_t sock_unix_address(struct sockaddr_un *addr, const char *path);
int sock_unix_listen(const char *path);
int sock_unix_connect(const char *path);
/* SO_MARK; it needs CAP_NET_ADMIN, so callers may ignore failure as Go does without root. */
int sock_set_mark(int fd, uint32_t mark);
#endif
