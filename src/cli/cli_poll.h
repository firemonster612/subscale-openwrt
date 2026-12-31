/* poll(2) for the CLI, and waits on its sockets. clang-tidy's include-cleaner, run against
 * glibc, wants glibc's own <sys/poll.h> named for poll; musl has only <poll.h>. */
#ifndef SUBSCALE_CLI_POLL_H
#define SUBSCALE_CLI_POLL_H
#ifdef __GLIBC__
#include <sys/poll.h> // IWYU pragma: export
#else
#include <poll.h> // IWYU pragma: export
#endif
struct netaddr;

/* Waits up to timeout_ms (-1: no limit) for poll(2) events on fd. Returns 0 when fd is
 * ready, else an errno value: ETIMEDOUT when the wait ran out. */
int cli_poll(int fd, short events, int timeout_ms);
/* Open a TCP socket and wait for its connection. Returns 0 or errno. The caller owns
 * *fd when it is nonnegative, including when waiting failed. */
int cli_tcp_connect(const struct netaddr *addr, int timeout_ms, int *fd);
#endif
