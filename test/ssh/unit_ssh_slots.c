/* A full connection pool makes room for a new peer by closing an unauthenticated
 * connection: one from the source holding the most slots, the oldest of those. Clients
 * that never finish their version line cannot lock everyone else out. */
#define _GNU_SOURCE
#include "../support/loop_drive.h"
#include "conn/conn.h"
#include "ssh/ssh_internal.h"
#include "ssh_fixture.h"
#include <errno.h>
#include <sys/socket.h>

/* Whether the server closed the connection whose client end is fd, after its version. */
static int closed(int fd)
{
    char buf[64];
    ssize_t n;
    while ((n = recv(fd, buf, sizeof buf, MSG_DONTWAIT)) > 0)
        ;
    CHECK(n == 0 || errno == EAGAIN);
    return n == 0;
}
static int stalled(const struct netaddr *src)
{
    int fd[2];
    CHECK(!socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, fd));
    CHECK(send(fd[1], "SSH-2.0-", 8, MSG_NOSIGNAL) == 8);
    CHECK(!conn_adopt(ssh_conn_accept(src, &ssh_test_self), fd[0]));
    loop_drive(10);
    return fd[1];
}
int main(void)
{
    CHECK(!loop_init());
    conn_init("lo");
    ssh_server_init("", "mem:");
    const struct netaddr a = {.family = AF_INET, .ip = {100, 64, 0, 9}, .port = 4000};
    const struct netaddr b = {.family = AF_INET, .ip = {100, 64, 0, 10}, .port = 4000};
    int client[SSH_CONNECTIONS];
    client[0] = stalled(&b);
    for (unsigned i = 1; i < SSH_CONNECTIONS; i++)
        client[i] = stalled(&a);
    loop_drive(200);
    for (unsigned i = 0; i < SSH_CONNECTIONS; i++)
        CHECK(!closed(client[i]));

    /* b's connection is the oldest, but a holds more slots: a's oldest goes. */
    int fd[2];
    CHECK(!socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, fd));
    struct conn *accepted = ssh_conn_accept(&ssh_test_peer, &ssh_test_self);
    CHECK(accepted && !conn_adopt(accepted, fd[0]));
    loop_drive(10);
    CHECK(!closed(client[0]) && closed(client[1]));
    for (unsigned i = 2; i < SSH_CONNECTIONS; i++)
        CHECK(!closed(client[i]));
    return 0;
}
