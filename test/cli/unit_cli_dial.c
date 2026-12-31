/* Open a TCP connection to localhost and detect a refused connection. */
#include "../support/check.h"
#include "../support/listener.h"
#include "base/netaddr.h"
#include "cli/cli_dial.h"
#include "cli/cli_poll.h"
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

int main(void)
{
    struct netaddr target = listener_loopback(AF_INET);
    int server = listener_open(&target, 0);
    int fd;
    CHECK(!cli_tcp_connect(&target, -1, &fd) && fd >= 0);
    close(fd);
    close(server);
    CHECK(cli_tcp_connect(&target, 1000, &fd) == ECONNREFUSED);
    if (fd >= 0)
        close(fd);
    return 0;
}
