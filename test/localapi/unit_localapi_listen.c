/* A listen failure removes only the socket path this call bound. */
#define _GNU_SOURCE
#include "../support/check.h"
#include "../support/scratch.h"
#include "base/sock.h"
#include "localapi/localapi.h"
#include <errno.h>
#include <unistd.h>

int main(void)
{
    char dir[SOCK_UNIX_PATH_MAX], path[SOCK_UNIX_PATH_MAX];
    scratch_unused_file(dir, path, sizeof path, "localapi-listen");

    /* Without an event loop, epoll_ctl fails with EBADF after bind. */
    CHECK(localapi_listen(path) == -1 && errno == EBADF);
    CHECK(access(path, F_OK) == -1 && errno == ENOENT);

    write_file(path, "keep");
    CHECK(localapi_listen(path) == -1 && errno == EEXIST);
    scratch_check_file(path, "keep");
    scratch_remove(dir);
    return 0;
}
