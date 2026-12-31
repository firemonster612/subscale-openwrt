/* Start the loopback Taildrive child and write its address to the parent.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "base/fmt.h"
#include "base/go_errno.h"
#include "base/hex.h"
#include "base/log.h"
#include "base/random.h"
#include "drive/drive.h"
#include "drive/drive_internal.h"
#include "drive/drive_lock.h"
#include <errno.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdint.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>
#ifdef __GLIBC__
#include <linux/prctl.h>
#endif

enum {
    DRIVE_BACKLOG = 16
};

static int loopback(struct sockaddr_in *addr)
{
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0)
        return -1;
    *addr = (struct sockaddr_in){.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t n = sizeof *addr;
    if (!bind(fd, (struct sockaddr *)addr, n) && !listen(fd, DRIVE_BACKLOG) &&
        !getsockname(fd, (struct sockaddr *)addr, &n))
        return fd;
    int saved = errno;
    close(fd);
    errno = saved;
    return -1;
}

int drive_serve_main(int argc, char **argv)
{
    if (!argc || argc % 2) {
        log_printf("%s", argc ? "need <sharename> <path> pairs" : "missing shares");
        return 1;
    }
    pid_t parent = getppid();
    if (prctl(PR_SET_PDEATHSIG, (unsigned long)SIGKILL, 0UL, 0UL, 0UL) || getppid() != parent) {
        log_printf("unable to set Taildrive parent death signal");
        return 1;
    }
    struct sockaddr_in addr;
    int fd = loopback(&addr);
    if (fd < 0) {
        log_printf("unable to start Taildrive file server: listen tcp 127.0.0.1:0: %s",
                   go_errno_text(errno));
        return 1;
    }
    /* One counter per argv pair, bounded by the kernel's exec argument limit. */
    unsigned count = (unsigned)argc / 2;
    size_t bytes = count * sizeof(uint64_t);
    uint64_t *generations =
        mmap(NULL, bytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (generations == MAP_FAILED) {
        close(fd);
        log_printf("unable to initialize Taildrive lock counters");
        return 1;
    }
    drive_lock_init(generations, count, (uint64_t)time(NULL));
    uint8_t random[DRIVE_TOKEN_BYTES];
    char token[DRIVE_TOKEN_LEN + 1];
    random_bytes(random, sizeof random);
    hex_encode(token, random, sizeof random);
    char address[DRIVE_TOKEN_LEN + sizeof "|127.0.0.1:65535\n"];
    size_t n =
        fmt(address, sizeof address, "%s|127.0.0.1:%u\n", token, (unsigned)ntohs(addr.sin_port));
    if (write_all(STDOUT_FILENO, address, n)) {
        munmap(generations, bytes);
        close(fd);
        return 1;
    }
    const struct drive_shares shares = {.token = token, .pairs = argv, .count = argc};
    int rc = drive_server(fd, &shares, DRIVE_IDLE_MS);
    munmap(generations, bytes);
    close(fd);
    log_printf("Taildrive file server: %s", go_errno_text(rc));
    return 1;
}
