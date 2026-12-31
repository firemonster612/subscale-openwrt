/* Run magicsock alone for `tsharness magiccheck`: argv is a MapResponse JSON
 * file and the node private key in hex. Prints "disco <hex>" and then
 * "derps <n>" on each change; 'q' on stdin exits, with VmHWM on stderr. */
#define _GNU_SOURCE
#include "../support/memory.h"
#include "base/fmt.h"
#include "base/hex.h"
#include "base/log.h"
#include "base/loop.h"
#include "magic/magicsock.h"
#include <fcntl.h>
#include <string.h>
#include <sys/prctl.h>
#include <unistd.h>

static struct netmap nm;
static uint8_t mem[65536], json[16384];
static struct loop_fd input;

static void on_recv(const struct magic_src *s, uint8_t *p, size_t n)
{
    (void)s;
    (void)p;
    (void)n;
}
static void on_endpoints(const struct tailcfg_endpoint *e, size_t n)
{
    (void)e;
    (void)n;
}
static void on_netinfo(const char *j)
{
    (void)j;
}
static void on_derps(unsigned live)
{
    fd_printf(1, "derps %u\n", live);
}
static void on_input(struct loop_fd *f, uint32_t events)
{
    char c;
    (void)events;
    if (read(f->fd, &c, 1) <= 0 || c == 'q')
        loop_stop();
}
static void print_hwm(void)
{
    (void)test_memory_report();
}

int main(int argc, char **argv)
{
    static const struct magic_cb cb = {
        .recv = on_recv, .endpoints = on_endpoints, .netinfo = on_netinfo, .derps = on_derps};
    struct node_private priv;
    char hex[65];
    (void)prctl(PR_SET_THP_DISABLE, 1, 0, 0, 0);
    int fd = argc == 3 ? open(argv[1], O_RDONLY) : -1;
    ssize_t n = fd < 0 ? -1 : read(fd, json, sizeof json);
    if (fd >= 0)
        close(fd);
    if (n <= 0 || strlen(argv[2]) != 64 || hex_decode(priv.b, argv[2], 64))
        return 2;
    netmap_init(&nm, mem, sizeof mem);
    if (netmap_feed(&nm, json, (size_t)n) || netmap_end(&nm) != 1) {
        log_printf("magiccheck: invalid MapResponse");
        return 1;
    }
    if (loop_init() || magic_init(0, &cb))
        return 1;
    hex_encode(hex, magic_disco_public()->b, 32);
    fd_printf(1, "disco %s\n", hex);
    input = (struct loop_fd){.fd = STDIN_FILENO, .events = EPOLLIN, .cb = on_input};
    if (loop_add(&input))
        return 1;
    magic_set_config(&priv, &nm);
    int rc = loop_run();
    magic_close();
    print_hwm();
    return rc ? 1 : 0;
}
