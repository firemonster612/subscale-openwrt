/* Pin every nf_tables request, iptables command and log line the router's firewall sends
 * through its mode, address, port and option changes, against a fake nf_tables kernel and fake
 * iptables tools, so a restructuring of the firewall must keep them byte for byte. */
#define _GNU_SOURCE
#include "../support/check.h"
#include "../support/scratch.h"
#include "base/feature.h"
#include "base/fmt.h"
#include "base/log.h"
#include "base/loop.h"
#include "nft_fixture.h"
#include "os/netfilter.h"
#include "prefs/netfilter_mode.h"
#include <fcntl.h>
#include <stdint.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <unistd.h>

static void tap(const char *line, size_t n)
{
    nft_fixture_record(line, n);
}

/* Fake iptables and ip6tables that record their arguments: version 1.8.7, so commands take
 * --wait and existence checks use -C; only a loopback accept rule exists; ts-forward lists
 * the accept rule the stateful rule goes before. */
static const char fake_tool[] =
    "#!/bin/sh\n"
    "printf '%s %s\\n' \"${0##*/}\" \"$*\" >> \"$UTS_NETFILTER_TRANSCRIPT\"\n"
    "case \"$*\" in\n"
    "--version) echo \"${0##*/} v1.8.7 (legacy)\" ;;\n"
    "*' -C '*' -i lo '*) ;;\n"
    "*' -C '*) exit 1 ;;\n"
    "*'-S ts-forward'*) echo '-N ts-forward'; echo '-A ts-forward -o tailscale0 -j ACCEPT' ;;\n"
    "esac\n";

static void install_tools(const char *dir)
{
    static const char *const tools[] = {"iptables", "ip6tables"};
    char path[SCRATCH_PATH_MAX];
    for (size_t i = 0; i < 2; i++) {
        CHECK(fmt(path, sizeof path, "%s/%s", dir, tools[i]) < sizeof path);
        write_file(path, fake_tool);
        CHECK(!chmod(path, 0700));
    }
    CHECK(!setenv("PATH", dir, 1));
}

/* Send what follows to the file name in dir, which a failed pin leaves there to compare. */
static void start_transcript(const char *dir, const char *name)
{
    char path[SCRATCH_PATH_MAX];
    CHECK(fmt(path, sizeof path, "%s/%s", dir, name) < sizeof path);
    nft_fixture_transcript =
        (int)syscall(SYS_openat, AT_FDCWD, path, O_RDWR | O_CREAT | O_APPEND, 0600);
    CHECK(nft_fixture_transcript >= 0 && !setenv("UTS_NETFILTER_TRANSCRIPT", path, 1));
}
/* FNV-1a over the transcript, as the router pin hashes its requests. */
static uint64_t finish_transcript(void)
{
    uint64_t hash = 14695981039346656037u;
    uint8_t chunk[4096];
    ssize_t n;
    CHECK(lseek(nft_fixture_transcript, 0, SEEK_SET) == 0);
    while ((n = read(nft_fixture_transcript, chunk, sizeof chunk)) > 0)
        for (ssize_t i = 0; i < n; i++)
            hash = (hash ^ chunk[i]) * 1099511628211u;
    CHECK(n == 0 && !close(nft_fixture_transcript));
    return hash;
}

static void set(struct netfilter_prefs *prefs, const struct netprefix *addrs, size_t n)
{
    char line[32];
    nft_fixture_record(line, fmt(line, sizeof line, "set -> %d\n", netfilter_set(prefs, addrs, n)));
}

/* Every transition a router makes: on with every option, an address change, nodivert, back
 * on with the other options, a port change, off, on again, then close. */
static void session(const char *kind)
{
    static const struct netprefix addrs[] = {
        {.family = AF_INET, .bits = 32, .ip = {100, 64, 0, 1}},
        {.family = AF_INET6, .bits = 128, .ip = {0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0, [15] = 1}},
        {.family = AF_INET, .bits = 32, .ip = {100, 64, 0, 2}},
    };
    struct netfilter_prefs prefs = {
        .mode = NETFILTER_ON, .snat_subnet_routes = 1, .stateful_filtering = 1};
    fmt_copy(prefs.kind, sizeof prefs.kind, kind);
    netfilter_ports(41641, 41642);
    set(&prefs, addrs, 2);
    set(&prefs, addrs + 1, 2);
    prefs.mode = NETFILTER_NODIVERT;
    set(&prefs, addrs + 1, 2);
    prefs = (struct netfilter_prefs){.mode = NETFILTER_ON, .remove_cgnat_drop_rule = 1};
    fmt_copy(prefs.kind, sizeof prefs.kind, kind);
    set(&prefs, addrs, 1);
    netfilter_ports(41643, 0);
    prefs.mode = NETFILTER_OFF;
    set(&prefs, addrs, 1);
    prefs.mode = NETFILTER_ON;
    set(&prefs, addrs, 3);
    char line[32];
    nft_fixture_record(line, fmt(line, sizeof line, "close -> %d\n", netfilter_close()));
}

int main(void)
{
    CHECK(!loop_init());
    char dir[SCRATCH_PATH_MAX];
    scratch_dir(dir, sizeof dir, "unit_router_netfilter");
    CHECK(!unsetenv("TS_DEBUG_FIREWALL_MODE"));
    install_tools(dir);
    log_printf_tap(tap);
    start_transcript(dir, "init.log");
    CHECK(!netfilter_init("tailscale0", 1));
    (void)finish_transcript();

    start_transcript(dir, "nftables.log");
    session("nftables");
    uint64_t nft = finish_transcript();
    fd_printf(2, "netfilter nftables request hash %016llx\n", (unsigned long long)nft);
#if __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
    /* The netlink message and attribute headers in the transcript are native-order. */
    CHECK(nft == 0x7c514013f7779a91u);
#else
    CHECK(nft == 0xb3d6f96f0cbce121u);
#endif
    if (UTS_HAS_IPTABLES) {
        start_transcript(dir, "iptables.log");
        CHECK(netfilter_detect("auto", 1) == NETFILTER_NFTABLES);
        session("iptables");
        netfilter_cleanup();
        uint64_t ipt = finish_transcript();
        fd_printf(2, "netfilter iptables request hash %016llx\n", (unsigned long long)ipt);
#if __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
        CHECK(ipt == 0x01d8cf66f556249eu);
#else
        CHECK(ipt == 0xcbd1dab44d408eeeu);
#endif
    }
    log_printf_tap(NULL);
    scratch_remove(dir);
    return 0;
}
