/* A firewall step that fails must not skip the rules after it: with every mangle-table rule
 * refused, as on a kernel without connmark support, the CGNAT anti-spoofing DROP rule is still
 * installed, under iptables and nftables, and turning the firewall off still removes the iptables
 * hooks and chains. */
#define _GNU_SOURCE
#include "../support/check.h"
#include "../support/scratch.h"
#include "base/feature.h"
#include "base/fmt.h"
#include "base/loop.h"
#include "nft_fixture.h"
#include "os/netfilter.h"
#include "prefs/netfilter_mode.h"
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

/* iptables 1.8.7 on a kernel whose mangle table cannot be initialised. */
static const char fake_tool[] =
    "#!/bin/sh\n"
    "printf '%s %s\\n' \"${0##*/}\" \"$*\" >> \"$UTS_NETFILTER_TRANSCRIPT\"\n"
    "case \"$*\" in\n"
    "--version) echo \"${0##*/} v1.8.7 (legacy)\" ;;\n"
    "*'-t mangle'*) echo \"iptables: can't initialize table 'mangle'\" >&2; exit 3 ;;\n"
    "*' -C '*) exit 1 ;;\n"
    "esac\n";

static void read_transcript(const char *path, char *out, size_t cap)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    CHECK(fd >= 0);
    ssize_t n = read(fd, out, cap - 1);
    CHECK(n > 0);
    out[n] = 0;
    CHECK(!close(fd));
}

/* The IPv4 rules in nftables' ts-input chain. */
static size_t nft_input_rules(void)
{
    size_t n = 0;
    for (size_t i = 0; i < nft_fixture_kernel.nrules; i++) {
        const struct nft_fixture_object *o = &nft_fixture_kernel.rules[i].at;
        n += o->family == AF_INET && !strcmp(o->table, "filter") && !strcmp(o->chain, "ts-input");
    }
    return n;
}

static size_t nft_session(const struct netprefix *addr, const char *refuse)
{
    struct netfilter_prefs prefs = {.mode = NETFILTER_ON};
    fmt_copy(prefs.kind, sizeof prefs.kind, "nftables");
    nft_fixture_refuse_table = refuse;
    int error = netfilter_set(&prefs, addr, 1);
    CHECK(refuse ? error != 0 : error == 0);
    size_t n = nft_input_rules();
    nft_fixture_refuse_table = NULL;
    CHECK(!netfilter_close());
    return n;
}

static void iptables_session(const char *dir, const struct netprefix *addr)
{
    char tool[SCRATCH_PATH_MAX], log[SCRATCH_PATH_MAX];
    CHECK(fmt(tool, sizeof tool, "%s/iptables", dir) < sizeof tool);
    write_file(tool, fake_tool);
    CHECK(!chmod(tool, 0700));
    CHECK(!setenv("PATH", dir, 1));
    CHECK(fmt(log, sizeof log, "%s/transcript.log", dir) < sizeof log);
    CHECK(!setenv("UTS_NETFILTER_TRANSCRIPT", log, 1));
    struct netfilter_prefs prefs = {.mode = NETFILTER_ON};
    fmt_copy(prefs.kind, sizeof prefs.kind, "iptables");
    CHECK(netfilter_set(&prefs, addr, 1) != 0); /* the connmark failure is still reported */
    static char text[65536];
    read_transcript(log, text, sizeof text);
    CHECK(strstr(text, "-A ts-input ! -i tailscale0 -s 100.64.0.0/10 -j DROP") != NULL);

    prefs.mode = NETFILTER_OFF;
    CHECK(netfilter_set(&prefs, addr, 1) == 0);
    read_transcript(log, text, sizeof text);
    CHECK(strstr(text, "-D INPUT -j ts-input") != NULL);
    CHECK(strstr(text, "-X ts-input") != NULL);
}

int main(void)
{
    CHECK(!loop_init());
    char dir[SCRATCH_PATH_MAX], path[SCRATCH_PATH_MAX];
    scratch_dir(dir, sizeof dir, "unit_netfilter_failure");
    CHECK(!unsetenv("TS_DEBUG_FIREWALL_MODE"));
    CHECK(fmt(path, sizeof path, "%s/nft.log", dir) < sizeof path);
    nft_fixture_transcript =
        (int)syscall(SYS_openat, AT_FDCWD, path, O_RDWR | O_CREAT | O_APPEND, 0600);
    CHECK(nft_fixture_transcript >= 0);
    CHECK(!netfilter_init("tailscale0", 0));

    static const struct netprefix addr = {.family = AF_INET, .bits = 32, .ip = {100, 64, 0, 1}};
    size_t all = nft_session(&addr, NULL);
    CHECK(all >= 2 && nft_session(&addr, "mangle") == all);
    if (UTS_HAS_IPTABLES)
        iptables_session(dir, &addr);
    scratch_remove(dir);
    return 0;
}
