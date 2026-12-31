/* Check firewall detection and initialization when iptables tools are missing. */
#define _GNU_SOURCE
#include "../support/check.h"
#include "../support/scratch.h"
#include "base/feature.h"
#include "base/fmt.h"
#include "base/netlink.h"
#include "os/netfilter.h"
#include "prefs/netfilter_mode.h"
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

int socket(int family, int type, int protocol)
{
    CHECK(family == AF_NETLINK && type == (SOCK_RAW | SOCK_CLOEXEC));
    CHECK(protocol == NETLINK_NETFILTER);
    errno = EAFNOSUPPORT;
    return -1;
}

static void missing_tools(void)
{
    CHECK(!setenv("PATH", "/proc/self", 1));
    CHECK(!unsetenv("TS_DEBUG_FIREWALL_MODE"));
    int log[2], saved = dup(STDERR_FILENO);
    CHECK(saved >= 0 && !pipe(log) && dup2(log[1], STDERR_FILENO) >= 0);
    close(log[1]);
    CHECK(netfilter_detect("auto", 0) == NETFILTER_IPTABLES);
    CHECK(dup2(saved, STDERR_FILENO) >= 0);
    close(saved);
    static const char want[] =
        "router: detect iptables rule: firewall mode \"iptables\" not supported: "
        "iptables command run fail: exec: \"iptables\": executable file not found in $PATH\n"
        "exec: \"ip6tables\": executable file not found in $PATH\n";
    char got[sizeof want] = "";
    CHECK(read(log[0], got, sizeof got - 1) == sizeof want - 1);
    CHECK_STR(got, want);
    close(log[0]);
}

static void missing_ipv6_wrapper(void)
{
    char dir[256], path[256];
    scratch_dir(dir, sizeof dir, "unit_netfilter_detect");
    CHECK(fmt(path, sizeof path, "%s/iptables", dir) < sizeof path);
    write_file(path, "#!/bin/sh\nexit 0\n");
    CHECK(!chmod(path, 0700));
    CHECK(fmt(path, sizeof path, "%s/ip6tables", dir) < sizeof path);
    write_file(path, "#!/bin/sh\nexit 127\n");
    CHECK(!chmod(path, 0700));
    CHECK(!setenv("PATH", dir, 1));
    CHECK(!setenv("TS_DEBUG_FIREWALL_MODE", "iptables", 1));
    int error = netfilter_init("ts0", 1);
    scratch_remove(dir);
    CHECK(!error && !netfilter_ipv6_available());
}

int main(void)
{
    if (!UTS_HAS_IPTABLES)
        return 0;
    missing_tools();
    missing_ipv6_wrapper();
    return 0;
}
