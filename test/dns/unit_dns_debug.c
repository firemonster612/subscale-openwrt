/* The OS resolver configuration LocalAPI's DNS status reports, normalized. */
#define _GNU_SOURCE
#include "../support/check.h"
#include "../support/scratch.h"
#include "dns/dns_debug.h"
#include "proto/json_write.h"
#include <fcntl.h>
#include <string.h>
#include <unistd.h>

static void test_dns_status(void)
{
    static const char input[] = "nameserver 2001:0DB8:0:0::0053\nnameserver FE80::53%eth0\n"
                                "search home.example # configured by DHCP\n";
    int fd = open("/etc/resolv.conf", O_WRONLY | O_CREAT | O_TRUNC, 0600);
    CHECK(fd >= 0 && !write_all(fd, input, sizeof input - 1));
    close(fd);
    char out[256];
    struct json_w w;
    json_w_init(&w, out, sizeof out);
    CHECK(!dns_debug_osconfig(&w));
    static const char expected[] = "{\"Nameservers\":[\"2001:db8::53\",\"fe80::53%eth0\"],"
                                   "\"SearchDomains\":[\"home.example\"],\"MatchDomains\":[]}";
    CHECK(!w.overflow && w.len == sizeof expected - 1 && !memcmp(out, expected, w.len));
}

int main(void)
{
    CHECK(scratch_chroot("dns-debug", test_dns_status));
    return 0;
}
