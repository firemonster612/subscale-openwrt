/* Drive direct-mode resolv.conf watching through real inotify events. */
#define _GNU_SOURCE
#include "../netmap/netmap_fixture.h"
#include "../support/check.h"
#include "../support/clock.h"
#include "../support/scratch.h"
#include "base/fmt.h"
#include "base/log.h"
#include "base/loop.h"
#include "dns/dns_os.h"
#include "dns/dns_os_internal.h"
#include "health/health.h"
#include "health/health_ids.h"
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static const char path[] = "/etc/resolv.conf", alias[] = "/resolv.alias";
static unsigned reapplies;
static void count_reapply(const char *line, size_t n)
{
    static const char marker[] = "dns: resolve.conf was trampled, setting existing config again";
    if (n >= sizeof marker - 1 && !memcmp(line, marker, sizeof marker - 1))
        reapplies++;
}

static void wait_for_reapply(unsigned want)
{
    int64_t deadline = test_clock_real_ns(CLOCK_MONOTONIC) + INT64_C(10000000000);
    /* Process queued inotify events even when the retry budget denies a reapply. */
    do {
        loop_drive(1);
    } while (reapplies < want && test_clock_real_ns(CLOCK_MONOTONIC) < deadline);
    CHECK_INT(reapplies, want);
}

static void overwrite_open(const char *name, unsigned want)
{
    int fd = open(name, O_WRONLY | O_TRUNC);
    static const char update[] = "nameserver 192.0.2.54\n";
    CHECK(fd >= 0 && !write_all(fd, update, sizeof update - 1));
    wait_for_reapply(want);
    close(fd);
}

static int shown(uint64_t bit)
{
    return (health_visible() & bit) != 0;
}

static void test_health(const struct dns_config *regular)
{
    static struct netmap map;
    static uint8_t arena[4096], mem[4096];
    const char json[] = "{\"Node\":{\"ID\":1},\"DNSConfig\":{"
                        "\"Routes\":{\"corp.example.\":[{\"Addr\":\"192.0.2.54\"}]}}}";
    struct dns_config split;
    netmap_fixture(&map, arena, sizeof arena, json, sizeof json - 1);
    CHECK(!dns_config_from_netmap(&split, &map, DNS_ACCEPT_ON, mem, sizeof mem));

    CHECK(!dns_os_set(NULL));
    int fd = open(path, O_WRONLY | O_TRUNC);
    CHECK(fd >= 0);
    CHECK(dns_os_set(&split) == -1 && errno == ENODATA);
    CHECK(shown(HEALTH_BIT(DNS_EMPTY)));
    static const char upstream[] = "nameserver 192.0.2.53\n";
    CHECK(!write_all(fd, upstream, sizeof upstream - 1) && !close(fd));
    CHECK(!dns_os_set(&split) && !shown(HEALTH_BIT(DNS_EMPTY)));

    CHECK(!dns_os_set(NULL));
    CHECK(!rename("/etc", "/hidden"));
    int result = dns_os_set(regular);
    CHECK(!rename("/hidden", "/etc"));
    CHECK(result == -1);
    const char *msg = health_arg(HEALTH_DNS_SET);
    CHECK(shown(HEALTH_BIT(DNS_SET)) && strstr(msg, "atomicWriteFile: open /etc/resolv.conf.") &&
          strstr(msg, ": no such file or directory"));
    CHECK(!dns_os_set(regular) && !shown(HEALTH_BIT(DNS_SET)));
}

static void test_worker_failure(const struct dns_config *config)
{
    static struct netmap map;
    static uint8_t arena[4096];
    const char node[] = "{\"Node\":{\"ID\":1}}";
    netmap_fixture(&map, arena, sizeof arena, node, sizeof node - 1);
    CHECK(!dns_os_set(NULL));
    dns_os_use_config(config);
    CHECK(!rename("/etc", "/hidden"));
    struct timespec failed_at = loop_wall_clock();
    dns_os_reconfig(&map, DNS_ACCEPT_ON);
    test_clock_skip(5000);

    int64_t deadline = test_clock_real_ns(CLOCK_MONOTONIC) + INT64_C(10000000000);
    while (!shown(HEALTH_BIT(DNS_SET)) && test_clock_real_ns(CLOCK_MONOTONIC) < deadline)
        loop_drive(1);
    CHECK(shown(HEALTH_BIT(DNS_SET)));
    const struct gotime *since = health_since(HEALTH_DNS_SET);
    CHECK_INT(since->sec, failed_at.tv_sec + GO_UNIX_OFFSET);
    CHECK_INT(since->nsec, failed_at.tv_nsec);
    CHECK(!rename("/hidden", "/etc"));
    dns_os_use_config(NULL);
}

static void test_retry_budget(void)
{
    for (unsigned i = 0; i < 12; i++) {
        char update[64];
        size_t len = fmt(update, sizeof update, "nameserver 192.0.2.%u\n", 100 + i);
        int fd = open(path, O_WRONLY | O_TRUNC);
        CHECK(fd >= 0 && !write_all(fd, update, len));
        close(fd);
        wait_for_reapply(i < 7 ? 3 + i : i < 11 ? 9 : 10);
        if (i >= 7 && i < 11)
            CHECK(shown(HEALTH_BIT(DNS_OVERWRITTEN)));
        if (i == 11)
            CHECK(!shown(HEALTH_BIT(DNS_OVERWRITTEN)));
        if (i >= 6 && i < 11)
            test_clock_skip(1000);
    }
}

static void test_watch(void)
{
    CHECK(!loop_init());
    static uint8_t mem[512];
    struct dns_config config;
    CHECK(!dns_config_init(&config, mem, sizeof mem));
    config.accept_dns = DNS_ACCEPT_ON;
    CHECK(!dns_config_set_resolver(&config, "192.0.2.53"));
    CHECK(!dns_os_set(&config));

    log_printf_tap(count_reapply);
    overwrite_open(path, 1);
    /* Changing the inode through a name outside /etc only hits its own watch. */
    CHECK(!link(path, alias));
    overwrite_open(alias, 2);
    test_retry_budget();
    test_health(&config);
    test_worker_failure(&config);
    dns_os_close();
}

int main(void)
{
    CHECK(scratch_chroot("dns-watch", test_watch));
    return 0;
}
