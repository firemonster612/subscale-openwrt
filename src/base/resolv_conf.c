/* Parse resolv.conf the way the resolver uses it, and reload it when its stat changes. */
#define _GNU_SOURCE
#include "base/resolv_conf.h"
#include "base/ascii.h"
#include "base/dnsmsg.h"
#include "base/line_reader.h"
#include "base/lit.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "base/parse.h"
#include <fcntl.h>
#include <net/if.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <unistd.h>

enum {
    DNS_PORT = 53,
    RECHECK_MS = 5000,
    NDOTS_MAX = 15
};
static struct resolv_conf resolv_conf;
static const char *resolv_conf_path = "/etc/resolv.conf";
static struct {
    int loaded, present;
    struct stat stamp;
    uint64_t last_check;
} resolv_conf_file;

/* An IPv6 interface name or numeric zone as a scope ID. NULL means no zone. */
static int zone_index(const char *zone, uint32_t *out)
{
    uint64_t index;
    if (!zone)
        *out = 0;
    else if (!parse_u64(zone, strlen(zone), 10, &index) && index <= UINT32_MAX)
        *out = (uint32_t)index;
    else {
        uint32_t scope = if_nametoindex(zone);
        if (!scope)
            return -1;
        *out = scope;
    }
    return 0;
}
int resolv_conf_parse_server(const char *text, struct netaddr *addr, uint32_t *scope)
{
    const char *zone;
    if (netaddr_parse_zone(addr, text, &zone) || zone_index(zone, scope))
        return -1;
    addr->port = DNS_PORT;
    return 0;
}
static void nameserver(struct resolv_conf *c, const char *value)
{
    if (!resolv_conf_parse_server(value, &c->servers[c->nservers], &c->scopes[c->nservers]))
        c->nservers++;
}
static void search(struct resolv_conf *c, const char *key, char **save)
{
    char *value;
    c->nsearch = 0;
    while (c->nsearch < RESOLV_CONF_SEARCHES && (value = line_reader_field(NULL, save))) {
        size_t len = strlen(value);
        if (len && value[len - 1] == '.')
            value[--len] = 0;
        if (len && len <= DNSMSG_NAME_MAX)
            memcpy(c->searches[c->nsearch++], value, len + 1);
        if (!strcmp(key, "domain"))
            break;
    }
}
/* options ndots:N, clamped to 0..NDOTS_MAX as glibc does. */
static void ndots(struct resolv_conf *c, const char *s)
{
    int negative = *s == '-';
    unsigned dots = 0;
    if (*s == '-' || *s == '+')
        s++;
    for (; ascii_is_digit(*s); s++) {
        dots = dots * 10 + (unsigned)(*s - '0');
        if (dots > NDOTS_MAX)
            dots = NDOTS_MAX;
    }
    c->ndots = negative ? 0 : dots;
}
static void parse(struct resolv_conf *c, struct line_reader *r)
{
    char buf[LINE_READER_LINE_MAX];
    while (line_reader_next(r, buf)) {
        char *save, *key = line_reader_field(buf, &save), *value;
        if (!key)
            continue;
        if (!strcmp(key, "nameserver")) {
            value = line_reader_field(NULL, &save);
            if (c->nservers < RESOLV_CONF_SERVERS && value)
                nameserver(c, value);
        } else if (!strcmp(key, "search") || !strcmp(key, "domain"))
            search(c, key, &save);
        else if (!strcmp(key, "options")) {
            while ((value = line_reader_field(NULL, &save)))
                if (!strncmp(value, LIT("ndots:")))
                    ndots(c, value + 6);
        }
    }
}
/* The hostname's domain, the search list when resolv.conf gives none. */
static void hostname_domain(struct resolv_conf *c)
{
    struct utsname u;
    if (uname(&u))
        return;
    const char *domain = strchr(u.nodename, '.');
    if (!domain || !domain[1])
        return;
    size_t len = strlen(++domain);
    if (len && domain[len - 1] == '.')
        len--;
    if (len && len <= DNSMSG_NAME_MAX) {
        memcpy(c->searches[0], domain, len);
        c->searches[0][len] = 0;
        c->nsearch = 1;
    }
}
static void load(struct resolv_conf *c)
{
    memset(c, 0, sizeof *c);
    c->ndots = 1;
    struct line_reader r = {.fd = open(resolv_conf_path, O_RDONLY | O_CLOEXEC)};
    if (r.fd >= 0) {
        parse(c, &r);
        close(r.fd);
    }
    if (!c->nservers) {
        c->servers[0] = (struct netaddr){.family = AF_INET, .port = DNS_PORT, .ip = {127, 0, 0, 1}};
        c->servers[1] = (struct netaddr){.family = AF_INET6, .port = DNS_PORT, .ip = {[15] = 1}};
        c->nservers = 2;
    }
    if (!c->nsearch)
        hostname_domain(c);
}
void resolv_conf_set_path(const char *path)
{
    resolv_conf_path = path ? path : "/etc/resolv.conf";
    resolv_conf_file.loaded = 0;
}
static int same_file(const struct stat *a, const struct stat *b)
{
    return a->st_dev == b->st_dev && a->st_ino == b->st_ino && a->st_size == b->st_size &&
        a->st_mtim.tv_sec == b->st_mtim.tv_sec && a->st_mtim.tv_nsec == b->st_mtim.tv_nsec;
}
/* One stat per interval, even on failure. */
const struct resolv_conf *resolv_conf_current(void)
{
    uint64_t now = loop_now();
    if (resolv_conf_file.loaded && now - resolv_conf_file.last_check < RECHECK_MS)
        return &resolv_conf;
    resolv_conf_file.last_check = now;
    struct stat st;
    int exists = stat(resolv_conf_path, &st) == 0;
    if (resolv_conf_file.loaded && exists == resolv_conf_file.present &&
        (!exists || same_file(&st, &resolv_conf_file.stamp)))
        return &resolv_conf;
    resolv_conf_file.present = exists;
    if (exists)
        resolv_conf_file.stamp = st;
    load(&resolv_conf);
    resolv_conf_file.loaded = 1;
    return &resolv_conf;
}
