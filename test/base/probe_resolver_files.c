#define _GNU_SOURCE
/* Drive the system resolver's file loaders against disposable fixtures. */
#include "../support/probe_io.h"
#include "../support/scratch.h"
#include "base/fmt.h"
#include "base/hosts.h"
#include "base/resolv_conf.h"
#include <unistd.h>

static int fixture(const struct probe_req *r, char *path, size_t cap)
{
    size_t len;
    const uint8_t *input = probe_field(r, "hex", &len);
    if (!input)
        return -1;
    int fd = scratch_file(path, cap, "cprobe-resolver");
    ssize_t written = write(fd, input, len);
    int status = close(fd);
    if (written == (ssize_t)len && !status)
        return 0;
    unlink(path);
    return -1;
}

static size_t append_addresses(char *out, size_t cap, const struct netaddr *addresses, unsigned n)
{
    size_t len = 0;
    for (unsigned i = 0; i < n; i++) {
        char text[NETADDR_TEXT_MAX];
        if (netaddr_format(&addresses[i], text, sizeof text))
            break;
        size_t added = fmt(out + len, cap - len, "%s\n", text);
        if (added >= cap - len)
            break;
        len += added;
    }
    return len;
}

void probe_hosts_file(const struct probe_req *r)
{
    char path[512], name[DNSMSG_NAME_MAX + 1];
    if (!probe_text(r, "domain", name, sizeof name) || fixture(r, path, sizeof path)) {
        probe_err("fixture");
        return;
    }
    struct resolve_result result = {0};
    hosts_set_path(path);
    hosts_lookup(name, &result);
    hosts_set_path(NULL);
    unlink(path);
    char out[2 * RESOLVE_ADDRS * NETADDR_TEXT_MAX];
    size_t len = append_addresses(out, sizeof out, result.v4, result.n4);
    len += append_addresses(out + len, sizeof out - len, result.v6, result.n6);
    probe_hex((const uint8_t *)out, len);
}

void probe_resolv_conf(const struct probe_req *r)
{
    char path[512];
    if (fixture(r, path, sizeof path)) {
        probe_err("fixture");
        return;
    }
    resolv_conf_set_path(path);
    const struct resolv_conf *c = resolv_conf_current();
    resolv_conf_set_path(NULL);
    unlink(path);
    char out[RESOLV_CONF_SERVERS * (NETADDR_PORT_TEXT_MAX + 11) +
             RESOLV_CONF_SEARCHES * (DNSMSG_NAME_MAX + 1) + 1];
    size_t len = 0;
    for (unsigned i = 0; i < c->nservers; i++) {
        char server[NETADDR_PORT_TEXT_MAX];
        netaddr_format_port(&c->servers[i], server, sizeof server);
        len += fmt(out + len, sizeof out - len, "%s %u\n", server, c->scopes[i]);
    }
    for (unsigned i = 0; i < c->nsearch; i++)
        len += fmt(out + len, sizeof out - len, "%s\n", c->searches[i]);
    probe_hex((const uint8_t *)out, len);
}
