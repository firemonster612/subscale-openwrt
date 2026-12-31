/* Read the hosts file anew for each lookup, one bounded line at a time. */
#define _POSIX_C_SOURCE 200809L
#include "base/hosts.h"
#include "base/dnsmsg.h"
#include "base/line_reader.h"
#include "base/netaddr.h"
#include "base/resolve_result.h"
#include <fcntl.h>
#include <stddef.h>
#include <string.h>
#include <unistd.h>

static const char *hosts_path = "/etc/hosts";

void hosts_set_path(const char *path)
{
    hosts_path = path ? path : "/etc/hosts";
}
/* Read hosts-file addresses matching a canonical name or alias. */
static int next_address(struct line_reader *r, const char *name, struct netaddr *a)
{
    int dotted = strchr(name, '.') != NULL;
    char buf[LINE_READER_LINE_MAX];
    while (line_reader_next(r, buf)) {
        char *save, *ip = line_reader_field(buf, &save);
        if (!ip)
            continue;
        if (netaddr_parse(a, ip))
            continue;
        char *alias;
        while ((alias = line_reader_field(NULL, &save)))
            /* Go's hosts resolver roots names that already contain a dot. */
            if ((strchr(alias, '.') != NULL) == dotted && dnsmsg_name_equal(alias, name))
                return 1;
    }
    return 0;
}
void hosts_lookup(const char *name, struct resolve_result *r)
{
    struct line_reader file = {.fd = open(hosts_path, O_RDONLY | O_CLOEXEC)};
    if (file.fd < 0)
        return;
    struct netaddr a;
    while (next_address(&file, name, &a))
        resolve_result_add(r, &a);
    close(file.fd);
}

int hosts_only(void)
{
    struct line_reader file = {.fd = open("/etc/nsswitch.conf", O_RDONLY | O_CLOEXEC)};
    if (file.fd < 0)
        return 0;
    char line[LINE_READER_LINE_MAX];
    int only = 0;
    while (line_reader_next(&file, line)) {
        char *colon = strchr(line, ':');
        if (!colon)
            continue;
        *colon = 0;
        char *save, *name = line_reader_field(line, &save);
        if (!name || strcmp(name, "hosts") != 0 || line_reader_field(NULL, &save))
            continue;
        char *source = line_reader_field(colon + 1, &save);
        only = source && !strcmp(source, "files") && !line_reader_field(NULL, &save);
        break;
    }
    close(file.fd);
    return only;
}
