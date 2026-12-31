/* Shared memory accounting for integration probes. */
#ifndef SUBSCALE_TEST_MEMORY_H
#define SUBSCALE_TEST_MEMORY_H
#include "base/fmt.h"
#include "base/parse.h"
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <unistd.h>

static unsigned test_memory_fields(const char *path, const char *first, const char *second,
                                   uint64_t values[2])
{
    char text[8192];
    int fd = open(path, O_RDONLY);
    if (fd < 0)
        return 0;
    size_t used = 0;
    ssize_t n = 0;
    while (used < sizeof text - 1) {
        n = read(fd, text + used, sizeof text - 1 - used);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            break;
        used += (size_t)n;
    }
    close(fd);
    if (n)
        return 0;
    text[used] = 0;

    const char *keys[] = {first, second};
    unsigned found = 0;
    for (char *line = text, *end; (end = strchr(line, '\n')); line = end + 1) {
        *end = 0;
        for (unsigned i = 0; i < 2; i++) {
            size_t len = strlen(keys[i]);
            if (strncmp(line, keys[i], len))
                continue;
            fd_printf(2, "%s\n", line);
            const char *number = line + len + strspn(line + len, " \t");
            if (!parse_u64(number, strspn(number, "0123456789"), 10, &values[i]))
                found |= 1u << i;
        }
    }
    return found;
}

/* Returns nonzero when the kernel fields are unavailable or over budget. */
static int test_memory_report(void)
{
    uint64_t status[2] = {0}, private[2];
    if (test_memory_fields("/proc/self/status", "VmHWM:", "RssAnon:", status) != 3 ||
        test_memory_fields("/proc/self/smaps_rollup",
                           "Private_Clean:", "Private_Dirty:", private) != 3)
        return 1;
    uint64_t hwm = status[0], anon = status[1];
    return anon > 3072 || hwm > 8192;
}
#endif
