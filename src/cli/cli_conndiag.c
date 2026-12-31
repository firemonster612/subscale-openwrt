/* Find a running tailscaled process by scanning /proc. */
#define _GNU_SOURCE
#include "cli/cli_conndiag.h"
#include "base/ascii.h"
#include "base/fmt.h"
#include <dirent.h>
#include <fcntl.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

int cli_tailscaled_exists(void)
{
    DIR *dir = opendir("/proc");
    if (!dir)
        return 0;
    struct dirent *entry;
    int found = 0;
    while (!found && (entry = readdir(dir))) {
        if (!ascii_is_digit((unsigned char)entry->d_name[0]))
            continue;
        char path[sizeof "/proc/2147483647/comm"];
        fmt(path, sizeof path, "/proc/%s/comm", entry->d_name);
        int fd = open(path, O_RDONLY | O_CLOEXEC);
        if (fd < 0)
            continue;
        char name[sizeof "tailscaled"] = {0};
        ssize_t n = read(fd, name, sizeof name - 1);
        close(fd);
        if (n == sizeof name - 1) {
            ascii_lower_in_place(name);
            found = !strcmp(name, "tailscaled");
        }
    }
    closedir(dir);
    return found;
}
