/* metrics write publishes the LocalAPI's metrics atomically at mode 0644, whatever the umask,
 * and names the path it could not use. */
#define _GNU_SOURCE
#include "../support/fake_localapi.h"
#include "cli_child.h"
#include <fcntl.h>
#include <string.h>
#include <sys/stat.h>

static const char metrics[] = "# TYPE m counter\nm 1\n";

/* Runs `tailscale metrics write path` against one metrics reply; returns its exit code and
 * leaves its stderr in err. */
static int metrics_write(const char *path, char *err, size_t cap)
{
    struct fake_localapi api;
    fake_localapi_open(&api, "cli-metrics-api");
    char *argv[] = {"tailscale", api.flag, "metrics", "write", (char *)path};
    struct cli_child cli;
    cli_child_start(&cli, 5, argv, CLI_STDERR);
    fake_localapi_reply(&api, "GET /localapi/v0/usermetrics ", "200 OK", metrics);
    int code = cli_child_finish(&cli, err, cap);
    fake_localapi_close(&api);
    return code;
}

int main(void)
{
    char dir[96], path[160], err[512], want[512];
    scratch_dir(dir, sizeof dir, "cli-metrics");

    fmt(path, sizeof path, "%s/metrics.prom", dir);
    mode_t mask = umask(0277);
    CHECK(!metrics_write(path, err, sizeof err) && !*err);
    umask(mask);
    struct stat st;
    CHECK(!stat(path, &st) && (st.st_mode & 0777) == 0644);
    char body[sizeof metrics] = "";
    int fd = open(path, O_RDONLY);
    CHECK(fd >= 0 && read(fd, body, sizeof body) == sizeof metrics - 1);
    CHECK(!memcmp(body, metrics, sizeof metrics - 1));
    close(fd);
    CHECK(!unlink(path));

    fmt(path, sizeof path, "%s/folder", dir);
    CHECK(!mkdir(path, 0700));
    CHECK(metrics_write(path, err, sizeof err) == 1);
    fmt(want, sizeof want, "%s already exists and is not a regular file\n", path);
    CHECK_STR(err, want);
    CHECK(!rmdir(path));

    /* The temporary file's name is the path, ".tmp" and 16 random hex digits. */
    fmt(path, sizeof path, "%s/missing/metrics.prom", dir);
    CHECK(metrics_write(path, err, sizeof err) == 1);
    size_t prefix = fmt(want, sizeof want, "open %s.tmp", path);
    CHECK(!strncmp(err, want, prefix));
    CHECK(strspn(err + prefix, "0123456789abcdef") == 16);
    CHECK_STR(err + prefix + 16, ": no such file or directory\n");
    CHECK(!rmdir(dir));
    return 0;
}
