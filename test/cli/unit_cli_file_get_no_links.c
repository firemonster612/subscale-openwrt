/* tailscale file get into a directory whose filesystem has no hard links (FAT and exFAT, a
 * USB stick on a router), where link(2) fails with EPERM: files arrive as the reference
 * writes them, by creating the target with O_EXCL, and an existing target is refused or
 * renamed around with the reference's messages. */
#define _GNU_SOURCE
#include "../support/fake_localapi.h"
#include "../support/wrap.h"
#include "cli_child.h"
#include <errno.h>
#include <string.h>
#include <unistd.h>

int __wrap_link(const char *from, const char *to)
{
    (void)from;
    (void)to;
    errno = EPERM;
    return -1;
}
WRAP_STUB(link);
int __wrap_linkat(int from_dir, const char *from, int to_dir, const char *to, int flags)
{
    (void)from_dir;
    (void)from;
    (void)to_dir;
    (void)to;
    (void)flags;
    errno = EPERM;
    return -1;
}
WRAP_STUB(linkat);

/* Runs file get with conflict on an inbox holding a.txt ("new"), into dir, and checks that
 * it exits with code; its output goes to out. */
static void get(const char *dir, const char *conflict, int code, char *out, size_t cap)
{
    struct fake_localapi api;
    fake_localapi_open(&api, "file-get-no-links");
    char flag[64];
    fmt(flag, sizeof flag, "--conflict=%s", conflict);
    char *args[] = {"tailscale", api.flag, "file", "get", flag, (char *)dir};
    struct cli_child cli;
    cli_child_start(&cli, 6, args, CLI_STDOUT | CLI_STDERR);
    fake_localapi_reply(&api, NULL, "200 OK", "[{\"Name\":\"a.txt\",\"Size\":3}]");
    fake_localapi_reply(&api, NULL, "200 OK", "new");
    if (!code)
        fake_localapi_reply(&api, NULL, "204 No Content", "");
    CHECK(cli_child_finish(&cli, out, cap) == code);
    fake_localapi_close(&api);
}
static void expect_file(const char *path, const char *text)
{
    char bytes[8];
    CHECK(read_file(path, bytes, sizeof bytes) == strlen(text) && !strcmp(bytes, text));
    CHECK(!unlink(path));
}

int main(void)
{
    char dir[64], target[128], renamed[128], out[512], want[512];
    scratch_dir(dir, sizeof dir, "file-get-fat");
    fmt(target, sizeof target, "%s/a.txt", dir);
    fmt(renamed, sizeof renamed, "%s/a (1).txt", dir);

    get(dir, "skip", 0, out, sizeof out);
    expect_file(target, "new");

    write_file(target, "old");
    get(dir, "rename", 0, out, sizeof out);
    expect_file(renamed, "new");

    get(dir, "skip", 1, out, sizeof out);
    fmt(want, sizeof want, "refusing to overwrite file: open %s: file exists\n", target);
    CHECK(strstr(out, want));
    expect_file(target, "old");
    CHECK(!rmdir(dir)); /* no temporary file was left behind */
    return 0;
}
