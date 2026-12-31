/* Exercise file get against a LocalAPI with an empty inbox or one that loses a file after
 * listing, and the paths it names. */
#define _GNU_SOURCE
#include "../support/fake_localapi.h"
#include "cli_child.h"
#include <poll.h>
#include <signal.h>
#include <string.h>
#include <strings.h>

/* Runs file get with conflict for an inbox file whose transfer gets response: 200, 500, or 0
 * for a body one byte short. */
static void transfer(const char *conflict, unsigned response)
{
    struct fake_localapi api;
    fake_localapi_open(&api, "file-get");
    char dir[64], path[128], flag[64], out[256];
    scratch_dir(dir, sizeof dir, "file-get-inbox");
    fmt(path, sizeof path, "%s/a.txt", dir);
    write_file(path, "old");
    fmt(flag, sizeof flag, "--conflict=%s", conflict);
    char *args[] = {"tailscale", api.flag, "file", "get", flag, dir};
    struct cli_child cli;
    cli_child_start(&cli, 6, args, 0);
    fake_localapi_reply(&api, NULL, "200 OK", "[{\"Name\":\"a.txt\",\"Size\":3}]");
    if (response == 500)
        fake_localapi_reply(&api, NULL, "500 Internal Server Error", "inbox unavailable");
    else if (response == 200)
        fake_localapi_reply(&api, NULL, "200 OK", "new");
    else
        CHECK(fake_localapi_answer(&api, NULL, "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nnew"));
    if (response == 200)
        fake_localapi_reply(&api, NULL, "204 No Content", "");
    CHECK(cli_child_finish(&cli, out, sizeof out) == (response == 200 ? 0 : 1));
    fake_localapi_close(&api);
    char bytes[8];
    CHECK(read_file(path, bytes, sizeof bytes) == 3);
    /* Overwrite replaces the target before the body arrives, so a truncated transfer leaves
     * what came, as the reference's openFileOrSubstitute and receiveFile do. */
    CHECK_STR(bytes, response != 500 && !strcasecmp(conflict, "overwrite") ? "new" : "old");
    CHECK(!unlink(path));
    if (response == 200 && !strcasecmp(conflict, "rename")) {
        fmt(path, sizeof path, "%s/a (1).txt", dir);
        CHECK(read_file(path, bytes, sizeof bytes) == 3);
        CHECK_STR(bytes, "new");
        CHECK(!unlink(path));
    }
    CHECK(!rmdir(dir)); /* nothing else was written */
}

/* filepath.Join cleans the directory: `file get --verbose dir/` writes and names dir/a.txt. */
static void verbose_clean_path(void)
{
    struct fake_localapi api;
    fake_localapi_open(&api, "file-clean");
    char dir[64], arg[80], path[128], want[160], out[256];
    scratch_dir(dir, sizeof dir, "file-clean-inbox");
    fmt(arg, sizeof arg, "%s/", dir);
    char *args[] = {"tailscale", api.flag, "file", "get", "--verbose", arg};
    struct cli_child cli;
    cli_child_start(&cli, 6, args, CLI_STDOUT);
    fake_localapi_reply(&api, NULL, "200 OK", "[{\"Name\":\"a.txt\",\"Size\":3}]");
    fake_localapi_reply(&api, NULL, "200 OK", "new");
    fake_localapi_reply(&api, NULL, "204 No Content", "");
    CHECK(cli_child_finish(&cli, out, sizeof out) == 0);
    fake_localapi_close(&api);
    fmt(path, sizeof path, "%s/a.txt", dir);
    fmt(want, sizeof want, "wrote a.txt as %s (3 bytes)\nmoved 1/1 files\n", path);
    CHECK_STR(out, want);
    CHECK(!unlink(path) && !rmdir(dir));
}

static void loop_failure(void)
{
    struct fake_localapi api;
    fake_localapi_open(&api, "file-loop");
    char dir[64];
    scratch_dir(dir, sizeof dir, "file-loop-inbox");
    char *args[] = {"tailscale", api.flag, "file", "get", "--loop", dir};
    struct cli_child cli;
    cli_child_start(&cli, 6, args, CLI_STDOUT | CLI_STDERR);
    fake_localapi_reply(&api, NULL, "500 Internal Server Error", "inbox unavailable");
    struct pollfd p = {cli.output, POLLIN, 0};
    int ready = poll(&p, 1, 1000);
    char bytes[256] = "";
    ssize_t n = ready > 0 ? read(cli.output, bytes, sizeof bytes - 1) : 0;
    CHECK(!kill(cli.pid, SIGTERM));
    CHECK(waitpid(cli.pid, NULL, 0) == cli.pid);
    close(cli.output);
    fake_localapi_close(&api);
    CHECK(!rmdir(dir));
    CHECK(n > 0 && strstr(bytes, "500 Internal Server Error: inbox unavailable"));
}

/* An empty inbox lists as null, which is no files: nothing moved and no error. */
static void empty_inbox(void)
{
    struct fake_localapi api;
    fake_localapi_open(&api, "file-empty");
    char dir[64], out[256];
    scratch_dir(dir, sizeof dir, "file-empty-inbox");
    char *args[] = {"tailscale", api.flag, "file", "get", "--verbose", dir};
    struct cli_child cli;
    cli_child_start(&cli, 6, args, CLI_STDOUT | CLI_STDERR);
    fake_localapi_reply(&api, NULL, "200 OK", "null\n");
    CHECK(cli_child_finish(&cli, out, sizeof out) == 0);
    CHECK_STR(out, "moved 0/0 files\n");
    fake_localapi_close(&api);
    CHECK(!rmdir(dir));
}

static void large_inbox(void)
{
    enum {
        FILES = 10000
    };
    char padding[241], name[256], buffer[320], path[280], out[128];
    memset(padding, 'x', sizeof padding - 1);
    padding[sizeof padding - 1] = 0;
    struct fake_localapi api;
    fake_localapi_open(&api, "file-large");
    char *args[] = {"tailscale", api.flag, "file", "get", "/dev/null"};
    struct cli_child cli;
    cli_child_start(&cli, 5, args, CLI_STDERR);
    int listing = fake_localapi_accept(&api, "GET /localapi/v0/files/?waitsec=0 ");
    CHECK(listing >= 0);
    pid_t writer = fork();
    CHECK(writer >= 0);
    if (!writer) {
        static const char head[] = "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n[";
        CHECK(!write_all(listing, head, sizeof head - 1));
        for (unsigned i = 0; i < FILES; i++) {
            size_t n = fmt(buffer, sizeof buffer, "%s{\"Name\":\"%04u%s\",\"Size\":1}",
                           i ? "," : "", i, padding);
            CHECK(!write_all(listing, buffer, n));
        }
        CHECK(!write_all(listing, "]", 1));
        _exit(0);
    }
    close(listing);
    for (unsigned i = 0; i < FILES; i++) {
        fmt(name, sizeof name, "%04u%s", i, padding);
        fmt(path, sizeof path, "DELETE /localapi/v0/files/%s ", name);
        CHECK(fake_localapi_answer(&api, path, "HTTP/1.1 204 No Content\r\n\r\n"));
    }
    int status;
    CHECK(waitpid(writer, &status, 0) == writer && status == 0);
    CHECK(cli_child_finish(&cli, out, sizeof out) == 0);
    fake_localapi_close(&api);
}

/* A target that is not a directory is named as Go's %q quotes it. */
static void not_a_directory(void)
{
    char *args[] = {"tailscale", "file", "get", "no\tsuch dir"};
    struct cli_child cli;
    cli_child_start(&cli, 4, args, CLI_STDERR);
    char out[256];
    CHECK(cli_child_finish(&cli, out, sizeof out) == 1);
    CHECK_STR(out, "\"no\\tsuch dir\" is not a directory\n");
}

int main(void)
{
    not_a_directory();
    empty_inbox();
    large_inbox();
    transfer("overwrite", 500);
    transfer("overwrite", 0);
    transfer("OVERWRITE", 200);
    transfer("ReNaMe", 200);
    verbose_clean_path();
    loop_failure();
    return 0;
}
