/* file cp's progress line on a terminal cuts a long name before a rune the name's end cuts
 * off, instead of spinning on it. */
#define _GNU_SOURCE
#include "../support/check.h"
#include "../support/fake_localapi.h"
#include "../support/scratch.h"
#include "base/fmt.h"
#include "cli/cli.h"
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static const char status[] = "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n"
                             "{\"Self\":{},\"MagicDNSSuffix\":\"ts.net\",\"Peer\":{\"nodekey:b\":"
                             "{\"ID\":\"s1\",\"DNSName\":\"b.ts.net.\",\"Online\":true,"
                             "\"TaildropTarget\":1,\"TailscaleIPs\":[\"100.64.0.2\"]}}}";
static const char ok[] = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";

int main(void)
{
    struct fake_localapi api;
    fake_localapi_open(&api, "cli-file-progress");
    char file[128];
    fmt(file, sizeof file, "%s/f.txt", api.dir);
    write_file(file, "abc");
    /* 37 bytes: 34 ASCII and the first three bytes of a four-byte rune. */
    char name[64] = "--name=";
    memset(name + 7, 'a', 34);
    memcpy(name + 41, "\xf0\x90\x80", 4);
    char *argv[] = {"tailscale", api.flag, "file", "cp", name, file, "b:"};
    int master = posix_openpt(O_RDWR | O_NOCTTY);
    CHECK(master >= 0 && !grantpt(master) && !unlockpt(master));
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (!pid) {
        int slave = open(ptsname(master), O_RDWR | O_NOCTTY);
        CHECK(slave >= 0 && dup2(slave, STDERR_FILENO) == STDERR_FILENO);
        alarm(4); /* a spinning progress line fails the test */
        _exit(cli_main(7, argv));
    }
    CHECK(fake_localapi_answer(&api, "GET /localapi/v0/status ", status));
    CHECK(fake_localapi_answer(&api, "GET /localapi/v0/status ", status));
    while (fake_localapi_answer(&api, NULL, ok)) /* the bus watch and the upload */
        ;
    int code;
    CHECK(waitpid(pid, &code, 0) == pid && WIFEXITED(code) && !WEXITSTATUS(code));
    close(master);
    CHECK(!unlink(file));
    fake_localapi_close(&api);
    return 0;
}
