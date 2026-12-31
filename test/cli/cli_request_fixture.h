/* Run a CLI command against a fake daemon and verify the request heads it sends. */
#ifndef SUBSCALE_TEST_CLI_REQUEST_FIXTURE_H
#define SUBSCALE_TEST_CLI_REQUEST_FIXTURE_H
#include "../support/fake_localapi.h"
#include "cli_child.h"
#include "tailcfg/tailcfg.h"
#include <fcntl.h>

#define CLI_REQUEST_CAP "Tailscale-Cap: " TS_CAP_VERSION "\r\n"
#define CLI_REQUEST_HOST "Host: local-tailscaled.sock\r\n"
#define CLI_REQUEST_EMPTY "Content-Length: 0\r\n\r\n"
#define CLI_REQUEST_REPLY(status, body) \
    "HTTP/1.1 " status "\r\nContent-Length: " #body "\r\nConnection: close\r\n\r\n"
static const char cli_request_ok_empty[] =
    "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
static const char cli_request_no_content[] = "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n";
/* One request the CLI must send, exactly, and the reply it gets. */
struct cli_request_exchange {
    const char *head, *reply;
};
/* Runs tailscale <args> against a fake daemon that must receive each of x's request heads in
 * order and answers each with its reply. The command must then exit with code, having printed
 * output on stdout and stderr together. */
static inline void cli_request_run(const char *name, char **args,
                                   const struct cli_request_exchange *x, int code,
                                   const char *output)
{
    struct fake_localapi api;
    fake_localapi_open(&api, name);
    int argc = 0;
    char *argv[16] = {"tailscale", api.flag};
    while (args[argc]) {
        argv[argc + 2] = args[argc];
        argc++;
    }
    struct cli_child cli;
    cli_child_start(&cli, argc + 2, argv, CLI_STDOUT | CLI_STDERR);
    for (; x->head; x++)
        CHECK(fake_localapi_answer(&api, x->head, x->reply));
    char out[4096];
    int got = cli_child_finish(&cli, out, sizeof out);
    fake_localapi_close(&api);
    CHECK_STR(out, output);
    CHECK(got == code);
}
#define CLI_REQUEST_ARGS(...) ((char *[]){__VA_ARGS__, NULL})
#define CLI_REQUEST_SEQ(...) ((const struct cli_request_exchange[]){__VA_ARGS__, {0}})
#define CLI_REQUEST_X(head, reply) {head, reply}

static inline void cli_request_empty_stdin(void)
{
    int fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
    CHECK(fd >= 0 && dup2(fd, STDIN_FILENO) == STDIN_FILENO);
    CHECK(!close(fd));
}
#endif
