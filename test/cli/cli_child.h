/* cli_main in a child process with its output captured, so the test can answer the CLI's
 * LocalAPI requests (test/support/fake_localapi.h) while it runs. */
#ifndef SUBSCALE_TEST_CLI_CHILD_H
#define SUBSCALE_TEST_CLI_CHILD_H
#include "../support/check.h"
#include "cli/cli.h"
#include <stddef.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

/* Which of the child's streams go to the captured output. */
enum {
    CLI_STDOUT = 1,
    CLI_STDERR = 2
};
struct cli_child {
    pid_t pid;
    int output; /* the read end of the captured streams */
};
static inline void cli_child_start(struct cli_child *c, int argc, char **argv, int streams)
{
    int fds[2];
    CHECK(!pipe(fds));
    c->pid = fork();
    CHECK(c->pid >= 0);
    if (!c->pid) {
        alarm(10); /* a CLI stuck on its LocalAPI fails the test instead of hanging it */
        close(fds[0]);
        CHECK(!(streams & CLI_STDOUT) || dup2(fds[1], STDOUT_FILENO) == STDOUT_FILENO);
        CHECK(!(streams & CLI_STDERR) || dup2(fds[1], STDERR_FILENO) == STDERR_FILENO);
        close(fds[1]);
        _exit(cli_main(argc, argv));
    }
    close(fds[1]);
    c->output = fds[0];
}
/* Reads the captured output to EOF into out, NUL-terminated, and returns the exit code. */
static inline int cli_child_finish(struct cli_child *c, char *out, size_t cap)
{
    size_t used = 0;
    ssize_t n;
    while ((n = read(c->output, out + used, cap - used - 1)) > 0)
        used += (size_t)n;
    CHECK(!n && used < cap - 1);
    out[used] = 0;
    close(c->output);
    int status;
    CHECK(waitpid(c->pid, &status, 0) == c->pid && WIFEXITED(status));
    return WEXITSTATUS(status);
}
/* Runs the CLI to completion: its captured output into out, and its exit code. */
static inline int cli_run(int argc, char **argv, int streams, char *out, size_t cap)
{
    struct cli_child c;
    cli_child_start(&c, argc, argv, streams);
    return cli_child_finish(&c, out, cap);
}
#endif
