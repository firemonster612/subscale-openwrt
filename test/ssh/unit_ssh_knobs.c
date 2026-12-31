/* tailssh's TS_SSH_* knobs: how SSH reads each one at start-up, and what the connection-level
 * ones do on the loop's clock. */
#define _GNU_SOURCE
#include "../support/clock.h"
#include "base/log.h"
#include "base/loop.h"
#include "conn/conn.h"
#include "ssh/ssh_internal.h"
#include "ssh_fixture.h"
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

static const char *const knob_names[] = {
    "TS_SSH_LOGIN_GRACE_TIME",      "TS_SSH_IDLE_TIMEOUT",     "TS_SSH_IO_DRAIN_TIMEOUT",
    "TS_SSH_HUP_ESCALATION",        "TS_SSH_SHUTDOWN_TIMEOUT", "TS_SSH_DISABLE_PTY",
    "TS_SSH_FORWARD_GATEWAY_PORTS", "TS_DEBUG_SSH_VLOG",       "TS_SSH_DISABLE_SFTP",
    "TS_SSH_DISABLE_FORWARDING",    "TS_DEBUG_LOG_SSH"};

static const struct ssh_knobs *read_with(const char *name, const char *value)
{
    for (size_t i = 0; i < sizeof knob_names / sizeof knob_names[0]; i++)
        CHECK(!unsetenv(knob_names[i]));
    if (name)
        CHECK(!setenv(name, value, 1));
    ssh_knobs_init();
    return ssh_knobs();
}
/* listen.go's loginGraceTime and sshIdleTimeout, and tailssh.go's knobDuration. */
static void values(void)
{
    const struct ssh_knobs *k = read_with(NULL, NULL);
    CHECK(k->login_grace_ms == 120000);
    CHECK(k->idle_ms == 0);
    CHECK(k->drain_ms == 30000 && k->hangup_ms == 5000);
    CHECK(!k->disable_pty);
    static const struct {
        const char *value;
        uint64_t grace_ms, idle_ms;
    } either[] = {
        {"90", 90000, 90000}, {"+2", 2000, 2000}, {"1m30s", 90000, 90000}, {"1500us", 2, 2},
        {"0", 120000, 0},     {"-5", 120000, 0},  {"-1s", 120000, 0},      {"", 120000, 0},
        {"soon", 120000, 0},  {"90 ", 120000, 0},
    };
    for (size_t i = 0; i < sizeof either / sizeof either[0]; i++) {
        CHECK(read_with("TS_SSH_LOGIN_GRACE_TIME", either[i].value)->login_grace_ms ==
              either[i].grace_ms);
        CHECK(read_with("TS_SSH_IDLE_TIMEOUT", either[i].value)->idle_ms == either[i].idle_ms);
    }
    CHECK(read_with("TS_SSH_IO_DRAIN_TIMEOUT", "2s")->drain_ms == 2000);
    CHECK(read_with("TS_SSH_IO_DRAIN_TIMEOUT", "0")->drain_ms == 30000);
    CHECK(read_with("TS_SSH_IO_DRAIN_TIMEOUT", "-1s")->drain_ms == 30000);
    CHECK(read_with("TS_SSH_HUP_ESCALATION", "250ms")->hangup_ms == 250);
    CHECK(read_with("TS_SSH_DISABLE_PTY", "1")->disable_pty);
    CHECK(!read_with("TS_SSH_DISABLE_PTY", "false")->disable_pty);
    /* Read only to exit on an invalid value: ours has no counterpart of what they tune. */
    (void)read_with("TS_SSH_FORWARD_GATEWAY_PORTS", "true");
    (void)read_with("TS_SSH_SHUTDOWN_TIMEOUT", "1m");
    (void)read_with("TS_DEBUG_SSH_VLOG", "1");
    (void)read_with("TS_SSH_DISABLE_SFTP", "true");
    (void)read_with("TS_SSH_DISABLE_FORWARDING", "t");
    (void)read_with("TS_DEBUG_LOG_SSH", "true");
}
/* envknob's RegisterBool and RegisterDuration: an invalid value logs and exits 1. */
static void invalid(const char *name, const char *value, const char *line)
{
    int out[2];
    CHECK(!pipe(out));
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (!pid) {
        dup2(out[1], 2);
        read_with(name, value);
        _exit(0);
    }
    close(out[1]);
    char text[256];
    ssize_t n = read(out[0], text, sizeof text - 1);
    close(out[0]);
    int status = 0;
    CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 1);
    CHECK(n > 0);
    text[n] = 0;
    CHECK(strstr(text, line) != NULL);
}

static char logged[512];
static void capture(const char *line, size_t n)
{
    size_t at = strlen(logged);
    if (n < sizeof logged - at) {
        memcpy(logged + at, line, n);
        logged[at + n] = 0;
    }
}
/* A connection accepted from ssh_test_peer, its client end returned. */
static int accept_one(void)
{
    int fd[2];
    CHECK(!socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, fd));
    CHECK(!conn_adopt(ssh_conn_accept(&ssh_test_peer, &ssh_test_self), fd[0]));
    return fd[1];
}
/* Whether the server closed the client's connection, after reading what it sent. */
static int closed(int client)
{
    char buf[256];
    ssize_t n;
    while ((n = recv(client, buf, sizeof buf, MSG_DONTWAIT)) > 0)
        ;
    return n == 0;
}
/* tailssh.go's armLoginGrace: closed at the grace, with the reference's line. */
static void login_grace(void)
{
    read_with("TS_SSH_LOGIN_GRACE_TIME", "3");
    int client = accept_one();
    log_printf_tap(capture);
    loop_drive(2990);
    CHECK(!closed(client) && !*logged);
    loop_drive(20);
    CHECK(closed(client));
    log_printf_tap(NULL);
    static const char line[] = ": ssh: login grace period expired before authentication "
                               "completed; closing connection\n";
    /* "ssh-conn-", the accept time as 20060102T150405, "-" and ten hex digits. */
    CHECK(!strncmp(logged, "ssh-conn-", 9) && logged[17] == 'T' && logged[24] == '-');
    CHECK(strspn(logged + 25, "0123456789abcdef") == 10 && !strcmp(logged + 35, line));
    close(client);
}
/* gliderssh's IdleTimeout: each read or write starts the timeout again. */
static void idle(void)
{
    read_with("TS_SSH_IDLE_TIMEOUT", "1s");
    int client = accept_one();
    loop_drive(900);
    CHECK(!closed(client));
    CHECK(send(client, "SSH-2.0-", 8, MSG_NOSIGNAL) == 8);
    loop_drive(900);
    CHECK(!closed(client));
    loop_drive(200);
    CHECK(closed(client));
    close(client);
}
int main(void)
{
    values();
    invalid("TS_SSH_IO_DRAIN_TIMEOUT", "1x",
            "invalid duration environment variable TS_SSH_IO_DRAIN_TIMEOUT value \"1x\"");
    invalid("TS_SSH_HUP_ESCALATION", "5",
            "invalid duration environment variable TS_SSH_HUP_ESCALATION value \"5\"");
    invalid("TS_DEBUG_SSH_VLOG", "yes",
            "invalid boolean environment variable TS_DEBUG_SSH_VLOG value \"yes\"");
    invalid("TS_SSH_DISABLE_SFTP", "on",
            "invalid boolean environment variable TS_SSH_DISABLE_SFTP value \"on\"");
    invalid("TS_SSH_DISABLE_FORWARDING", "2",
            "invalid boolean environment variable TS_SSH_DISABLE_FORWARDING value \"2\"");
    invalid("TS_SSH_DISABLE_PTY", "maybe",
            "invalid boolean environment variable TS_SSH_DISABLE_PTY value \"maybe\"");
    invalid("TS_SSH_FORWARD_GATEWAY_PORTS", "2",
            "invalid boolean environment variable TS_SSH_FORWARD_GATEWAY_PORTS value \"2\"");
    invalid("TS_SSH_SHUTDOWN_TIMEOUT", "10",
            "invalid duration environment variable TS_SSH_SHUTDOWN_TIMEOUT value \"10\"");
    invalid("TS_DEBUG_LOG_SSH", "on",
            "invalid boolean environment variable TS_DEBUG_LOG_SSH value \"on\"");
    CHECK(!loop_init());
    conn_init("lo");
    login_grace();
    idle();
    fd_printf(1, "sizeof ssh_knobs=%zu\n", sizeof(struct ssh_knobs));
    return 0;
}
