/* Exercise SSH child start, exit reporting, descriptor inheritance and teardown, through
 * exec requests on a logged-in session and what the client receives. */
#define _GNU_SOURCE
#include "../support/loop_drive.h"
#include "../support/syscall_wrap.h"
#include "../support/wrap.h"
#include "base/bytes.h"
#include "base/fmt.h"
#include "base/log.h"
#include "base/loop.h"
#include "conn/conn.h"
#include "proto/ssh_wire.h"
#include "ssh/ssh_internal.h"
#include "ssh/ssh_server.h"
#include "ssh/ssh_session_internal.h"
#include "ssh/ssh_testing.h"
#include "ssh_fixture.h"
#include <errno.h>
#include <fcntl.h>
#include <pwd.h>
#include <signal.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static int no_close_range;

static long test_syscall(long number, const long a[6])
{
    if (number == SYS_close_range && no_close_range) {
        errno = ENOSYS;
        return -1;
    }
    return test_syscall_real(number, a);
}

/* QEMU cross units execute the host shell, whose path differs from firmware passwd. The
 * user named gone has been deleted since it logged in. */
static const char *gone;
int __wrap_getpwnam_r(const char *name, struct passwd *user, char *buffer, size_t n,
                      struct passwd **result)
{
    (void)buffer;
    (void)n;
    if (gone && !strcmp(name, gone)) {
        *result = NULL;
        return 0;
    }
    *user = (struct passwd){.pw_name = (char *)name,
                            .pw_uid = geteuid(),
                            .pw_gid = getegid(),
                            .pw_dir = "/",
                            .pw_shell = "/bin/sh"};
    *result = user;
    return 0;
}
WRAP_STUB(getpwnam_r);
/* Set to make the next pipe2 fail, as it does when the process is out of descriptors. */
static int no_pipe;
int __real_pipe2(int fds[2], int flags);
int __wrap_pipe2(int fds[2], int flags)
{
    if (no_pipe) {
        errno = EMFILE;
        return -1;
    }
    return __real_pipe2(fds, flags);
}
WRAP_STUB(pipe2);
static struct ssh_conn conn;
static struct ssh_test_client client;
static char user[64];
/* What the daemon logged while capture was the log tap. */
static char logged[4096];
static size_t logged_n;
static void capture(const char *line, size_t n)
{
    CHECK(n < sizeof logged - logged_n);
    memcpy(logged + logged_n, line, n);
    logged_n += n;
    logged[logged_n] = 0;
}
/* The ID tailssh gives a connection ("ssh-conn-") or session ("sess-"): the prefix, the UTC
 * time as 20060102T150405, "-" and ten hex digits. Its length, or 0 when id is not one. */
static size_t log_id(const char *id, const char *prefix)
{
    size_t n = strlen(prefix);
    if (strncmp(id, prefix, n) || strspn(id + n, "0123456789") != 8 || id[n + 8] != 'T' ||
        strspn(id + n + 9, "0123456789") != 6 || id[n + 15] != '-' ||
        strspn(id + n + 16, "0123456789abcdef") != 10)
        return 0;
    return n + 26;
}
/* Whether the daemon logged line, after a session's "ssh-session(sess-...): " prefix. */
static int session_logged(const char *line)
{
    for (const char *p = logged; (p = strstr(p, "ssh-session(")) != NULL; p++)
        if (log_id(p + 12, "sess-") == 31 && !strncmp(p + 43, "): ", 3) &&
            !strncmp(p + 46, line, strlen(line)) && p[46 + strlen(line)] == '\n')
            return 1;
    return 0;
}
/* A session channel on a connection logged in as the test's own user under a rule whose
 * action has the members action_extra after "accept". */
static struct ssh_chan *session(const char *action_extra)
{
    CHECK(!loop_init());
    conn_init("lo");
    ssh_server_init("", "mem:");
    const struct passwd *pw = getpwuid(geteuid());
    CHECK(pw);
    fmt_copy(user, sizeof user, pw->pw_name);
    char rule[256];
    fmt(rule, sizeof rule, "\"sshUsers\":{\"*\":\"%s\"},\"action\":{\"accept\":true%s}", user,
        action_extra);
    ssh_test_policy(rule);
    ssh_test_authed(&conn, &client, user);
    return ssh_test_channel(&conn, &client, SSH_CHANNEL_WINDOW, SSH_CHANNEL_PACKET);
}
/* The client asks ch for an 80x24 xterm PTY, and the server agrees. */
static void pty(struct ssh_chan *ch)
{
    uint8_t data[128];
    struct ssh_writer w = {data, 0, sizeof data};
    CHECK(!ssh_conn_text(&w, "pty-req"));
    w.p[w.n++] = 1;
    CHECK(!ssh_conn_text(&w, "xterm") && !ssh_wire_put_u32(&w, 80) && !ssh_wire_put_u32(&w, 24) &&
          !ssh_wire_put_u32(&w, 0) && !ssh_wire_put_u32(&w, 0) && !ssh_conn_text(&w, ""));
    CHECK(!ssh_session_request(ch, (struct ssh_slice){data, w.n}));
    ssh_test_expect(&conn, &client, SSH_MSG_CHANNEL_SUCCESS);
}
/* The client asks ch to run command, and the server agrees. */
static void exec(struct ssh_chan *ch, const char *command)
{
    uint8_t data[256];
    struct ssh_writer w = {data, 0, sizeof data};
    CHECK(!ssh_conn_text(&w, "exec"));
    w.p[w.n++] = 1;
    CHECK(!ssh_conn_text(&w, command));
    CHECK(!ssh_session_request(ch, (struct ssh_slice){data, w.n}));
    ssh_test_expect(&conn, &client, SSH_MSG_CHANNEL_SUCCESS);
}
/* Drive the loop and the channels as the connection's I/O does, the client reading what
 * the server sends, until a packet of message arrives: its payload. */
static struct ssh_slice await(enum ssh_msg message)
{
    for (unsigned ms = 0; ms < 5000; ms++) {
        CHECK(!ssh_chan_pump(&conn));
        struct ssh_slice p;
        while ((p = ssh_test_receive(&conn, &client)).n)
            if (p.p[0] == message)
                return p;
        loop_drive(1);
    }
    CHECK(!"the awaited message arrived");
    return (struct ssh_slice){0};
}
/* The data of the next CHANNEL_DATA the client receives, as text. */
static void output(char *text, size_t cap)
{
    struct ssh_slice body = await(SSH_MSG_CHANNEL_DATA), data;
    body.p += 5; /* the message and the recipient channel */
    body.n -= 5;
    CHECK(!ssh_wire_string(&body, &data) && data.n < cap);
    memcpy(text, data.p, data.n);
    text[data.n] = 0;
}
/* The status in the exit-status request the client receives. */
static uint32_t exit_status(void)
{
    struct ssh_slice p = await(SSH_MSG_CHANNEL_REQUEST);
    CHECK(p.n >= 5 && memmem(p.p, p.n, "exit-status", 11));
    return be32(p.p + p.n - 4);
}
static void descriptors(void)
{
    int fd = open("/dev/null", O_RDONLY);
    CHECK(fd >= 0 && dup2(fd, 99) == 99);
    close(fd);
    struct ssh_chan *ch = session("");
    exec(ch, "if test -r /proc/self/fd/99; then echo leaked; else echo closed; fi");
    char text[32];
    output(text, sizeof text);
    ssh_child_close(ch);
    close(99);
    CHECK_STR(text, "closed\n");
}
static pid_t descendant;
static int descendant_status;
static int descendant_reaped(void)
{
    return waitpid(descendant, &descendant_status, WNOHANG) == descendant;
}
static void descendants(int duration)
{
    struct ssh_chan *ch = session(duration ? ",\"sessionDuration\":100000000" : "");
    CHECK(!prctl(PR_SET_CHILD_SUBREAPER, 1));
    exec(ch, "sleep 60 & echo $!; wait");
    char text[32];
    output(text, sizeof text);
    descendant = (pid_t)strtol(text, NULL, 10);
    CHECK(descendant > 0);
    if (!duration)
        ssh_child_close(ch);
    loop_drive_until(descendant_reaped, 3000);
    ssh_child_close(ch);
    int status = descendant_status;
    CHECK(WIFSIGNALED(status));
    CHECK(WTERMSIG(status) == SIGKILL || (duration && WTERMSIG(status) == SIGHUP));
}
static void command_exit(const char *command, unsigned code)
{
    struct ssh_chan *ch = session("");
    exec(ch, command);
    CHECK(exit_status() == code);
    ssh_child_close(ch);
}
/* tailssh's newSSHSession: each session gets its own ID, which its connection logs under
 * the connection's one ID. */
static void session_ids(void)
{
    struct ssh_chan *ch = session("");
    log_printf_tap(capture);
    for (unsigned i = 0; i < SSH_SESSIONS; i++) {
        if (i)
            ch = ssh_test_channel(&conn, &client, SSH_CHANNEL_WINDOW, SSH_CHANNEL_PACKET);
        exec(ch, "exit 0");
        CHECK(exit_status() == 0);
        ssh_child_close(ch);
        ssh_test_drain(&conn, &client);
    }
    log_printf_tap(NULL);
    const char *first = strstr(logged, ": starting session: ");
    const char *second = first ? strstr(first + 1, ": starting session: ") : NULL;
    CHECK(second && first - logged >= 35);
    first -= 35;
    second -= 35;
    CHECK(log_id(first, "ssh-conn-") == 35 && !memcmp(first, second, 35));
    CHECK(log_id(first + 55, "sess-") == 31 && log_id(second + 55, "sess-") == 31);
    CHECK(memcmp(first + 55, second + 55, 31) && first[86] == '\n' && second[86] == '\n');
}
/* The logged-in user is deleted before the exec: the client is told and the session ends. */
static void missing_user(void)
{
    struct ssh_chan *ch = session("");
    gone = user;
    exec(ch, "exit 0");
    struct ssh_slice p = await(SSH_MSG_CHANNEL_EXTENDED_DATA);
    const char revoked[] = "tailscale: access revoked\r\n";
    CHECK(memmem(p.p, p.n, revoked, sizeof revoked - 1) && exit_status() == 255);
    ssh_child_close(ch);
}
/* The child's pipes cannot be made: as when the reference's launchProcess fails, the
 * session ends with exit status 1 and sends no text. */
static void pipe_failure(void)
{
    struct ssh_chan *ch = session("");
    no_pipe = 1;
    log_printf_tap(capture);
    exec(ch, "echo ran");
    CHECK(ch->send_window == SSH_CHANNEL_WINDOW && exit_status() == 1);
    ssh_child_close(ch);
    log_printf_tap(NULL);
    CHECK(session_logged("start failed: pipe2: too many open files"));
}
/* TS_SSH_DISABLE_PTY (incubator.go's launchProcess): a PTY session ends with exit status 1
 * and no output, and a session without one still runs. */
static void disabled_pty(void)
{
    CHECK(!setenv("TS_SSH_DISABLE_PTY", "true", 1));
    struct ssh_chan *ch = session("");
    pty(ch);
    log_printf_tap(capture);
    exec(ch, "echo ran");
    CHECK(exit_status() == 1);
    ssh_child_close(ch);
    log_printf_tap(NULL);
    CHECK(session_logged("pty support disabled by envknob"));
    CHECK(session_logged("start failed: pty support disabled by envknob"));
    ssh_test_drain(&conn, &client);
    ch = ssh_test_channel(&conn, &client, SSH_CHANNEL_WINDOW, SSH_CHANNEL_PACKET);
    exec(ch, "exit 7");
    CHECK(exit_status() == 7);
    ssh_child_close(ch);
}
/* user_unix.go's defaultPathForUser: TAILSCALE_SSH_DEFAULT_PATH with the user's home and
 * name expanded, and an empty PATH when an unknown @{...} is left. */
static void default_path(int unknown)
{
    CHECK(!setenv("TAILSCALE_SSH_DEFAULT_PATH",
                  unknown ? "/bin:@{HOME" : "@{HOME}bin:/x/@{PAM_USER}@{HOME}", 1));
    struct ssh_chan *ch = session("");
    exec(ch, "echo \"[$PATH]\"");
    char text[128], want[128];
    output(text, sizeof text);
    ssh_child_close(ch);
    fmt(want, sizeof want, unknown ? "[]\n" : "[/bin:/x/%s/]\n", user);
    CHECK_STR(text, want);
}
/* The channel the lifecycle cases wait on, and what they wait for. */
static struct ssh_chan *watched;
static int watched_exited(void)
{
    return watched->phase == SSH_CHAN_EXITED;
}
static int watched_drained(void)
{
    return watched->output.fd < 0 && watched->error.fd < 0;
}
/* TS_SSH_IO_DRAIN_TIMEOUT: a background job keeps the output open after the shell exits,
 * and the server stops waiting for it at the knob's time, not the default 30 s. */
static void drain(void)
{
    CHECK(!setenv("TS_SSH_IO_DRAIN_TIMEOUT", "300ms", 1));
    struct ssh_chan *ch = watched = session("");
    exec(ch, "sleep 60 & exit 0");
    loop_drive_until(watched_exited, 3000);
    loop_drive(100);
    CHECK(!watched_drained());
    loop_drive_until(watched_drained, 1000);
    ssh_child_close(ch);
}
/* The client sends ch a message with no body after its recipient channel. */
static int client_message(struct ssh_chan *ch, enum ssh_msg message)
{
    uint8_t body[4];
    put_be32(body, (uint32_t)(ch - conn.channels));
    return ssh_chan_packet(&conn, message, (struct ssh_slice){body, sizeof body});
}
/* The client closes ch: it is free, and the server answered with its own CLOSE unless it
 * had sent one already. */
static void client_close(struct ssh_chan *ch, int answered)
{
    CHECK(!client_message(ch, SSH_MSG_CHANNEL_CLOSE) && ch->phase == SSH_CHAN_FREE);
    if (answered)
        ssh_test_expect(&conn, &client, SSH_MSG_CHANNEL_CLOSE);
    CHECK(!ssh_test_receive(&conn, &client).n);
}
/* A session driven to target through the requests, child exits and pumps that reach it in
 * use, then closed by the client: together the cases take every step enum ssh_chan_phase
 * lists. EOF_SENT lasts only while a key exchange holds back the CLOSE after it. */
static void lifecycle(enum ssh_chan_phase target)
{
    struct ssh_chan *ch = watched = session("");
    CHECK(ch->phase == SSH_CHAN_OPEN);
    if (target == SSH_CHAN_OPEN) {
        client_close(ch, 1);
        return;
    }
    /* The shell exits at once; its background cat keeps the output open until input ends.
     * An asynchronous list's stdin is /dev/null, so cat reads the session's from fd 3. */
    exec(ch, target == SSH_CHAN_STARTED ? "cat" : "exec 3<&0; cat <&3 &");
    CHECK(ch->phase == SSH_CHAN_STARTED);
    if (target == SSH_CHAN_STARTED) {
        client_close(ch, 1);
        return;
    }
    loop_drive_until(watched_exited, 3000);
    if (target == SSH_CHAN_EXITED) {
        client_close(ch, 1);
        return;
    }
    CHECK(!ssh_chan_pump(&conn) && ch->phase == SSH_CHAN_STATUS_SENT);
    CHECK(exit_status() == 0);
    if (target == SSH_CHAN_STATUS_SENT) {
        client_close(ch, 1);
        return;
    }
    CHECK(!client_message(ch, SSH_MSG_CHANNEL_EOF));
    loop_drive_until(watched_drained, 3000);
    conn.write_bytes = (UINT64_C(1) << 30) - 1; /* the next packet starts a key exchange */
    CHECK(!ssh_chan_pump(&conn) && ch->phase == SSH_CHAN_EOF_SENT);
    ssh_test_expect(&conn, &client, SSH_MSG_CHANNEL_EOF);
    ssh_test_expect(&conn, &client, SSH_MSG_KEXINIT);
    conn.write_bytes = 0;
    ssh_test_keyed(&conn, ssh_test_key);
    ssh_wire_newkeys(&client.in, ssh_test_key);
    if (target == SSH_CHAN_EOF_SENT) {
        client_close(ch, 1);
        return;
    }
    CHECK(!ssh_chan_pump(&conn) && ch->phase == SSH_CHAN_CLOSED);
    ssh_test_expect(&conn, &client, SSH_MSG_CHANNEL_CLOSE);
    client_close(ch, 0);
}
int main(void)
{
    CHECK(!loop_init());
    unsigned failures = 0;
    static const enum ssh_chan_phase targets[] = {SSH_CHAN_OPEN,     SSH_CHAN_STARTED,
                                                  SSH_CHAN_EXITED,   SSH_CHAN_STATUS_SENT,
                                                  SSH_CHAN_EOF_SENT, SSH_CHAN_CLOSED};
    for (unsigned i = 0; i < 13 + sizeof targets / sizeof targets[0]; i++) {
        pid_t pid = fork();
        CHECK(pid >= 0);
        if (!pid) {
            if (i < 2) {
                no_close_range = i == 1;
                descriptors();
            } else if (i < 4)
                descendants(i == 3);
            else if (i == 4)
                command_exit("exit 7", 7);
            else if (i == 5)
                command_exit("kill -9 $$", 137);
            else if (i == 6)
                missing_user();
            else if (i == 7)
                disabled_pty();
            else if (i == 8)
                drain();
            else if (i == 9)
                pipe_failure();
            else if (i < 12)
                default_path(i == 11);
            else if (i == 12)
                session_ids();
            else
                lifecycle(targets[i - 13]);
            _exit(0);
        }
        int status;
        CHECK(waitpid(pid, &status, 0) == pid);
        failures += !WIFEXITED(status) || WEXITSTATUS(status) != 0;
    }
    CHECK(!failures);
    return 0;
}
