/* Fork one Linux session child, build its login environment, and drop its privileges. */
#define _GNU_SOURCE
#include <sys/ioctl.h>
#ifdef __GLIBC__
#include <asm-generic/ioctls.h>
#endif
#include "base/fmt.h"
#include "base/go_errno.h"
#include "base/lit.h"
#include "base/log.h"
#include "base/loop_child.h"
#include "base/netaddr.h"
#include "base/proc.h"
#include "netmap/netmap.h"
#include "os/hostinfo.h"
#include "proto/ssh_wire.h"
#include "ssh/ssh_forward_internal.h"
#include "ssh/ssh_internal.h"
#include "ssh/ssh_session_internal.h"
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <pwd.h>
#include <signal.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#ifndef UTS_NO_SSH_EXTRAS
#include <sys/resource.h>
#endif
#include <sys/types.h>
#include <unistd.h>
#ifdef __GLIBC__
#include <linux/prctl.h>
#endif

static const char *ssh_login;
/* As in run_child below, GCC 14's analyzer reports the dup2 calls onto stdout and stderr
 * as leaks even though this child never returns. */
#pragma GCC diagnostic push
#ifndef __clang__
#pragma GCC diagnostic ignored "-Wanalyzer-fd-leak"
#endif
static _Noreturn void exec_login_help(const char *path, int out)
{
    if (dup2(out, 1) < 0 || dup2(out, 2) < 0)
        _exit(1);
    proc_close_inherited(-1);
    proc_strip_systemd_env();
    execl(path, path, "--help", (char *)NULL);
    _exit(1);
}
#pragma GCC diagnostic pop
static void probe_login(void)
{
    static int probed;
    if (probed)
        return;
    probed = 1;
    const char *path = !access("/bin/login", X_OK) ? "/bin/login" : "/usr/bin/login";
    int fds[2];
    if (pipe2(fds, O_CLOEXEC))
        return;
    pid_t pid = fork();
    if (!pid)
        exec_login_help(path, fds[1]);
    close(fds[1]);
    char text[2048];
    size_t used = 0;
    ssize_t n;
    while ((n = read(fds[0], text + used, sizeof text - 1 - used)) > 0) {
        used += (size_t)n;
        if (used == sizeof text - 1)
            break;
    }
    close(fds[0]);
    if (pid <= 0)
        return;
    (void)loop_child_reap(pid);
    text[used] = 0;
    if (strstr(text, "login ") && strstr(text, "-f") && strstr(text, "-h") && strstr(text, "-p"))
        ssh_login = path;
}
static void putenv_pair(const char *name, const char *value)
{
    if (setenv(name, value, 1))
        _exit(1);
}
enum {
    SSH_PATH_MAX = 4096
};
/* user_unix.go's defaultPathForUser: TAILSCALE_SSH_DEFAULT_PATH with @{HOME} and
 * @{PAM_USER} expanded, and empty when any other "@{" is left; else the default for root or
 * for other users. A PATH that does not fit fails the session. */
static void default_path(char out[SSH_PATH_MAX], const struct passwd *user)
{
    const char *t = ssh_knobs()->default_path;
    if (!t || !*t) {
        fmt_copy(out, SSH_PATH_MAX,
                 user->pw_uid ? "/usr/local/bin:/usr/bin:/bin"
                              : "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin");
        return;
    }
    for (size_t n = 0; *t;) {
        if (!strncmp(t, LIT("@{HOME}"))) {
            n += fmt_copy(out + n, SSH_PATH_MAX - n, user->pw_dir);
            t += strlen("@{HOME}");
        } else if (!strncmp(t, LIT("@{PAM_USER}"))) {
            n += fmt_copy(out + n, SSH_PATH_MAX - n, user->pw_name);
            t += strlen("@{PAM_USER}");
        } else
            n += fmt(out + n, SSH_PATH_MAX - n, "%c", *t++);
        if (n >= SSH_PATH_MAX)
            _exit(1);
    }
    if (strstr(out, "@{"))
        *out = 0;
}
static void child_env(const struct ssh_chan *ch, const struct passwd *user)
{
    char path[SSH_PATH_MAX];
    default_path(path, user);
    if (clearenv())
        _exit(1);
    const char *shell = *user->pw_shell ? user->pw_shell : "/bin/sh";
    putenv_pair("SHELL", shell);
    putenv_pair("USER", user->pw_name);
    putenv_pair("LOGNAME", user->pw_name);
    putenv_pair("HOME", user->pw_dir);
    putenv_pair("PATH", path);
    char src[NETADDR_TEXT_MAX], dst[NETADDR_TEXT_MAX], text[128];
    struct ssh_conn *c = ch->conn;
    if (netaddr_format(&c->src, src, sizeof src) < 0 ||
        netaddr_format(&c->dst, dst, sizeof dst) < 0)
        _exit(1);
    fmt(text, sizeof text, "%s %u %u", src, (unsigned)c->src.port, (unsigned)c->dst.port);
    putenv_pair("SSH_CLIENT", text);
    fmt(text, sizeof text, "%s %u %s %u", src, (unsigned)c->src.port, dst, (unsigned)c->dst.port);
    putenv_pair("SSH_CONNECTION", text);
    if (ch->pty)
        putenv_pair("SSH_TTY", ch->tty);
#ifndef UTS_NO_SSH_EXTRAS
    const char *agent = ssh_forward_agent_path(ch);
    if (agent)
        putenv_pair("SSH_AUTH_SOCK", agent);
#endif
}
static void forwarded_env(struct ssh_chan *ch)
{
    if (ch->pty && *ch->term && !strchr(ch->term, '/'))
        putenv_pair("TERM", ch->term);
    for (size_t off = 0; off < ch->env_n;) {
        char *pair = ch->env + off, *eq = strchr(pair, '=');
        off += strlen(pair) + 1;
        if (!eq)
            _exit(1);
        *eq = 0;
        putenv_pair(pair, eq + 1);
        *eq = '=';
    }
#ifndef UTS_NO_SSH_EXTRAS
    const char *agent = ssh_forward_agent_path(ch);
    if (agent)
        putenv_pair("SSH_AUTH_SOCK", agent);
#endif
}
#ifndef UTS_NO_SSH_EXTRAS
static const char *sftp_path(void)
{
    const char *firmware = "/usr/libexec/sftp-server";
    return access(firmware, X_OK) ? "/usr/lib/openssh/sftp-server" : firmware;
}
static _Noreturn void serve_sftp(void)
{
    /* OpenSSH grows its handle table as files and directories are opened. */
    struct rlimit files;
    if (getrlimit(RLIMIT_NOFILE, &files))
        _exit(1);
    if (files.rlim_cur > 256) {
        files.rlim_cur = 256;
        if (setrlimit(RLIMIT_NOFILE, &files))
            _exit(1);
    }
    const char *path = sftp_path();
    execl(path, path, (char *)NULL);
    _exit(errno == ENOENT ? 127 : 1);
}
#endif
static int login_v1(void)
{
    const struct netmap *map = ssh_server_map();
    const struct nm_node *self = map ? netmap_self(map) : NULL;
    return self && netmap_node_has_cap(map, self, "ssh-behavior-v1") &&
        !netmap_node_has_cap(map, self, "ssh-behavior-v2");
}
static void exec_su(struct ssh_chan *ch, const char *user, const char *command)
{
    if (login_v1() || !access("/gokrazy", F_OK))
        return;
    const char *path = !access("/usr/bin/su", X_OK) ? "/usr/bin/su" : "/bin/su";
    if (access(path, X_OK))
        return;
#ifndef UTS_NO_SSH_EXTRAS
    char keys[SSH_SESSION_ENV + sizeof "SSH_AUTH_SOCK,TERM"] = "SSH_AUTH_SOCK";
#else
    char keys[SSH_SESSION_ENV + sizeof "TERM"] = "";
#endif
    size_t n = strlen(keys);
    if (ch->pty && *ch->term) {
        if (n)
            keys[n++] = ',';
        memcpy(keys + n, "TERM", sizeof "TERM");
        n += sizeof "TERM" - 1;
    }
    for (size_t off = 0; off < ch->env_n;) {
        const char *pair = ch->env + off;
        size_t key = strcspn(pair, "=");
        if (n)
            keys[n++] = ',';
        memcpy(keys + n, pair, key);
        n += key;
        off += strlen(pair) + 1;
    }
    keys[n] = 0;
    char *probe[] = {(char *)path, "-w", keys, "-l", "-c", "true", "--", (char *)user, NULL};
    const struct proc_command cmd = {.argv = probe, .combined = 1, .timeout = 5};
    char output[1024];
    if (proc_command_run(&cmd, output, sizeof output))
        return;
    forwarded_env(ch);
    if (command && *command)
        execl(path, path, "-w", keys, "-l", "-c", command, "--", user, (char *)NULL);
    else
        execl(path, path, "-w", keys, "-l", "--", user, (char *)NULL);
    _exit(errno == ENOENT ? 127 : 1);
}
/* POSIX stdio descriptors transfer to exec/_exit. GCC 14's analyzer reports the
 * three successful dup2 calls as leaks even though this child never returns. */
#pragma GCC diagnostic push
/* Clang has no analyzer warnings and rejects their names. */
#ifndef __clang__
#pragma GCC diagnostic ignored "-Wanalyzer-fd-leak"
#endif
static _Noreturn void run_child(struct ssh_chan *ch, const struct passwd *user,
                                const struct ssh_slice *command, const int fds[3])
{
    sigset_t empty; // NOLINT(misc-include-cleaner) -- POSIX signal.h provides sigset_t on musl.
    sigemptyset(&empty);
    sigprocmask(SIG_SETMASK, &empty, NULL);
    if (signal(SIGPIPE, SIG_DFL) == SIG_ERR || signal(SIGCHLD, SIG_DFL) == SIG_ERR)
        _exit(1);
    if (setsid() < 0)
        _exit(1);
    if (ch->pty && ioctl(fds[0], TIOCSCTTY, 0))
        _exit(1);
    if (dup2(fds[0], 0) < 0 || dup2(fds[1], 1) < 0 || dup2(fds[2], 2) < 0)
        _exit(1);
    proc_close_inherited(-1);
    int may_login = !geteuid() && !hostinfo_selinux_enforcing();
    child_env(ch, user);
    if (chdir("/"))
        _exit(1);
    /* The child's own copy: the slice lies in the connection's receive buffer. */
    char text[SSH_PACKET_MAX + 1];
    if (command) {
        if (command->n >= sizeof text)
            _exit(1);
        memcpy(text, command->p, command->n);
        text[command->n] = 0;
    }
    int sftp = 0;
#ifndef UTS_NO_SSH_EXTRAS
    sftp = ch->sftp;
    if (sftp)
        fmt(text, sizeof text, "ulimit -n 256 && exec %s", sftp_path());
#endif
    if (may_login) {
        if (ch->pty && !command && !sftp && ssh_login) {
            char remote[NETADDR_TEXT_MAX];
            if (netaddr_format(&ch->conn->src, remote, sizeof remote) < 0)
                _exit(1);
            forwarded_env(ch);
            execl(ssh_login, ssh_login, "-f", user->pw_name, "-h", remote, "-p", (char *)NULL);
            _exit(errno == ENOENT ? 127 : 1);
        }
        exec_su(ch, user->pw_name, command || sftp ? text : NULL);
    }
    if (!geteuid()) {
        if (ssh_become(&ch->conn->grant))
            _exit(1);
    } else if (geteuid() != user->pw_uid)
        _exit(255);
    if (chdir(user->pw_dir) && chdir("/"))
        _exit(1);
    forwarded_env(ch);
#ifndef UTS_NO_SSH_EXTRAS
    if (sftp)
        serve_sftp();
#endif
    const char *shell = *user->pw_shell ? user->pw_shell : "/bin/sh";
    if (command)
        execl(shell, shell, "-c", text, (char *)NULL);
    else
        execl(shell, shell, "-l", (char *)NULL);
    _exit(errno == ENOENT ? 127 : 1);
}
#pragma GCC diagnostic pop
/* The child keeps the daemon's keys in memory until it execs, and a uid change makes it
 * dumpable again when fs.suid_dumpable is set, so clear that before the user can trace it. */
int ssh_become(const struct ssh_grant *g)
{
    if (setgroups(g->group_count, g->groups) || setgid(g->gid) || setuid(g->uid))
        return -1;
    return prctl(PR_SET_DUMPABLE, 0UL, 0UL, 0UL, 0UL);
}
/* incubator.go's launchProcess error under TS_SSH_DISABLE_PTY. */
#define PTY_DISABLED "pty support disabled by envknob"
/* sshSession.run's line for a launchProcess error: what failed, then the text of errno e
 * unless it is 0. Returns 1. */
static int start_failed(const struct ssh_chan *ch, const char *what, int e)
{
    log_printf("ssh-session(%s): start failed: %s%s%s", ch->id, what, e ? ": " : "",
               e ? go_errno_text(e) : "");
    return 1;
}
int ssh_child_start(struct ssh_chan *ch, const struct ssh_slice *command)
{
    struct passwd user;
    char scratch[SSH_USER_SCRATCH];
    const struct ssh_grant *grant = &ch->conn->grant;
    if (ssh_user_lookup(grant->local_user, &user, scratch) || user.pw_uid != grant->uid ||
        user.pw_gid != grant->gid || strcmp(user.pw_name, grant->account) != 0 ||
        (geteuid() && geteuid() != user.pw_uid))
        return -1;
    const int pty = ch->pty;
    if (pty && !command && !geteuid() && !hostinfo_selinux_enforcing()) {
#ifndef UTS_NO_SSH_EXTRAS
        if (!ch->sftp)
#endif
            probe_login();
    }
    if (pty && ssh_knobs()->disable_pty) {
        log_printf("ssh-session(%s): " PTY_DISABLED, ch->id);
        return start_failed(ch, PTY_DISABLED, 0);
    }
    int pipes[3][2] = {{-1, -1}, {-1, -1}, {-1, -1}}, fds[3] = {-1, -1, -1};
    const char *failed = pty ? "pty.Open" : "pipe2";
    if (pty) {
        ch->slave = fds[0] = open(ch->tty, O_RDWR | O_NOCTTY | O_CLOEXEC);
        if (fds[0] < 0)
            goto fail;
        fds[1] = fds[2] = fds[0];
    } else {
        for (unsigned i = 0; i < 3; i++) {
            if (pipe2(pipes[i], O_CLOEXEC))
                goto fail;
            fds[i] = pipes[i][i ? 1 : 0];
        }
    }
    failed = "fork";
    int pid = ssh_child_fork(ch);
    if (!pid)
        run_child(ch, &user, command, fds);
    if (pid < 0)
        goto fail;
    failed = "fcntl";
    if (pty) {
        ch->input.fd = ch->output.fd;
    } else {
        ch->input.fd = pipes[0][1];
        ch->output.fd = pipes[1][0];
        ch->error.fd = pipes[2][0];
        for (unsigned i = 0; i < 3; i++) {
            close(fds[i]);
            pipes[i][i ? 1 : 0] = -1;
            int fd = pipes[i][i ? 0 : 1];
            if (fcntl(fd, F_SETFL, O_NONBLOCK))
                goto fail;
        }
    }
    return ssh_child_poll(ch) ? start_failed(ch, "epoll_ctl", errno) : 0;
fail:
    start_failed(ch, failed, errno);
    if (!pty)
        ch->input.fd = ch->output.fd = ch->error.fd = -1;
    if (pty && fds[0] >= 0) {
        close(fds[0]);
        ch->slave = -1;
    }
    for (unsigned i = 0; i < 3; i++)
        for (unsigned j = 0; j < 2; j++)
            if (pipes[i][j] >= 0)
                close(pipes[i][j]);
    return 1;
}
