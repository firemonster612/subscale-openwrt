/* A session past its grant's duration: the client is told, the child's group gets SIGHUP,
 * and a child that ignores it gets SIGKILL TS_SSH_HUP_ESCALATION later, on the loop's clock. */
#define _GNU_SOURCE
#include "../support/clock.h"
#include "base/fmt.h"
#include "base/loop.h"
#include "conn/conn.h"
#include "ssh/ssh_internal.h"
#include "ssh/ssh_session_internal.h"
#include "ssh_fixture.h"
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

enum {
    HANGUP_MS = 3000,
    RUNS = 2
};
static pid_t child;
/* The child's end of its pipe to the test, and the test's end. */
static int to_test, from_child;

static char next_byte(void)
{
    char byte = 0;
    CHECK(read(from_child, &byte, 1) == 1);
    return byte;
}
static int alive(void)
{
    siginfo_t info = {0};
    CHECK(!waitid(P_PID, (id_t)child, &info, WEXITED | WNOHANG | WNOWAIT));
    return !info.si_pid;
}
static void hangup(int signal)
{
    (void)signal;
    (void)!write(to_test, "h", 1);
}
/* Fork a child that leads its own group, reports SIGHUP instead of dying of it, and waits
 * to be killed. */
static void start(struct ssh_chan *ch)
{
    int pipe_fds[2];
    CHECK(!pipe(pipe_fds));
    from_child = pipe_fds[0];
    to_test = pipe_fds[1];
    child = ssh_child_fork(ch);
    CHECK(child >= 0);
    if (!child) {
        if (setsid() < 0 || signal(SIGHUP, hangup) == SIG_ERR || write(to_test, "r", 1) != 1)
            _exit(1);
        for (;;)
            pause();
    }
    close(to_test);
    CHECK(next_byte() == 'r');
}
/* Whether the next packet the server sent carries text. */
static int sent_text(struct ssh_conn *c, struct ssh_test_client *k, const char *text)
{
    struct ssh_slice p = ssh_test_receive(c, k);
    return p.n && memmem(p.p, p.n, text, strlen(text)) != NULL;
}
/* Run one session past a grant of duration_ms and check the text the client is told. */
static void time_out(uint64_t duration_ms, const char *told)
{
    char policy[128];
    fmt(policy, sizeof policy,
        "\"sshUsers\":{\"*\":\"root\"},"
        "\"action\":{\"accept\":true,\"sessionDuration\":%llu}",
        (unsigned long long)duration_ms * 1000000);
    ssh_test_policy(policy);
    /* Each run keeps its own connection: the last one's state stays registered. */
    static struct ssh_conn conns[RUNS];
    static struct ssh_test_client clients[RUNS];
    static unsigned runs;
    CHECK(runs < RUNS);
    struct ssh_conn *conn = &conns[runs];
    struct ssh_test_client *client = &clients[runs++];
    ssh_test_authed(conn, client, "root");
    struct ssh_chan *ch = ssh_test_channel(conn, client, SSH_CHANNEL_WINDOW, SSH_CHANNEL_PACKET);
    ssh_chan_enter(ch, SSH_CHAN_STARTED); /* as an exec request does before it forks */
    start(ch);
    loop_drive(duration_ms - 10);
    CHECK(!ssh_test_receive(conn, client).n && alive());
    loop_drive(20);
    CHECK(sent_text(conn, client, told));
    CHECK(next_byte() == 'h' && alive());
    loop_drive(HANGUP_MS - 20);
    CHECK(alive());
    loop_drive(20);
    siginfo_t info = {0};
    CHECK(!waitid(P_PID, (id_t)child, &info, WEXITED | WNOWAIT));
    CHECK(info.si_code == CLD_KILLED && info.si_status == SIGKILL);
}
int main(void)
{
    CHECK(!loop_init());
    conn_init("lo");
    CHECK(!setenv("TS_SSH_HUP_ESCALATION", "3s", 1));
    ssh_server_init("", "mem:");
    /* The duration prints as Go's time.Duration.String. */
    time_out(1500, "\r\n\r\nSession timeout of 1.5s elapsed.\r\n\r\n");
    time_out(60000, "\r\n\r\nSession timeout of 1m0s elapsed.\r\n\r\n");
    return 0;
}
