/* Preserve the SSH review's authenticate-then-exec probes for revocation and expiry. */
#define _GNU_SOURCE
#include "../support/clock.h"
#include "../support/scratch.h"
#include "base/fmt.h"
#include "base/loop.h"
#include "conn/conn.h"
#include "proto/ssh_wire.h"
#include "ssh/ssh_internal.h"
#include "ssh/ssh_server.h"
#include "ssh/ssh_session_internal.h"
#include "ssh_fixture.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static struct ssh_conn conn;
static struct ssh_test_client client;
static char marker[512];
static void install(const char *expires, int accept)
{
    char rule[256];
    fmt(rule, sizeof rule, "\"sshUsers\":{\"*\":\"root\"},%s\"action\":{\"%s\":true}", expires,
        accept ? "accept" : "reject");
    ssh_test_policy(rule);
}
/* An exec on a new channel writes no marker: the child never starts. Returns whether the
 * client was told its access was revoked. */
static int refuse_exec(void)
{
    struct ssh_chan *ch = ssh_test_channel(&conn, &client, 65536, 4096);
    uint8_t data[1024];
    struct ssh_writer w = {data, 0, sizeof data};
    CHECK(!ssh_conn_text(&w, "exec"));
    w.p[w.n++] = 1;
    char command[600];
    fmt(command, sizeof command, "echo executed > '%s'", marker);
    CHECK(!ssh_conn_text(&w, command));
    CHECK(!ssh_session_request(ch, (struct ssh_slice){data, w.n}));
    loop_drive(100);
    CHECK(access(marker, F_OK) != 0);
    ssh_test_expect(&conn, &client, SSH_MSG_CHANNEL_SUCCESS);
    static const char revoked[] = "tailscale: access revoked\r\n";
    struct ssh_slice p = ssh_test_receive(&conn, &client);
    int told = p.n && p.p[0] == SSH_MSG_CHANNEL_EXTENDED_DATA &&
        memmem(p.p, p.n, revoked, sizeof revoked - 1);
    ssh_test_drain(&conn, &client);
    ssh_chan_close_all(&conn);
    return told;
}
int main(void)
{
    CHECK(!loop_init());
    conn_init("lo");
    ssh_server_init("", "mem:");
    char dir[512];
    scratch_dir(dir, sizeof dir, "ssh-revoke");
    fmt(marker, sizeof marker, "%s/marker", dir);
    install("", 1);
    ssh_test_authed(&conn, &client, "root");
    install("", 0);
    CHECK(refuse_exec());
    char expires[96], date[48];
    struct timespec now;
    CHECK(!clock_gettime(CLOCK_REALTIME, &now));
    time_t deadline = now.tv_sec + 2;
    struct tm utc;
    CHECK(gmtime_r(&deadline, &utc));
    CHECK(strftime(date, sizeof date, "%Y-%m-%dT%H:%M:%SZ", &utc));
    fmt(expires, sizeof expires, "\"ruleExpires\":\"%s\",", date);
    install(expires, 1);
    ssh_test_authed(&conn, &client, "root");
    loop_drive(2100);
    /* Revoked when the rule expired, with no session to tell: an accepting rule does not
     * bring it back, and the exec is refused without a word. */
    install("", 1);
    CHECK(!ssh_access_recheck(&conn));
    CHECK(!refuse_exec());
    ssh_server_reconfig(NULL, NULL);
    CHECK(!rmdir(dir));
    return 0;
}
