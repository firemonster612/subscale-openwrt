/* One forwarding socket job runs at a time per connection. While one runs, input waits; a
 * rekey lets packets through again, and forward requests that arrive then are refused, so
 * they cannot replace the running job and leak its helper, descriptor and slot. */
#define _GNU_SOURCE
#include "../support/loop_drive.h"
#include "conn/conn.h"
#include "ssh/ssh_internal.h"
#include "ssh_fixture.h"
#include <fcntl.h>
#include <stdint.h>

#ifndef UTS_NO_SSH_EXTRAS
static struct ssh_conn conn;
static struct ssh_test_client client;
static int open_direct(uint32_t remote, uint32_t port)
{
    uint8_t d[256];
    struct ssh_writer w = {d, 0, sizeof d};
    CHECK(!ssh_conn_text(&w, "direct-tcpip") && !ssh_wire_put_u32(&w, remote) &&
          !ssh_wire_put_u32(&w, 65536) && !ssh_wire_put_u32(&w, 4096) &&
          !ssh_conn_text(&w, "127.0.0.1") && !ssh_wire_put_u32(&w, port) &&
          !ssh_conn_text(&w, "127.0.0.1") && !ssh_wire_put_u32(&w, 5555));
    return ssh_test_packet(&conn, SSH_MSG_CHANNEL_OPEN, &w);
}
static int remote_forward(void)
{
    uint8_t d[64];
    struct ssh_writer w = {d, 0, sizeof d};
    CHECK(!ssh_conn_text(&w, "tcpip-forward"));
    d[w.n++] = 1;
    CHECK(!ssh_conn_text(&w, "127.0.0.1") && !ssh_wire_put_u32(&w, 0));
    return ssh_test_packet(&conn, SSH_MSG_GLOBAL_REQUEST, &w);
}
#endif
int main(void)
{
#ifndef UTS_NO_SSH_EXTRAS
    CHECK(!loop_init());
    conn_init("lo");
    ssh_server_init("", "mem:");
    ssh_test_policy("\"sshUsers\":{\"*\":\"root\"},"
                    "\"action\":{\"accept\":true,\"allowLocalPortForwarding\":true,"
                    "\"allowRemotePortForwarding\":true}");
    ssh_test_authed(&conn, &client, "root");
    CHECK(!open_direct(100, 1));
    int first_fd = conn.forward_job.io.fd;
    CHECK(first_fd >= 0);
    conn.write_bytes = UINT64_C(1) << 30;
    CHECK(!ssh_transport_rekey(&conn) && conn.phase == SSH_KEXINIT);
    ssh_test_drain(&conn, &client);

    CHECK(!open_direct(101, 2));
    struct ssh_slice body = ssh_test_expect(&conn, &client, SSH_MSG_CHANNEL_OPEN_FAILURE);
    body.p++;
    body.n--;
    uint32_t recipient, reason;
    CHECK(!ssh_wire_u32(&body, &recipient) && recipient == 101);
    CHECK(!ssh_wire_u32(&body, &reason) && reason == SSH_OPEN_RESOURCE_SHORTAGE);
    CHECK(!remote_forward());
    ssh_test_expect(&conn, &client, SSH_MSG_REQUEST_FAILURE);
    CHECK(conn.forward_job.io.fd == first_fd && conn.forward_job.channel == &conn.forwards[0]);
    CHECK(conn.forwards[1].phase == SSH_FWD_FREE);

    ssh_chan_close_all(&conn);
    CHECK(!conn.forward_job.kind && fcntl(first_fd, F_GETFD) < 0);
    conn.forward_job.ready = 0;
    loop_drive(100);
    CHECK(!conn.forward_job.ready);
#endif
    return 0;
}
