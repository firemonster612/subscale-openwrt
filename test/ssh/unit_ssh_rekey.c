/* Outbound packets must initiate key exchange without any inbound traffic. The byte and
 * packet counts that start one are set directly: reaching them takes a gigabyte or two
 * billion packets. */
#include "ssh/ssh_internal.h"
#include "ssh/ssh_session_internal.h"
#include "ssh_fixture.h"
#include <stdint.h>
#include <string.h>

static struct ssh_conn conn;
static struct ssh_test_client client;
static void threshold(uint64_t bytes, uint64_t packets)
{
    ssh_test_ready(&conn, &client);
    conn.write_bytes = bytes;
    conn.out.packets = conn.out.seq = packets;
    client.in.seq = (uint32_t)packets;
    struct ssh_writer w = ssh_conn_writer(&conn, SSH_MSG_IGNORE);
    CHECK(!ssh_conn_commit(&conn, &w));
    struct ssh_slice payload = ssh_test_expect(&conn, &client, SSH_MSG_IGNORE);
    CHECK(payload.n == 1);
    ssh_test_expect(&conn, &client, SSH_MSG_KEXINIT);
    CHECK(!ssh_test_receive(&conn, &client).n);
}
/* A packet that fills the output queue crosses the threshold but leaves no room for
 * KEXINIT: the exchange starts once the queue is sent. */
static void full_packet(void)
{
    ssh_test_ready(&conn, &client);
    conn.write_bytes = (UINT64_C(1) << 30) - (SSH_PACKET_MAX - 5);
    struct ssh_writer w = ssh_conn_writer(&conn, SSH_MSG_IGNORE);
    CHECK(w.cap >= SSH_PACKET_MAX - 5);
    memset(w.p + 1, 0, SSH_PACKET_MAX - 6);
    w.n = SSH_PACKET_MAX - 5;
    CHECK(!ssh_conn_commit(&conn, &w));
    CHECK(client.at == client.n);
    client.n = ssh_test_take_sent(&conn, client.sent, sizeof client.sent);
    CHECK(client.n == SSH_FRAME_MAX);
    CHECK(ssh_test_expect(&conn, &client, SSH_MSG_IGNORE).n == SSH_PACKET_MAX - 5);
    CHECK(!ssh_test_receive(&conn, &client).n);
    CHECK(!ssh_transport_rekey(&conn));
    ssh_test_expect(&conn, &client, SSH_MSG_KEXINIT);
}
/* A channel that owes several packets sends KEXINIT right after the one that crosses the
 * threshold and holds the rest until the exchange ends. */
static void pump_threshold(void)
{
    ssh_test_ready(&conn, &client);
    struct ssh_chan *ch = ssh_test_channel(&conn, &client, SSH_CHANNEL_WINDOW, SSH_CHANNEL_PACKET);
    ssh_chan_enter(ch, SSH_CHAN_STARTED);
    ssh_chan_exit(ch, 0);
    conn.write_bytes = (UINT64_C(1) << 30) - 1;
    CHECK(!ssh_chan_pump(&conn));
    ssh_test_expect(&conn, &client, SSH_MSG_CHANNEL_REQUEST);
    ssh_test_expect(&conn, &client, SSH_MSG_KEXINIT);
    CHECK(!ssh_test_receive(&conn, &client).n);
    CHECK(!ssh_chan_pump(&conn)); /* EOF and CLOSE wait for the exchange */
    CHECK(!ssh_test_receive(&conn, &client).n);
}
int main(void)
{
    threshold((UINT64_C(1) << 30) - 1, 0);
    threshold(0, (UINT64_C(1) << 31) - 1);
    full_packet();
    pump_threshold();
    return 0;
}
