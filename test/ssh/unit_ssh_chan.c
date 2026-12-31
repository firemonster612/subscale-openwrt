/* Exercise channel accounting and environment acceptance through SSH's packet interface.
 * Early and failed input stand in for a child by giving the channel a pipe as its stdin:
 * a real child needs a mapped local user, which unit_ssh_process fakes for QEMU. */
#include "base/bytes.h"
#include "base/fmt.h"
#include "base/loop.h"
#include "ssh/ssh_internal.h"
#include "ssh/ssh_policy.h"
#include "ssh_fixture.h"
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>

static struct ssh_conn conn;
static struct ssh_test_client client;

/* A fresh connection with one session channel the client opened with window and packet. */
static struct ssh_chan *channel(uint32_t window, uint32_t packet)
{
    ssh_test_ready(&conn, &client);
    return ssh_test_channel(&conn, &client, window, packet);
}
/* The client gives the server amount more window; the server's verdict. */
static int adjust(uint32_t amount)
{
    uint8_t body[8] = {0};
    put_be32(body + 4, amount);
    return ssh_chan_packet(&conn, SSH_MSG_CHANNEL_WINDOW_ADJUST, (struct ssh_slice){body, 8});
}
/* The amount of the WINDOW_ADJUST the server sends next, 0 when it sends nothing. */
static uint32_t window_adjust(void)
{
    CHECK(!ssh_chan_pump(&conn));
    struct ssh_slice p = ssh_test_receive(&conn, &client);
    if (!p.n)
        return 0;
    CHECK(p.p[0] == SSH_MSG_CHANNEL_WINDOW_ADJUST && p.n == 9 && be32(p.p + 1) == 7);
    return be32(p.p + 5);
}
/* The server sends exactly n bytes before the client's window runs out. */
static void window_left(struct ssh_chan *ch, size_t n)
{
    for (; n > 9; n -= 9)
        CHECK(!ssh_chan_text(ch, 0, "123456789"));
    CHECK(!ssh_chan_text(ch, 0, &"123456789"[9 - n]));
    CHECK(ssh_chan_text(ch, 0, "1") == -1);
    ssh_test_drain(&conn, &client);
}
static void windows(void)
{
    struct ssh_chan *ch = channel(11, 9);
    CHECK(!ssh_chan_text(ch, 0, "123456789"));
    CHECK(ssh_chan_text(ch, 0, "123") == -1);
    window_left(ch, 2);
    CHECK(!adjust(10));
    CHECK(ssh_chan_text(ch, 0, "1234567890") == -1); /* over the packet size */
    window_left(ch, 10);
    CHECK(!adjust(UINT32_MAX) && adjust(1) == -1);
    const uint8_t bad[] = {0, 0, 0, 0, 0, 1, 0, 1};
    CHECK(ssh_chan_packet(&conn, SSH_MSG_CHANNEL_DATA, (struct ssh_slice){bad, sizeof bad}) == -1);
}
static void early_input(void)
{
    struct ssh_chan *ch = channel(11, 9);
    uint8_t data[SSH_CHANNEL_PACKET + 8], output[SSH_CHANNEL_PACKET];
    memset(data + 8, 'x', SSH_CHANNEL_PACKET);
    put_be32(data, 0);
    put_be32(data + 4, SSH_CHANNEL_PACKET);
    for (unsigned i = 0; i < SSH_CHANNEL_WINDOW / SSH_CHANNEL_PACKET; i++)
        CHECK(!ssh_chan_packet(&conn, SSH_MSG_CHANNEL_DATA, (struct ssh_slice){data, sizeof data}));
    CHECK(!window_adjust()); /* held for the child: nothing consumed yet */
    CHECK(ssh_chan_packet(&conn, SSH_MSG_CHANNEL_DATA, (struct ssh_slice){data, sizeof data}) ==
          -1);
    int fds[2];
    CHECK(!pipe(fds));
    CHECK(!loop_init());
    CHECK(!fcntl(fds[1], F_SETFL, O_NONBLOCK));
    ch->input.fd = fds[1];
    ssh_chan_enter(ch, SSH_CHAN_STARTED);
    for (unsigned i = 0; i < SSH_CHANNEL_WINDOW / SSH_CHANNEL_PACKET; i++) {
        CHECK(!ssh_child_input(ch));
        CHECK(read(fds[0], output, sizeof output) == sizeof output);
        CHECK(!memcmp(data + 8, output, sizeof output));
    }
    CHECK(window_adjust() == SSH_CHANNEL_WINDOW);
    close(fds[0]);
    ssh_child_close(ch);
}
static void failed_input(void)
{
    struct ssh_chan *ch = channel(11, 9);
    int fds[2];
    CHECK(!pipe(fds) && !close(fds[0]));
    void (*handler)(int) = signal(SIGPIPE, SIG_IGN);
    CHECK(handler != SIG_ERR);
    ch->input.fd = fds[1];
    ssh_chan_enter(ch, SSH_CHAN_STARTED);
    const uint8_t data[] = {0, 0, 0, 0, 0, 0, 0, 1, 'x'};
    CHECK(!ssh_chan_packet(&conn, SSH_MSG_CHANNEL_DATA, (struct ssh_slice){data, sizeof data}));
    CHECK(fcntl(fds[1], F_GETFD) == -1 && errno == EBADF);
    CHECK(!conn.pending.n && !window_adjust());
    CHECK(signal(SIGPIPE, handler) != SIG_ERR);
    ssh_child_close(ch);
}
/* Random window grants and sends: each send succeeds exactly when the window the client
 * granted, less what was sent, covers it. Grants are as small as sends, so the window
 * often runs out. */
static void window_sequences(void)
{
    uint32_t seed = 0x53534836;
    uint64_t granted = 9, sent = 0;
    struct ssh_chan *ch = channel(9, 9);
    for (unsigned i = 0; i < 10000; i++) {
        seed ^= seed << 13;
        seed ^= seed >> 17;
        seed ^= seed << 5;
        if (seed & 1) {
            uint32_t amount = (seed >> 1) % 10;
            CHECK(!adjust(amount));
            granted += amount;
        } else {
            size_t amount = (seed >> 1) % 10;
            const char *text = &"123456789"[9 - amount];
            int result = ssh_chan_text(ch, 0, text);
            if (amount <= granted - sent) {
                CHECK(!result);
                sent += amount;
            } else
                CHECK(result == -1);
        }
        ssh_test_drain(&conn, &client);
    }
    window_left(ch, granted - sent);
    fd_printf(1, "window sequence seed=53534836; 10000 events passed\n");
}
/* An exited session with input blocked on its child: the input is dropped and the client
 * gets exit-status, EOF and CLOSE in that order. */
static void close_order(void)
{
    struct ssh_chan *ch = channel(SSH_CHANNEL_WINDOW, SSH_CHANNEL_PACKET);
    conn.channel = ch;
    conn.pending = (struct ssh_slice){(const uint8_t *)"blocked", 7};
    ssh_chan_enter(ch, SSH_CHAN_STARTED);
    ssh_chan_exit(ch, 3);
    CHECK(!ssh_chan_pump(&conn));
    CHECK(!conn.pending.n);
    struct ssh_slice status = ssh_test_expect(&conn, &client, SSH_MSG_CHANNEL_REQUEST);
    CHECK(status.p[status.n - 1] == 3);
    ssh_test_expect(&conn, &client, SSH_MSG_CHANNEL_EOF);
    ssh_test_expect(&conn, &client, SSH_MSG_CHANNEL_CLOSE);
    CHECK(!ssh_test_receive(&conn, &client).n);
}
int main(void)
{
    windows();
    CHECK(ssh_env_default("LANG=en_US.UTF-8", 16));
    CHECK(!ssh_env_default("LANG=/evil", 10));
    CHECK(!ssh_env_default("LC_ALL=-evil", 12));
    CHECK(!ssh_env_default("TERM=x/y", 8));
    CHECK(!ssh_env_default("LD_PRELOAD=x", 12));
    CHECK(ssh_env_accept("[\"SAFE_*\"]", 10, "SAFE_X=ok", 9) == 1);
    early_input();
    failed_input();
    window_sequences();
    close_order();
    fd_printf(1, "sizeof ssh_chan=%zu ssh_conn=%zu; session cap=%d\n", sizeof(struct ssh_chan),
              sizeof conn, SSH_SESSIONS);
    return 0;
}
