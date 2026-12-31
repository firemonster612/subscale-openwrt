/* Prove Linux PTY modes and resize before login(1) applies its own terminal defaults. */
#include "base/loop.h"
#include "proto/ssh_wire.h"
#include "ssh/ssh_internal.h"
#include "ssh/ssh_session_internal.h"
#include "ssh_fixture.h"
#include <stdint.h>
#include <sys/ioctl.h>
#include <termios.h>

int main(void)
{
    static struct ssh_conn conn;
    static struct ssh_test_client client;
    ssh_test_ready(&conn, &client);
    struct ssh_chan *ch = ssh_test_channel(&conn, &client, SSH_CHANNEL_WINDOW, SSH_CHANNEL_PACKET);
    CHECK(!loop_init());
    uint8_t data[128], modes[32];
    struct ssh_writer m = {modes, 0, sizeof modes};
    m.p[m.n++] = 53;
    CHECK(!ssh_wire_put_u32(&m, 0));
    m.p[m.n++] = 128;
    CHECK(!ssh_wire_put_u32(&m, 9600));
    m.p[m.n++] = 129;
    CHECK(!ssh_wire_put_u32(&m, 9600));
    m.p[m.n++] = 0;
    struct ssh_writer w = {data, 0, sizeof data};
    CHECK(!ssh_conn_text(&w, "xterm"));
    CHECK(!ssh_wire_put_u32(&w, 80));
    CHECK(!ssh_wire_put_u32(&w, 24));
    CHECK(!ssh_wire_put_u32(&w, 0));
    CHECK(!ssh_wire_put_u32(&w, 0));
    CHECK(!ssh_wire_put_string(&w, (struct ssh_slice){m.p, m.n}));
    CHECK(!ssh_child_pty(ch, (struct ssh_slice){w.p, w.n}));
    struct termios actual;
    CHECK(!tcgetattr(ch->output.fd, &actual));
    CHECK(!(actual.c_lflag & ECHO));
    CHECK(cfgetospeed(&actual) == B38400);
    CHECK(cfgetispeed(&actual) == B0 || cfgetispeed(&actual) == B38400);
    struct winsize size;
    CHECK(!ioctl(ch->output.fd, TIOCGWINSZ, &size));
    CHECK(size.ws_col == 80 && size.ws_row == 24);
    w.n = 0;
    CHECK(!ssh_wire_put_u32(&w, 100));
    CHECK(!ssh_wire_put_u32(&w, 40));
    CHECK(!ssh_wire_put_u32(&w, 0));
    CHECK(!ssh_wire_put_u32(&w, 0));
    CHECK(!ssh_child_resize(ch, (struct ssh_slice){w.p, w.n}));
    CHECK(!ioctl(ch->output.fd, TIOCGWINSZ, &size));
    CHECK(size.ws_col == 100 && size.ws_row == 40);
    ssh_child_close(ch);
    return 0;
}
