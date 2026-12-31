/* Allocate Linux PTYs and apply RFC 4254 window sizes and terminal modes. */
#define _GNU_SOURCE
#include <sys/ioctl.h>
#include <termios.h>
#ifdef __GLIBC__
#include <asm-generic/ioctls.h>
#endif
#include "proto/ssh_wire.h"
#include "ssh/ssh_session_internal.h"
#include <fcntl.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int ssh_child_resize(struct ssh_chan *ch, struct ssh_slice body)
{
    uint32_t cols, rows, x, y;
    if (ssh_wire_u32(&body, &cols) || ssh_wire_u32(&body, &rows) || ssh_wire_u32(&body, &x) ||
        ssh_wire_u32(&body, &y))
        return -1;
    ch->size = (struct winsize){.ws_row = (unsigned short)rows,
                                .ws_col = (unsigned short)cols,
                                .ws_xpixel = (unsigned short)x,
                                .ws_ypixel = (unsigned short)y};
    return ch->output.fd >= 0 ? ioctl(ch->output.fd, TIOCSWINSZ, &ch->size) : 0;
}
static void mode(struct termios *t, unsigned op, uint32_t v)
{
    static const uint8_t cc[] = {VINTR,   VQUIT,  VERASE,   VKILL, VEOF, VEOL,
                                 VEOL2,   VSTART, VSTOP,    VSUSP, 255,  VREPRINT,
                                 VWERASE, VLNEXT, VDISCARD, 255,   255,  255};
    static const tcflag_t input[] = {IGNPAR, PARMRK, INPCK, ISTRIP, INLCR,   IGNCR, ICRNL,
                                     IUCLC,  IXON,   IXANY, IXOFF,  IMAXBEL, IUTF8};
    static const tcflag_t local[] = {ISIG,   ICANON, XCASE,  ECHO,    ECHOE,  ECHOK, ECHONL,
                                     NOFLSH, TOSTOP, IEXTEN, ECHOCTL, ECHOKE, PENDIN};
    static const tcflag_t output[] = {OPOST, OLCUC, ONLCR, OCRNL, ONOCR, ONLRET};
    tcflag_t *field = NULL, bit = 0;
    if (op >= 1 && op <= sizeof cc && cc[op - 1] != 255) {
        t->c_cc[cc[op - 1]] = (cc_t)v;
        return;
    }
    if (op >= 30 && op <= 42) {
        field = &t->c_iflag;
        bit = input[(int)op - 30];
    } else if (op >= 50 && op <= 62) {
        field = &t->c_lflag;
        bit = local[(int)op - 50];
    } else if (op >= 70 && op <= 75) {
        field = &t->c_oflag;
        bit = output[(int)op - 70];
    } else if (op == 92 || op == 93) {
        field = &t->c_cflag;
        bit = op == 92 ? PARENB : PARODD;
    } else if ((op == 90 || op == 91) && v) {
        t->c_cflag = (t->c_cflag & ~CSIZE) | (op == 90 ? CS7 : CS8);
    }
    if (field)
        *field = v ? *field | bit : *field & ~bit;
}
int ssh_child_pty(struct ssh_chan *ch, struct ssh_slice body)
{
    struct ssh_slice term, modes;
    if (ssh_wire_string(&body, &term) || term.n >= sizeof ch->term || memchr(term.p, 0, term.n) ||
        body.n < 16)
        return -1;
    memcpy(ch->term, term.p, term.n);
    ch->term[term.n] = 0;
    struct ssh_slice window = {body.p, 16};
    body.p += 16;
    body.n -= 16;
    if (ssh_wire_string(&body, &modes) || body.n || ssh_child_resize(ch, window))
        return -1;
    int fd = posix_openpt(O_RDWR | O_NOCTTY | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0)
        return -1;
    if (grantpt(fd) || unlockpt(fd) || ptsname_r(fd, ch->tty, sizeof ch->tty) ||
        tcgetattr(fd, &ch->modes)) {
        close(fd);
        return -1;
    }
    while (modes.n) {
        unsigned op = *modes.p++;
        modes.n--;
        if (!op || op >= 160)
            break;
        uint32_t v;
        if (ssh_wire_u32(&modes, &v)) {
            close(fd);
            return -1;
        }
        mode(&ch->modes, op, v);
    }
    if (tcsetattr(fd, TCSANOW, &ch->modes) || ioctl(fd, TIOCSWINSZ, &ch->size)) {
        close(fd);
        return -1;
    }
    ch->output.fd = fd;
    ch->pty = 1;
    return 0;
}
