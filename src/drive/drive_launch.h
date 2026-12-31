/* Launch the per-owner file server and read its startup address. */
#ifndef SUBSCALE_DRIVE_LAUNCH_H
#define SUBSCALE_DRIVE_LAUNCH_H
#include "prefs/ipn_prefs.h"
#include <stdint.h>
#include <sys/types.h>

enum {
    /* The smallest {"name":"x","path":"/"} entry, plus its list delimiter. */
    DRIVE_SHARE_LIMIT = (IPN_DRIVE_SHARES_CAP - 1) / sizeof "{\"name\":\"x\",\"path\":\"/\"}"
};
enum drive_launch_method {
    DRIVE_SUDO,
    DRIVE_SU,
    DRIVE_SELF
};

/* args is the NULL-terminated daemon argv. out < 0 runs a silent capability probe. */
int drive_launch(enum drive_launch_method method, const char *owner, const char *const *args,
                 int out, pid_t *pid);

/* Read the first line from a nonblocking fd. With used initially zero, returns
 * 1 for an address terminated in line, 0 to await more bytes, or -1 on failure. */
int drive_launch_read_endpoint(int fd, char *line, uint8_t cap, uint8_t *used);

#endif
