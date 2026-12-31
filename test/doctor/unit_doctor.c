/* The doctor on this host: one permissions line, routes as RouteEntry formats them, a
 * features line (or its error, under qemu-user) per interface, then the check count, each
 * under its check's name. */
#include "../support/check.h"
#include "doctor/doctor_internal.h"
#include <errno.h>
#include <string.h>

static unsigned lines, permissions, routes, features, count;
static int ordered = 1;

static void line(void *ctx, const char *text)
{
    (void)ctx;
    lines++;
    ordered &= !count;
    if (!strncmp(text, "permissions: ruid=", 18))
        permissions++, CHECK(strstr(text, " groups=") && strstr(text, " cap_effective="));
    else if (!strncmp(text, "routetable: {Family: IPv", 24))
        routes++,
            CHECK(strstr(text, ", Dst: ") && strstr(text, ", Sys: {Type: ") &&
                  !strcmp(text + strlen(text) - 2, "}}"));
    else if (!strncmp(text, "ethtool: lo: features: ", 23))
        features++,
            CHECK(text[23] == '[' ? text[strlen(text) - 1] == ']'
                                  : !strncmp(text + 23, "error: ", 7));
    else if (!strcmp(text, "numchecks: 4 checks"))
        count++;
    else
        CHECK(!strncmp(text, "ethtool: ", 9));
}

static void check_groups(void)
{
    const gid_t groups[600] = {0};
    const size_t counts[] = {0, 1, 64, 65, 600};
    char out[8192];
    for (size_t i = 0; i < sizeof counts / sizeof *counts; i++) {
        size_t n = doctor_format_groups(out, sizeof out, groups, counts[i]);
        size_t actual = 0;
        CHECK(n == strlen(out));
        for (const char *p = out; *p; p++)
            actual += (p == out || p[-1] == ',') && !strncmp(p, "0(", 2);
        CHECK(actual == (counts[i] == 600 ? 512 : counts[i]));
    }
    CHECK(doctor_format_groups(out, 1024, groups, 600) >= 1023 && strlen(out) == 1023);
}

int main(void)
{
    check_groups();
    CHECK(doctor_start(line, NULL) == DOCTOR_STARTED && doctor_start(line, NULL) == DOCTOR_BUSY);
    doctor_stop();
    CHECK(doctor_step(NULL) == DOCTOR_DONE && !lines);
    CHECK(doctor_start(line, NULL) == DOCTOR_STARTED);
    while (doctor_step(NULL) == DOCTOR_MORE) {
    }
    CHECK(doctor_step(NULL) == DOCTOR_DONE && doctor_start(line, NULL) == DOCTOR_STARTED);
    doctor_stop();
    CHECK(permissions == 1 && routes > 0 && features == 1 && count == 1 && ordered);
    CHECK(lines >= 4);
    return 0;
}
