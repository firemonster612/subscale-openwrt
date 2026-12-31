/* The yes/no prompt reads one Scanln word from a terminal. */
#define _GNU_SOURCE
#include "../support/check.h"
#include "cli/cli_out.h"
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void answer(int master, const char *text, int dflt, int expected)
{
    CHECK(!write_all(master, text, strlen(text)));
    CHECK_ROW(text, cli_yes_no("Proceed?", dflt) == expected);
}

int main(void)
{
    int master = posix_openpt(O_RDWR | O_NOCTTY);
    CHECK(master >= 0 && !grantpt(master) && !unlockpt(master));
    const char *path = ptsname(master);
    CHECK(path);
    int slave = open(path, O_RDWR | O_NOCTTY);
    CHECK(slave >= 0 && dup2(slave, 0) == 0 && dup2(slave, 1) == 1);
    close(slave);
    answer(master, " yes\n", 0, 1);
    answer(master, "                                                                      y\n", 0,
           1);
    answer(master, "\t \n", 1, 1);
    answer(master, "\n", 0, 0);
    answer(master, "no\n", 1, 0);
    answer(master, "\t\xc2\xa0SURE extra\n", 0, 1);
    close(master);
    return 0;
}
