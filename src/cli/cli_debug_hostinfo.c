/* Print host information on Linux. */
#include "cli/cli.h"
#include "cli/cli_commands.h"
#include "cli/cli_out.h"
#include "os/hostinfo.h"
#include "proto/json_write.h"

int cli_debug_hostinfo(int argc, char **argv)
{
    (void)argc;
    (void)argv;
    char body[2048];
    struct json_w w;
    json_w_init(&w, body, sizeof body);
    hostinfo_write(&w);
    if (w.overflow || cli_out_indented(body, w.len, ""))
        return cli_fail("hostinfo JSON exceeds output buffer");
    return 0;
}
