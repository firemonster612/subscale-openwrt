/* Multicall entry point: argv[0] "tailscale" runs the CLI, anything else the daemon. */
#include "app/daemon.h"
#include "cli/cli.h"
#include "drive/drive.h"
#include <string.h>

int main(int argc, char **argv)
{
    const char *name = argc ? argv[0] : "";
    const char *slash = strrchr(name, '/');
    if (!strcmp(slash ? slash + 1 : name, "tailscale"))
        return cli_main(argc, argv);
    if (argc > 1 && !strcmp(argv[1], "serve-taildrive")) {
        int code = drive_serve_main(argc - 2, argv + 2);
        if (code >= 0)
            return code;
    }
    return daemon_main(argc, argv);
}
