/* Bounded shared definitions for the system-SSH wrapper and its known_hosts file. */
#ifndef SUBSCALE_CLI_SSH_H
#define SUBSCALE_CLI_SSH_H
#include "cli/cli_json.h"
enum {
    SSH_PATH_MAX = 4096,
    SSH_ARGS_MAX = 1024 * 1024
};
/* peers is the status Peer object, borrowed for the entire call. */
int cli_ssh_known_hosts(struct cli_json_view peers, char file[SSH_PATH_MAX]);
#endif
