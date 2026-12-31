/* Taildrop's view of peer eligibility from LocalAPI status. */
#ifndef SUBSCALE_CLI_FILE_STATUS_H
#define SUBSCALE_CLI_FILE_STATUS_H
#include <stdbool.h>

struct cli_status;
#ifndef UTS_OMIT_TAILDROP
#include "base/netaddr.h"
#include <net/if.h>

struct cli_file_target {
    char name[256];
    char ip[NETADDR_TEXT_MAX + IF_NAMESIZE], id[64];
    bool offline;
};
int cli_file_target_resolve(struct cli_file_target *t, const char *arg);
int cli_file_targets_list(void);
void cli_file_status_presence(struct cli_status *st, bool self);
#else
static inline void cli_file_status_presence(struct cli_status *st, bool self)
{
    (void)st;
    (void)self;
}
#endif
#endif
