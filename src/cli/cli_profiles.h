/* Read the profile list returned by LocalAPI. */
#ifndef SUBSCALE_CLI_PROFILES_H
#define SUBSCALE_CLI_PROFILES_H
#include "cli/cli_http.h"
#include <stddef.h>

struct cli_profile {
    char id[64], name[128], domain[256], display[256], account[128];
};
/* The profiles LocalAPI lists, borrowing the shared response until the next request, and
 * the current profile's ID. */
struct cli_profiles {
    struct lc_response list;
    char current[64];
};

int cli_profiles_fetch(struct cli_profiles *all);
int cli_profiles_next(const struct cli_profiles *all, size_t *cursor, struct cli_profile *v);
const char *cli_profile_tailnet(const struct cli_profile *p);
#endif
