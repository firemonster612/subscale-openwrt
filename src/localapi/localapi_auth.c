/* Resolve local Unix identities and the configured write operator. */
#define _GNU_SOURCE
#include "base/fmt.h"
#include "ipn/ipn.h"
#include "localapi/localapi_internal.h"
#include "prefs/ipn_prefs.h"
#include <pwd.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

enum {
    PASSWD_SCRATCH = 4096 /* the strings of one passwd entry */
};

int localapi_permit_write(const struct localapi_req *r)
{
    return localapi_is_remote(r) || localapi_uid_may_write(localapi_uid(r));
}

int localapi_uid_may_write(uid_t uid)
{
    if (!uid || uid == getuid())
        return 1;
    const char *operator_name = ipn_current_prefs()->operator_user;
    struct passwd pwd, *found = NULL;
    char scratch[PASSWD_SCRATCH];
    return *operator_name && !getpwnam_r(operator_name, &pwd, scratch, sizeof scratch, &found) &&
        found && found->pw_uid == uid;
}

int localapi_user_name(uid_t uid, char out[256])
{
    struct passwd pwd, *found = NULL;
    char scratch[PASSWD_SCRATCH];
    if (getpwuid_r(uid, &pwd, scratch, sizeof scratch, &found) || !found ||
        strlen(found->pw_name) >= 256)
        return -1;
    fmt_copy(out, 256, found->pw_name);
    return 0;
}
