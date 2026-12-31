/* Taildrive share management on the active profile. */
#ifndef SUBSCALE_IPN_DRIVE_H
#define SUBSCALE_IPN_DRIVE_H
#include "prefs/ipn_prefs_drive.h"
#include <stddef.h>

struct ipn_notify;
struct netmap;

#ifndef UTS_OMIT_DRIVE
int ipn_drive_sharing_enabled(const struct netmap *map);
enum ipn_drive_result ipn_drive_edit(const struct ipn_drive_edit *edit);
void ipn_drive_start(void);
void ipn_drive_stop(void);
void ipn_drive_netmap(const struct netmap *map);
/* NULL for the ordinary DriveShares:null field. */
const char *ipn_drive_notify_value(const struct ipn_notify *n, int initial);
#else
static inline void ipn_drive_start(void)
{
}
static inline void ipn_drive_stop(void)
{
}
static inline void ipn_drive_netmap(const struct netmap *map)
{
    (void)map;
}
static inline const char *ipn_drive_notify_value(const struct ipn_notify *n, int initial)
{
    (void)n;
    (void)initial;
    return NULL;
}
#endif
#endif
