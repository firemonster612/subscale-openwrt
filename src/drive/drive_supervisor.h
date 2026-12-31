/* Replace the loopback file servers for the active profile. */
#ifndef SUBSCALE_DRIVE_SUPERVISOR_H
#define SUBSCALE_DRIVE_SUPERVISOR_H

/* Apply the saved DriveShares JSON. NULL signals all children and lets the loop reap them. */
void drive_supervisor_set_shares(const char *shares);

/* Borrow the indexed share name until the loop next runs. NULL at the end. */
const char *drive_supervisor_share(unsigned index);

/* Borrow the share's token|address until the loop next runs. NULL for an unknown
 * share, or an empty string while its server is unavailable. */
const char *drive_supervisor_endpoint(const char *name);

#endif
