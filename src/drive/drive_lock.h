/* Own WebDAV locks and request-scoped reservations. */
#ifndef SUBSCALE_DRIVE_LOCK_H
#define SUBSCALE_DRIVE_LOCK_H
#include <linux/limits.h>
#include <stddef.h>
#include <stdint.h>

enum {
    DRIVE_LOCK_MAX = 8,
    DRIVE_LOCK_OWNER_MAX = 1024,
    /* Seconds any lock lives, Infinite included, so held slots free themselves. */
    DRIVE_LOCK_LIFETIME_MAX = 3600,
};
#define DRIVE_LOCK_TIMEOUT_MAX UINT32_MAX
#define DRIVE_LOCK_INFINITE INT64_C(-1)

struct drive_request;

struct drive_lock_details {
    uint64_t token;
    int64_t seconds;
    int zero_depth;
    char path[PATH_MAX + 1];
    char owner[DRIVE_LOCK_OWNER_MAX + 1];
};

/* Reset the table and seed the caller's counters before starting workers. Share IDs are 1
 * through count. The counters must outlive the workers. */
void drive_lock_init(uint64_t *generations, unsigned count, uint64_t seed);
uint64_t drive_lock_token(const char *s, size_t len);
unsigned drive_lock_create(unsigned share, uint64_t now, struct drive_lock_details *details);
unsigned drive_lock_refresh(unsigned share, uint64_t now, struct drive_lock_details *details);
unsigned drive_lock_remove(unsigned share, uint64_t now, uint64_t token);
unsigned drive_lock_request(struct drive_request *r, const char *src, const char *dst);
void drive_unlock_request(struct drive_request *r);
#endif
