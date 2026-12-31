/* doctor's checks and the line writer they share. */
#ifndef SUBSCALE_DOCTOR_INTERNAL_H
#define SUBSCALE_DOCTOR_INTERNAL_H
#include "doctor/doctor.h"
#include <net/if.h>
#include <stddef.h>
#include <sys/types.h>

/* One check's logger, as logger.WithPrefix(logf, name+": "). */
struct doctor_log {
    doctor_logf *fn;
    void *ctx;
    const char *prefix; /* "<check>: ", or "<check>: <interface>: " */
};
/* Formats prefix and text into one line of at most LOG_LINE_MAX - 1 bytes and logs it. */
void doctor_printf(const struct doctor_log *l, const char *f, ...)
    __attribute__((format(printf, 2, 3)));
void doctor_permissions(const struct doctor_log *l);
struct nm_resolver_list;
/* Checks list's resolvers from index *next on, DOCTOR_STEP_LINES of them; MORE with *next
 * at the first one left. */
enum doctor_progress doctor_resolvers_step(const struct doctor_log *l, const struct netmap *m,
                                           struct nm_resolver_list list, const char *kind,
                                           unsigned *next);
/* Formats the first 512 supplementary group IDs and names, comma separated. */
size_t doctor_format_groups(char *out, size_t cap, const gid_t *groups, size_t count);
struct netlink_cursor;
enum {
    DOCTOR_ROUTES_MAX = 1000, /* routetable.MaxRoutes */
    DOCTOR_INTERFACES_MAX = 64,
    /* Stats or feature names per interface; the reference's library takes 32768. */
    DOCTOR_ETHTOOL_STRINGS_MAX = 1024
};
struct doctor_interfaces {
    unsigned n, next;
    char name[DOCTOR_INTERFACES_MAX][IF_NAMESIZE];
    int fd; /* the ethtool socket, or -1 before the first step and after the last */
};
/* The route table's next step. Once DONE, *error holds 0 or the dump's errno. */
enum doctor_progress doctor_routes_step(struct netlink_cursor *c, unsigned *count,
                                        const struct doctor_log *l, int *error);
/* The first ethtool step lists the interfaces; each step then checks one. */
enum doctor_progress doctor_ethtool_step(struct doctor_interfaces *ifs, const struct doctor_log *l);
#endif
