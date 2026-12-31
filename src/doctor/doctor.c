/* Run one diagnostics step at a time. The reference runs checks in parallel goroutines
 * and their lines can interleave.
 * After doctor/ and feature/doctor, Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "doctor/doctor.h"
#include "base/go_errno.h"
#include "base/netlink.h"
#include "doctor/doctor_internal.h"
#include "netmap/netmap.h"
#include <stddef.h>
#include <stdint.h>
#include <sys/mman.h>
#include <unistd.h>

/* A run's steps: each check, the resolvers check's second list, then the report. */
enum doctor_check {
    DOCTOR_CHECK_PERMISSIONS,
    DOCTOR_CHECK_ROUTES,
    DOCTOR_CHECK_ETHTOOL,
    DOCTOR_CHECK_RESOLVERS,
    DOCTOR_CHECK_FALLBACK_RESOLVERS,
    DOCTOR_CHECK_REPORT
};
/* The step after each, the report aside. */
static const uint8_t doctor_next_check[] = {
    [DOCTOR_CHECK_PERMISSIONS] = DOCTOR_CHECK_ROUTES,
    [DOCTOR_CHECK_ROUTES] = DOCTOR_CHECK_ETHTOOL,
    [DOCTOR_CHECK_ETHTOOL] = DOCTOR_CHECK_RESOLVERS,
    [DOCTOR_CHECK_RESOLVERS] = DOCTOR_CHECK_FALLBACK_RESOLVERS,
    [DOCTOR_CHECK_FALLBACK_RESOLVERS] = DOCTOR_CHECK_REPORT,
};
enum {
    /* The checks the report's "numchecks" counts: permissions, routes, ethtool, resolvers. */
    DOCTOR_CHECKS = 4
};

/* The active run, mapped from doctor_start until it ends, so an idle daemon keeps none of it. */
static struct doctor_job {
    doctor_logf *logf;
    void *ctx;
    struct netlink_cursor dump;
    struct doctor_interfaces interfaces;
    enum doctor_check check;
    unsigned routes, resolver;
    int route_error;
} *doctor_job;

enum doctor_start_result doctor_start(doctor_logf *logf, void *ctx)
{
    if (doctor_job)
        return DOCTOR_BUSY;
    struct doctor_job *job =
        mmap(NULL, sizeof *job, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (job == MAP_FAILED)
        return DOCTOR_FAILED;
    job->logf = logf;
    job->ctx = ctx;
    job->dump.fd = job->interfaces.fd = -1;
    doctor_job = job;
    return DOCTOR_STARTED;
}

void doctor_stop(void)
{
    struct doctor_job *job = doctor_job;
    if (!job)
        return;
    if (job->dump.fd >= 0)
        netlink_cursor_close(&job->dump);
    if (job->interfaces.fd >= 0)
        close(job->interfaces.fd);
    munmap(job, sizeof *job);
    doctor_job = NULL;
}

/* One check's next step. */
static enum doctor_progress check_step(struct doctor_job *job, const struct netmap *map,
                                       struct doctor_log *l)
{
    switch (job->check) {
    case DOCTOR_CHECK_PERMISSIONS:
        l->prefix = "permissions: ";
        doctor_permissions(l);
        return DOCTOR_DONE;
    case DOCTOR_CHECK_ROUTES:
        l->prefix = "routetable: ";
        return doctor_routes_step(&job->dump, &job->routes, l, &job->route_error);
    case DOCTOR_CHECK_ETHTOOL:
        l->prefix = "ethtool: ";
        return doctor_ethtool_step(&job->interfaces, l);
    case DOCTOR_CHECK_RESOLVERS:
    case DOCTOR_CHECK_FALLBACK_RESOLVERS: {
        const struct nm_dns *dns = map ? netmap_at(map, netmap_state(map)->dns) : NULL;
        int fallback = job->check == DOCTOR_CHECK_FALLBACK_RESOLVERS;
        l->prefix = "dns-resolvers: ";
        if (!dns) {
            job->resolver = 0;
            return DOCTOR_DONE;
        }
        return doctor_resolvers_step(l, map, fallback ? dns->fallback : dns->resolvers,
                                     fallback ? "fallback resolver" : "resolver", &job->resolver);
    }
    case DOCTOR_CHECK_REPORT:
        doctor_printf(l, "numchecks: %d checks", DOCTOR_CHECKS);
        if (job->route_error)
            doctor_printf(l, "check routetable: %s", go_errno_text(job->route_error));
        break;
    }
    return DOCTOR_DONE;
}

enum doctor_progress doctor_step(const struct netmap *map)
{
    struct doctor_job *job = doctor_job;
    if (!job)
        return DOCTOR_DONE;
    struct doctor_log l = {job->logf, job->ctx, ""};
    if (check_step(job, map, &l) == DOCTOR_MORE)
        return DOCTOR_MORE;
    if (job->check == DOCTOR_CHECK_REPORT) {
        doctor_stop();
        return DOCTOR_DONE;
    }
    job->check = doctor_next_check[job->check];
    return DOCTOR_MORE;
}
