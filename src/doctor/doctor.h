/* doctor: the reference's in-depth checks (doctor/, feature/doctor), which `tailscale
 * bugreport --diagnose` logs: the process's permissions, the route table, each interface's
 * ethtool features and stats, global resolvers on Tailscale addresses, and the count. */
#ifndef SUBSCALE_DOCTOR_H
#define SUBSCALE_DOCTOR_H

struct netmap;
/* Receives one line of a check, "<check>: <text>", or a failed check's "check <name>:
 * <error>" after every check has run. */
typedef void doctor_logf(void *ctx, const char *line);
enum {
    DOCTOR_STEP_LINES = 8
};
/* What doctor_start did: FAILED when the run's state could not be mapped, or the doctor is
 * not built. */
enum doctor_start_result {
    DOCTOR_STARTED,
    DOCTOR_BUSY, /* another run is active */
    DOCTOR_FAILED
};
/* Whether a run, or one of its checks, has steps left. */
enum doctor_progress {
    DOCTOR_DONE,
    DOCTOR_MORE
};
#ifndef UTS_OMIT_DOCTOR
/* Starts the doctor's one run, whose lines go to logf with ctx. The run's state is mapped
 * only until the run ends. */
enum doctor_start_result doctor_start(doctor_logf *logf, void *ctx);
/* Runs the active run's next step, logging at most DOCTOR_STEP_LINES lines; logf must not
 * stop the run. Pass the current map, or NULL. DONE once the run has ended (or none is
 * active). */
enum doctor_progress doctor_step(const struct netmap *map);
/* Ends the active run without logging more. */
void doctor_stop(void);
#else
static inline enum doctor_start_result doctor_start(doctor_logf *logf, void *ctx)
{
    (void)logf;
    (void)ctx;
    return DOCTOR_FAILED;
}
static inline enum doctor_progress doctor_step(const struct netmap *map)
{
    (void)map;
    return DOCTOR_DONE;
}
static inline void doctor_stop(void)
{
}
#endif
#endif
