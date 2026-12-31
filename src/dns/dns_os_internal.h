/* Private to dns_os*.c: the mode enum, shared paths and scratch, file and child
 * process helpers, mode detection, the resolv.conf watch, and the direct and
 * resolvconf-program modes. */
#ifndef SUBSCALE_DNS_OS_INTERNAL_H
#define SUBSCALE_DNS_OS_INTERNAL_H
#include "base/proc.h"
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include <time.h>

#define DNS_OS_RESOLV_CONF "/etc/resolv.conf"
enum {
    DNS_OS_CONF_CAP = 4096,
    DNS_OS_SET_ERROR_CAP = 512
};
enum dns_os_mode {
    DNS_OS_UNSET,
    DNS_OS_DIRECT,
    DNS_OS_OPENRESOLV,
    DNS_OS_DEBIAN,
    DNS_OS_RESOLVED,
    DNS_OS_NETWORKMANAGER /* owner marker, normalized by dns_os_detect */
};

/* Shared scratch for one step of a transaction. A step passes it down only to code that
 * is done with it before writing it: dns_os_set lends it to dns_os_base, whose mode
 * detection uses it before the base text goes there. */
extern char dns_os_scratch[DNS_OS_CONF_CAP];

/* Read up to cap - 1 bytes and NUL-terminate. Returns the length, or -1 with
 * errno, EOVERFLOW when the file does not fit. */
int dns_os_read_file(const char *path, char *out, size_t cap);
/* Visit lines that fit in DNS_OS_CONF_CAP. Return 1 to stop, -1 to fail with errno.
 * If op is supplied, it receives the file operation that may fail. */
int dns_os_file_lines(const char *path, proc_line_fn visit, void *ctx, const char **op);

struct dns_os_base_text {
    char *text;
    size_t cap, used;
    unsigned servers, domains;
    int drop_service;
};
/* Collect only nameservers and search domains into a bounded resolv.conf. */
int dns_os_base_line(void *ctx, char *line, int newline);
/* os.WriteFile: create or truncate path (mode under the umask) and write p. On failure
 * records the SetDNS warning, its text after error_prefix, and returns -1 with errno. */
int dns_os_write_file(const char *path, const char *p, size_t n, mode_t mode,
                      const char *error_prefix);
/* Record the OS error for the current SetDNS operation and return -1 with errno. */
int dns_os_fail_set(int error, const char *format, ...);
/* Find an executable regular file on $PATH. Returns 1 with its path, else 0 and "". */
int dns_os_find_command(const char *name, char *out, size_t cap);

/* dns_os_detect.c: the mode for this host; -1 with errno when it cannot tell. */
int dns_os_detect(enum dns_os_mode *mode, int *nm_incompatible);

#ifndef UTS_OMIT_NETWORKMANAGER
/* 1 for incompatible, 0 when absent or compatible, negative errno on discovery failure. */
int dns_os_nm_incompatible(void);
void dns_os_nm_health(int incompatible);
#else
static inline int dns_os_nm_incompatible(void)
{
    return 0;
}
static inline void dns_os_nm_health(int incompatible)
{
    (void)incompatible;
}
#endif

struct dns_config;
/* Apply the engine's snapshot. NULL clears OS configuration. The snapshot is
 * borrowed only during this call; no DNS hosts or packet buffers are retained.
 * Returns 0 or -1 with errno, preserving the previous config on overflow. */
int dns_os_set(const struct dns_config *config);

/* dns_os.c: the configuration direct mode last wrote, or NULL when none is active,
 * and setting it again after another program overwrote resolv.conf. */
const char *dns_os_expected(size_t *len);
void dns_os_trampled(void);
/* dns_os_watch.c: direct mode's inotify watch on resolv.conf. Start adds it to the
 * loop once and re-arms the file's own watch; pause and resume take it off the
 * loop around a helper transaction. */
void dns_os_watch_start(void);
void dns_os_watch_pause(void);
void dns_os_watch_resume(void);
void dns_os_watch_close(void);
int dns_os_watch_overwritten(void);
/* Push the OS DNS Warnables after their state changes. A helper transaction's state reaches
 * the daemon's registry through dns_os_publish. */
#ifndef UTS_OMIT_DNS
void dns_os_push_health(const struct timespec *failed_at);
#else
static inline void dns_os_push_health(const struct timespec *failed_at)
{
    (void)failed_at;
}
#endif

/* Direct mode writes /etc/resolv.conf, keeping the original as a backup. */
struct dns_os_direct {
    int rename_broken, restorecon_checked, relabel_failed;
    char restorecon[512];
};
/* Write conf (n > 0) or restore the backup (n == 0). Returns 0 or -1 with errno. */
int dns_os_direct_set(struct dns_os_direct *d, const char *conf, size_t n);
int dns_os_direct_restore(struct dns_os_direct *d);
/* The OS config: the backup while resolv.conf is ours, else resolv.conf. */
int dns_os_direct_base(char *out, size_t cap, char *failure, size_t failure_cap);

/* Openresolv and Debian resolvconf modes hand conf to the resolvconf program.
 * script_installed tracks Debian's exclusive-mode hook. n == 0 deletes our entry. */
int dns_os_resolvconf_apply(enum dns_os_mode mode, int *script_installed, const char *conf,
                            size_t n);
/* The other interfaces' resolvconf records, merged. */
int dns_os_resolvconf_base(enum dns_os_mode mode, char *out, size_t cap);
/* Delete our entry and the Debian hook. */
void dns_os_resolvconf_close(enum dns_os_mode mode, int *script_installed);

/* The bounded result of one OS transaction, sent by the worker to the loop. */
struct dns_os_state {
    int error, empty_base;
    struct dns_os_direct direct;
    uint8_t mode, first_mode;
    int script_installed, active, have_config, nm_incompatible;
    size_t want_len;
    struct timespec failed_at;
    char want[DNS_OS_CONF_CAP];
    char base[DNS_OS_CONF_CAP];
    char set_error[DNS_OS_SET_ERROR_CAP];
    char read_error[256];
    char legacy_error[DNS_OS_SET_ERROR_CAP];
};

enum dns_os_action {
    DNS_OS_APPLY,
    DNS_OS_RESTORE,
    DNS_OS_RESYNC
};
int dns_os_is_resolved(void);
struct netmap;
const struct dns_os_state *dns_os_job_apply(const struct netmap *nm, enum dns_os_action action);
void dns_os_publish(const struct dns_os_state *state);
void dns_os_start_watch(void);
int dns_os_apply_error(void);
int dns_os_settled(void);
/* Returns 1 when the current netmap is queued for reapply, 0 outside managed DNS. */
int dns_os_queue_reapply(void);

/* The engine's unmodified policy and the NUL-separated cached base resolver list. */
const struct dns_config *dns_os_policy(void);
const char *dns_os_cached_base(void);
#endif
