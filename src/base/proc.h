/* Forked children: what a child does before it runs code of its own. */
#ifndef SUBSCALE_PROC_H
#define SUBSCALE_PROC_H
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

/* Spawn with stdin closed to input and stdout/stderr on the given descriptors
 * (negative for /dev/null). Returns zero or a posix_spawn errno. */
int proc_spawn(const char *path, const char *const args[], int out, int err, pid_t *pid);
#ifndef UTS_OMIT_DRIVE
/* Exec an absolute path with only env and stdio, in a new process group. The child
 * reports setup or exec failure through its exit status. */
int proc_spawn_group(const char *path, const char *const args[], int out, int err,
                     char *const env[], pid_t *pid);
#endif
/* Closes every descriptor above stderr except keep (-1 for none), so the child holds no
 * copy of the parent's sockets and pipes; O_CLOEXEC does not help a child that never
 * execs. Exits the child with status 1 if it cannot list them. */
void proc_close_inherited(int keep);
/* Strip systemd service-instance variables in a forked helper before it execs. */
void proc_strip_systemd_env(void);
/* Visit each line that fits in 4 KiB. Return 1 to stop or -1 to report an error. */
typedef int (*proc_line_fn)(void *ctx, char *line, int newline);
int proc_command_read_lines(int fd, proc_line_fn visit, void *ctx, uint64_t deadline);

struct proc_command {
    char *const *argv;
    const char *input; /* written to stdin; may be NULL when input_len is 0 */
    size_t input_len;
    const char *cwd;    /* NULL keeps the daemon's */
    int combined;       /* stderr joins stdout */
    unsigned timeout;   /* seconds for output and exit; 0 waits forever */
    proc_line_fn visit; /* Optional streaming output, in place of out. */
    void *visit_ctx;
};
/* Start a command with the same child setup as proc_command_run. Caller owns the two
 * returned descriptors and the child. pipe_flags may include O_NONBLOCK. */
pid_t proc_command_spawn(const struct proc_command *cmd, int pipe_flags, int *in_fd, int *out_fd);
/* Run a command with a clean signal mask and without systemd's notify variables,
 * capturing its output NUL-terminated in out. Output past cap is drained so the
 * child cannot block, but fails the run. Returns the exit status, 128 when it
 * died from a signal, or -1 with errno (EOVERFLOW for truncated output). */
int proc_command_run(const struct proc_command *cmd, char *out, size_t cap);

#endif
