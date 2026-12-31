/* The tailscale CLI, after /src/tailscale/cmd/tailscale/cli: its entry point, and the
 * error record every command reports failure through. The CLI is a short-lived process,
 * so it uses blocking I/O. */
#ifndef SUBSCALE_CLI_H
#define SUBSCALE_CLI_H

int cli_main(int argc, char **argv);
const char *cli_executable(void);
const char *cli_socket_path(void);

/* Commands return their exit code. cli_fail records the message cli_main
 * prints to stderr, as the reference prints a returned error, and returns 1.
 * Its arguments may include cli_error_text() to wrap the previous error.
 *
 * The CLI's one error convention: a function that can fail returns 0, or cli_fail's 1 with
 * the message recorded, so `return cli_fail(...)` records and reports at once. A value it
 * produces goes through an out-parameter, never through the return. A helper whose contract
 * says it records nothing returns nonzero and leaves its caller to name the failure. Three
 * shapes differ on purpose: a callback returns what its caller's contract says (-1 for the
 * http1, tls and json callbacks), lc_dial returns a socket or -1 after cli_fail, and the
 * LocalAPI calls that can meet a deadline return enum lc_result (cli_http.h). */
int cli_fail(const char *f, ...) __attribute__((cold));
void cli_clear_error(void);
enum {
    CLI_ERROR_MAX = 2048,
    CLI_DIAGNOSTIC_MAX = 65536 + 1024, /* public API response plus error context */
    /* The exit status after a bad flag, once usage is printed, as Go's flag package exits. */
    CLI_EXIT_USAGE = 2
};
/* Last failure text, borrowed until the next cli_fail. */
const char *cli_error_text(void);
/* Marks the failure as client/local's AccessDeniedError, a LocalAPI 403: cli_main then
 * adds RunWithContext's sudo and --operator hint for a caller that is not root. */
void cli_mark_access_denied(void);
/* A handler bug: prints "internal error: <what>" and exits with status 70. */
_Noreturn void cli_internal_error(const char *what);
/* Prints the recorded error as a warning ("Warning: ...") and clears it, for
 * failures the reference reports with warnf instead of failing. */
void cli_warn_failure(void);

#endif
