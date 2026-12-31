/* Run one tailscale command and report its failure: the entry point and the error record. */
#include "cli/cli.h"
#include "base/feature.h"
#include "base/fmt.h"
#include "base/lit.h"
#include "cli/cli_frame.h"
#include "cli/cli_http.h"
#include "cli/cli_socket.h"
#include "crypto/crypto.h"
#include <stdarg.h>
#include <stddef.h>
#include <string.h>
#include <unistd.h>

static const char *socket_path = TS_DEFAULT_SOCKET_PATH;
static const char *executable;
enum {
    CLI_LOGIN_DIAGNOSTICS = UTS_HAS_OAUTHKEY || UTS_HAS_IDENTITYFEDERATION,
    CLI_RECORDED_ERROR_MAX = CLI_LOGIN_DIAGNOSTICS ? CLI_DIAGNOSTIC_MAX : CLI_ERROR_MAX
};
static char error_text[CLI_RECORDED_ERROR_MAX];
static size_t error_len;
static int access_denied;

const char *cli_executable(void)
{
    return executable;
}
const char *cli_socket_path(void)
{
    return socket_path;
}

int cli_fail(const char *f, ...)
{
    va_list ap;
    va_start(ap, f);
    /* Arguments may borrow the current error until formatting is complete. */
    char small[CLI_ERROR_MAX];
    static char large[CLI_DIAGNOSTIC_MAX];
    char *text = CLI_LOGIN_DIAGNOSTICS ? large : small;
    size_t n = vfmt(text, CLI_RECORDED_ERROR_MAX, f, ap);
    va_end(ap);
    if (!CLI_LOGIN_DIAGNOSTICS) {
        fmt_copy(error_text, sizeof error_text, text);
        crypto_wipe(text, sizeof error_text);
        return 1;
    }
    if (n >= sizeof error_text)
        n = sizeof error_text - 1;
    cli_clear_error();
    error_len = n;
    memcpy(error_text, text, n + 1);
    crypto_wipe(text, n);
    return 1;
}
void cli_clear_error(void)
{
    if (CLI_LOGIN_DIAGNOSTICS) {
        crypto_wipe(error_text, error_len + 1);
        error_len = 0;
    } else
        error_text[0] = 0;
}
void cli_mark_access_denied(void)
{
    access_denied = 1;
}
const char *cli_error_text(void)
{
    return error_text;
}

void cli_warn_failure(void)
{
    fd_printf_stdout("Warning: %s\n", cli_error_text());
    cli_clear_error();
}

int cli_main(int argc, char **argv)
{
    executable = argv[0];
    lc_init();
    cli_clear_error();
    access_denied = 0;
    int code = cli_frame(argc - 1, argv + 1, &socket_path);
    if (code && *error_text) {
        size_t n = CLI_LOGIN_DIAGNOSTICS ? error_len : strlen(error_text);
        error_text[n] = '\n';
        (void)write_all(STDERR_FILENO, error_text, n + 1);
    }
    if (code && access_denied && getuid() != 0) { /* argv as CleanUpArgs left it */
        fd_printf(2, "\nUse 'sudo tailscale");
        for (int i = 1; i < argc; i++) {
            (void)write_all(STDERR_FILENO, LIT(" "));
            (void)write_all(STDERR_FILENO, argv[i], strlen(argv[i]));
        }
        fd_printf(2, "'.\nTo not require root, use 'sudo tailscale set --operator=$USER' once.\n");
    }
    cli_frame_clear();
    if (CLI_LOGIN_DIAGNOSTICS)
        cli_clear_error();
    else
        crypto_wipe(error_text, sizeof error_text);
    return code;
}

void cli_internal_error(const char *what)
{
    fd_printf(2, "internal error: %s\n", what);
    _exit(70);
}
