/* A LocalAPI stream of newline-delimited JSON, read by one call that owns its socket. */
#ifndef SUBSCALE_CLI_WATCH_H
#define SUBSCALE_CLI_WATCH_H
#include "cli/cli_http.h"
#include <stddef.h>
#include <stdint.h>

/* A watch-ipn-bus or other newline-delimited LocalAPI stream, read by cli_watch. */
enum {
    CLI_WATCH_LINE_MAX = 16384, /* default line buffer size */
    CLI_WATCH_STOP = -1         /* what next returns to end the watch */
};
struct cli_watch {
    uint64_t mask;     /* IPN notification mask; zero for the ordinary change stream */
    char *line_buffer; /* CLI_RESPONSE_MAX bytes when a command needs full peer snapshots */
    const char *path;  /* another stream, such as logtap; NULL: the bus */
    int64_t deadline;  /* from lc_deadline; bounds opening and every wait. 0: none */
    /* Each line's JSON text. */
    void (*line)(void *ctx, const char *s, size_t n);
    /* Called once the stream is open and after each wait: CLI_WATCH_STOP to end the watch,
     * else when the next wait ends with nothing read, as an lc_deadline (0: only at data or
     * the deadline). */
    int64_t (*next)(void *ctx);
    void *ctx;
    unsigned skip_oversized : 1; /* discard complete lines beyond the buffer */
};
/* Opens w's stream and alternates next with a wait that delivers complete lines, closing
 * the stream on every path. CLI_LC_OK once next stops it; CLI_LC_FAILED when it cannot open or ends
 * ("EOF", "line too long", "interrupted"), with the error recorded; CLI_LC_DEADLINE when
 * w->deadline passes after it opened, recording nothing. */
enum lc_result cli_watch(const struct cli_watch *w);
#endif
