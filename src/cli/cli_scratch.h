/* The CLI's two large shared buffers. A process runs one command, so its uses share them
 * to keep the CLI small. A function that takes a buffer gives it back before it returns,
 * on every path (cli_up_request documents its split; cli_lock_post builds its body through
 * a writer so it needs none);
 * taking a buffer that is still held is an internal error instead of one use overwriting
 * another. */
#ifndef SUBSCALE_CLI_SCRATCH_H
#define SUBSCALE_CLI_SCRATCH_H
#include "cli/cli_dns.h"
#include "cli/cli_http.h"
#include <stddef.h>
struct json_w;

/* The scratch holds a re-indented LocalAPI response or a decoded DNS query result. */
enum {
    CLI_PRETTY_RESPONSE_MAX = CLI_RESPONSE_MAX / 2 * 3,
    CLI_SCRATCH_MAX = UTS_HAS_DNS && sizeof(struct cli_dns_query_scratch) > CLI_PRETTY_RESPONSE_MAX
        ? sizeof(struct cli_dns_query_scratch)
        : CLI_PRETTY_RESPONSE_MAX
};
/* The scratch's CLI_SCRATCH_MAX bytes, aligned for any object. */
void *cli_scratch_take(void);
void cli_scratch_give(void);

/* A JSON document a command builds before it sends or prints it, at most up's start
 * request: prefs and an auth key. */
void cli_json_body_take(struct json_w *w);
void cli_json_body_give(void);
#endif
