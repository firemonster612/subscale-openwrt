/* Lend the CLI's two large shared buffers, one holder at a time. */
#include "cli/cli_scratch.h"
#include "cli/cli.h"
#include "prefs/ipn_prefs.h"
#include "proto/json_write.h"
#include "tka/tka_authkey.h"
#include <stddef.h>

static _Alignas(max_align_t) char scratch[CLI_SCRATCH_MAX];
static int scratch_held;

void *cli_scratch_take(void)
{
    if (scratch_held)
        cli_internal_error("scratch buffer in use");
    scratch_held = 1;
    return scratch;
}
void cli_scratch_give(void)
{
    scratch_held = 0;
}

static char body[IPN_PREFS_JSON + TKA_AUTHKEY_MAX + 48]; /* 48: up's other field names */
static int body_held;

void cli_json_body_take(struct json_w *w)
{
    if (body_held)
        cli_internal_error("JSON body buffer in use");
    body_held = 1;
    json_w_init(w, body, sizeof body);
}
void cli_json_body_give(void)
{
    body_held = 0;
}
