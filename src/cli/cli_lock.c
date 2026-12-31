/* tailscale lock without a subcommand, and what the lock commands share, after
 * cmd/tailscale/cli/tailnet-lock.go and jsonoutput.SchemaVersion.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "cli/cli_lock.h"
#include "base/flag.h"
#include "base/flag_integer.h"
#include "base/fmt.h"
#include "cli/cli.h"
#include "cli/cli_commands.h"
#include "cli/cli_frame.h"
#include "cli/cli_http.h"
#include "cli/cli_out.h"
#include "cli/cli_scratch.h"
#include "crypto/crypto.h"
#include "proto/json.h"
#include "proto/json_write.h"
#include "tka/tka.h"
#include "tka/tka_json.h"
#include <stdarg.h>
#include <stdint.h>
#include <string.h>

enum cli_lock_format cli_lock_json(int64_t *version)
{
    const char *v = cli_flag_str("json", NULL);
    int set;
    if (!v)
        return CLI_LOCK_TEXT;
    if (!flag_integer_parse_i64(v, version))
        return CLI_LOCK_JSON;
    *version = 1;
    return !flag_parse_bool(v, &set) && set ? CLI_LOCK_JSON : CLI_LOCK_TEXT;
}

int cli_lock_get_status(struct cli_lock_status *st)
{
    struct lc_response r;
    *st = (struct cli_lock_status){0};
    if (lc_get("/localapi/v0/tka/status", &r))
        return lc_fix_connect_error(cli_fail("error: %s", cli_error_text()));
    if (!json_valid(r.body, r.len)) /* members are passed through as they are */
        return cli_fail("error: decoding tka/status: invalid JSON or nested deeper than 64 levels");
    return cli_lock_decode_status(lc_json(&r), st);
}

void cli_lock_out(const char *f, ...)
{
    char line[1024];
    va_list ap;
    va_start(ap, f);
    size_t n = vfmt(line, sizeof line, f, ap);
    va_end(ap);
    cli_out(line, n < sizeof line ? n : sizeof line - 1);
}

/* The one JSON output of a lock command borrows the scratch buffer until close. */
static struct cli_json_output json_out;

struct json_w *cli_lock_json_open(void)
{
    cli_json_output_open(&json_out, cli_scratch_take(), CLI_SCRATCH_MAX);
    return &json_out.w;
}

void cli_lock_json_close(void)
{
    cli_json_output_close(&json_out);
    cli_scratch_give();
}

int cli_lock(int argc, char **argv)
{
    if (argc >= 2 && !strcmp(argv[0], "tskey-wrap"))
        return cli_lock_tskey_wrap(argc - 1, argv + 1);
    if (argc)
        return cli_fail("tailscale lock: unknown subcommand: %s", argv[0]);
    return cli_lock_print_status(CLI_LOCK_TEXT, 0);
}

void cli_lock_bytes_json(struct json_w *w, const uint8_t *p, size_t n)
{
    if (!p)
        json_null(w);
    else
        json_base64(w, p, n, JSON_BASE64_STD);
}

void cli_lock_keys_json(struct json_w *w, const struct tka_key *keys, unsigned n)
{
    if (!n) {
        json_null(w);
        return;
    }
    json_arr(w);
    for (unsigned i = 0; i < n; i++)
        tka_key_json(w, &keys[i], NULL);
    json_arr_end(w);
}

int cli_lock_post(struct cli_lock_request q, cli_lock_writer *write, const void *ctx,
                  struct lc_response *r)
{
    struct json_w body;
    char url[64];
    int rc = 0;
    json_w_init(&body, cli_scratch_take(), CLI_SCRATCH_MAX);
    json_obj(&body);
    write(&body, ctx);
    json_obj_end(&body);
    fmt(url, sizeof url, "/localapi/v0/%s", q.path);
    if (body.overflow)
        rc = cli_fail("%srequest larger than %zu bytes", q.fail, body.cap);
    else if (lc_post(url, body.buf, body.len, q.want, r))
        rc = cli_fail("%s%s", q.fail, cli_error_text());
    crypto_wipe(body.buf, body.len); /* init's carries the support disablement secret */
    cli_scratch_give();
    return rc;
}
