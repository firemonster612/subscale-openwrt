/* Render login URLs as reference-compatible terminal QR codes or PNG data URLs. */
#ifndef SUBSCALE_CLI_QR_H
#define SUBSCALE_CLI_QR_H
#include "proto/json_write.h"

#ifndef UTS_OMIT_QRCODES
/* URLs have the same 511-byte limit as the CLI's BrowseToURL notification. */
void cli_qr_print(const char *url, const char *format);
void cli_qr_json(struct json_w *w, const char *url);
#else
static inline void cli_qr_print(const char *url, const char *format)
{
    (void)url;
    (void)format;
}
static inline void cli_qr_json(struct json_w *w, const char *url)
{
    (void)w;
    (void)url;
}
#endif
#endif
