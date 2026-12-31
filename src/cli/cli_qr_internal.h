/* Share the bounded login QR matrix between terminal and PNG rendering. */
#ifndef SUBSCALE_CLI_QR_INTERNAL_H
#define SUBSCALE_CLI_QR_INTERNAL_H
#include <stdint.h>

/* Medium correction fits every 511-byte login URL within version 20. */
#define CLI_QR_VERSION 20
#define CLI_QR_URL 512
/* Return a borrowed matrix, valid until the next call, or NULL on encoding failure. */
const uint8_t *cli_qr_matrix(const char *url);
#endif
