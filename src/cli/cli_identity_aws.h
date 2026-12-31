/* AWS credentials for a signed regional STS GetWebIdentityToken call. */
#ifndef SUBSCALE_CLI_IDENTITY_AWS_H
#define SUBSCALE_CLI_IDENTITY_AWS_H
#include <stddef.h>

struct wif_aws_credentials {
    char key[128], secret[128], token[4096], region[64];
};

int cli_identity_aws_sts(const struct wif_aws_credentials *c, const char *audience, char *out,
                         size_t cap);
#endif
