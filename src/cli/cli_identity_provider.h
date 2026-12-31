/* Provider-issued tokens for workload identity federation. */
#ifndef SUBSCALE_CLI_IDENTITY_PROVIDER_H
#define SUBSCALE_CLI_IDENTITY_PROVIDER_H
#include <stddef.h>
/* Return zero with a provider ID token in out, or nonzero when none is available. */
int cli_identity_provider(const char *audience, char *out, size_t cap);
int cli_identity_aws_detect(void);
int cli_identity_aws(const char *audience, char *out, size_t cap);
#endif
