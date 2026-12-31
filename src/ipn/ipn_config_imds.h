/* EC2 user-data source for declarative config, with the ts_omit_aws build stub. */
#ifndef SUBSCALE_IPN_CONFIG_IMDS_H
#define SUBSCALE_IPN_CONFIG_IMDS_H
#include <stddef.h>
#include <sys/types.h>

#ifndef UTS_OMIT_AWS
/* Returns the body length or -1 with errno set. */
ssize_t ipn_config_imds_read(char *out, size_t cap);
#else
#include <errno.h>
static inline ssize_t ipn_config_imds_read(char *out, size_t cap)
{
    (void)out;
    (void)cap;
    errno = ENOENT;
    return -1;
}
#endif
#endif
