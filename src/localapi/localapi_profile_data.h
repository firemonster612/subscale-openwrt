/* Common handling for desktop profile settings. */
#ifndef SUBSCALE_LOCALAPI_PROFILE_DATA_H
#define SUBSCALE_LOCALAPI_PROFILE_DATA_H
#include "ipn/ipn_profile_data.h"
#include "localapi/localapi_internal.h"
#include <stddef.h>

#if !defined(UTS_OMIT_FAVORITES) || !defined(UTS_OMIT_SERVICECLIENTPREFS)
int localapi_profile_data_streams(const char *method);
typedef void localapi_profile_data_handler(struct localapi_req *r, const char *body, size_t len);
void localapi_profile_data_receive(struct localapi_req *r, localapi_profile_data_handler *apply);
void localapi_profile_data_json_init(struct json_w *w);
int localapi_profile_data_string(struct json_w *w, const char *field, const char *value, size_t n);
void localapi_profile_data_reply(struct localapi_req *r, const struct json_w *w);
void localapi_profile_data_save(struct localapi_req *r, enum ipn_profile_data_key key,
                                const struct json_w *w);
#else
static inline int localapi_profile_data_streams(const char *method)
{
    (void)method;
    return 0;
}
#endif

#endif
