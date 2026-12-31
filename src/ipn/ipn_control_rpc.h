/* Identity, device attribute and expiry requests to control over the current Noise session. */
#ifndef SUBSCALE_IPN_CONTROL_RPC_H
#define SUBSCALE_IPN_CONTROL_RPC_H
#include "control/control.h"
#include <stddef.h>

enum ipn_rpc_operation {
    IPN_ID_TOKEN,
    IPN_DEVICE_ATTRS,
    IPN_SET_EXPIRY,
    IPN_QUERY_FEATURE
};
const char *ipn_rpc(enum ipn_rpc_operation operation, const char *value, size_t len,
                    control_rpc_cb *done, void *ctx);
void ipn_rpc_cancel(void *ctx);
#endif
