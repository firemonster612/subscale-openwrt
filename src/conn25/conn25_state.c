/* Render the conn25 active state shared by LocalAPI and c2n.
 * Behavior follows feature/conn25/api.go.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "conn25/conn25.h"
#include "conn25/conn25_internal.h"
#include "proto/json_write.h"

void conn25_state(struct json_w *w)
{
    int configured = conn25_configured();
    json_obj(w);
    json_key_bool(w, "configured", configured);
    if (configured) {
        conn25_client_state(w);
        conn25_connector_state(w);
    }
    json_obj_end(w);
}
