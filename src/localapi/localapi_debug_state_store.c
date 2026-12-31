/* dev-set-state-store: a write to the state store, for root or, after the reference's Linux
 * sudo check, the operator. */
#include "base/go_errno.h"
#include "base/loop.h"
#include "ipn/ipn.h"
#include "localapi/localapi_handlers.h"
#include "localapi/localapi_internal.h"
#include "localapi/localapi_sudo.h"
#include "prefs/ipn_prefs.h"
#include <errno.h>
#include <stdint.h>
#include <string.h>

struct debug_admin {
    struct localapi_sudo sudo;
    struct localapi_req *request; /* NULL when the slot is free */
    uint8_t post, invalid;
    char key[LOCALAPI_QUERY_MAX], value[16384];
};
static struct debug_admin localapi_debug_admins[4];

static void denied(struct localapi_req *r)
{
    localapi_reply_error(r, 401, "dev-set-state-store access denied; must be a local admin");
}

static void apply_store(struct localapi_req *r, int post, const char *key, const char *value)
{
    if (!post) {
        localapi_reply_error(r, 405, "POST required");
        return;
    }
    if (ipn_store_put(key, value, strlen(value)))
        localapi_reply_error(r, 500, go_errno_text(errno));
    else
        localapi_reply_bytes(r, 200, "text/plain", "done\n", 5);
}

/* A written value, too large for the stack. */
static char localapi_debug_store_value[16384];

static void write_store(struct localapi_req *r)
{
    char key[LOCALAPI_QUERY_MAX];
    char *value = localapi_debug_store_value;
    (void)localapi_form_value(r, "key", key, sizeof key);
    if (!localapi_form_value(r, "value", value, sizeof localapi_debug_store_value)) {
        localapi_reply_error(r, 400, "state-store value exceeds request limit");
        return;
    }
    apply_store(r, !strcmp(localapi_method(r), "POST"), key, value);
}

static void cancel(void *request)
{
    for (unsigned i = 0; i < sizeof localapi_debug_admins / sizeof localapi_debug_admins[0]; i++) {
        struct debug_admin *j = &localapi_debug_admins[i];
        if (j->request == request) {
            localapi_sudo_stop(&j->sudo);
            j->request = NULL;
        }
    }
}

static void checked(struct localapi_sudo *sudo, int allowed)
{
    struct debug_admin *j = container_of(sudo, struct debug_admin, sudo);
    struct localapi_req *r = j->request;
    j->request = NULL;
    if (!allowed)
        denied(r);
    else if (j->invalid)
        localapi_reply_error(r, 400, "state-store value exceeds request limit");
    else
        apply_store(r, j->post, j->key, j->value);
}

void localapi_serve_debug_store(struct localapi_req *r)
{
    if (localapi_is_remote(r)) {
        denied(r);
        return;
    }
    if (!localapi_uid(r)) {
        write_store(r);
        return;
    }
    char name[256];
    const char *operator_name = ipn_current_prefs()->operator_user;
    if (localapi_user_name(localapi_uid(r), name) ||
        (*operator_name && strcmp(operator_name, name) != 0)) {
        denied(r);
        return;
    }
    struct debug_admin *j = NULL;
    for (unsigned i = 0; i < sizeof localapi_debug_admins / sizeof localapi_debug_admins[0] && !j;
         i++)
        if (!localapi_debug_admins[i].request)
            j = &localapi_debug_admins[i];
    if (!j || localapi_sudo_start(&j->sudo, name, checked)) {
        denied(r);
        return;
    }
    j->request = r;
    j->post = !strcmp(localapi_method(r), "POST");
    (void)localapi_form_value(r, "key", j->key, sizeof j->key);
    j->invalid = !localapi_form_value(r, "value", j->value, sizeof j->value);
    localapi_defer(r, cancel);
}
