/* Report the reference feature registrations retained by this build. */
#include "base/flag_env.h"
#include "base/fmt.h"
#include "localapi/localapi_handlers.h"
#include "localapi/localapi_internal.h"
#include "proto/json_write.h"
#include <stddef.h>
#include <string.h>

static const char *const features[] = {
#ifndef UTS_OMIT_ACE
    "ace",
#endif
#ifndef UTS_OMIT_ACME
    "acme",
#endif
#ifndef UTS_OMIT_ANDROIDBIN
    "androidbin",
#endif
#ifndef UTS_OMIT_ANDROIDDNS
    "androiddns",
#endif
#ifndef UTS_OMIT_APPCONNECTORS
    "appconnectors",
#endif
#ifndef UTS_OMIT_AWS
    "aws",
#endif
#ifndef UTS_OMIT_BIRD
    "bird",
#endif
#ifndef UTS_OMIT_C2N
    "c2n",
#endif
#ifndef UTS_OMIT_CAPTIVEPORTAL
    "captiveportal",
#endif
#ifndef UTS_OMIT_CAPTURE
    "capture",
#endif
#ifndef UTS_OMIT_CLIENTUPDATE
    "clientupdate",
#endif
#ifndef UTS_OMIT_CONN25
    "conn25",
#endif
#ifndef UTS_OMIT_CONNREJECT
    "connreject",
#endif
#ifndef UTS_OMIT_DEBUGPORTMAPPER
    "debugportmapper",
#endif
#ifndef UTS_OMIT_DNSRESOLVECACHE
    "dnsresolvecache",
#endif
#ifndef UTS_OMIT_DOCTOR
    "doctor",
#endif
#ifndef UTS_OMIT_FAVORITES
    "favorites",
#endif
#ifndef UTS_OMIT_KUBE
    "kube",
#endif
#ifndef UTS_OMIT_LINKSPEED
    "linkspeed",
#endif
#ifndef UTS_OMIT_LINUXDNSFIGHT
    "linuxdnsfight",
#endif
#ifndef UTS_OMIT_NETLOG
    "netlog",
#endif
#ifndef UTS_OMIT_PORTLIST
    "portlist",
#endif
#ifndef UTS_OMIT_PORTMAPPER
    "portmapper",
#endif
#ifndef UTS_OMIT_POSTURE
    "posture",
#endif
#ifndef UTS_OMIT_RELAYSERVER
    "relayserver",
#endif
#ifndef UTS_OMIT_REMOTECONFIG
    "remoteconfig",
#endif
#ifndef UTS_OMIT_ROUTECHECK
    "routecheck",
#endif
#ifndef UTS_OMIT_RUNTIMEMETRICS
    "runtimemetrics",
#endif
#ifndef UTS_OMIT_SDNOTIFY
    "sdnotify",
#endif
#ifndef UTS_OMIT_SERVICECLIENTPREFS
    "serviceclientprefs",
#endif
#ifndef UTS_OMIT_SSH
    "ssh",
#endif
#ifndef UTS_OMIT_SYSLOG
    "syslog",
#endif
#ifndef UTS_OMIT_SYSPOLICY
    "syspolicy",
#endif
#ifndef UTS_OMIT_TAILDROP
    "taildrop",
#endif
#ifndef UTS_OMIT_TAILNETLOCK
    "tailnetlock",
#endif
#ifndef UTS_OMIT_TAP
    "tap",
#endif
#ifndef UTS_OMIT_TPM
    "tpm",
#endif
#ifndef UTS_OMIT_TUNDEVSTATS
    "tundevstats",
#endif
#ifndef UTS_OMIT_USEPROXY
    "useproxy",
#endif
#ifndef UTS_OMIT_WAKEONLAN
    "wakeonlan",
#endif
};

static int next_disabled(const char *after, char best[FLAG_ENV_FEATURE_NAME_MAX])
{
    const char *env = flag_env_disabled_features();
    char name[FLAG_ENV_FEATURE_NAME_MAX];
    best[0] = 0;
    while (flag_env_next_disabled_feature(&env, name))
        if (strcmp(name, after) > 0 && (!*best || strcmp(name, best) < 0))
            fmt_copy(best, FLAG_ENV_FEATURE_NAME_MAX, name);
    return *best != 0;
}

static int disabled(const char *feature)
{
    char after[FLAG_ENV_FEATURE_NAME_MAX] = "", name[FLAG_ENV_FEATURE_NAME_MAX];
    while (next_disabled(after, name)) {
        if (!strcmp(feature, name))
            return 1;
        fmt_copy(after, sizeof after, name);
    }
    return 0;
}

void localapi_serve_debug_features(struct localapi_req *r)
{
    struct json_w w;
    localapi_json_init(&w);
    json_obj(&w);
    json_key(&w, "Features");
    json_obj(&w);
    for (size_t i = 0; i < sizeof features / sizeof features[0]; i++)
        if (!disabled(features[i])) {
            json_key(&w, features[i]);
            json_bool(&w, 1);
        }
    json_obj_end(&w);
    char after[FLAG_ENV_FEATURE_NAME_MAX] = "", name[FLAG_ENV_FEATURE_NAME_MAX];
    if (next_disabled(after, name)) {
        json_key(&w, "Disabled");
        json_arr(&w);
        do {
            json_str(&w, name, strlen(name));
            fmt_copy(after, sizeof after, name);
        } while (next_disabled(after, name));
        json_arr_end(&w);
    }
    json_obj_end(&w);
    localapi_reply_json(r, 200, &w);
}
