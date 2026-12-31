/* Diagnose DERP regions using independent TLS, HTTP, DERP and STUN connections. */
#include "base/flag_quote.h"
#include "base/fmt.h"
#include "base/go_errno.h"
#include "base/key.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "base/parse.h"
#include "base/random.h"
#include "derp/derp_probe.h"
#include "derp/derpconn.h"
#include "ipn/ipn.h"
#include "localapi/localapi_handlers.h"
#include "localapi/localapi_internal.h"
#include "netmap/netmap.h"
#include "proto/json_write.h"
#include <errno.h>
#include <stdarg.h>
#include <stdint.h>
#include <string.h>
#include <time.h>

enum {
    LOCALAPI_DERP_MESSAGES = 64,
    LOCALAPI_DERP_JOBS = 2,
    LOCALAPI_DERP_TRIES = 5 /* DERP connections to a node, and the server keys kept from them */
};
/* A report message's list, in the report's order. */
enum localapi_derp_kind {
    LOCALAPI_DERP_INFO,
    LOCALAPI_DERP_WARNING,
    LOCALAPI_DERP_ERROR,
    LOCALAPI_DERP_KINDS
};
struct localapi_derp_message {
    enum localapi_derp_kind kind;
    size_t offset, length;
};
/* A node's checks, in the order the job runs them. */
enum localapi_derp_phase {
    LOCALAPI_DERP_TLS4,
    LOCALAPI_DERP_TLS6,
    LOCALAPI_DERP_CAPTIVE, /* the captive-portal HTTP check */
    LOCALAPI_DERP_CONNECT, /* up to LOCALAPI_DERP_TRIES DERP connections */
    LOCALAPI_DERP_STUN4,
    LOCALAPI_DERP_NEXT_NODE
};
/* The probe each probing phase runs, and the phase its result moves to. */
static const struct {
    enum derp_probe_kind probe;
    enum localapi_derp_phase next;
} phase_probes[] = {
    [LOCALAPI_DERP_TLS4] = {DERP_PROBE_TLS4, LOCALAPI_DERP_TLS6},
    [LOCALAPI_DERP_TLS6] = {DERP_PROBE_TLS6, LOCALAPI_DERP_CAPTIVE},
    [LOCALAPI_DERP_CAPTIVE] = {DERP_PROBE_HTTP, LOCALAPI_DERP_CONNECT},
    [LOCALAPI_DERP_STUN4] = {DERP_PROBE_STUN4, LOCALAPI_DERP_NEXT_NODE},
};
/* One request's run, cleared as the request starts. */
struct localapi_derp_run {
    enum localapi_derp_phase phase;
    unsigned count; /* the messages this run wrote */
    unsigned node_index;
    size_t used;
    int overflow;
    int64_t region;
    struct node_private private_key;
    char region_code[256];
};
/* The checks of the run's current node, cleared as each node loads. */
struct localapi_derp_node {
    struct derp_node node;
    struct derpconn_error error; /* the last try's failure */
    unsigned repeat, keys;
    uint8_t has4, has6, stage_done;
    uint16_t stun_port;
    time_t captive_started;
    struct node_public server_keys[LOCALAPI_DERP_TRIES];
    char host[256], ipv4[64], ipv6[64], cert[128];
};
struct localapi_derp_job {
    struct localapi_req *request;
    struct loop_timer timer;
    struct derpconn relay;
    struct localapi_derp_run run;
    struct localapi_derp_node check;
    struct localapi_derp_message messages[LOCALAPI_DERP_MESSAGES];
    char text[65536];
};
static struct localapi_derp_job localapi_derp_jobs[LOCALAPI_DERP_JOBS];
struct localapi_derp_report {
    struct localapi_derp_job *job;
    size_t offset;
};
LOCALAPI_STATE(report_progress_of, struct localapi_derp_report);
static void drive(struct loop_timer *timer);

static void message(struct localapi_derp_job *j, enum localapi_derp_kind kind, const char *format,
                    ...)
{
    if (j->run.overflow || j->run.count == LOCALAPI_DERP_MESSAGES) {
        j->run.overflow = 1;
        return;
    }
    va_list args;
    va_start(args, format);
    size_t cap = sizeof j->text - j->run.used;
    size_t length = vfmt(j->text + j->run.used, cap, format, args);
    va_end(args);
    if (length >= cap) {
        j->run.overflow = 1;
        return;
    }
    j->messages[j->run.count++] = (struct localapi_derp_message){kind, j->run.used, length};
    j->run.used += length + 1;
}

static void close_job(struct localapi_derp_job *j)
{
    derp_probe_cancel(j);
    derpconn_close(&j->relay);
    loop_timer_stop(&j->timer);
    j->request = NULL;
}

static void cancel(void *request)
{
    for (unsigned i = 0; i < LOCALAPI_DERP_JOBS; i++)
        if (localapi_derp_jobs[i].request == request)
            close_job(&localapi_derp_jobs[i]);
}

static size_t report_piece(struct localapi_req *r, char *out, size_t cap)
{
    struct localapi_derp_report *s = report_progress_of(r);
    struct localapi_derp_job *j = s->job;
    struct json_window o = {.buf = out, .cap = cap, .offset = s->offset};
    struct json_w w;
    json_w_window(&w, &o);
    json_obj(&w);
    static const char *const names[] = {
        [LOCALAPI_DERP_INFO] = "Info",
        [LOCALAPI_DERP_WARNING] = "Warnings",
        [LOCALAPI_DERP_ERROR] = "Errors",
    };
    for (enum localapi_derp_kind kind = 0; kind < LOCALAPI_DERP_KINDS; kind++) {
        unsigned count = 0;
        for (unsigned i = 0; i < j->run.count; i++)
            count += j->messages[i].kind == kind;
        json_key(&w, names[kind]);
        if (!count)
            json_null(&w);
        else {
            json_arr(&w);
            for (unsigned i = 0; i < j->run.count; i++) {
                const struct localapi_derp_message *entry = &j->messages[i];
                if (entry->kind == kind)
                    json_str(&w, j->text + entry->offset, entry->length);
            }
            json_arr_end(&w);
        }
    }
    json_obj_end(&w);
    s->offset += o.len;
    if (!o.len)
        close_job(j);
    return o.len;
}

static void report(struct localapi_derp_job *j)
{
    if (j->run.overflow) {
        struct localapi_req *r = j->request;
        close_job(j);
        localapi_reply_error(r, 500, "DERP diagnostic exceeds report limit");
        return;
    }
    struct localapi_derp_report *s = report_progress_of(j->request);
    *s = (struct localapi_derp_report){.job = j};
    localapi_stream(j->request, report_piece);
}

static void tls_result(struct localapi_derp_job *j, const struct derp_probe_result *result,
                       unsigned v6)
{
    char host[sizeof j->check.host * 2 + 3];
    flag_quote(host, sizeof host, j->check.host);
    if (result->error) {
        char addr[384];
        const char *ip = v6 ? j->check.ipv6 : j->check.ipv4;
        if (!*ip)
            ip = j->check.host;
        fmt(addr, sizeof addr, strchr(ip, ':') ? "[%s]:%u" : "%s:%u", ip,
            j->check.node.port ? j->check.node.port : 443);
        char quoted[512];
        flag_quote(quoted, sizeof quoted, addr);
        message(j, LOCALAPI_DERP_ERROR, "Error %s to node %s @ %s%s over IPv%u: %s",
                result->connected ? "upgrading connection" : "connecting", host, quoted,
                result->connected ? " to TLS" : "", v6 ? 6 : 4,
                result->detail ? result->detail : go_errno_text(result->error));
        return;
    }
    if (!v6) {
        j->check.has4 = 1;
        return;
    }
    j->check.has6 = 1;
    message(j, j->check.has4 ? LOCALAPI_DERP_INFO : LOCALAPI_DERP_WARNING,
            j->check.has4 ? "Node %s has working IPv4 and IPv6 connectivity"
                          : "Node %s only has IPv6 connectivity, not IPv4",
            host);
}

static void stun_result(struct localapi_derp_job *j, const struct derp_probe_result *result)
{
    const char *host = j->check.host;
    char addr[NETADDR_PORT_TEXT_MAX], local[NETADDR_PORT_TEXT_MAX];
    if (!result->error) {
        netaddr_format_port(&result->mapped, addr, sizeof addr);
        message(j, LOCALAPI_DERP_INFO, "Node \"%s\" returned IPv4 STUN response: %s", host, addr);
        return;
    }
    switch (result->stun_failure) {
    case DERP_STUN_SKIP:
        break;
    case DERP_STUN_DNS:
        message(j, LOCALAPI_DERP_ERROR, "Error resolving node \"%s\" IPv4 addresses: %s", host,
                result->detail);
        break;
    case DERP_STUN_LISTEN:
        message(j, LOCALAPI_DERP_ERROR, "Error creating IPv4 STUN listener: listen udp4 :0: %s",
                go_errno_text(result->error));
        break;
    case DERP_STUN_SEND:
        netaddr_format_port(&result->target, addr, sizeof addr);
        netaddr_format_port(&result->local, local, sizeof local);
        message(j, LOCALAPI_DERP_ERROR,
                "Error sending IPv4 STUN packet to %s (\"%s\"): write udp4 %s->%s: sendto: %s",
                addr, host, local, addr, go_errno_text(result->error));
        break;
    case DERP_STUN_TIMEOUT:
        message(j, LOCALAPI_DERP_WARNING, "Node \"%s\" did not return a IPv4 STUN response", host);
        break;
    }
}

static void probe_done(void *ctx, const struct derp_probe_result *result)
{
    struct localapi_derp_job *j = ctx;
    if (!j->request)
        return;
    enum localapi_derp_phase phase = j->run.phase;
    if (phase == LOCALAPI_DERP_TLS4 || phase == LOCALAPI_DERP_TLS6)
        tls_result(j, result, phase == LOCALAPI_DERP_TLS6);
    else if (phase == LOCALAPI_DERP_CAPTIVE && result->error)
        message(j, LOCALAPI_DERP_WARNING,
                "Error making request to the captive portal check "
                "\"http://%s/generate_204?t=%lld\"; is port 80 blocked?",
                j->check.host, (long long)j->check.captive_started);
    else if (phase == LOCALAPI_DERP_STUN4)
        stun_result(j, result);
    j->run.phase = phase_probes[j->run.phase].next;
    loop_timer_set(&j->timer, 0);
}

static void relay_state(void *ctx, int connected, struct derpconn_error error)
{
    struct localapi_derp_job *j = ctx;
    j->check.error = connected ? derpconn_error_none() : error;
    if (connected) {
        const struct node_public *key = derpconn_server_key(&j->relay);
        if (!j->check.keys) {
            j->check.server_keys[0] = *key;
            j->check.keys = 1;
            message(j, LOCALAPI_DERP_INFO,
                    "Successfully established a DERP connection with node \"%s\"", j->check.host);
        } else {
            unsigned i = 0;
            while (i < j->check.keys && !key_node_equal(&j->check.server_keys[i], key))
                i++;
            if (i == j->check.keys && j->check.keys < LOCALAPI_DERP_TRIES)
                j->check.server_keys[j->check.keys++] = *key;
        }
    }
    j->check.stage_done = 1;
    loop_timer_set(&j->timer, 0);
}

static const struct nm_region *region(const struct netmap *m, const char *name, unsigned *count);

static void relay_error(struct localapi_derp_job *j)
{
    const struct derpconn_http *http =
        derpconn_error_is_system(j->check.error) ? NULL : derpconn_upgrade_error(&j->relay);
    char detail[384];
    const char *error = derpconn_error_detail(&j->relay, detail, sizeof detail);
    char body[4 * DERPCONN_HTTP_ERROR_MAX + 3];
    if (http) {
        flag_quote_bytes(body, sizeof body, http->body, http->body_len);
        error = "GET failed: status ";
    } else if (!error) {
        error = derpconn_error_is_system(j->check.error)
            ? go_errno_text(derpconn_error_code(j->check.error))
            : "DERP handshake failed";
    }
    message(j, LOCALAPI_DERP_ERROR,
            "Error connecting to node \"%s\" @ try %u: derphttp.Client.Connect connect to "
            "region %lld (%s): %s%s%s%s",
            j->check.host, j->check.repeat, (long long)j->run.region, j->run.region_code, error,
            http ? http->status : "", http ? ": " : "", http ? body : "");
}

static int load_node(struct localapi_derp_job *j)
{
    const struct netmap *m = ipn_netmap();
    char name[24];
    fmt(name, sizeof name, "%lld", (long long)j->run.region);
    unsigned count = 0;
    const struct nm_region *reg = region(m, name, &count);
    const struct nm_derp_node *n = reg ? netmap_first(m, reg->nodes) : NULL;
    for (unsigned i = 0; n && i < j->run.node_index; i++)
        n = netmap_next(m, n);
    if (!n)
        return 0;
    j->check = (struct localapi_derp_node){.stun_port = n->stun_debug_port};
    fmt_copy(j->check.host, sizeof j->check.host, netmap_string(m, n->hostname));
    fmt_copy(j->check.ipv4, sizeof j->check.ipv4, netmap_string(m, n->ipv4));
    fmt_copy(j->check.ipv6, sizeof j->check.ipv6, netmap_string(m, n->ipv6));
    fmt_copy(j->check.cert, sizeof j->check.cert, netmap_string(m, n->certname));
    j->check.node = (struct derp_node){
        .hostname = j->check.host,
        .ipv4 = j->check.ipv4,
        .ipv6 = j->check.ipv6,
        .certname = j->check.cert,
        .port = n->derp_port > 0 && n->derp_port <= UINT16_MAX ? (uint16_t)n->derp_port : 0,
        .insecure_for_tests = n->insecure};
    if (n->stun_only) {
        message(j, LOCALAPI_DERP_INFO, "Node \"%s\" is marked STUNOnly; skipped non-STUN checks",
                j->check.host);
        j->run.phase = LOCALAPI_DERP_STUN4;
    }
    return 1;
}

static void drive(struct loop_timer *timer)
{
    struct localapi_derp_job *j = container_of(timer, struct localapi_derp_job, timer);
    if (j->run.phase == LOCALAPI_DERP_CONNECT && !j->check.has4 && !j->check.has6)
        j->run.phase = LOCALAPI_DERP_NEXT_NODE;
    if (j->run.phase == LOCALAPI_DERP_NEXT_NODE) {
        j->run.node_index++;
        j->run.phase = LOCALAPI_DERP_TLS4;
    }
    if (j->run.phase == LOCALAPI_DERP_TLS4 && !load_node(j)) {
        report(j);
        return;
    }
    if (j->run.phase == LOCALAPI_DERP_CONNECT) {
        if (j->check.stage_done) {
            if (derpconn_error_is_set(j->check.error))
                relay_error(j);
            derpconn_close(&j->relay);
            j->check.repeat++;
            j->check.stage_done = 0;
        }
        if (j->check.repeat < LOCALAPI_DERP_TRIES) {
            static const struct derpconn_cb cb = {.state = relay_state, .probe = 1};
            if (derpconn_start(&j->relay, &j->check.node, &j->run.private_key, &cb, j)) {
                j->check.error = derpconn_error_system(errno);
                j->check.stage_done = 1;
                loop_timer_set(timer, 0);
            }
            return;
        }
        if (j->check.keys > 1)
            message(j, LOCALAPI_DERP_ERROR,
                    "Received multiple server public keys (%u); is the DERP server behind a load "
                    "balancer?",
                    j->check.keys);
        j->run.phase = LOCALAPI_DERP_STUN4;
    }
    if (j->run.phase == LOCALAPI_DERP_CAPTIVE)
        j->check.captive_started = time(NULL);
    if (derp_probe(&j->check.node, phase_probes[j->run.phase].probe, j->check.stun_port, probe_done,
                   j)) {
        struct derp_probe_result result = {.error = errno};
        probe_done(j, &result);
    }
}

static const struct nm_region *region(const struct netmap *m, const char *name, unsigned *count)
{
    const struct nm_region *found = NULL;
    uint64_t id = 0;
    const char *digits = *name == '+' ? name + 1 : name;
    int number = !parse_u64(digits, strlen(digits), 10, &id) && id && id < (UINT64_C(1) << 53);
    for (const struct nm_region *r = netmap_regions(m); r; r = netmap_next(m, r)) {
        (*count)++;
        if ((number && id == (uint64_t)r->map_id) ||
            (!number && !strcmp(name, netmap_string(m, r->code))))
            found = r;
    }
    return found;
}

void localapi_serve_debug_derp(struct localapi_req *r)
{
    struct localapi_derp_job *j = NULL;
    for (unsigned i = 0; i < LOCALAPI_DERP_JOBS; i++)
        if (!localapi_derp_jobs[i].request && !derpconn_busy(&localapi_derp_jobs[i].relay)) {
            j = &localapi_derp_jobs[i];
            break;
        }
    if (!j) {
        localapi_reply_error(r, 503, "too many DERP diagnostics");
        return;
    }
    j->request = r;
    j->run = (struct localapi_derp_run){.phase = LOCALAPI_DERP_TLS4, .region = -1};
    j->check = (struct localapi_derp_node){0};
    j->timer.cb = drive;
    localapi_defer(r, cancel);
    char name[LOCALAPI_QUERY_MAX];
    (void)localapi_form_value(r, "region", name, sizeof name);
    const struct netmap *m = ipn_netmap();
    unsigned count = 0;
    const struct nm_region *reg = region(m, name, &count);
    if (!m || !netmap_state(m)->derp.off)
        message(j, LOCALAPI_DERP_ERROR, "no DERP map (not connected?)");
    else if (!reg) {
        char quoted[4 * LOCALAPI_QUERY_MAX + 3];
        flag_quote(quoted, sizeof quoted, name);
        message(j, LOCALAPI_DERP_ERROR, "no such region %s in DERP map", quoted);
    } else {
        j->run.region = reg->map_id;
        fmt_copy(j->run.region_code, sizeof j->run.region_code, netmap_string(m, reg->code));
        message(j, LOCALAPI_DERP_INFO, "Region %lld == \"%s\"", (long long)reg->region_id,
                netmap_string(m, reg->code));
        if (count == 1)
            message(
                j, LOCALAPI_DERP_WARNING,
                "Having only a single DERP region (i.e. removing the default Tailscale-provided "
                "regions) is a single point of failure and could hamper connectivity");
        if (reg->avoid)
            message(j, LOCALAPI_DERP_WARNING, "Region is marked with Avoid bit");
        if (!reg->nodes.first.off)
            message(j, LOCALAPI_DERP_ERROR, "Region has no nodes defined");
    }
    random_bytes(j->run.private_key.b, sizeof j->run.private_key.b);
    loop_timer_set(&j->timer, 0);
}
