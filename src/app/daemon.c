/* tailscaled's command line, startup and shutdown. The flags are the
 * reference's Linux set. bird-socket, debug, syslog and verbose are parsed and not
 * acted on, so that valid command lines keep working. encrypt-state and
 * hardware-attestation need a TPM, which this build cannot use, so setting either
 * stops the daemon as the reference does on a device without one. */
#define _GNU_SOURCE /* setenv */
#include "app/daemon.h"
#include "acme/acme.h"
#include "acme/acme_store.h"
#include "base/feature.h"
#include "base/flag.h"
#include "base/flag_env.h"
#include "base/flag_quote.h"
#include "base/fmt.h"
#include "base/go_errno.h"
#include "base/log.h"
#include "base/loop.h"
#include "base/sock.h"
#include "base/static_check.h"
#include "cli/cli_catalog.h"
#include "cli/cli_socket.h"
#include "conn/conn.h"
#include "dns/dns_os.h"
#include "engine/engine.h"
#include "ipn/ipn.h"
#include "ipn/ipn_appc.h"
#include "ipn/ipn_config.h"
#include "ipn/ipn_policy.h"
#include "ipn/ipn_sdnotify.h"
#include "ipn/ipn_serve.h"
#include "localapi/localapi.h"
#include "logtail/logtail.h"
#include "magic/magicsock.h"
#include "netlog/netlog.h"
#include "os/netfilter.h"
#include "os/netmon.h"
#include "os/router.h"
#include "peerapi/peerapi.h"
#include "proto/zstd_stream.h"
#include "proxy/proxy.h"
#include "relay/relay.h"
#include "ssh/ssh_server.h"
#include "taildrop/taildrop.h"
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "base/lit.h"
#include "daemon_usage.inc"

#ifndef UTS_OMIT_TAILDROP
static void init_taildrop(const char *statedir, const char *state)
{
    taildrop_init(statedir, state);
    taildrop_set_notify(localapi_file_notify_received);
    taildrop_set_state(ipn_store_get, ipn_store_put);
}
static int reconfig_taildrop(const struct netmap *map, const struct ipn_prefs *prefs)
{
    (void)map;
    localapi_taildrop_profile(prefs);
    return 0;
}
#endif

/* The node services this build has (see struct ipn_service), in Hostinfo order. */
static const struct ipn_service services[] = {
#ifndef UTS_OMIT_SERVE
    {.reconfig = ipn_serve_reconfig, .hostinfo = ipn_serve_hostinfo},
#endif
#ifndef UTS_OMIT_TAILDROP
    {.init = init_taildrop, .reconfig = reconfig_taildrop},
#endif
#ifndef UTS_OMIT_SSH
    {.init = ssh_server_init, .reconfig = ssh_server_reconfig, .hostinfo = ssh_server_hostinfo},
#endif
#if !defined(UTS_OMIT_PEERAPISERVER) || !defined(UTS_OMIT_DRIVE)
    {
        .reconfig = peerapi_reconfig,
#ifndef UTS_OMIT_PEERAPISERVER
        .hostinfo = peerapi_services,
        .retry_pending = peerapi_retry_pending,
#endif
    },
#endif
#ifndef UTS_OMIT_OUTBOUNDPROXY
    {.reconfig = proxy_reconfig},
#endif
#ifndef UTS_OMIT_RELAYSERVER
    {.reconfig = relay_reconfig, .hostinfo = relay_hostinfo},
#endif
#ifndef UTS_OMIT_WEBCLIENT
    {.reconfig = localapi_web_reconfig},
#endif
    {0},
};
static const struct engine_cb engine_callbacks = {
    .status = ipn_engine_status,
    .peer_session = ipn_engine_peer_session,
    .endpoints = ipn_engine_endpoints,
    .netinfo = ipn_engine_netinfo,
    .peerapi_port = UTS_HAS_PEERAPISERVER ? peerapi_port : NULL,
#ifndef UTS_OMIT_DRIVE
    .drive_accept = peerapi_drive_accept,
#endif
};
static const struct ipn_cb ipn_callbacks = {
    .notify = localapi_notify,
    .services = services,
    .c2n = UTS_HAS_C2N ? localapi_c2n_handle : NULL,
    .c2n_release = UTS_HAS_C2N ? localapi_c2n_release : NULL,
};
/* conn first: the services listen through it. */
static void init_services(const char *tun, const char *statedir, const char *state)
{
    conn_init(tun);
    acme_store_init(statedir, state);
    ipn_set_var_root(statedir, state);
    if (UTS_HAS_PEERAPISERVER && UTS_HAS_APPCONNECTORS) {
        static const struct peerapi_appc appc = {.offering = ipn_appc_offering,
                                                 .observe = ipn_appc_observe};
        peerapi_set_appc(&appc);
    }
    for (const struct ipn_service *s = services; s->reconfig; s++)
        if (s->init)
            s->init(statedir, state);
}

static int start_netmon(const char *tun)
{
    int error = netmon_watch(magic_network_change);
    if (!error)
        error = netmon_start(tun);
    if (error)
        log_printf("netmon: %s", go_errno_text(error));
    return error;
}
struct usage_text {
    char text[2560];
    size_t len;
};
static int usage_write(void *ctx, const uint8_t *p, size_t n)
{
    struct usage_text *u = ctx;
    if (n > sizeof u->text - u->len)
        return -1;
    memcpy(u->text + u->len, p, n);
    u->len += n;
    return 0;
}
/* flag.Parse's ExitOnError: the error, then the usage, and exit code 2, or 0 for -h.
 * The usage is the full build's; a flag this build lacks (an omitted feature's) loses
 * its "  -name" line and the indented lines after it. */
static int parse_failed(const char *program, const struct flag_set *set, int parsed)
{
    if (parsed == FLAG_ERROR)
        log_printf("%s", set->error);
    fd_printf(2, "Usage of %s:\n", program);
    struct zstd_stream decoder;
    struct usage_text u = {.len = 0};
    zstd_stream_init(&decoder, 4096);
    int rc = zstd_stream_feed(&decoder, usage, sizeof usage - 1, usage_write, &u);
    zstd_stream_close(&decoder);
    if (rc != ZSTD_STREAM_DONE)
        return 2;
    int shown = 1;
    for (char *line = u.text, *end; line < u.text + u.len; line = end + 1) {
        end = memchr(line, '\n', (size_t)(u.text + u.len - line));
        if (!end)
            end = u.text + u.len - 1;
        if (!strncmp(line, LIT("  -"))) {
            struct flag f;
            shown = set->find(set->ctx, line + 3, strcspn(line + 3, " \n"), &f) >= 0;
        }
        if (shown)
            write_all(2, line, (size_t)(end + 1 - line));
    }
    return parsed == FLAG_HELP ? 0 : 2;
}
static int configure_state(char path[IPN_STATE_PATH_CAP], const char *state, const char *statedir)
{
    const char *base;
    if (*state)
        base = state;
    else if (*statedir)
        base = statedir;
    else
        base = "/var/lib/tailscale";
    const char *suffix = *state ? "" : "/tailscaled.state";
    size_t n = strlen(base);
    if (n + strlen(suffix) >= IPN_STATE_PATH_CAP) {
        fd_printf(2, "state path too long (limit %d bytes): ", IPN_STATE_PATH_CAP - 1);
        write_all(2, base, n);
        fd_printf(2, "%s\n", suffix);
        return -1;
    }
    fmt(path, IPN_STATE_PATH_CAP, "%s%s", base, suffix);
    return 0;
}
struct daemon_args {
    const char *state, *statedir, *socket, *tun, *config, *policy, *socks, *http_proxy;
    int cleanup, no_logs, version, encrypt_state, hardware_attestation;
    uint16_t port;
    /* Parsed and not acted on, so that valid command lines keep working. */
    const char *accepted_string;
    int accepted_bool;
    int64_t verbose;
};
/* A row of daemon_flags: a flag, and where its value goes in struct daemon_args. The name is
 * held inline so that the table needs no relocations. */
struct daemon_flag {
    char name[27];
    uint8_t type; /* enum flag_type */
    uint16_t offset;
};
#define DAEMON_FLAG(flag_name, type, member) \
    {flag_name, FLAG_CHECKED_TYPE(type, &((struct daemon_args *)NULL)->member), \
     offsetof(struct daemon_args, member) + \
         STATIC_CHECK(sizeof(flag_name) <= sizeof((struct daemon_flag *)NULL)->name, \
                      "a flag name and its NUL must fit struct daemon_flag")}
/* tailscaled's flags. A flag the reference registers only with a feature has its guard. */
static const struct daemon_flag daemon_flags[] = {
#ifndef UTS_OMIT_BIRD
    DAEMON_FLAG("bird-socket", FLAG_STRING, accepted_string),
#endif
    DAEMON_FLAG("cleanup", FLAG_BOOL, cleanup),
    DAEMON_FLAG("config", FLAG_STRING, config),
#ifndef UTS_OMIT_DEBUG
    DAEMON_FLAG("debug", FLAG_STRING, accepted_string),
#endif
#ifndef UTS_OMIT_TPM
    DAEMON_FLAG("encrypt-state", FLAG_BOOL, encrypt_state),
    DAEMON_FLAG("hardware-attestation", FLAG_BOOL, hardware_attestation),
#endif
    DAEMON_FLAG("no-logs-no-support", FLAG_BOOL, no_logs),
#ifndef UTS_OMIT_OUTBOUNDPROXY
    DAEMON_FLAG("outbound-http-proxy-listen", FLAG_STRING, http_proxy),
#endif
    DAEMON_FLAG("port", FLAG_PORT, port),
    DAEMON_FLAG("socket", FLAG_STRING, socket),
#ifndef UTS_OMIT_OUTBOUNDPROXY
    DAEMON_FLAG("socks5-server", FLAG_STRING, socks),
#endif
    DAEMON_FLAG("state", FLAG_STRING, state),
    DAEMON_FLAG("statedir", FLAG_STRING, statedir),
#ifndef UTS_OMIT_SYSLOG
    DAEMON_FLAG("syslog", FLAG_BOOL, accepted_bool),
#endif
#ifndef UTS_OMIT_SYSPOLICY
    DAEMON_FLAG("syspolicy-file", FLAG_STRING, policy),
#endif
    DAEMON_FLAG("tun", FLAG_STRING, tun),
    DAEMON_FLAG("verbose", FLAG_INT, verbose),
    DAEMON_FLAG("version", FLAG_BOOL, version),
};
enum {
    DAEMON_FLAGS = sizeof daemon_flags / sizeof daemon_flags[0]
};
/* tailscaled's flags into a: -1 to run, or the exit code. */
static int parse_args(int argc, char **argv, struct daemon_args *a)
{
    *a = (struct daemon_args){.state = "",
                              .statedir = "",
                              .socket = TS_DEFAULT_SOCKET_PATH,
                              .tun = "tailscale0",
                              .config = "",
                              .policy = "/etc/tailscale/syspolicy.json",
                              .socks = "",
                              .http_proxy = "",
                              .accepted_string = ""};
    struct flag flags[DAEMON_FLAGS];
    for (size_t i = 0; i < DAEMON_FLAGS; i++)
        flags[i] = (struct flag){daemon_flags[i].name, (enum flag_type)daemon_flags[i].type,
                                 (char *)a + daemon_flags[i].offset};
    struct flag_set set = {.find = flag_table_find,
                           .ctx = &(struct flag_table){flags, DAEMON_FLAGS}};
    int i = flag_parse(&set, argc - 1, argv + 1);
    if (i < 0)
        return parse_failed(argv[0], &set, i);
    if (a->version) {
        cli_catalog_version();
        return 0;
    }
    if (i + 1 < argc) {
        char list[512];
        flag_quote_args(list, sizeof list, argc - i - 1, argv + i + 1);
        log_printf("tailscaled does not take non-flag arguments: %s", list);
        return 1;
    }
    /* handleTPMFlags, with no TPM: log.Fatal without a timestamp. */
    const char *tpm = a->hardware_attestation
        ? "--hardware-attestation is not supported on this platform or in this build of tailscaled"
        : "--encrypt-state is not supported on this device or a TPM is not accessible";
    if (a->hardware_attestation || a->encrypt_state) {
        fd_printf(2, "%s\n", tpm);
        return 1;
    }
    return -1;
}
/* Like the reference, clean up what a crashed daemon or an unclean reboot left, before
 * starting and for --cleanup; tun is NULL for userspace networking, which has no router. */
static int clean_up(const char *tun)
{
    int dns_omitted = dns_os_cleanup(tun);
    if (tun)
        router_cleanup(tun);
    return dns_omitted;
}

/* daemon_main's steps, in the order it takes them. Each is inlined into it: as functions of
 * their own they change how LTO inlines the callees and grow the router build by about 250
 * bytes (GCC 14). */
#define DAEMON_STEP __attribute__((always_inline)) static inline
/* The TUN device's name, or NULL for userspace networking. */
DAEMON_STEP const char *tun_device(const struct daemon_args *a)
{
    return strcmp(a->tun, "userspace-networking") != 0 ? a->tun : NULL;
}
/* Check the flags against this build, choose the state path and clean up what a past run left:
 * -1 to go on, or the exit code. */
DAEMON_STEP int open_state(const struct daemon_args *a, const char *tun,
                           char state_path[IPN_STATE_PATH_CAP])
{
    if (a->no_logs)
        setenv(FLAG_NO_LOGS_ENV, "true", 1);
    if (configure_state(state_path, a->state, a->statedir))
        return 1;
    ipn_debug_set_dir(a->statedir, state_path);
    int dns_omitted = clean_up(tun);
    if (a->cleanup)
        return 0;
    return dns_omitted ? 1 : -1;
}
/* Logging and the engine, which binds its UDP port before it touches the router.
 * A failure leaves nothing to undo. Returns 0, or -1 after logging the failure. */
DAEMON_STEP int start_engine(const struct daemon_args *a, const char *tun)
{
    if (!UTS_HAS_NETSTACK && !tun) {
        log_printf("getLocalBackend error: userspace-networking support is not compiled in to this "
                   "binary");
        return -1;
    }
    /* The policy comes first: its LogTarget picks the log server, as the reference's
     * logpolicy.GetLogTarget hook. */
    ipn_policy_load(a->policy);
    char log_target[1024];
    logtail_start(ipn_policy_string(IPN_POLICY_LOG_TARGET, log_target, sizeof log_target));
    return engine_init(tun, a->port, &engine_callbacks) ? -1 : 0;
}
/* The node's services, the network monitor and the backend with its config. Returns 0, or
 * -1 after logging the failure; shut_down undoes what started. */
DAEMON_STEP int start_services(const struct daemon_args *a, const char *tun, const char *state_path)
{
    init_services(tun, a->statedir, state_path);
    const struct proxy_config proxy = {.socks_address = a->socks, .http_address = a->http_proxy};
    if (proxy_start(&proxy)) {
        log_printf("proxy listener: %s", go_errno_text(errno));
        return -1;
    }
    if (start_netmon(tun))
        return -1;
    /* Endpoints can have translated NAT ports. Use the bound socket ports,
     * including when --port=0, for the firewall's magicsock rules. */
    if (tun) {
        uint16_t ports[2];
        magic_ports(ports);
        netfilter_ports(ports[0], ports[1]);
    }
    if (ipn_init(state_path, tun != NULL, &ipn_callbacks))
        return -1;
    const char *config_error = ipn_configure(a->config);
    if (config_error) {
        log_printf("%s", config_error);
        return -1;
    }
    return 0;
}
/* Listen for the LocalAPI before starting the backend, as ipnserver.Server.Run does. */
DAEMON_STEP int listen_localapi(const char *socket)
{
    char dir[SOCK_UNIX_PATH_MAX];
    int created = 0;
    if (fmt_copy(dir, sizeof dir, socket) < sizeof dir && !sock_unix_abstract(socket)) {
        char *slash = strrchr(dir, '/');
        if (slash && slash != dir) {
            *slash = 0;
            if (!mkdir(dir, 0755))
                created = 1;
            else if (errno != EEXIST) {
                log_printf("localapi: mkdir %s: %s", dir, go_errno_text(errno));
                return -1;
            }
        }
    }
    if (localapi_listen(socket)) {
        int error = errno;
        log_printf(error == EADDRINUSE ? "safesocket.Listen: %s: %s" : "localapi: listen %s: %s",
                   socket, go_errno_text(error));
        if (created)
            (void)rmdir(dir);
        return -1;
    }
    localapi_web_init(socket);
    (void)loop_stop_on_shutdown();
    ipn_sdnotify_ready();
    return 0;
}
/* Run until a signal or a fatal error. Returns nonzero for a failure. */
DAEMON_STEP int run(void)
{
    ipn_start(NULL, NULL);
    int r = loop_run();
    return r | proxy_failed();
}
/* Undo start_services, listen_localapi and start_engine, whatever part of them ran. */
DAEMON_STEP void shut_down(void)
{
    proxy_close();
    netmon_close();
    netmon_unwatch(magic_network_change);
    localapi_close();
    acme_shutdown();
    ipn_shutdown();
    ssh_server_reap_children();
    engine_close();
    netlog_shutdown();
}

int daemon_main(int argc, char **argv)
{
    logtail_init();
    peerapi_debug_set_argv(argv);
    struct daemon_args a;
    int exit_code = parse_args(argc, argv, &a);
    if (exit_code >= 0)
        return exit_code;
    char state_path[IPN_STATE_PATH_CAP];
    const char *tun = tun_device(&a);
    exit_code = open_state(&a, tun, state_path);
    if (exit_code >= 0)
        return exit_code;
    if (loop_init()) {
        log_printf("loop: %s", go_errno_text(errno));
        return 1;
    }
    if (listen_localapi(a.socket))
        return 1;
    if (start_engine(&a, tun)) {
        localapi_close();
        return 1;
    }
    int failed = start_services(&a, tun, state_path) || run();
    shut_down();
    return failed;
}
