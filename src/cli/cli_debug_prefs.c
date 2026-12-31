/* Prefs.Pretty for debug output, using the shared preference decoder. */
#include "base/feature.h"
#include "base/flag_quote.h"
#include "base/fmt.h"
#include "base/lit.h"
#include "cli/cli_debug.h"
#include "cli/cli_out.h"
#include "cli/cli_prefs.h"
#include "prefs/ipn_prefs.h"
#include "prefs/netfilter_mode.h"
#include <string.h>

static const char *boolean(int value)
{
    return value ? "true" : "false";
}

static void enabled(const char *name, int value)
{
    if (value)
        fd_printf_stdout("%s=true ", name);
}

static void quoted(const char *name, const char *value)
{
    if (!*value)
        return;
    char text[2048];
    flag_quote(text, sizeof text, value);
    fd_printf_stdout("%s=%s ", name, text);
}

static void list(const struct ipn_prefs *p, enum ipn_prefs_id id, const char *separator)
{
    size_t cursor = 0;
    unsigned count = 0;
    char text[2048];
    while (ipn_prefs_next_string(p, id, &cursor, text, sizeof text) >= 0)
        fd_printf_stdout("%s%s", count++ ? separator : "", text);
}

static void routes(const struct ipn_prefs *p)
{
    const char *exit = *p->exit_node_ip ? p->exit_node_ip : p->exit_node_id;
    if (UTS_HAS_USEEXITNODE && *exit)
        fd_printf_stdout("exit=%s lan=%s ", exit, boolean(p->exit_node_allow_lan_access));
    if (UTS_HAS_USEEXITNODE && *p->auto_exit_node)
        fd_printf_stdout("auto=%s ", p->auto_exit_node);
    if (!UTS_HAS_ADVERTISEROUTES)
        return;
    cli_out(LIT("routes=["));
    list(p, IPF_ADVERTISE_ROUTES, " ");
    cli_out(LIT("] "));
    size_t routes = ipn_prefs_count(p, IPF_ADVERTISE_ROUTES);
    if (routes || p->no_snat)
        fd_printf_stdout("snat=%s ", boolean(!p->no_snat));
    if (routes || p->no_stateful_filtering == OPT_TRUE)
        fd_printf_stdout("statefulFiltering=%s ", boolean(p->no_stateful_filtering != OPT_TRUE));
}

static void services(const struct ipn_prefs *p)
{
    if (ipn_prefs_count(p, IPF_ADVERTISE_TAGS)) {
        cli_out(LIT("tags="));
        list(p, IPF_ADVERTISE_TAGS, ",");
        cli_out(LIT(" "));
    }
    if (ipn_prefs_count(p, IPF_ADVERTISE_SERVICES)) {
        cli_out(LIT("services="));
        list(p, IPF_ADVERTISE_SERVICES, ",");
        cli_out(LIT(" "));
    }
}

static const char *auto_update_label(const struct ipn_prefs *p)
{
    if (p->auto_update.apply == OPT_TRUE)
        return "on";
    if (p->auto_update.check)
        return "check";
    return "off";
}

static void features(const struct ipn_prefs *p)
{
    if (UTS_HAS_CLIENTUPDATE)
        fd_printf_stdout("update=%s ", auto_update_label(p));
    if (UTS_HAS_APPCONNECTORS && p->app_connector.advertise)
        cli_out(LIT("appconnector=advertise "));
    if (!UTS_HAS_RELAYSERVER)
        return;
    if (p->relay_server_port.set)
        fd_printf_stdout("relayServerPort=%u ", p->relay_server_port.value);
    if (ipn_prefs_count(p, IPF_RELAY_SERVER_STATIC_ENDPOINTS)) {
        cli_out(LIT("relayServerStaticEndpoints=["));
        list(p, IPF_RELAY_SERVER_STATIC_ENDPOINTS, " ");
        cli_out(LIT("] "));
    }
}

int cli_debug_pretty_prefs(void)
{
    struct ipn_prefs p;
    if (cli_pref_fetch(&p))
        return 1;
    cli_out(LIT("Prefs{"));
    if (UTS_HAS_USEROUTES)
        fd_printf_stdout("ra=%s ", boolean(p.route_all));
    if (UTS_HAS_DNS)
        fd_printf_stdout("dns=%s want=%s ", boolean(p.corp_dns), boolean(p.want_running));
    if (UTS_HAS_SSH)
        enabled("ssh", p.run_ssh);
    if (UTS_HAS_WEBCLIENT)
        enabled("webclient", p.run_web_client);
    enabled("loggedout", p.logged_out);
    if (p.sync == OPT_FALSE)
        cli_out(LIT("sync=false "));
    enabled("server", p.force_daemon);
    enabled("notepad", p.notepad_urls);
    enabled("shields", p.shields_up);
    enabled("remoteconfig", p.remote_config);
    routes(&p);
    services(&p);
    fd_printf_stdout("nf=%s ", netfilter_mode_name(p.netfilter_mode));
    if (strcmp(p.control_url, TS_DEFAULT_CONTROL_URL) != 0)
        quoted("url", p.control_url);
    quoted("host", p.hostname);
    quoted("op", p.operator_user);
    if (*p.netfilter_kind)
        fd_printf_stdout("netfilterKind=%s ", p.netfilter_kind);
    features(&p);
    if (p.persist.present) {
        char user[1024];
        flag_quote(user, sizeof user, p.persist.user_profile.login_name);
        fd_printf_stdout("Persist{o=, n= u=%s ak=-}", user);
    } else
        cli_out(LIT("Persist=nil"));
    cli_out(LIT("}\n"));
    return 0;
}
