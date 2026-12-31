/* Exercise the CLI's services file, target, port range and tag parsers through cprobe. */
#include "../support/probe_io.h"
#include "base/fmt.h"
#include "base/lit.h"
#include "cli/cli.h"
#include "cli/cli_prefs.h"
#include "cli/cli_serve_file.h"
#include "cli/cli_serve_internal.h"
#include "proto/json_write.h"
#include <string.h>

static void reply_text(const char *text)
{
    probe_hex((const uint8_t *)text, strlen(text));
}

static void write_text(struct json_w *w, const char *text)
{
    json_str(w, text, strlen(text));
}

static void reply_json(const struct json_w *w)
{
    if (w->overflow)
        probe_err("output too long");
    else
        probe_hex((const uint8_t *)w->buf, w->len);
}

/* The CLI retains only any, TCP, or other for a source protocol. TUN uses no target ports. */
static void write_endpoint(struct json_w *w, const struct cli_serve_endpoint *e)
{
    const char *const sources[] = {"any", "tcp", "other"};
    char ports[CLI_PORT_RANGE_TEXT], source[CLI_PORT_RANGE_TEXT + sizeof "other:"];
    cli_port_range_text(ports, e->source);
    fmt(source, sizeof source, "%s:%s", sources[e->source_proto], ports);
    json_arr(w);
    write_text(w, source);
    write_text(w, e->proto == CLI_PROTO_TUN ? "TUN" : cli_serve_proto_name(e->proto));
    write_text(w, e->destination);
    if (e->proto != CLI_PROTO_TUN) {
        cli_port_range_text(ports, e->ports);
        write_text(w, ports);
    }
    json_arr_end(w);
}

static void write_service(struct json_w *w, const struct cli_serve_details *svc)
{
    const struct cli_serve_endpoint *ordered[CLI_SERVE_ENDPOINTS_MAX];
    for (unsigned i = 0; i < svc->count; i++) {
        const struct cli_serve_endpoint *e = &svc->endpoints[i];
        unsigned at = i;
        while (at && ordered[at - 1]->source.first > e->source.first) {
            ordered[at] = ordered[at - 1];
            at--;
        }
        ordered[at] = e;
    }
    json_arr(w);
    write_text(w, svc->name);
    json_bool(w, svc->advertised);
    json_arr(w);
    for (unsigned i = 0; i < svc->count; i++)
        write_endpoint(w, ordered[i]);
    json_arr_end(w);
    json_arr_end(w);
}

void probe_services_file(const struct probe_req *r)
{
    size_t len;
    const uint8_t *field = probe_field(r, "hex", &len);
    char service[SERVE_KEY_MAX];
    if (!field || len >= SERVE_JSON_MAX || !probe_text(r, "service", service, sizeof service)) {
        probe_err("invalid");
        return;
    }
    static char text[SERVE_JSON_MAX];
    static struct cli_services_file file;
    memcpy(text, field, len);
    cli_clear_error();
    if (cli_services_file_decode(&file, text, len, service)) {
        reply_text(cli_error_text());
        return;
    }
    const struct cli_serve_details *ordered[SERVE_SERVICES_MAX];
    for (unsigned i = 0; i < file.count; i++) {
        const struct cli_serve_details *svc = &file.services[i];
        unsigned at = i;
        while (at && strcmp(ordered[at - 1]->name, svc->name) > 0) {
            ordered[at] = ordered[at - 1];
            at--;
        }
        ordered[at] = svc;
    }
    char out[2 * SERVE_JSON_MAX];
    struct json_w w;
    json_w_init(&w, out, sizeof out);
    json_arr(&w);
    json_bool(&w, file.legacy);
    json_arr(&w);
    for (unsigned i = 0; i < file.count; i++)
        write_service(&w, ordered[i]);
    json_arr_end(&w);
    json_arr_end(&w);
    reply_json(&w);
}

void probe_serve_target(const struct probe_req *r)
{
    const enum cli_serve_type types[] = {CLI_SERVE_HTTP, CLI_SERVE_HTTPS, CLI_SERVE_TCP,
                                         CLI_SERVE_TLS};
    const uint8_t *kind = probe_fixed(r, "kind", 1);
    char text[SERVE_STRING_MAX + 1], out[SERVE_STRING_MAX + 1];
    if (!kind || *kind >= sizeof types / sizeof types[0] ||
        !probe_text(r, "hex", text, sizeof text)) {
        probe_err("invalid");
        return;
    }
    cli_clear_error();
    reply_text(cli_serve_target(out, text, types[*kind]) ? cli_error_text() : out);
}

void probe_proto_port_range(const struct probe_req *r)
{
    char source[SERVE_KEY_MAX], target[SERVE_STRING_MAX + 1];
    if (!probe_text(r, "hex", source, sizeof source) ||
        !probe_text(r, "target", target, sizeof target)) {
        probe_err("invalid");
        return;
    }
    struct cli_serve_endpoint endpoint;
    cli_clear_error();
    if (cli_serve_parse_source(source, &endpoint) || cli_serve_parse_target(target, &endpoint)) {
        reply_text(cli_error_text());
        return;
    }
    char out[SERVE_JSON_MAX];
    struct json_w w;
    json_w_init(&w, out, sizeof out);
    write_endpoint(&w, &endpoint);
    reply_json(&w);
}

void probe_check_tag(const struct probe_req *r)
{
    char tag[1025];
    if (!probe_text(r, "hex", tag, sizeof tag) || !strchr(tag, ':') || strchr(tag, ',')) {
        probe_err("invalid");
        return;
    }
    struct ipn_prefs prefs;
    ipn_prefs_default(&prefs, IPN_ROUTES_STAGED);
    cli_clear_error();
    if (!cli_pref_tags(&prefs, tag)) {
        reply_text("");
        return;
    }
    const char *err = cli_error_text();
    size_t prefix = sizeof "tag: \"" - 1 + strlen(tag) + sizeof "\": " - 1;
    /* Strip the CLI's context to compare the single-tag check with tailcfg.CheckTag. */
    reply_text(!strncmp(err, LIT("tag: \"")) && strlen(err) >= prefix ? err + prefix : err);
}
