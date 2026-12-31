/* Shared identity display for whois and whoami. */
#ifndef SUBSCALE_CLI_WHOIS_H
#define SUBSCALE_CLI_WHOIS_H
/* ipnstate.TailnetStatus as JSON, whose name, MagicDNS suffix and flag fit with room to
 * spare: the most whoami copies out of status. */
enum {
    CLI_TAILNET_JSON_MAX = 2048
};
/* How whois and whoami print an identity: as text, or as the daemon's JSON. */
enum cli_whois_format {
    CLI_WHOIS_TEXT,
    CLI_WHOIS_JSON
};
/* Prints the identity at addr; tailnet, when not NULL, is whoami's CurrentTailnet JSON. */
int cli_whois_show(const char *addr, const char *proto, enum cli_whois_format format,
                   const char *tailnet);
#endif
