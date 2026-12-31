/* The name rules the CLI checks names against: util/dnsname's labels and hostnames, and
 * tailcfg.ServiceName's "svc:" names. Each check returns 0, or cli_fail's 1 with the
 * reference's error. */
#ifndef SUBSCALE_CLI_DNS_NAME_H
#define SUBSCALE_CLI_DNS_NAME_H

/* tailcfg.ServiceName's prefix. */
#define CLI_SERVICE_PREFIX "svc:"
/* dnsname.ValidHostname. */
int cli_dns_hostname_valid(const char *name);
/* ServiceName.Validate. */
int cli_service_name_valid(const char *name);
/* The service's DNS label: name after CLI_SERVICE_PREFIX, or NULL when name lacks it. */
const char *cli_service_label(const char *name);
#endif
