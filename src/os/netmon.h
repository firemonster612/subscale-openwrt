/* Bounded Linux network snapshots and event-loop change notifications. */
#ifndef SUBSCALE_NETMON_H
#define SUBSCALE_NETMON_H
#include "base/netlink.h"
#include <stddef.h>
#include <stdint.h>
typedef void (*netmon_cb)(const struct netlink_change *change);
/* Consumers: magicsock, the engine and routecheck.
 * Callbacks run on the loop and borrow the delta only until they return. */
int netmon_watch(netmon_cb cb);
void netmon_unwatch(netmon_cb cb);
/* One consumer, the router's rule repair: each deleted policy rule's priority, or 0 when
 * the kernel dropped events. Not debounced. EBUSY while another callback watches. */
typedef void (*netmon_rule_cb)(uint32_t priority);
int netmon_watch_rules(netmon_rule_cb cb);
void netmon_unwatch_rules(netmon_rule_cb cb);
/* Subscribe before the initial snapshot. tun is the actual tunnel name, or NULL.
 * Returns 0 or positive errno. Start after loop_init; close before engine shutdown. */
int netmon_start(const char *tun);
void netmon_close(void);
/* Borrowed default-route interface name, or "" without a default route. */
const char *netmon_default_interface(void);
int netmon_can_probe_captive(void);
/* Format a fresh interface summary as netmon.State.String does. */
void netmon_format_state(char *out, size_t cap);
struct html_buf;
void netmon_debug_interfaces(struct html_buf *w);
#endif
