/* Whether a kernel request installs something or removes it, for the router's prefixes and
 * policy rules and the firewall's rules alike. */
#ifndef SUBSCALE_OS_CHANGE_INTERNAL_H
#define SUBSCALE_OS_CHANGE_INTERNAL_H

enum os_change {
    OS_DELETE,
    OS_ADD
};
#endif
