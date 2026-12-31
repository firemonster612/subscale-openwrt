/* Whether a feature tag is built: 1, or 0 when `make OMIT=` leaves it out (UTS_OMIT_<TAG>).
 * Test these for a difference in a module's own behaviour, such as a field it prints or the
 * error it gives. Code that belongs to a feature lives in that feature's files
 * (tools/featurefiles.txt), and callers reach it through the stubs in its header. */
#ifndef SUBSCALE_FEATURE_H
#define SUBSCALE_FEATURE_H

#if defined(UTS_OMIT_SSH) || defined(UTS_NO_SSH_EXTRAS)
#define UTS_HAS_SSH_EXTRAS 0
#else
#define UTS_HAS_SSH_EXTRAS 1
#endif

#ifdef UTS_OMIT_TUNDEVSTATS
#define UTS_HAS_TUNDEVSTATS 0
#else
#define UTS_HAS_TUNDEVSTATS 1
#endif

#ifdef UTS_OMIT_ACE
#define UTS_HAS_ACE 0
#else
#define UTS_HAS_ACE 1
#endif

#ifdef UTS_OMIT_ACME
#define UTS_HAS_ACME 0
#else
#define UTS_HAS_ACME 1
#endif

#ifdef UTS_OMIT_CAPTIVEPORTAL
#define UTS_HAS_CAPTIVEPORTAL 0
#else
#define UTS_HAS_CAPTIVEPORTAL 1
#endif

#ifdef UTS_OMIT_ADVERTISEROUTES
#define UTS_HAS_ADVERTISEROUTES 0
#else
#define UTS_HAS_ADVERTISEROUTES 1
#endif

#ifdef UTS_OMIT_APPCONNECTORS
#define UTS_HAS_APPCONNECTORS 0
#else
#define UTS_HAS_APPCONNECTORS 1
#endif

#ifdef UTS_OMIT_ROUTECHECK
#define UTS_HAS_ROUTECHECK 0
#else
#define UTS_HAS_ROUTECHECK 1
#endif

#ifdef UTS_OMIT_C2N
#define UTS_HAS_C2N 0
#else
#define UTS_HAS_C2N 1
#endif

#ifdef UTS_OMIT_CACHENETMAP
#define UTS_HAS_CACHENETMAP 0
#else
#define UTS_HAS_CACHENETMAP 1
#endif

#ifdef UTS_OMIT_CLIENTMETRICS
#define UTS_HAS_CLIENTMETRICS 0
#else
#define UTS_HAS_CLIENTMETRICS 1
#endif

#ifdef UTS_OMIT_CLIENTUPDATE
#define UTS_HAS_CLIENTUPDATE 0
#else
#define UTS_HAS_CLIENTUPDATE 1
#endif

#ifdef UTS_OMIT_COLORABLE
#define UTS_HAS_COLORABLE 0
#else
#define UTS_HAS_COLORABLE 1
#endif

#ifdef UTS_OMIT_COMPLETION
#define UTS_HAS_COMPLETION 0
#else
#define UTS_HAS_COMPLETION 1
#endif

#ifdef UTS_OMIT_COMPLETION_SCRIPTS
#define UTS_HAS_COMPLETION_SCRIPTS 0
#else
#define UTS_HAS_COMPLETION_SCRIPTS 1
#endif

#ifdef UTS_OMIT_CONN25
#define UTS_HAS_CONN25 0
#else
#define UTS_HAS_CONN25 1
#endif

#ifdef UTS_OMIT_DEBUG
#define UTS_HAS_DEBUG 0
#else
#define UTS_HAS_DEBUG 1
#endif

#ifdef UTS_OMIT_DNS
#define UTS_HAS_DNS 0
#else
#define UTS_HAS_DNS 1
#endif

#ifdef UTS_OMIT_DOCTOR
#define UTS_HAS_DOCTOR 0
#else
#define UTS_HAS_DOCTOR 1
#endif

#ifdef UTS_OMIT_DRIVE
#define UTS_HAS_DRIVE 0
#else
#define UTS_HAS_DRIVE 1
#endif

#ifdef UTS_OMIT_GRO
#define UTS_HAS_GRO 0
#else
#define UTS_HAS_GRO 1
#endif

#ifdef UTS_OMIT_HEALTH
#define UTS_HAS_HEALTH 0
#else
#define UTS_HAS_HEALTH 1
#endif

#ifdef UTS_OMIT_IDENTITYFEDERATION
#define UTS_HAS_IDENTITYFEDERATION 0
#else
#define UTS_HAS_IDENTITYFEDERATION 1
#endif

#ifdef UTS_OMIT_IPTABLES
#define UTS_HAS_IPTABLES 0
#else
#define UTS_HAS_IPTABLES 1
#endif

#ifdef UTS_OMIT_LOGTAIL
#define UTS_HAS_LOGTAIL 0
#else
#define UTS_HAS_LOGTAIL 1
#endif

#ifdef UTS_OMIT_NETLOG
#define UTS_HAS_NETLOG 0
#else
#define UTS_HAS_NETLOG 1
#endif

#ifdef UTS_OMIT_NETSTACK
#define UTS_HAS_NETSTACK 0
#else
#define UTS_HAS_NETSTACK 1
#endif

#ifdef UTS_OMIT_OAUTHKEY
#define UTS_HAS_OAUTHKEY 0
#else
#define UTS_HAS_OAUTHKEY 1
#endif

#ifdef UTS_OMIT_PEERAPICLIENT
#define UTS_HAS_PEERAPICLIENT 0
#else
#define UTS_HAS_PEERAPICLIENT 1
#endif

#ifdef UTS_OMIT_PEERAPISERVER
#define UTS_HAS_PEERAPISERVER 0
#else
#define UTS_HAS_PEERAPISERVER 1
#endif

#ifdef UTS_OMIT_NATTRAVERSAL
#define UTS_HAS_NATTRAVERSAL 0
#else
#define UTS_HAS_NATTRAVERSAL 1
#endif

#ifdef UTS_OMIT_NETWORKMANAGER
#define UTS_HAS_NETWORKMANAGER 0
#else
#define UTS_HAS_NETWORKMANAGER 1
#endif

#ifdef UTS_OMIT_PORTMAPPER
#define UTS_HAS_PORTMAPPER 0
#else
#define UTS_HAS_PORTMAPPER 1
#endif

#ifdef UTS_OMIT_QRCODES
#define UTS_HAS_QRCODES 0
#else
#define UTS_HAS_QRCODES 1
#endif

#ifdef UTS_OMIT_RELAYSERVER
#define UTS_HAS_RELAYSERVER 0
#else
#define UTS_HAS_RELAYSERVER 1
#endif

#ifdef UTS_OMIT_REMOTECONFIG
#define UTS_HAS_REMOTECONFIG 0
#else
#define UTS_HAS_REMOTECONFIG 1
#endif

#ifdef UTS_OMIT_HUJSONCONF
#define UTS_HAS_HUJSONCONF 0
#else
#define UTS_HAS_HUJSONCONF 1
#endif

#ifdef UTS_OMIT_RESOLVED
#define UTS_HAS_RESOLVED 0
#else
#define UTS_HAS_RESOLVED 1
#endif

#ifdef UTS_OMIT_SERVE
#define UTS_HAS_SERVE 0
#else
#define UTS_HAS_SERVE 1
#endif

#ifdef UTS_OMIT_SSH
#define UTS_HAS_SSH 0
#else
#define UTS_HAS_SSH 1
#endif

#ifdef UTS_OMIT_SYSPOLICY
#define UTS_HAS_SYSPOLICY 0
#else
#define UTS_HAS_SYSPOLICY 1
#endif

#ifdef UTS_OMIT_TAILDROP
#define UTS_HAS_TAILDROP 0
#else
#define UTS_HAS_TAILDROP 1
#endif

#ifdef UTS_OMIT_TAILNETLOCK
#define UTS_HAS_TAILNETLOCK 0
#else
#define UTS_HAS_TAILNETLOCK 1
#endif

#ifdef UTS_OMIT_UDPTRANSPORT
#define UTS_HAS_UDPTRANSPORT 0
#else
#define UTS_HAS_UDPTRANSPORT 1
#endif

#ifdef UTS_OMIT_UNIXSOCKETIDENTITY
#define UTS_HAS_UNIXSOCKETIDENTITY 0
#else
#define UTS_HAS_UNIXSOCKETIDENTITY 1
#endif

#ifdef UTS_OMIT_USEEXITNODE
#define UTS_HAS_USEEXITNODE 0
#else
#define UTS_HAS_USEEXITNODE 1
#endif

#ifdef UTS_OMIT_USEPROXY
#define UTS_HAS_USEPROXY 0
#else
#define UTS_HAS_USEPROXY 1
#endif

#ifdef UTS_OMIT_USERMETRICS
#define UTS_HAS_USERMETRICS 0
#else
#define UTS_HAS_USERMETRICS 1
#endif

#ifdef UTS_OMIT_USEROUTES
#define UTS_HAS_USEROUTES 0
#else
#define UTS_HAS_USEROUTES 1
#endif

#ifdef UTS_OMIT_WAKEONLAN
#define UTS_HAS_WAKEONLAN 0
#else
#define UTS_HAS_WAKEONLAN 1
#endif

#ifdef UTS_OMIT_WEBCLIENT
#define UTS_HAS_WEBCLIENT 0
#else
#define UTS_HAS_WEBCLIENT 1
#endif

#endif
