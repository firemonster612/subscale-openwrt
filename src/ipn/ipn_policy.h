/* Linux device policy snapshots and their enforced preference values. */
#ifndef SUBSCALE_IPN_POLICY_H
#define SUBSCALE_IPN_POLICY_H
#include "prefs/ipn_prefs.h"
#include "proto/json_write.h"

/* Registered Tailscale v1.104.7 policy keys, in name order, with each one's value type
 * (ipn_policy.c's): X(id, name, type). */
#define IPN_POLICY_KEYS(X) \
    X(ADMIN_CONSOLE, "AdminConsole", VISIBILITY) \
    X(ADVERTISE_EXIT_NODE, "AdvertiseExitNode", PREF) \
    X(ALLOW_INCOMING_CONNECTIONS, "AllowIncomingConnections", PREF) \
    X(ALLOW_TAILSCALED_RESTART, "AllowTailscaledRestart", BOOL) \
    X(ALLOWED_SUGGESTED_EXIT_NODES, "AllowedSuggestedExitNodes", LIST) \
    X(ALWAYS_ON_ENABLED, "AlwaysOn.Enabled", BOOL) \
    X(ALWAYS_ON_OVERRIDE_WITH_REASON, "AlwaysOn.OverrideWithReason", BOOL) \
    X(APPLY_UPDATES, "ApplyUpdates", VISIBILITY) \
    X(AUTH_KEY, "AuthKey", STRING) \
    X(CHECK_UPDATES, "CheckUpdates", PREF) \
    X(DEVICE_SERIAL_NUMBER, "DeviceSerialNumber", STRING) \
    X(ENABLE_DNS_REGISTRATION, "EnableDNSRegistration", PREF) \
    X(ENCRYPT_STATE, "EncryptState", BOOL) \
    X(EXIT_NODE_ALLOW_OVERRIDE, "ExitNode.AllowOverride", BOOL) \
    X(EXIT_NODE_ALLOW_LAN_ACCESS, "ExitNodeAllowLANAccess", PREF) \
    X(EXIT_NODE_ID, "ExitNodeID", STRING) \
    X(EXIT_NODE_IP, "ExitNodeIP", STRING) \
    X(EXIT_NODES_PICKER, "ExitNodesPicker", VISIBILITY) \
    X(FLUSH_DNS_ON_SESSION_UNLOCK, "FlushDNSOnSessionUnlock", BOOL) \
    X(HARDWARE_ATTESTATION, "HardwareAttestation", BOOL) \
    X(HOSTNAME, "Hostname", STRING) \
    X(INSTALL_UPDATES, "InstallUpdates", PREF) \
    X(KEY_EXPIRATION_NOTICE, "KeyExpirationNotice", DURATION) \
    X(LOG_SCM_INTERACTIONS, "LogSCMInteractions", BOOL) \
    X(LOG_TARGET, "LogTarget", STRING) \
    X(LOGIN_URL, "LoginURL", STRING) \
    X(MACHINE_CERTIFICATE_SUBJECT, "MachineCertificateSubject", STRING) \
    X(MANAGED_BY_CAPTION, "ManagedByCaption", STRING) \
    X(MANAGED_BY_ORGANIZATION_NAME, "ManagedByOrganizationName", STRING) \
    X(MANAGED_BY_URL, "ManagedByURL", STRING) \
    X(NETWORK_DEVICES, "NetworkDevices", VISIBILITY) \
    X(ONBOARDING_FLOW, "OnboardingFlow", VISIBILITY) \
    X(POSTURE_CHECKING, "PostureChecking", PREF) \
    X(PREFERENCES_MENU, "PreferencesMenu", VISIBILITY) \
    X(RECONNECT_AFTER, "ReconnectAfter", DURATION) \
    X(RESET_TO_DEFAULTS, "ResetToDefaults", VISIBILITY) \
    X(RUN_EXIT_NODE, "RunExitNode", VISIBILITY) \
    X(SUGGESTED_EXIT_NODE, "SuggestedExitNode", VISIBILITY) \
    X(TAILNET, "Tailnet", STRING) \
    X(TEST_MENU, "TestMenu", VISIBILITY) \
    X(UNATTENDED_MODE, "UnattendedMode", PREF) \
    X(UPDATE_MENU, "UpdateMenu", VISIBILITY) \
    X(USE_TAILSCALE_DNS_SETTINGS, "UseTailscaleDNSSettings", PREF) \
    X(USE_TAILSCALE_SUBNETS, "UseTailscaleSubnets", PREF)
enum ipn_policy_key {
#define IPN_POLICY_KEY_ID(id, name, type) IPN_POLICY_##id,
    IPN_POLICY_KEYS(IPN_POLICY_KEY_ID)
#undef IPN_POLICY_KEY_ID
};

#ifndef UTS_OMIT_SYSPOLICY
void ipn_policy_load(const char *path);
void ipn_policy_set_debug_logging(int enabled);
void ipn_policy_reload(void);
void ipn_policy_write(struct json_w *w, const char *scope);
void ipn_policy_apply(struct ipn_prefs *p, const uint8_t *mask);
void ipn_policy_stop_reconnect(void);
const char *ipn_policy_check(const struct ipn_prefs *p, const uint8_t *mask, const char *reason);
int ipn_policy_bool(enum ipn_policy_key key);
const char *ipn_policy_string(enum ipn_policy_key key, char *out, size_t cap);
int ipn_policy_exit_allowed(const char *id);
#else
static inline void ipn_policy_set_debug_logging(int enabled)
{
    (void)enabled;
}
static inline void ipn_policy_load(const char *path)
{
    (void)path;
}
static inline void ipn_policy_write(struct json_w *w, const char *scope)
{
    (void)w;
    (void)scope;
}
static inline const char *ipn_policy_string(enum ipn_policy_key key, char *out, size_t cap)
{
    (void)key;
    (void)out;
    (void)cap;
    return NULL;
}
static inline void ipn_policy_apply(struct ipn_prefs *p, const uint8_t *mask)
{
    (void)p;
    (void)mask;
}
static inline void ipn_policy_stop_reconnect(void)
{
}
static inline const char *ipn_policy_check(const struct ipn_prefs *p, const uint8_t *mask,
                                           const char *reason)
{
    (void)p;
    (void)mask;
    (void)reason;
    return NULL;
}
static inline int ipn_policy_bool(enum ipn_policy_key key)
{
    (void)key;
    return 0;
}
static inline int ipn_policy_exit_allowed(const char *id)
{
    (void)id;
    return 1;
}
#endif
#endif
