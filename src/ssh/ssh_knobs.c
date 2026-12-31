/* Read tailssh's environment knobs once, when SSH starts. */
#include "base/flag_duration.h"
#include "base/flag_env.h"
#include "base/flag_integer.h"
#include "ssh/ssh_internal.h"
#include <stdint.h>
#include <stdlib.h>

enum {
    /* tailssh v1.104.7's defaults: loginGraceTime, defaultIODrainTimeout and
     * defaultHupEscalation. */
    SSH_LOGIN_GRACE_MS = 120000,
    SSH_DRAIN_MS = 30000,
    SSH_HANGUP_MS = 5000
};
static struct ssh_knobs ssh_knob_values;
static const struct ssh_knobs ssh_default_knobs = {
    .login_grace_ms = SSH_LOGIN_GRACE_MS, .drain_ms = SSH_DRAIN_MS, .hangup_ms = SSH_HANGUP_MS};

const struct ssh_knobs *ssh_knobs(void)
{
    return ssh_knob_values.login_grace_ms ? &ssh_knob_values : &ssh_default_knobs;
}
/* A positive duration in loop milliseconds, rounded up so it never fires early. */
static uint64_t to_ms(int64_t ns)
{
    return (uint64_t)(ns / 1000000 + (ns % 1000000 != 0));
}
/* listen.go's parseDurationOrSeconds, a strconv.Atoi number of seconds or else a Go
 * duration, as loginGraceTime and sshIdleTimeout use it: unset, invalid or not positive is
 * fallback_ms. */
static uint64_t seconds_or_duration_ms(const char *name, uint64_t fallback_ms)
{
    const char *v = getenv(name);
    int64_t seconds, ns;
    if (!v)
        return fallback_ms;
    if (!flag_integer_atoi(v, &seconds))
        ns = (int64_t)((uint64_t)seconds * 1000000000u); /* Go's Duration multiply wraps */
    else if (flag_duration_parse(v, &ns))
        return fallback_ms;
    return ns > 0 ? to_ms(ns) : fallback_ms;
}
/* envknob.RegisterDuration, then knobDuration: unset or not positive is fallback_ms. */
static uint64_t duration_ms(const char *name, uint64_t fallback_ms)
{
    int64_t ns = flag_env_duration(name);
    return ns > 0 ? to_ms(ns) : fallback_ms;
}
void ssh_knobs_init(void)
{
    struct ssh_knobs knobs = {0};
    /* In tailssh's registration order, so the first invalid value is the one reported. */
    (void)flag_env_bool("TS_DEBUG_SSH_VLOG");
#ifndef UTS_NO_SSH_EXTRAS
    knobs.disable_sftp = (uint8_t)flag_env_bool("TS_SSH_DISABLE_SFTP");
    knobs.disable_forwarding = (uint8_t)flag_env_bool("TS_SSH_DISABLE_FORWARDING");
    knobs.gateway_ports = (uint8_t)flag_env_bool("TS_SSH_FORWARD_GATEWAY_PORTS");
#else
    (void)flag_env_bool("TS_SSH_DISABLE_SFTP");
    (void)flag_env_bool("TS_SSH_DISABLE_FORWARDING");
    (void)flag_env_bool("TS_SSH_FORWARD_GATEWAY_PORTS");
#endif
    knobs.disable_pty = (uint8_t)flag_env_bool("TS_SSH_DISABLE_PTY");
    (void)duration_ms("TS_SSH_SHUTDOWN_TIMEOUT", 0);
    knobs.drain_ms = duration_ms("TS_SSH_IO_DRAIN_TIMEOUT", SSH_DRAIN_MS);
    knobs.hangup_ms = duration_ms("TS_SSH_HUP_ESCALATION", SSH_HANGUP_MS);
    (void)flag_env_bool("TS_DEBUG_LOG_SSH");
    knobs.default_path = getenv("TAILSCALE_SSH_DEFAULT_PATH");
    knobs.login_grace_ms = seconds_or_duration_ms("TS_SSH_LOGIN_GRACE_TIME", SSH_LOGIN_GRACE_MS);
    knobs.idle_ms = seconds_or_duration_ms("TS_SSH_IDLE_TIMEOUT", 0);
    int configured = knobs.disable_pty || knobs.default_path || knobs.idle_ms ||
        knobs.login_grace_ms != SSH_LOGIN_GRACE_MS || knobs.drain_ms != SSH_DRAIN_MS ||
        knobs.hangup_ms != SSH_HANGUP_MS;
#ifndef UTS_NO_SSH_EXTRAS
    configured |= knobs.disable_sftp || knobs.disable_forwarding || knobs.gateway_ports;
#endif
    if (configured)
        ssh_knob_values = knobs;
    else if (ssh_knob_values.login_grace_ms)
        ssh_knob_values.login_grace_ms = 0;
}
