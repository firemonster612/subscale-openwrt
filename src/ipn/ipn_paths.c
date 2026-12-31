/* The daemon's directories, from tailscaled's --statedir and state file path. */
#include "base/fmt.h"
#include "ipn/ipn.h"
#include "ipn/ipn_internal.h"
#include "ipn/ipn_profile_data.h"
#include <stddef.h>
#include <string.h>

static char ipn_paths_var_root[256];

size_t ipn_path_dir_len(const char *path)
{
    const char *slash = strrchr(path, '/');
    return slash ? (size_t)(slash - path) : 0;
}

void ipn_set_var_root(const char *statedir, const char *state)
{
    if (*statedir)
        fmt_copy(ipn_paths_var_root, sizeof ipn_paths_var_root, statedir);
    else if (*state == '/') {
        size_t n = ipn_path_dir_len(state);
        fmt(ipn_paths_var_root, sizeof ipn_paths_var_root, "%.*s", n ? (int)n : 1, state);
    }
    ipn_profile_data_set_root(statedir, state);
}
const char *ipn_var_root(void)
{
    return ipn_paths_var_root;
}

#ifndef UTS_OMIT_DEBUG
static char ipn_paths_debug_dir[256];

void ipn_debug_set_dir(const char *statedir, const char *state_path)
{
    if (*statedir)
        fmt_copy(ipn_paths_debug_dir, sizeof ipn_paths_debug_dir, statedir);
    else
        fmt(ipn_paths_debug_dir, sizeof ipn_paths_debug_dir, "%.*s",
            (int)ipn_path_dir_len(state_path), state_path);
}
const char *ipn_debug_dir(void)
{
    return ipn_paths_debug_dir;
}
#endif
