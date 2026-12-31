/* Which bytes Go's net/url leaves plain in a path. */
#include "base/ascii.h"
#include "serve/serve_http_internal.h"
#include <string.h>

int serve_path_plain(unsigned char c)
{
    return ascii_is_alnum(c) || (c && strchr("-_.~$&+,/:;=@", c));
}
