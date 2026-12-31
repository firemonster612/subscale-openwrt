/* The version this build reports, after the reference's version.Short, Long and String.
 * `make OPENWRT_VERSION=...` stamps it as the OpenWrt package stamps the reference with -X
 * version.shortStamp and version.longStamp (docs/parity/router.md). Unstamped, it is what the
 * reference reports when built without stamps, as the harness builds it. */
#ifndef SUBSCALE_VERSION_H
#define SUBSCALE_VERSION_H
#ifdef TS_VERSION_LONG_STAMP
#define TS_VERSION_SHORT TS_VERSION_SHORT_STAMP
#define TS_VERSION_LONG TS_VERSION_LONG_STAMP
/* version.String() without commit stamps. A C build has no Go runtime to name. */
#define TS_VERSION_STRING \
    TS_VERSION_SHORT "\n  long version: " TS_VERSION_LONG "\n  go version: none\n"
#else
#define TS_VERSION_SHORT "1.104.7-ERR-BuildInfo"
#define TS_VERSION_LONG TS_VERSION_SHORT
/* The reference's captured text, which cli_docs.inc defines where the CLI prints it. */
#define TS_VERSION_STRING CLI_VERSION
#endif
#endif
