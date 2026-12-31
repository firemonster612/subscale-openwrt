/* The reference CLI's optional Linux browser opener. */
#ifndef SUBSCALE_CLI_WEBBROWSER_H
#define SUBSCALE_CLI_WEBBROWSER_H
#ifndef UTS_OMIT_WEBBROWSER
void cli_open_browser(const char *url);
#else
static inline void cli_open_browser(const char *url)
{
    (void)url;
}
#endif
#endif
