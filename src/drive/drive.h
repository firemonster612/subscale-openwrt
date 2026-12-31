/* Dispatch the Taildrive file server child from the multicall entry point. */
#ifndef SUBSCALE_DRIVE_H
#define SUBSCALE_DRIVE_H

#ifndef UTS_OMIT_DRIVE
int drive_serve_main(int argc, char **argv);
#else
static inline int drive_serve_main(int argc, char **argv)
{
    (void)argc;
    (void)argv;
    /* The reference has no subcommand and falls through to daemon flag parsing. */
    return -1;
}
#endif
#endif
