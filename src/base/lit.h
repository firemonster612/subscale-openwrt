/* String literals passed with the length the compiler counts, never a hand-counted one. */
#ifndef SUBSCALE_LIT_H
#define SUBSCALE_LIT_H

/* A string literal as a (pointer, length) argument pair: strncmp(s, LIT("unix:")),
 * cli_out(LIT("done\n")). */
#define LIT(s) "" s, sizeof(s) - 1
/* Whether the n bytes at p are the literal s. */
#define IS_LIT(p, n, s) ((n) == sizeof(s) - 1 && !memcmp(p, LIT(s)))
#endif
