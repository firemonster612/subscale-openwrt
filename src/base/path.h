/* Lexical filesystem path cleaning. */
#ifndef SUBSCALE_PATH_H
#define SUBSCALE_PATH_H

/* filepath.Clean in place, without resolving symlinks; storage holds at least two bytes. */
void path_clean(char *path);
#endif
