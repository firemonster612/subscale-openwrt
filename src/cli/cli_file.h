/* Blocking, bounded file streaming for the two Taildrop CLI commands. */
#ifndef SUBSCALE_CLI_FILE_H
#define SUBSCALE_CLI_FILE_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum {
    CLI_FILE_EXT_MAX = 64,
    CLI_FILE_STDIN_NAME = 5 + CLI_FILE_EXT_MAX,
    CLI_FILE_NAME_MAX = 256,
    CLI_FILE_ESCAPED_MAX = 3 * (CLI_FILE_NAME_MAX - 1) + 1
};
/* Go's url.PathEscape for one Taildrop filename. */
int cli_file_escape(char out[CLI_FILE_ESCAPED_MAX], const char *name);
struct cli_file_source {
    int fd;
    int64_t size; /* -1 when reading stdin */
    const uint8_t *prefix;
    size_t prefix_len;
    bool slow;
};
int cli_file_sniff_stdin(struct cli_file_source *source, char name[CLI_FILE_STDIN_NAME]);
void cli_file_release_stdin(struct cli_file_source *source);
/* Sets count to the bytes streamed, including any sniffed stdin prefix. */
struct cli_file_progress;
int cli_file_put(const char *path, const struct cli_file_source *source,
                 struct cli_file_progress *progress, int64_t *count);
/* Opens the file a GET's body goes to; -1 with the CLI error set. */
typedef int cli_file_open(void *ctx, int64_t size);
/* GET calls open_file once the inbox answers 200 with a known length. It leaves a partial
 * destination on write errors. */
int cli_file_download(const char *path, const char *name, const char *dest,
                      cli_file_open *open_file, void *ctx);
int cli_file_delete(const char *path);
#endif
