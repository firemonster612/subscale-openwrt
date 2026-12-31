/* JSON windows preserve indentation, escapes and arbitrary output boundaries. */
#include "../support/check.h"
#include "proto/json_write.h"
#include <string.h>

int main(void)
{
    const char expected[] = "{\n\t\"a\": [\n\t\t{\n\t\t\t\"x\": \"a\\\"}b\"\n\t\t},"
                            "\n\t\ttrue\n\t],\n\t\"b\": [],\n\t\"c\": \"\\u003c\\nλ\"\n}\n";
    for (size_t offset = 0; offset <= sizeof expected; offset += 7) {
        char bytes[7];
        struct json_window o = {
            .buf = bytes, .cap = sizeof bytes, .offset = offset, .indent = "\t"};
        struct json_w w;
        json_w_window(&w, &o);
        json_obj(&w);
        json_key(&w, "a");
        json_raw(&w, " [ { \"x\" : \"a\\\"}b\" }, true ] ",
                 strlen(" [ { \"x\" : \"a\\\"}b\" }, true ] "));
        json_key(&w, "b");
        json_arr(&w);
        json_arr_end(&w);
        json_key_str(&w, "c", "<\nλ");
        json_obj_end(&w);
        json_window_end(&o, JSON_WINDOW_NEWLINE);
        CHECK(!w.overflow && o.total == sizeof expected - 1);
        size_t n = offset < sizeof expected - 1 ? sizeof expected - 1 - offset : 0;
        if (n > sizeof bytes)
            n = sizeof bytes;
        CHECK(o.len == n && !memcmp(bytes, expected + offset, n));
    }
    char block[4096], output[32];
    memset(block, 'x', sizeof block);
    struct json_window o = {.buf = output, .cap = sizeof output, .offset = 65534};
    struct json_w w;
    json_w_window(&w, &o);
    json_arr(&w);
    for (unsigned i = 0; i < 64; i++)
        json_str(&w, block, sizeof block);
    json_arr_end(&w);
    CHECK(!w.overflow && o.len == sizeof output && o.total > 262144);
    return 0;
}
