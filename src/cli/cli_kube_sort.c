/* Compare JSON object keys in go-yaml v2 order. */
#include "base/ascii.h"
#include "base/utf8.h"
#include "cli/cli_kube_sort_runes.h"
#include "cli/cli_kube_yaml.h"
#include <stddef.h>
#include <stdint.h>
#include <yaml.h>

static int in_ranges(uint32_t cp, const uint32_t ranges[][2], size_t count)
{
    size_t lo = 0, hi = count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (ranges[mid][1] < cp)
            lo = mid + 1;
        else
            hi = mid;
    }
    return lo < count && ranges[lo][0] <= cp;
}

static int is_letter(uint32_t cp)
{
    return cp < 0x80 ? ascii_is_alpha(cp)
                     : in_ranges(cp, kube_letters, sizeof kube_letters / sizeof *kube_letters);
}

static int is_digit(uint32_t cp)
{
    return cp < 0x80 ? ascii_is_digit(cp)
                     : in_ranges(cp, kube_digits, sizeof kube_digits / sizeof *kube_digits);
}

struct key_cursor {
    const uint8_t *at, *end;
    uint32_t rune;
    unsigned width;
};

static void next_rune(struct key_cursor *key)
{
    key->at += key->width;
    key->width =
        key->at == key->end ? 0 : utf8_decode(key->at, (size_t)(key->end - key->at), &key->rune);
}

static uint64_t digit_run(struct key_cursor key, uint64_t number, unsigned *length)
{
    *length = 0;
    while (key.width && is_digit(key.rune)) {
        number = 10 * number + key.rune - '0';
        ++*length;
        next_rune(&key);
    }
    return number ^ (UINT64_C(1) << 63); /* Go compares the wrapping result as int64. */
}

int cli_kube_yaml_key_order(const yaml_node_t *left, const yaml_node_t *right)
{
    struct key_cursor a = {.at = left->data.scalar.value};
    struct key_cursor b = {.at = right->data.scalar.value};
    a.end = a.at + left->data.scalar.length;
    b.end = b.at + right->data.scalar.length;
    next_rune(&a);
    next_rune(&b);
    int prefix_nonzero = 0;
    while (a.width && b.width && a.rune == b.rune) {
        prefix_nonzero = is_digit(a.rune) && (prefix_nonzero || a.rune != '0');
        next_rune(&a);
        next_rune(&b);
    }
    if (!a.width || !b.width)
        return (a.width != 0) - (b.width != 0);
    int a_letter = is_letter(a.rune), b_letter = is_letter(b.rune);
    if (a_letter != b_letter)
        return a_letter - b_letter;
    if (!a_letter) {
        unsigned a_length, b_length;
        uint64_t prefix = (a.rune == '0' || b.rune == '0') && prefix_nonzero;
        uint64_t a_number = digit_run(a, prefix, &a_length);
        uint64_t b_number = digit_run(b, prefix, &b_length);
        if (a_number != b_number)
            return (a_number > b_number) - (a_number < b_number);
        if (a_length != b_length)
            return (a_length > b_length) - (a_length < b_length);
    }
    return (a.rune > b.rune) - (a.rune < b.rune);
}
