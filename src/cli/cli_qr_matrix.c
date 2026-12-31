/* Match skip2/go-qrcode's segmentation and mask choice using Nayuki's encoder. */
/* Compatibility rules ported from github.com/skip2/go-qrcode da1b6568686e.
 * Copyright (c) 2014 Tom Harwood. SPDX-License-Identifier: MIT
 * Full notice in third_party/qrcodegen/SKIP2-LICENSE. */
#include "../../third_party/qrcodegen/qrcodegen.h"
#include "base/ascii.h"
#include "cli/cli.h"
#include "cli/cli_qr_internal.h"
#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

enum {
    CLI_QR_BUFFER = qrcodegen_BUFFER_LEN_FOR_VERSION(CLI_QR_VERSION)
};

static uint8_t cli_qr_work[CLI_QR_BUFFER], cli_qr_candidate[CLI_QR_BUFFER];
static uint8_t cli_qr_best[CLI_QR_BUFFER], cli_qr_data[CLI_QR_URL * 2];
static struct qrcodegen_Segment cli_qr_segments[CLI_QR_URL];

static enum qrcodegen_Mode char_mode(char c)
{
    if (ascii_is_digit(c))
        return qrcodegen_Mode_NUMERIC;
    if (c && strchr("ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:", c))
        return qrcodegen_Mode_ALPHANUMERIC;
    return qrcodegen_Mode_BYTE;
}

static int bit_length(enum qrcodegen_Mode mode, int n, int version)
{
    int header, bits;
    if (mode == qrcodegen_Mode_BYTE) {
        header = version < 10 ? 8 : 16;
        bits = 8 * n;
    } else if (mode == qrcodegen_Mode_NUMERIC) {
        header = version < 10 ? 10 : 12;
        bits = 10 * (n / 3) + (n % 3 ? 1 + 3 * (n % 3) : 0);
    } else {
        header = version < 10 ? 9 : 11;
        bits = 11 * (n / 2) + 6 * (n % 2);
    }
    return 4 + header + bits;
}

static int run_length(const char *text)
{
    int n = 1;
    while (text[n] && char_mode(text[n]) == char_mode(*text))
        n++;
    return n;
}

static size_t segments(char text[CLI_QR_URL], int version)
{
    size_t count = 0, offset = 0;
    int total = 0;
    enum qrcodegen_Mode highest = qrcodegen_Mode_NUMERIC;
    for (int start = 0; text[start];) {
        enum qrcodegen_Mode mode = char_mode(text[start]);
        if (mode > highest)
            highest = mode;
        int n = run_length(text + start);
        while (text[start + n]) {
            enum qrcodegen_Mode next = char_mode(text[start + n]);
            int m = run_length(text + start + n);
            if (next > mode ||
                bit_length(mode, n + m, version) >=
                    bit_length(mode, n, version) + bit_length(next, m, version))
                break;
            n += m;
        }
        char saved = text[start + n];
        text[start + n] = 0;
        uint8_t *data = cli_qr_data + offset;
        struct qrcodegen_Segment segment;
        if (mode == qrcodegen_Mode_NUMERIC)
            segment = qrcodegen_makeNumeric(text + start, data);
        else if (mode == qrcodegen_Mode_ALPHANUMERIC)
            segment = qrcodegen_makeAlphanumeric(text + start, data);
        else
            segment = qrcodegen_makeBytes((const uint8_t *)text + start, (size_t)n, data);
        text[start + n] = saved;
        cli_qr_segments[count++] = segment;
        offset += (size_t)(segment.bitLength + 7) / 8;
        total += bit_length(mode, n, version);
        start += n;
    }
    int n = (int)strlen(text);
    if (bit_length(highest, n, version) <= total) {
        /* Login URLs always need byte mode; retain the generic segment rule. */
        if (highest == qrcodegen_Mode_NUMERIC)
            cli_qr_segments[0] = qrcodegen_makeNumeric(text, cli_qr_data);
        else if (highest == qrcodegen_Mode_ALPHANUMERIC)
            cli_qr_segments[0] = qrcodegen_makeAlphanumeric(text, cli_qr_data);
        else
            cli_qr_segments[0] = qrcodegen_makeBytes((const uint8_t *)text, (size_t)n, cli_qr_data);
        count = 1;
    }
    return count;
}

static int line_penalty(const uint8_t *qr, int line, int vertical)
{
    int size = qrcodegen_getSize(qr), score = 0, run = 0, last = -1;
    unsigned pattern = 0;
    for (int i = 0; i < size; i++) {
        int bit = qrcodegen_getModule(qr, vertical ? line : i, vertical ? i : line);
        run = bit == last ? run + 1 : 1;
        last = bit;
        if (run == 6)
            score += 4;
        else if (run > 6)
            score++;
        pattern = ((pattern << 1) | (unsigned)bit) & 0x7ff;
        if (pattern == 0x05d || pattern == 0x5d0 || (i == size - 1 && (pattern & 0x7f) == 0x5d)) {
            score += 40;
            pattern = 0xff;
        }
    }
    return score;
}

static int penalty(const uint8_t *qr)
{
    int size = qrcodegen_getSize(qr), score = 0, dark = 0;
    if (size < 21) /* version 1's size; qrcodegen makes none smaller */
        cli_internal_error("QR code size");
    for (int y = 0; y < size; y++) {
        score += line_penalty(qr, y, 0) + line_penalty(qr, y, 1);
        for (int x = 0; x < size; x++) {
            int bit = qrcodegen_getModule(qr, x, y);
            dark += bit;
            if (x && y && bit == qrcodegen_getModule(qr, x - 1, y) &&
                bit == qrcodegen_getModule(qr, x, y - 1) &&
                bit == qrcodegen_getModule(qr, x - 1, y - 1))
                score += 3;
        }
    }
    return score + 10 * (abs(size * size / 2 - dark) / (size * size / 20));
}

const uint8_t *cli_qr_matrix(const char *url)
{
    char text[CLI_QR_URL];
    size_t n = strlen(url);
    if (!n || n >= sizeof text)
        return NULL;
    memcpy(text, url, n + 1);
    size_t count = segments(text, n > 255 ? 10 : 1);
    int first = n > 255 ? 10 : 1;
    if (!qrcodegen_encodeSegmentsAdvanced(cli_qr_segments, count, qrcodegen_Ecc_MEDIUM, first,
                                          CLI_QR_VERSION, qrcodegen_Mask_0, false, cli_qr_work,
                                          cli_qr_candidate))
        return NULL;
    int version = (qrcodegen_getSize(cli_qr_candidate) - 17) / 4;
    if (version >= 10 && first < 10) {
        count = segments(text, 10);
        if (!qrcodegen_encodeSegmentsAdvanced(cli_qr_segments, count, qrcodegen_Ecc_MEDIUM, 10,
                                              CLI_QR_VERSION, qrcodegen_Mask_0, false, cli_qr_work,
                                              cli_qr_candidate))
            return NULL;
        version = (qrcodegen_getSize(cli_qr_candidate) - 17) / 4;
    }
    int best = INT_MAX;
    for (int mask = 0; mask < 8; mask++) {
        if (mask &&
            !qrcodegen_encodeSegmentsAdvanced(cli_qr_segments, count, qrcodegen_Ecc_MEDIUM, version,
                                              version, (enum qrcodegen_Mask)mask, false,
                                              cli_qr_work, cli_qr_candidate))
            return NULL;
        int score = penalty(cli_qr_candidate);
        if (score < best) {
            memcpy(cli_qr_best, cli_qr_candidate, sizeof cli_qr_best);
            best = score;
        }
    }
    return cli_qr_best;
}
