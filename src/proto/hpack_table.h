/* RFC 7541 static header table and Huffman code.
 * Tables derived from golang.org/x/net/http2/hpack.
 *
 * Copyright 2009 The Go Authors.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are
 * met:
 *
 *    * Redistributions of source code must retain the above copyright
 * notice, this list of conditions and the following disclaimer.
 *    * Redistributions in binary form must reproduce the above
 * copyright notice, this list of conditions and the following disclaimer
 * in the documentation and/or other materials provided with the
 * distribution.
 *    * Neither the name of Google LLC nor the names of its
 * contributors may be used to endorse or promote products derived from
 * this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
 * "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
 * LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
 * A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
 * OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
 * SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
 * LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
 * OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */
#ifndef SUBSCALE_HPACK_TABLE_H
#define SUBSCALE_HPACK_TABLE_H
#include <stdint.h>

/* RFC 7541 Appendix A as consecutive "name\0value\0" entries. */
static const char static_table[] = ":authority\0"
                                   "\0"
                                   ":method\0"
                                   "GET\0"
                                   ":method\0"
                                   "POST\0"
                                   ":path\0"
                                   "/\0"
                                   ":path\0"
                                   "/index.html\0"
                                   ":scheme\0"
                                   "http\0"
                                   ":scheme\0"
                                   "https\0"
                                   ":status\0"
                                   "200\0"
                                   ":status\0"
                                   "204\0"
                                   ":status\0"
                                   "206\0"
                                   ":status\0"
                                   "304\0"
                                   ":status\0"
                                   "400\0"
                                   ":status\0"
                                   "404\0"
                                   ":status\0"
                                   "500\0"
                                   "accept-charset\0"
                                   "\0"
                                   "accept-encoding\0"
                                   "gzip, deflate\0"
                                   "accept-language\0"
                                   "\0"
                                   "accept-ranges\0"
                                   "\0"
                                   "accept\0"
                                   "\0"
                                   "access-control-allow-origin\0"
                                   "\0"
                                   "age\0"
                                   "\0"
                                   "allow\0"
                                   "\0"
                                   "authorization\0"
                                   "\0"
                                   "cache-control\0"
                                   "\0"
                                   "content-disposition\0"
                                   "\0"
                                   "content-encoding\0"
                                   "\0"
                                   "content-language\0"
                                   "\0"
                                   "content-length\0"
                                   "\0"
                                   "content-location\0"
                                   "\0"
                                   "content-range\0"
                                   "\0"
                                   "content-type\0"
                                   "\0"
                                   "cookie\0"
                                   "\0"
                                   "date\0"
                                   "\0"
                                   "etag\0"
                                   "\0"
                                   "expect\0"
                                   "\0"
                                   "expires\0"
                                   "\0"
                                   "from\0"
                                   "\0"
                                   "host\0"
                                   "\0"
                                   "if-match\0"
                                   "\0"
                                   "if-modified-since\0"
                                   "\0"
                                   "if-none-match\0"
                                   "\0"
                                   "if-range\0"
                                   "\0"
                                   "if-unmodified-since\0"
                                   "\0"
                                   "last-modified\0"
                                   "\0"
                                   "link\0"
                                   "\0"
                                   "location\0"
                                   "\0"
                                   "max-forwards\0"
                                   "\0"
                                   "proxy-authenticate\0"
                                   "\0"
                                   "proxy-authorization\0"
                                   "\0"
                                   "range\0"
                                   "\0"
                                   "referer\0"
                                   "\0"
                                   "refresh\0"
                                   "\0"
                                   "retry-after\0"
                                   "\0"
                                   "server\0"
                                   "\0"
                                   "set-cookie\0"
                                   "\0"
                                   "strict-transport-security\0"
                                   "\0"
                                   "transfer-encoding\0"
                                   "\0"
                                   "user-agent\0"
                                   "\0"
                                   "vary\0"
                                   "\0"
                                   "via\0"
                                   "\0"
                                   "www-authenticate\0"
                                   "\0";

/* Canonical Huffman code (RFC 7541 Appendix B): symbols sorted by code
 * length, then value, and the number of codes of each length 5..30. The
 * code is complete, and its last 30-bit code is EOS (256). */
static const uint8_t huffman_symbols[256] = {
    48,  49,  50,  97,  99,  101, 105, 111, 115, 116, 32,  37,  45,  46,  47,  51,  52,  53,  54,
    55,  56,  57,  61,  65,  95,  98,  100, 102, 103, 104, 108, 109, 110, 112, 114, 117, 58,  66,
    67,  68,  69,  70,  71,  72,  73,  74,  75,  76,  77,  78,  79,  80,  81,  82,  83,  84,  85,
    86,  87,  89,  106, 107, 113, 118, 119, 120, 121, 122, 38,  42,  44,  59,  88,  90,  33,  34,
    40,  41,  63,  39,  43,  124, 35,  62,  0,   36,  64,  91,  93,  126, 94,  125, 60,  96,  123,
    92,  195, 208, 128, 130, 131, 162, 184, 194, 224, 226, 153, 161, 167, 172, 176, 177, 179, 209,
    216, 217, 227, 229, 230, 129, 132, 133, 134, 136, 146, 154, 156, 160, 163, 164, 169, 170, 173,
    178, 181, 185, 186, 187, 189, 190, 196, 198, 228, 232, 233, 1,   135, 137, 138, 139, 140, 141,
    143, 147, 149, 150, 151, 152, 155, 157, 158, 165, 166, 168, 174, 175, 180, 182, 183, 188, 191,
    197, 231, 239, 9,   142, 144, 145, 148, 159, 171, 206, 215, 225, 236, 237, 199, 207, 234, 235,
    192, 193, 200, 201, 202, 205, 210, 213, 218, 219, 238, 240, 242, 243, 255, 203, 204, 211, 212,
    214, 221, 222, 223, 241, 244, 245, 246, 247, 248, 250, 251, 252, 253, 254, 2,   3,   4,   5,
    6,   7,   8,   11,  12,  14,  15,  16,  17,  18,  19,  20,  21,  23,  24,  25,  26,  27,  28,
    29,  30,  31,  127, 220, 249, 10,  13,  22,
};
static const uint8_t huffman_counts[26] = {
    10, 26, 32, 6, 0, 5, 3, 2, 6, 2, 3, 0, 0, 0, 3, 8, 13, 26, 29, 12, 4, 15, 19, 29, 0, 4,
};

#endif
