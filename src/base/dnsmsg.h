/* DNS wire format: name decoding, shared by the async resolver and MagicDNS, and the
 * resolver's A/AAAA queries and answers. */
#ifndef SUBSCALE_DNSMSG_H
#define SUBSCALE_DNSMSG_H
#include <stddef.h>
#include <stdint.h>

/* Longest dotted name text, without the trailing dot: RFC 1035's 255 wire bytes. Each label
 * holds at most 63 bytes, the most a length byte below the pointer tag can count. */
enum {
    DNSMSG_NAME_MAX = 253,
    DNSMSG_LABEL_MAX = 63
};
/* RFC 1035's fixed header: id, flags, then the four section counts. */
enum {
    DNSMSG_HEADER = 12
};
/* Bits of the header's 16-bit flags word, by their RFC 1035 names. */
enum {
    DNSMSG_FLAG_QR = 0x8000, /* response */
    DNSMSG_FLAG_OPCODE = 0x7800,
    DNSMSG_FLAG_AA = 0x0400, /* authoritative */
    DNSMSG_FLAG_TC = 0x0200, /* truncated */
    DNSMSG_FLAG_RD = 0x0100, /* recursion desired */
    DNSMSG_FLAG_RA = 0x0080, /* recursion available */
    DNSMSG_FLAG_Z = 0x0040,  /* reserved; Go's dnsmessage drops it */
    DNSMSG_FLAG_RCODE = 0x000f
};
/* Response codes, dnsmessage.RCode. */
enum {
    DNSMSG_RCODE_SUCCESS = 0,
    DNSMSG_RCODE_FORMAT_ERROR = 1,
    DNSMSG_RCODE_SERVER_FAILURE = 2,
    DNSMSG_RCODE_NAME_ERROR = 3,
    DNSMSG_RCODE_NOT_IMPLEMENTED = 4,
    DNSMSG_RCODE_REFUSED = 5
};
/* Record types, dnsmessage.Type, and the one class every caller uses. */
enum {
    DNSMSG_TYPE_A = 1,
    DNSMSG_TYPE_NS = 2,
    DNSMSG_TYPE_CNAME = 5,
    DNSMSG_TYPE_SOA = 6,
    DNSMSG_TYPE_WKS = 11,
    DNSMSG_TYPE_PTR = 12,
    DNSMSG_TYPE_HINFO = 13,
    DNSMSG_TYPE_MINFO = 14,
    DNSMSG_TYPE_MX = 15,
    DNSMSG_TYPE_TXT = 16,
    DNSMSG_TYPE_AAAA = 28,
    DNSMSG_TYPE_SRV = 33,
    DNSMSG_TYPE_OPT = 41,
    DNSMSG_TYPE_SVCB = 64,
    DNSMSG_TYPE_HTTPS = 65,
    DNSMSG_TYPE_AXFR = 252,
    DNSMSG_TYPE_ALL = 255,
    DNSMSG_CLASS_INET = 1
};

/* Decode the possibly compressed name at *offset in msg[0..size) as dotted text
 * without the trailing dot ("" for the root), NUL-terminated in out. Compression
 * pointers may point anywhere in msg, as Go's dnsmessage allows, and at most 128
 * are followed. Labels may not contain NUL or '.'. On success *offset is just past
 * the name where it first appears. Returns 0, or -1 for a malformed name. */
int dnsmsg_name(const uint8_t *msg, size_t size, size_t *offset, char out[DNSMSG_NAME_MAX + 1]);
/* Case-insensitive name equality, ignoring one trailing dot on either side. */
int dnsmsg_name_equal(const char *a, const char *b);
/* Tailscale dnsname.ToFQDN's validation. Returns 1 with the error in out, or 0. */
int dnsmsg_fqdn_error(char *out, size_t cap, const char *name);

/* A resource record's fixed fields; its data is msg[data, data + len). */
struct dnsmsg_record {
    unsigned type, class;
    uint32_t ttl;
    size_t data, len;
};
/* Moves *pos from the header's end past every question, checking each name and that
 * its type and class fit. Returns 0, or -1 for a malformed or truncated question. */
int dnsmsg_skip_questions(const uint8_t *msg, size_t size, size_t *pos);
/* Decodes the record at *pos: its owner name into owner, its fixed fields into rr,
 * and moves *pos past its data. Returns 0, or -1 when the record is malformed.
 * When only the data runs past size, still fills rr and returns -1. */
int dnsmsg_record(const uint8_t *msg, size_t size, size_t *pos, char owner[DNSMSG_NAME_MAX + 1],
                  struct dnsmsg_record *rr);

/* A recursive query: header, one question for a name of at most DNSMSG_NAME_MAX
 * bytes (dotted, trailing dot optional), its type and class IN. Returns the query's
 * length, or 0 for an empty label, a label over DNSMSG_LABEL_MAX bytes or a longer name. */
enum {
    DNSMSG_QUERY_MAX = DNSMSG_HEADER + DNSMSG_NAME_MAX + 2 + 4
};
struct dnsmsg_question {
    uint16_t id;
    unsigned type; /* DNSMSG_TYPE_A or DNSMSG_TYPE_AAAA */
    const char *name;
};
size_t dnsmsg_query(uint8_t out[DNSMSG_QUERY_MAX], uint16_t id, const char *name, unsigned type);
struct resolve_result;
/* Decodes the reply to q in msg; size is what arrived, of which only cap bytes are
 * held. Adds q's type of address, following CNAMEs, to r. Returns 0, -1 when it
 * answers a different question, or EPROTO (malformed), EMSGSIZE (truncated), ENOENT
 * (NXDOMAIN) or EAGAIN (any other failure code). */
int dnsmsg_answer(const uint8_t *msg, size_t size, size_t cap, const struct dnsmsg_question *q,
                  struct resolve_result *r);
/* The record type names the dns query command and LocalAPI accept, after the reference's
 * dnsmessage.Type.String: NULL or 0 for a type outside that list. */
const char *dnsmsg_type_name(unsigned type);
unsigned dnsmsg_type_parse(const char *name);
#endif
