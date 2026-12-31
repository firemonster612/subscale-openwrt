/* Format the issuer as Go's crypto/x509/pkix.Name.String does. */
#include "health/health_tls_internal.h"
#include <openssl/asn1.h>
#include <openssl/crypto.h>
#include <openssl/obj_mac.h>
#include <openssl/objects.h>
#include <openssl/x509.h>
#include <stddef.h>
#include <string.h>

static const struct {
    int nid;
    const char *label;
} named[] = {
    {NID_serialNumber, "SERIALNUMBER"},
    {NID_commonName, "CN"},
    {NID_organizationalUnitName, "OU"},
    {NID_organizationName, "O"},
    {NID_postalCode, "POSTALCODE"},
    {NID_streetAddress, "STREET"},
    {NID_localityName, "L"},
    {NID_stateOrProvinceName, "ST"},
    {NID_countryName, "C"},
};

static void append(char *out, size_t cap, size_t *used, unsigned char c)
{
    if (*used + 1 < cap && c)
        out[(*used)++] = (char)c;
}

static void add_entry(char *out, size_t cap, size_t *used, const X509_NAME_ENTRY *entry,
                      const char *label, unsigned char separator)
{
    unsigned char *value = NULL;
    int n = ASN1_STRING_to_UTF8(&value, X509_NAME_ENTRY_get_data(entry));
    if (n <= 0)
        goto done;
    if (*used)
        append(out, cap, used, separator);
    for (; *label; label++)
        append(out, cap, used, (unsigned char)*label);
    append(out, cap, used, '=');
    for (int i = 0; i < n && *used + 1 < cap; i++) {
        unsigned char c = value[i];
        if ((c == ' ' && (i == 0 || i == n - 1)) || (c == '#' && !i) ||
            (c && strchr(",+\"\\<>;", c)))
            append(out, cap, used, '\\');
        append(out, cap, used, c);
    }
done:
    OPENSSL_free(value);
}

void health_tls_issuer(char *out, size_t cap, const X509_NAME *name)
{
    size_t used = 0;
    int count = X509_NAME_entry_count(name);
    for (size_t i = 0; i < sizeof named / sizeof *named && used + 1 < cap; i++) {
        const X509_NAME_ENTRY *entry;
        int index = -1;
        unsigned char sep = ',';
        while ((index = X509_NAME_get_index_by_NID(name, named[i].nid, index)) >= 0) {
            entry = X509_NAME_get_entry(name, index);
            if (i < 2 && X509_NAME_get_index_by_NID(name, named[i].nid, index) >= 0)
                continue; /* Go keeps the last serial number or common name. */
            add_entry(out, cap, &used, entry, named[i].label, sep);
            sep = '+';
        }
    }
    for (int i = count - 1; i >= 0 && used + 1 < cap; i--) {
        const X509_NAME_ENTRY *entry = X509_NAME_get_entry(name, i);
        const ASN1_OBJECT *oid = X509_NAME_ENTRY_get_object(entry);
        int nid = OBJ_obj2nid(oid), known = 0;
        for (size_t j = 0; j < sizeof named / sizeof *named; j++)
            known |= named[j].nid == nid;
        if (known)
            continue;
        char label[80];
        int n = OBJ_obj2txt(label, sizeof label, oid, 1);
        if (n > 0 && (size_t)n < sizeof label)
            add_entry(out, cap, &used, entry, label, ',');
    }
    out[used] = 0;
}
