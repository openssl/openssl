/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include <limits.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/x509.h>
#include "internal/bytestring.h"
#include "internal/common.h"
#include "internal/nelem.h"
#include "internal/packet.h"
#include "crypto/x509.h"

/* The VersionedTransType of an alternate_issuer_info TransItem. */
#define ALTERNATE_ISSUER_INFO 0x3ea8

#define TAG_VERSION (CBS_ASN1_CONTEXT_SPECIFIC | CBS_ASN1_CONSTRUCTED | 0)
#define TAG_EXTENSIONS (CBS_ASN1_CONTEXT_SPECIFIC | CBS_ASN1_CONSTRUCTED | 3)

/* The TBSCertificate version element for v3. */
static const uint8_t version_v3[] = { 0xa0, 0x03, 0x02, 0x01, 0x02 };

/* id-ce-embeddedSCT-CTv1, 1.3.6.1.4.1.11129.2.4.2 */
static const uint8_t embedded_sct_oid[] = {
    0x2b, 0x06, 0x01, 0x04, 0x01, 0xd6, 0x79, 0x02, 0x04, 0x02
};

/* The element of id-pe-outerCertificateBinding, 1.3.6.1.4.1.11129.2.4.8 */
static const uint8_t outer_binding_oid[] = {
    0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0xd6, 0x79, 0x02, 0x04, 0x08
};

/* The issuer-specific extensions forbidden by section 4.1. */
static const struct {
    uint8_t oid[8];
    size_t oid_len;
} forbidden_extensions[] = {
    { { 0x55, 0x1d, 0x0e }, 3 }, /* subjectKeyIdentifier */
    { { 0x55, 0x1d, 0x0f }, 3 }, /* keyUsage */
    { { 0x55, 0x1d, 0x11 }, 3 }, /* subjectAltName */
    { { 0x55, 0x1d, 0x09 }, 3 }, /* subjectDirectoryAttributes */
    { { 0x55, 0x1d, 0x13 }, 3 }, /* basicConstraints */
    { { 0x55, 0x1d, 0x1e }, 3 }, /* nameConstraints */
    { { 0x55, 0x1d, 0x25 }, 3 }, /* extKeyUsage */
    { { 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x0b }, 8 }, /* subjectInfoAccess */
    { { 0x67, 0x81, 0x0c, 0x03, 0x01 }, 5 }, /* CABFOrganizationIdentifier */
};

/*
 * The parts of an outer certificate (draft-davidben-lamps-turducken-certs-02
 * section 5), pointing into the DER of its TBSCertificate.
 */
typedef struct {
    CBS issuer_fields; /* serialNumber, signature and issuer */
    CBS subject_fields; /* validity, subject and subjectPublicKeyInfo */
    CBS extensions; /* the extensions, without the final one */
    CBS scts; /* the unread entries of the SignedCertificateTimestampList */
} TURDUCKEN;

/* An alternate_issuer_info entry, split against the outer certificate. */
typedef struct {
    CBS issuer_fields; /* certSerialNumber, signatureAlgorithm and issuer */
    CBS sig_alg; /* signatureAlgorithm */
    CBS count; /* commonExtensionCount */
    CBS issuer_extensions; /* the contents of issuerExtensions */
    CBS signature; /* signatureValue */
    CBS common_extensions; /* the outer common extensions */
    CBS outer_extensions; /* the outer issuer-specific extensions */
} TURDUCKEN_ALTERNATE;

/* Sets out to the bytes of start that precede rest. */
static void cbs_span(const CBS *start, const CBS *rest, CBS *out)
{
    CBS_init(out, CBS_data(start), CBS_len(start) - CBS_len(rest));
}

/* The length of a DER element with contents_len bytes of contents. */
static size_t element_len(size_t contents_len)
{
    size_t header_len = 2;
    size_t rest;

    if (contents_len > 0x7f)
        for (rest = contents_len; rest > 0; rest >>= 8)
            header_len++;
    return header_len + contents_len;
}

static int put_header(WPACKET *pkt, unsigned int tag, size_t contents_len)
{
    size_t len_bytes = 0;
    size_t rest;

    if (!WPACKET_put_bytes_u8(pkt, tag))
        return 0;
    if (contents_len <= 0x7f)
        return WPACKET_put_bytes_u8(pkt, contents_len);
    for (rest = contents_len; rest > 0; rest >>= 8)
        len_bytes++;
    return WPACKET_put_bytes_u8(pkt, 0x80 | len_bytes)
        && WPACKET_put_bytes__(pkt, contents_len, len_bytes);
}

static int put_cbs(WPACKET *pkt, const CBS *cbs)
{
    return WPACKET_memcpy(pkt, CBS_data(cbs), CBS_len(cbs));
}

/* Section 5.2: none of the extensions is forbidden by section 4.1. */
static int extensions_allowed(const CBS *extensions)
{
    CBS list = *extensions;
    CBS extension, oid;
    size_t i;

    while (CBS_len(&list) != 0) {
        if (!CBS_get_asn1(&list, &extension, CBS_ASN1_SEQUENCE)
            || !CBS_get_asn1(&extension, &oid, CBS_ASN1_OBJECT))
            return 0;
        for (i = 0; i < OSSL_NELEM(forbidden_extensions); i++)
            if (CBS_mem_equal(&oid, forbidden_extensions[i].oid,
                    forbidden_extensions[i].oid_len))
                return 0;
    }
    return 1;
}

/*
 * Section 5.1 step 1: x was decoded from DER and not modified since, its
 * signatureAlgorithm equals its TBSCertificate signature, and its
 * TBSCertificate is v3 with no unique identifiers and the embedded SCT
 * extension last.
 */
static int turducken_init(TURDUCKEN *turducken, const X509 *x)
{
    const ASN1_ENCODING *enc = &x->cert_info.enc;
    CBS in, contents, element, start, extensions, list, last, extension, value;
    CBS scts;

    if (enc->enc == NULL || enc->modified || enc->len < 0
        || X509_ALGOR_cmp(&x->sig_alg, &x->cert_info.signature) != 0)
        return 0;
    /* Bounds every length computed by write_alternate(). */
    if ((size_t)enc->len > SIZE_MAX / 4)
        return 0;

    CBS_init(&in, enc->enc, (size_t)enc->len);
    if (!CBS_get_asn1(&in, &contents, CBS_ASN1_SEQUENCE)
        || CBS_len(&in) != 0
        || !CBS_get_asn1_element(&contents, &element, TAG_VERSION)
        || !CBS_mem_equal(&element, version_v3, sizeof(version_v3)))
        return 0;

    start = contents;
    if (!CBS_get_asn1(&contents, &element, CBS_ASN1_INTEGER)
        || !CBS_get_asn1(&contents, &element, CBS_ASN1_SEQUENCE)
        || !CBS_get_asn1(&contents, &element, CBS_ASN1_SEQUENCE))
        return 0;
    cbs_span(&start, &contents, &turducken->issuer_fields);

    start = contents;
    if (!CBS_get_asn1(&contents, &element, CBS_ASN1_SEQUENCE)
        || !CBS_get_asn1(&contents, &element, CBS_ASN1_SEQUENCE)
        || !CBS_get_asn1(&contents, &element, CBS_ASN1_SEQUENCE))
        return 0;
    cbs_span(&start, &contents, &turducken->subject_fields);

    /* The extensions follow directly: there are no unique identifiers. */
    if (!CBS_get_asn1(&contents, &extensions, TAG_EXTENSIONS)
        || CBS_len(&contents) != 0
        || !CBS_get_asn1(&extensions, &list, CBS_ASN1_SEQUENCE)
        || CBS_len(&extensions) != 0)
        return 0;
    start = list;
    do {
        last = list;
        if (!CBS_get_asn1(&list, &extension, CBS_ASN1_SEQUENCE))
            return 0;
        /*
         * Only the final extension may be the embedded SCT extension, as an
         * earlier one would be hidden by reconstructing the alternate.
         */
        if (CBS_len(&list) != 0) {
            value = extension;
            if (!CBS_get_asn1(&value, &element, CBS_ASN1_OBJECT)
                || CBS_mem_equal(&element, embedded_sct_oid,
                    sizeof(embedded_sct_oid)))
                return 0;
        }
    } while (CBS_len(&list) != 0);
    cbs_span(&start, &last, &turducken->extensions);

    if (!CBS_get_asn1(&extension, &element, CBS_ASN1_OBJECT)
        || !CBS_mem_equal(&element, embedded_sct_oid, sizeof(embedded_sct_oid))
        || (CBS_peek_asn1_tag(&extension, CBS_ASN1_BOOLEAN)
            && !CBS_get_asn1(&extension, &element, CBS_ASN1_BOOLEAN))
        || !CBS_get_asn1(&extension, &value, CBS_ASN1_OCTETSTRING)
        || CBS_len(&extension) != 0
        || !CBS_get_asn1(&value, &scts, CBS_ASN1_OCTETSTRING)
        || CBS_len(&value) != 0
        || !CBS_get_u16_length_prefixed(&scts, &turducken->scts)
        || CBS_len(&scts) != 0
        || CBS_len(&turducken->scts) == 0)
        return 0;
    return 1;
}

/* Decodes an AlternateIssuerInfo and checks it against the outer certificate. */
static int parse_alternate(const TURDUCKEN *turducken,
    const CBS *contents, TURDUCKEN_ALTERNATE *alt)
{
    CBS in = *contents;
    CBS info, rest, count, element, extensions;
    uint64_t common_count, i;

    if (!CBS_get_asn1(&in, &info, CBS_ASN1_SEQUENCE) || CBS_len(&in) != 0)
        return 0;
    rest = info;
    if (!CBS_get_asn1(&rest, &element, CBS_ASN1_INTEGER)
        || !CBS_get_asn1_element(&rest, &alt->sig_alg, CBS_ASN1_SEQUENCE)
        || !CBS_get_asn1(&rest, &element, CBS_ASN1_SEQUENCE))
        return 0;
    cbs_span(&info, &rest, &alt->issuer_fields);

    count = rest;
    if (!CBS_get_asn1_uint64(&rest, &common_count))
        return 0;
    cbs_span(&count, &rest, &alt->count);
    if (!CBS_get_asn1(&rest, &alt->issuer_extensions, CBS_ASN1_SEQUENCE)
        || !CBS_get_asn1_element(&rest, &alt->signature, CBS_ASN1_BITSTRING)
        || CBS_len(&rest) != 0)
        return 0;

    extensions = turducken->extensions;
    for (i = 0; i < common_count; i++)
        if (!CBS_get_asn1(&extensions, &element, CBS_ASN1_SEQUENCE))
            return 0;
    cbs_span(&turducken->extensions, &extensions, &alt->common_extensions);
    alt->outer_extensions = extensions;

    return extensions_allowed(&alt->outer_extensions)
        && extensions_allowed(&alt->issuer_extensions);
}

/* Writes the alternate certificate (section 5.1 steps 2 to 11). */
static int write_alternate(const TURDUCKEN *turducken,
    const TURDUCKEN_ALTERNATE *alt, uint8_t **out_der, size_t *out_der_len)
{
    size_t outer_extensions_len, binding_len, value_len, extension_len;
    size_t extensions_len, explicit_len, tbs_len, cert_len, der_len, written;
    uint8_t *der;
    WPACKET pkt;

    outer_extensions_len = CBS_len(&alt->outer_extensions);
    binding_len = CBS_len(&turducken->issuer_fields) + CBS_len(&alt->count)
        + element_len(outer_extensions_len);
    value_len = element_len(binding_len);
    extension_len = sizeof(outer_binding_oid) + element_len(value_len);
    extensions_len = CBS_len(&alt->common_extensions)
        + CBS_len(&alt->issuer_extensions) + element_len(extension_len);
    explicit_len = element_len(extensions_len);
    tbs_len = sizeof(version_v3) + CBS_len(&alt->issuer_fields)
        + CBS_len(&turducken->subject_fields) + element_len(explicit_len);
    cert_len = element_len(tbs_len) + CBS_len(&alt->sig_alg)
        + CBS_len(&alt->signature);
    der_len = element_len(cert_len);

    if ((der = OPENSSL_malloc(der_len)) == NULL)
        return 0;
    if (!WPACKET_init_static_len(&pkt, der, der_len, 0)
        || !put_header(&pkt, CBS_ASN1_SEQUENCE, cert_len)
        || !put_header(&pkt, CBS_ASN1_SEQUENCE, tbs_len)
        || !WPACKET_memcpy(&pkt, version_v3, sizeof(version_v3))
        || !put_cbs(&pkt, &alt->issuer_fields)
        || !put_cbs(&pkt, &turducken->subject_fields)
        || !put_header(&pkt, TAG_EXTENSIONS, explicit_len)
        || !put_header(&pkt, CBS_ASN1_SEQUENCE, extensions_len)
        || !put_cbs(&pkt, &alt->common_extensions)
        || !put_cbs(&pkt, &alt->issuer_extensions)
        || !put_header(&pkt, CBS_ASN1_SEQUENCE, extension_len)
        || !WPACKET_memcpy(&pkt, outer_binding_oid, sizeof(outer_binding_oid))
        || !put_header(&pkt, CBS_ASN1_OCTETSTRING, value_len)
        || !put_header(&pkt, CBS_ASN1_SEQUENCE, binding_len)
        || !put_cbs(&pkt, &turducken->issuer_fields)
        || !put_cbs(&pkt, &alt->count)
        || !put_header(&pkt, CBS_ASN1_SEQUENCE, outer_extensions_len)
        || !put_cbs(&pkt, &alt->outer_extensions)
        || !put_cbs(&pkt, &alt->sig_alg)
        || !put_cbs(&pkt, &alt->signature)
        || !WPACKET_get_total_written(&pkt, &written)
        || !ossl_assert(written == der_len)
        || !WPACKET_finish(&pkt)) {
        WPACKET_cleanup(&pkt);
        OPENSSL_free(der);
        ERR_raise(ERR_LIB_X509, ERR_R_INTERNAL_ERROR);
        return 0;
    }
    *out_der = der;
    *out_der_len = der_len;
    return 1;
}

/* Decodes der as exactly one certificate, with the library context of x. */
static X509 *decode_alternate(const X509 *x, const uint8_t *der,
    size_t der_len)
{
    const unsigned char *p = der;
    OSSL_LIB_CTX *libctx;
    const char *propq;
    X509 *alt;

    if (der_len > LONG_MAX)
        return NULL;
    ossl_x509_get0_libctx(x, &libctx, &propq);
    if ((alt = X509_new_ex(libctx, propq)) == NULL)
        return NULL;
    if (d2i_X509(&alt, &p, (long)der_len) == NULL || p != der + der_len) {
        X509_free(alt);
        return NULL;
    }
    return alt;
}

/*
 * Gets the next alternate_issuer_info entry of turducken into *out_entry,
 * after its type.  Returns 0 at the end of the list.
 */
static int next_alternate_entry(TURDUCKEN *turducken, CBS *out_entry)
{
    uint16_t type;

    while (CBS_get_u16_length_prefixed(&turducken->scts, out_entry))
        if (CBS_get_u16(out_entry, &type) && type == ALTERNATE_ISSUER_INFO)
            return 1;
    return 0;
}

size_t X509_get_num_alternate_certificates(const X509 *x)
{
    TURDUCKEN turducken;
    CBS entry;
    size_t count = 0;

    if (x == NULL) {
        ERR_raise(ERR_LIB_X509, ERR_R_PASSED_NULL_PARAMETER);
        return 0;
    }
    if (!turducken_init(&turducken, x))
        return 0;
    while (next_alternate_entry(&turducken, &entry))
        count++;
    return count;
}

X509 *X509_get_alternate_certificate(const X509 *x, size_t idx)
{
    TURDUCKEN turducken;
    TURDUCKEN_ALTERNATE alt;
    CBS entry, contents;
    uint8_t *der;
    size_t der_len, i;
    X509 *ret;

    if (x == NULL) {
        ERR_raise(ERR_LIB_X509, ERR_R_PASSED_NULL_PARAMETER);
        return NULL;
    }
    if (!turducken_init(&turducken, x))
        return NULL;

    /* Entries before idx are only framed, not decoded. */
    for (i = 0; i <= idx; i++)
        if (!next_alternate_entry(&turducken, &entry))
            return NULL;
    if (!CBS_get_u16_length_prefixed(&entry, &contents)
        || CBS_len(&entry) != 0
        || !parse_alternate(&turducken, &contents, &alt)
        || !write_alternate(&turducken, &alt, &der, &der_len))
        return NULL;
    ret = decode_alternate(x, der, der_len);
    OPENSSL_free(der);
    return ret;
}
