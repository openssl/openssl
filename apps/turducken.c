/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include <string.h>

#include "apps.h"
#include "progs.h"

#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/buffer.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

/*
 * Turducken a certificate (draft-davidben-lamps-turducken-certs).  The input
 * certificate is re-signed under a classical issuer to make the outer
 * certificate, which also carries, in its embedded SCT extension, an
 * alternate_issuer_info entry reconstructing an alternate certificate signed
 * by a second issuer -- for example an ML-DSA one.  A turducken-aware relying
 * party reconstructs and validates the alternate; a legacy one sees only the
 * classical certificate.
 *
 * The outer and alternate certificates share their validity, subject and
 * subjectPublicKeyInfo, and the subject-describing extensions (basic
 * constraints, key usage, extended key usage, subject alternative name and
 * subject key identifier).  They differ in issuer, serial, signature and the
 * authority key identifier.
 */

/* id-ce-embeddedSCT-CTv1, 1.3.6.1.4.1.11129.2.4.2, as a DER OBJECT element. */
static const unsigned char embedded_sct_oid[] = {
    0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0xd6, 0x79, 0x02, 0x04, 0x02
};

/* id-pe-outerCertificateBinding, 1.3.6.1.4.1.11129.2.4.8, as a DER element. */
static const unsigned char outer_binding_oid[] = {
    0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0xd6, 0x79, 0x02, 0x04, 0x08
};

/* The VersionedTransType of an alternate_issuer_info TransItem. */
#define ALTERNATE_ISSUER_INFO 0x3ea8

typedef enum OPTION_choice {
    OPT_COMMON,
    OPT_IN,
    OPT_CA,
    OPT_CAKEY,
    OPT_ALT_CA,
    OPT_ALT_CAKEY,
    OPT_MD,
    OPT_OUT
} OPTION_CHOICE;

const OPTIONS turducken_options[] = {
    OPT_SECTION("General"),
    { "help", OPT_HELP, '-', "Display this summary" },

    OPT_SECTION("Input"),
    { "in", OPT_IN, '<', "Certificate to turducken (PEM)" },
    { "CA", OPT_CA, '<',
        "Classical issuer certificate for the outer certificate (PEM)" },
    { "CAkey", OPT_CAKEY, '<', "Classical issuer private key (PEM)" },
    { "alt_CA", OPT_ALT_CA, '<', "Alternate issuer certificate, e.g. ML-DSA (PEM)" },
    { "alt_CAkey", OPT_ALT_CAKEY, '<', "Alternate issuer private key (PEM)" },
    { "md", OPT_MD, 's', "Digest for the classical signature (default SHA256)" },

    OPT_SECTION("Output"),
    { "out", OPT_OUT, '>', "Output file (default stdout)" },

    { NULL }
};

/* The subject-describing extensions shared between the two certificates. */
static int is_common_ext(int nid)
{
    return nid == NID_basic_constraints
        || nid == NID_key_usage
        || nid == NID_ext_key_usage
        || nid == NID_subject_alt_name
        || nid == NID_subject_key_identifier;
}

/* Append len bytes at p to buf. */
static int buf_put(BUF_MEM *buf, const void *p, size_t len)
{
    size_t off = buf->length;

    if (len == 0)
        return 1;
    if (BUF_MEM_grow(buf, off + len) == 0)
        return 0;
    memcpy(buf->data + off, p, len);
    return 1;
}

/* Append a single byte to buf. */
static int buf_put_u8(BUF_MEM *buf, unsigned int v)
{
    unsigned char b = (unsigned char)v;

    return buf_put(buf, &b, 1);
}

/* Append v to buf as a big-endian 16-bit integer. */
static int buf_put_u16(BUF_MEM *buf, size_t v)
{
    unsigned char b[2];

    if (v > 0xffff)
        return 0;
    b[0] = (unsigned char)(v >> 8);
    b[1] = (unsigned char)v;
    return buf_put(buf, b, sizeof(b));
}

/* Append a DER length for a contents of len bytes to buf. */
static int buf_put_der_len(BUF_MEM *buf, size_t len)
{
    unsigned char b[sizeof(size_t) + 1];
    size_t n = 0, rest;

    if (len <= 0x7f)
        return buf_put_u8(buf, len);
    for (rest = len; rest > 0; rest >>= 8)
        n++;
    b[0] = (unsigned char)(0x80 | n);
    for (rest = 0; rest < n; rest++)
        b[1 + rest] = (unsigned char)(len >> (8 * (n - 1 - rest)));
    return buf_put(buf, b, n + 1);
}

/* Append a DER element with the given single-byte tag wrapping len bytes. */
static int buf_put_der(BUF_MEM *buf, unsigned int tag, const unsigned char *val,
    size_t len)
{
    return buf_put_u8(buf, tag) && buf_put_der_len(buf, len)
        && buf_put(buf, val, len);
}

/* Append the i2d encoding of an object to buf, freeing the temporary DER. */
static int buf_put_der_bytes(BUF_MEM *buf, unsigned char *der, int len)
{
    int ok = len >= 0 && buf_put(buf, der, (size_t)len);

    OPENSSL_free(der);
    return ok;
}

static int put_integer(BUF_MEM *buf, const ASN1_INTEGER *a)
{
    unsigned char *der = NULL;
    int len = i2d_ASN1_INTEGER((ASN1_INTEGER *)a, &der);

    return buf_put_der_bytes(buf, der, len);
}

static int put_algor(BUF_MEM *buf, const X509_ALGOR *a)
{
    unsigned char *der = NULL;
    int len = i2d_X509_ALGOR((X509_ALGOR *)a, &der);

    return buf_put_der_bytes(buf, der, len);
}

static int put_name(BUF_MEM *buf, const X509_NAME *a)
{
    unsigned char *der = NULL;
    int len = i2d_X509_NAME((X509_NAME *)a, &der);

    return buf_put_der_bytes(buf, der, len);
}

static int put_bit_string(BUF_MEM *buf, const ASN1_BIT_STRING *a)
{
    unsigned char *der = NULL;
    int len = i2d_ASN1_BIT_STRING((ASN1_BIT_STRING *)a, &der);

    return buf_put_der_bytes(buf, der, len);
}

/* Append the DER of the extensions at indices [from, to) of x. */
static int append_exts(BUF_MEM *buf, const X509 *x, int from, int to)
{
    int i;

    for (i = from; i < to; i++) {
        unsigned char *der = NULL;
        int len = i2d_X509_EXTENSION(X509_get_ext(x, i), &der);

        if (!buf_put_der_bytes(buf, der, len))
            return 0;
    }
    return 1;
}

/* Append serialNumber, signatureAlgorithm and issuer, as in a TBSCertificate. */
static int append_issuer_fields(BUF_MEM *buf, const ASN1_INTEGER *serial,
    const X509_ALGOR *alg, const X509_NAME *issuer)
{
    return put_integer(buf, serial) && put_algor(buf, alg)
        && put_name(buf, issuer);
}

/* Append count as a DER INTEGER. */
static int append_count(BUF_MEM *buf, long count)
{
    ASN1_INTEGER *a = ASN1_INTEGER_new();
    int ok = a != NULL && ASN1_INTEGER_set(a, count) && put_integer(buf, a);

    ASN1_INTEGER_free(a);
    return ok;
}

/* Decode the single extension built up in buf. */
static X509_EXTENSION *decode_ext(const BUF_MEM *buf)
{
    const unsigned char *p = (const unsigned char *)buf->data;

    return d2i_X509_EXTENSION(NULL, &p, (long)buf->length);
}

/* An authorityKeyIdentifier extension naming ca's subject key, or NULL. */
static X509_EXTENSION *make_aki(const X509 *ca)
{
    const ASN1_OCTET_STRING *skid = X509_get0_subject_key_id(ca);
    AUTHORITY_KEYID *akid;
    X509_EXTENSION *ext = NULL;

    if (skid == NULL)
        return NULL;
    if ((akid = AUTHORITY_KEYID_new()) == NULL)
        return NULL;
    if ((akid->keyid = ASN1_OCTET_STRING_dup(skid)) != NULL)
        ext = X509V3_EXT_i2d(NID_authority_key_identifier, 0, akid);
    AUTHORITY_KEYID_free(akid);
    return ext;
}

/* A random 159-bit positive serial number. */
static ASN1_INTEGER *make_serial(void)
{
    BIGNUM *bn = BN_new();
    ASN1_INTEGER *serial = NULL;

    if (bn != NULL && BN_rand(bn, 159, BN_RAND_TOP_ANY, BN_RAND_BOTTOM_ANY))
        serial = BN_to_ASN1_INTEGER(bn, NULL);
    BN_free(bn);
    return serial;
}

/*
 * The outerCertificateBinding extension for the alternate certificate, which
 * commits it to the outer certificate's serialNumber, signatureAlgorithm,
 * issuer, commonExtensionCount and issuer-specific extensions.
 */
static X509_EXTENSION *make_binding(const ASN1_INTEGER *serial,
    const X509_ALGOR *alg, const X509_NAME *issuer, long count,
    const X509 *outer, int common_count)
{
    BUF_MEM *outer_exts = BUF_MEM_new();
    BUF_MEM *binding = BUF_MEM_new();
    BUF_MEM *seq = BUF_MEM_new();
    BUF_MEM *octet = BUF_MEM_new();
    BUF_MEM *ext = BUF_MEM_new();
    X509_EXTENSION *ret = NULL;

    if (outer_exts == NULL || binding == NULL || seq == NULL || octet == NULL
        || ext == NULL)
        goto end;
    if (!append_exts(outer_exts, outer, common_count,
            X509_get_ext_count(outer)))
        goto end;
    if (!append_issuer_fields(binding, serial, alg, issuer)
        || !append_count(binding, count)
        || !buf_put_der(binding, 0x30, (unsigned char *)outer_exts->data,
            outer_exts->length))
        goto end;
    if (!buf_put_der(seq, 0x30, (unsigned char *)binding->data, binding->length)
        || !buf_put_der(octet, 0x04, (unsigned char *)seq->data, seq->length))
        goto end;
    if (!buf_put(ext, outer_binding_oid, sizeof(outer_binding_oid))
        || !buf_put(ext, octet->data, octet->length))
        goto end;
    {
        BUF_MEM *extseq = BUF_MEM_new();

        if (extseq != NULL
            && buf_put_der(extseq, 0x30, (unsigned char *)ext->data,
                ext->length))
            ret = decode_ext(extseq);
        BUF_MEM_free(extseq);
    }

end:
    BUF_MEM_free(outer_exts);
    BUF_MEM_free(binding);
    BUF_MEM_free(seq);
    BUF_MEM_free(octet);
    BUF_MEM_free(ext);
    return ret;
}

/*
 * The embedded SCT extension carrying a single alternate_issuer_info entry
 * built from the signed alternate certificate.
 */
static X509_EXTENSION *make_sct(const X509 *alt, int common_count,
    const X509_NAME *alt_issuer, int issuer_ext_from, int issuer_ext_to)
{
    const ASN1_BIT_STRING *sig;
    const X509_ALGOR *alg;
    BUF_MEM *issuer_exts = BUF_MEM_new();
    BUF_MEM *info = BUF_MEM_new();
    BUF_MEM *altinfo = BUF_MEM_new();
    BUF_MEM *entry = BUF_MEM_new();
    BUF_MEM *list = BUF_MEM_new();
    BUF_MEM *body = BUF_MEM_new();
    BUF_MEM *inner = BUF_MEM_new();
    BUF_MEM *value = BUF_MEM_new();
    BUF_MEM *extseq = BUF_MEM_new();
    BUF_MEM *ext = BUF_MEM_new();
    X509_EXTENSION *ret = NULL;

    if (issuer_exts == NULL || info == NULL || altinfo == NULL || entry == NULL
        || list == NULL || body == NULL || inner == NULL || value == NULL
        || extseq == NULL || ext == NULL)
        goto end;
    X509_get0_signature(&sig, &alg, alt);

    /* AlternateIssuerInfo. */
    if (!append_exts(issuer_exts, alt, issuer_ext_from, issuer_ext_to))
        goto end;
    if (!append_issuer_fields(info, X509_get0_serialNumber(alt), alg,
            alt_issuer)
        || !append_count(info, common_count)
        || !buf_put_der(info, 0x30, (unsigned char *)issuer_exts->data,
            issuer_exts->length)
        || !put_bit_string(info, sig))
        goto end;
    if (!buf_put_der(altinfo, 0x30, (unsigned char *)info->data, info->length))
        goto end;

    /* TransItem: type then the AlternateIssuerInfo, u16-length-prefixed. */
    if (!buf_put_u16(entry, ALTERNATE_ISSUER_INFO)
        || !buf_put_u16(entry, altinfo->length)
        || !buf_put(entry, altinfo->data, altinfo->length))
        goto end;

    /* One u16-prefixed list entry, then the u16-prefixed list body. */
    if (!buf_put_u16(list, entry->length)
        || !buf_put(list, entry->data, entry->length))
        goto end;
    if (!buf_put_u16(body, list->length)
        || !buf_put(body, list->data, list->length))
        goto end;

    /* extnValue: an OCTET STRING wrapping an OCTET STRING. */
    if (!buf_put_der(inner, 0x04, (unsigned char *)body->data, body->length)
        || !buf_put_der(value, 0x04, (unsigned char *)inner->data,
            inner->length))
        goto end;
    if (!buf_put(extseq, embedded_sct_oid, sizeof(embedded_sct_oid))
        || !buf_put(extseq, value->data, value->length))
        goto end;
    if (!buf_put_der(ext, 0x30, (unsigned char *)extseq->data, extseq->length))
        goto end;
    ret = decode_ext(ext);

end:
    BUF_MEM_free(issuer_exts);
    BUF_MEM_free(info);
    BUF_MEM_free(altinfo);
    BUF_MEM_free(entry);
    BUF_MEM_free(list);
    BUF_MEM_free(body);
    BUF_MEM_free(inner);
    BUF_MEM_free(value);
    BUF_MEM_free(extseq);
    BUF_MEM_free(ext);
    return ret;
}

/* Builds a certificate sharing in's identity, issued by ca. */
static X509 *build_cert(const X509 *in, const X509 *ca, EVP_PKEY *pubkey,
    const int *common, int common_count)
{
    X509 *x = X509_new();
    ASN1_INTEGER *serial = make_serial();
    X509_EXTENSION *aki = make_aki(ca);
    int i;

    if (x == NULL || serial == NULL)
        goto err;
    if (!X509_set_version(x, X509_VERSION_3)
        || !X509_set_serialNumber(x, serial)
        || !X509_set_issuer_name(x, X509_get_subject_name(ca))
        || !X509_set1_notBefore(x, X509_get0_notBefore(in))
        || !X509_set1_notAfter(x, X509_get0_notAfter(in))
        || !X509_set_subject_name(x, X509_get_subject_name(in))
        || !X509_set_pubkey(x, pubkey))
        goto err;
    for (i = 0; i < common_count; i++)
        if (!X509_add_ext(x, X509_get_ext(in, common[i]), -1))
            goto err;
    if (aki != NULL && !X509_add_ext(x, aki, -1))
        goto err;
    ASN1_INTEGER_free(serial);
    X509_EXTENSION_free(aki);
    return x;

err:
    ASN1_INTEGER_free(serial);
    X509_EXTENSION_free(aki);
    X509_free(x);
    return NULL;
}

int turducken_main(int argc, char **argv)
{
    BIO *out = NULL;
    X509 *in = NULL, *ca = NULL, *alt_ca = NULL, *outer = NULL, *alt = NULL;
    EVP_PKEY *cakey = NULL, *alt_cakey = NULL, *pubkey = NULL;
    X509_EXTENSION *binding = NULL, *sct = NULL;
    const X509_ALGOR *outer_alg;
    const ASN1_BIT_STRING *outer_sig;
    const EVP_MD *md = NULL;
    char *infile = NULL, *cafile = NULL, *cakeyfile = NULL;
    char *altfile = NULL, *altkeyfile = NULL, *mdname = NULL, *outfile = NULL;
    char *prog;
    int common[16];
    int common_count = 0, nexts, i, ret = 1;
    OPTION_CHOICE o;

    prog = opt_init(argc, argv, turducken_options);
    while ((o = opt_next()) != OPT_EOF) {
        switch (o) {
        case OPT_EOF:
        case OPT_ERR:
        opthelp:
            BIO_printf(bio_err, "%s: Use -help for summary.\n", prog);
            goto end;
        case OPT_HELP:
            ret = 0;
            opt_help(turducken_options);
            goto end;
        case OPT_IN:
            infile = opt_arg();
            break;
        case OPT_CA:
            cafile = opt_arg();
            break;
        case OPT_CAKEY:
            cakeyfile = opt_arg();
            break;
        case OPT_ALT_CA:
            altfile = opt_arg();
            break;
        case OPT_ALT_CAKEY:
            altkeyfile = opt_arg();
            break;
        case OPT_MD:
            mdname = opt_arg();
            break;
        case OPT_OUT:
            outfile = opt_arg();
            break;
        }
    }

    if (!opt_check_rest_arg(NULL))
        goto opthelp;
    if (infile == NULL || cafile == NULL || cakeyfile == NULL
        || altfile == NULL || altkeyfile == NULL) {
        BIO_printf(bio_err,
            "%s: -in, -CA, -CAkey, -alt_CA and -alt_CAkey are required\n",
            prog);
        goto opthelp;
    }

    if ((in = load_cert(infile, FORMAT_PEM, "certificate to turducken")) == NULL
        || (ca = load_cert(cafile, FORMAT_PEM, "classical issuer")) == NULL
        || (alt_ca = load_cert(altfile, FORMAT_PEM, "alternate issuer")) == NULL)
        goto end;
    cakey = load_key(cakeyfile, FORMAT_PEM, 0, NULL, "classical key");
    alt_cakey = load_key(altkeyfile, FORMAT_PEM, 0, NULL, "alternate key");
    if (cakey == NULL || alt_cakey == NULL)
        goto end;

    if (mdname != NULL) {
        if ((md = EVP_get_digestbyname(mdname)) == NULL) {
            BIO_printf(bio_err, "%s: unknown digest %s\n", prog, mdname);
            goto end;
        }
    } else {
        md = EVP_sha256();
    }

    if ((pubkey = X509_get_pubkey(in)) == NULL)
        goto end;

    /* The shared, subject-describing extensions, in their input order. */
    nexts = X509_get_ext_count(in);
    for (i = 0; i < nexts; i++) {
        const X509_EXTENSION *e = X509_get_ext(in, i);
        int nid = OBJ_obj2nid(X509_EXTENSION_get_object(e));

        if (is_common_ext(nid)) {
            if (common_count >= (int)OSSL_NELEM(common)) {
                BIO_printf(bio_err, "%s: too many shared extensions\n", prog);
                goto end;
            }
            common[common_count++] = i;
        }
    }

    /* The outer certificate, classically signed. */
    if ((outer = build_cert(in, ca, pubkey, common, common_count)) == NULL
        || X509_sign(outer, cakey, md) == 0)
        goto end;
    X509_get0_signature(&outer_sig, &outer_alg, outer);

    /* The alternate certificate, bound to the outer and alternately signed. */
    if ((alt = build_cert(in, alt_ca, pubkey, common, common_count)) == NULL)
        goto end;
    binding = make_binding(X509_get0_serialNumber(outer), outer_alg,
        X509_get_subject_name(ca), common_count, outer, common_count);
    if (binding == NULL || !X509_add_ext(alt, binding, -1)
        || X509_sign(alt, alt_cakey, NULL) == 0)
        goto end;

    /*
     * The alternate's issuer-specific extensions are those between the shared
     * block and the trailing binding, which is not stored.
     */
    sct = make_sct(alt, common_count, X509_get_subject_name(alt_ca),
        common_count, X509_get_ext_count(alt) - 1);
    if (sct == NULL || !X509_add_ext(outer, sct, -1)
        || X509_sign(outer, cakey, md) == 0)
        goto end;

    if ((out = bio_open_default(outfile, 'w', FORMAT_PEM)) == NULL
        || !PEM_write_bio_X509(out, outer)) {
        BIO_printf(bio_err, "%s: error writing output\n", prog);
        goto end;
    }
    ret = 0;

end:
    if (ret != 0)
        ERR_print_errors(bio_err);
    X509_EXTENSION_free(binding);
    X509_EXTENSION_free(sct);
    EVP_PKEY_free(pubkey);
    EVP_PKEY_free(cakey);
    EVP_PKEY_free(alt_cakey);
    X509_free(in);
    X509_free(ca);
    X509_free(alt_ca);
    X509_free(outer);
    X509_free(alt);
    BIO_free_all(out);
    return ret;
}
