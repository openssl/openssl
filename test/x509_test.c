/*
 * Copyright 2022-2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#define OPENSSL_SUPPRESS_DEPRECATED /* EVP_PKEY_get1/set1_RSA */

#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <openssl/asn1.h>
#include <openssl/evp.h>
#include <openssl/pkcs7.h>
#include <openssl/rsa.h>
#include <openssl/pem.h>
#include "crypto/x509.h" /* x509_st definition */
#include "testutil.h"

static EVP_PKEY *pubkey = NULL;
static EVP_PKEY *privkey = NULL;
static EVP_MD *signmd = NULL;

/* EC key pair used for signing */
static const unsigned char privkeydata[] = {
    0x30, 0x77, 0x02, 0x01, 0x01, 0x04, 0x20, 0x7d, 0x2b, 0xfe, 0x5c, 0xcb, 0xcb, 0x27, 0xd6, 0x28,
    0xfe, 0x98, 0x34, 0x84, 0x4a, 0x13, 0x6f, 0x70, 0xc4, 0x1a, 0x0b, 0xfc, 0xde, 0xb0, 0xb2, 0x32,
    0xb1, 0xdd, 0x4f, 0x0e, 0xbc, 0xdf, 0x89, 0xa0, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d,
    0x03, 0x01, 0x07, 0xa1, 0x44, 0x03, 0x42, 0x00, 0x04, 0xbf, 0x82, 0xd9, 0xc9, 0x4b, 0x19, 0x43,
    0x45, 0x6b, 0xd4, 0x50, 0x64, 0x9b, 0xd5, 0x8d, 0x5a, 0xd9, 0xdc, 0xc9, 0x24, 0x23, 0x7a, 0x3b,
    0x48, 0x23, 0xe2, 0x2a, 0x24, 0xf2, 0x9c, 0x6f, 0x87, 0xd0, 0xc4, 0x0f, 0xcc, 0x7e, 0x7c, 0x8d,
    0xfc, 0x08, 0x46, 0x37, 0x85, 0x4f, 0x5b, 0x3a, 0x0b, 0x97, 0xd7, 0x57, 0x2a, 0x5a, 0x6b, 0x7a,
    0x0b, 0xe4, 0xe8, 0x9c, 0x4a, 0xbb, 0xbf, 0x09, 0x4d
};

static const unsigned char pubkeydata[] = {
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04, 0xbf, 0x82, 0xd9, 0xc9, 0x4b,
    0x19, 0x43, 0x45, 0x6b, 0xd4, 0x50, 0x64, 0x9b, 0xd5, 0x8d, 0x5a, 0xd9, 0xdc, 0xc9, 0x24, 0x23,
    0x7a, 0x3b, 0x48, 0x23, 0xe2, 0x2a, 0x24, 0xf2, 0x9c, 0x6f, 0x87, 0xd0, 0xc4, 0x0f, 0xcc, 0x7e,
    0x7c, 0x8d, 0xfc, 0x08, 0x46, 0x37, 0x85, 0x4f, 0x5b, 0x3a, 0x0b, 0x97, 0xd7, 0x57, 0x2a, 0x5a,
    0x6b, 0x7a, 0x0b, 0xe4, 0xe8, 0x9c, 0x4a, 0xbb, 0xbf, 0x09, 0x4d
};

/* Self signed cert using ECDSA-SHA256 with the keypair listed above */
static const unsigned char certdata[] = {
    0x30, 0x82, 0x01, 0x86, 0x30, 0x82, 0x01, 0x2d, 0x02, 0x14, 0x75, 0xd6, 0x04, 0xd2, 0x80, 0x61,
    0xd3, 0x32, 0xbc, 0xae, 0x38, 0x58, 0xfe, 0x12, 0x42, 0x81, 0x7a, 0xdd, 0x0b, 0x99, 0x30, 0x0a,
    0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x30, 0x45, 0x31, 0x0b, 0x30, 0x09,
    0x06, 0x03, 0x55, 0x04, 0x06, 0x13, 0x02, 0x41, 0x55, 0x31, 0x13, 0x30, 0x11, 0x06, 0x03, 0x55,
    0x04, 0x08, 0x0c, 0x0a, 0x53, 0x6f, 0x6d, 0x65, 0x2d, 0x53, 0x74, 0x61, 0x74, 0x65, 0x31, 0x21,
    0x30, 0x1f, 0x06, 0x03, 0x55, 0x04, 0x0a, 0x0c, 0x18, 0x49, 0x6e, 0x74, 0x65, 0x72, 0x6e, 0x65,
    0x74, 0x20, 0x57, 0x69, 0x64, 0x67, 0x69, 0x74, 0x73, 0x20, 0x50, 0x74, 0x79, 0x20, 0x4c, 0x74,
    0x64, 0x30, 0x20, 0x17, 0x0d, 0x32, 0x32, 0x31, 0x30, 0x31, 0x32, 0x30, 0x37, 0x32, 0x37, 0x35,
    0x35, 0x5a, 0x18, 0x0f, 0x32, 0x30, 0x35, 0x30, 0x30, 0x32, 0x32, 0x37, 0x30, 0x37, 0x32, 0x37,
    0x35, 0x35, 0x5a, 0x30, 0x45, 0x31, 0x0b, 0x30, 0x09, 0x06, 0x03, 0x55, 0x04, 0x06, 0x13, 0x02,
    0x41, 0x55, 0x31, 0x13, 0x30, 0x11, 0x06, 0x03, 0x55, 0x04, 0x08, 0x0c, 0x0a, 0x53, 0x6f, 0x6d,
    0x65, 0x2d, 0x53, 0x74, 0x61, 0x74, 0x65, 0x31, 0x21, 0x30, 0x1f, 0x06, 0x03, 0x55, 0x04, 0x0a,
    0x0c, 0x18, 0x49, 0x6e, 0x74, 0x65, 0x72, 0x6e, 0x65, 0x74, 0x20, 0x57, 0x69, 0x64, 0x67, 0x69,
    0x74, 0x73, 0x20, 0x50, 0x74, 0x79, 0x20, 0x4c, 0x74, 0x64, 0x30, 0x59, 0x30, 0x13, 0x06, 0x07,
    0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01,
    0x07, 0x03, 0x42, 0x00, 0x04, 0xbf, 0x82, 0xd9, 0xc9, 0x4b, 0x19, 0x43, 0x45, 0x6b, 0xd4, 0x50,
    0x64, 0x9b, 0xd5, 0x8d, 0x5a, 0xd9, 0xdc, 0xc9, 0x24, 0x23, 0x7a, 0x3b, 0x48, 0x23, 0xe2, 0x2a,
    0x24, 0xf2, 0x9c, 0x6f, 0x87, 0xd0, 0xc4, 0x0f, 0xcc, 0x7e, 0x7c, 0x8d, 0xfc, 0x08, 0x46, 0x37,
    0x85, 0x4f, 0x5b, 0x3a, 0x0b, 0x97, 0xd7, 0x57, 0x2a, 0x5a, 0x6b, 0x7a, 0x0b, 0xe4, 0xe8, 0x9c,
    0x4a, 0xbb, 0xbf, 0x09, 0x4d, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03,
    0x02, 0x03, 0x47, 0x00, 0x30, 0x44, 0x02, 0x20, 0x5f, 0x45, 0x7f, 0xa4, 0x6a, 0x03, 0xfd, 0xe7,
    0xf3, 0x42, 0x43, 0x38, 0x5b, 0x81, 0x08, 0x1a, 0x47, 0x8e, 0x59, 0x3a, 0x28, 0x5b, 0x97, 0x67,
    0x47, 0x66, 0x2a, 0x16, 0xf5, 0xce, 0xf5, 0x92, 0x02, 0x20, 0x22, 0x0e, 0xab, 0x35, 0xdf, 0x49,
    0xb1, 0x86, 0xa3, 0x3b, 0x26, 0xda, 0x7e, 0x8b, 0x44, 0x45, 0xc6, 0x46, 0x14, 0x04, 0x22, 0x2b,
    0xe5, 0x2a, 0x62, 0x84, 0xc5, 0x94, 0xa0, 0x1b, 0xaa, 0xa9
};

/* Some simple CRL data */
static const unsigned char crldata[] = {
    0x30, 0x81, 0x8B, 0x30, 0x31, 0x02, 0x01, 0x01, 0x30, 0x0C, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE,
    0x3D, 0x04, 0x03, 0x02, 0x05, 0x00, 0x30, 0x0F, 0x31, 0x0D, 0x30, 0x0B, 0x06, 0x03, 0x55, 0x04,
    0x03, 0x0C, 0x04, 0x54, 0x65, 0x73, 0x74, 0x17, 0x0D, 0x32, 0x32, 0x31, 0x30, 0x31, 0x32, 0x30,
    0x35, 0x33, 0x34, 0x30, 0x31, 0x5A, 0x30, 0x0C, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04,
    0x03, 0x02, 0x05, 0x00, 0x03, 0x48, 0x00, 0x30, 0x45, 0x02, 0x20, 0x75, 0xAC, 0xA9, 0xB5, 0xFE,
    0x63, 0x09, 0x8B, 0x57, 0x4F, 0xBB, 0xC6, 0x0C, 0xA9, 0x9A, 0x7C, 0x55, 0x89, 0xF9, 0x9C, 0x48,
    0xE9, 0xF3, 0xED, 0xE5, 0xC2, 0x88, 0xCE, 0xEC, 0xB1, 0x51, 0xF1, 0x02, 0x21, 0x00, 0x8B, 0x93,
    0xC5, 0xA6, 0x28, 0x48, 0x5A, 0x4E, 0x10, 0x52, 0x82, 0x12, 0x2F, 0xC4, 0x62, 0x2D, 0x3F, 0x5A,
    0x62, 0x7F, 0x9D, 0x1B, 0x12, 0xC5, 0x36, 0x25, 0x73, 0x03, 0xF4, 0xDE, 0x62, 0x24
};

/*
 * Test for Regression discussed in PR #19388
 * In order for this simple test to fail, it requires the digest used for
 * signing to be different from the alg within the loaded cert.
 */
static int test_x509_tbs_cache(void)
{
    int ret;
    X509 *x = NULL;
    const unsigned char *p = certdata;

    ret = TEST_ptr(x = d2i_X509(NULL, &p, sizeof(certdata)))
        && TEST_int_gt(X509_sign(x, privkey, signmd), 0)
        && TEST_int_eq(X509_verify(x, pubkey), 1);
    X509_free(x);
    return ret;
}

/* Encodes x and decodes it into a new certificate */
static X509 *reencode_x509(const X509 *x)
{
    unsigned char *der = NULL;
    const unsigned char *p;
    X509 *ret = NULL;
    int der_len = i2d_X509(x, &der);

    if (der_len > 0) {
        p = der;
        ret = d2i_X509(NULL, &p, der_len);
    }
    OPENSSL_free(der);
    return ret;
}

/* The NID of the TBSCertificate signature algorithm of x */
static int tbs_sigalg_nid(const X509 *x)
{
    const ASN1_OBJECT *obj;

    X509_ALGOR_get0(&obj, NULL, NULL, X509_get0_tbs_sigalg(x));
    return OBJ_obj2nid(obj);
}

/*
 * X509_set1_signature_algo() and X509_set1_signature_value() replace the
 * signature of a parsed certificate, including the TBSCertificate copy of the
 * algorithm, and the result survives re-encoding.
 */
static int test_x509_set_signature(void)
{
    static const uint8_t zeros[16] = { 0 };
    const unsigned char *p = certdata;
    const ASN1_BIT_STRING *sig;
    const X509_ALGOR *alg;
    X509_ALGOR *signed_alg = NULL, *unsigned_alg = NULL;
    uint8_t *sig_bytes = NULL;
    size_t sig_len;
    X509 *x = NULL, *copy = NULL;
    int ret = 0;

    if (!TEST_ptr(x = d2i_X509(NULL, &p, sizeof(certdata)))
        || !TEST_int_gt(X509_sign(x, privkey, signmd), 0))
        goto end;
    X509_get0_signature(&sig, &alg, x);
    sig_len = ASN1_STRING_get_length(sig);
    if (!TEST_ptr(signed_alg = X509_ALGOR_dup(alg))
        || !TEST_ptr(sig_bytes = OPENSSL_memdup(ASN1_STRING_get0_data(sig),
                         sig_len))
        || !TEST_ptr(unsigned_alg = X509_ALGOR_new())
        || !TEST_true(X509_ALGOR_set0(unsigned_alg,
            OBJ_nid2obj(NID_id_alg_unsigned), V_ASN1_UNDEF, NULL)))
        goto end;

    /* A different signature value fails, restoring it verifies again */
    if (!TEST_true(X509_set1_signature_value(x, zeros, sizeof(zeros)))
        || !TEST_int_le(X509_verify(x, pubkey), 0)
        || !TEST_true(X509_set1_signature_value(x, sig_bytes, sig_len))
        || !TEST_int_eq(X509_verify(x, pubkey), 1))
        goto end;

    /* Both algorithm fields change, restoring them verifies again */
    if (!TEST_true(X509_set1_signature_algo(x, unsigned_alg))
        || !TEST_int_eq(X509_get_signature_nid(x), NID_id_alg_unsigned)
        || !TEST_int_eq(tbs_sigalg_nid(x),
            NID_id_alg_unsigned)
        || !TEST_int_le(X509_verify(x, pubkey), 0)
        || !TEST_true(X509_set1_signature_algo(x, signed_alg))
        || !TEST_int_eq(X509_verify(x, pubkey), 1)
        || !TEST_ptr(copy = reencode_x509(x))
        || !TEST_int_eq(X509_verify(copy, pubkey), 1))
        goto end;
    X509_free(copy);
    copy = NULL;

    /* An RFC 9925 unsigned certificate survives re-encoding */
    if (!TEST_true(X509_set1_signature_algo(x, unsigned_alg))
        || !TEST_true(X509_set1_signature_value(x, NULL, 0))
        || !TEST_ptr(copy = reencode_x509(x))
        || !TEST_int_eq(X509_get_signature_nid(copy), NID_id_alg_unsigned)
        || !TEST_int_eq(tbs_sigalg_nid(copy),
            NID_id_alg_unsigned))
        goto end;
    X509_get0_signature(&sig, NULL, copy);
    if (!TEST_size_t_eq(ASN1_STRING_get_length(sig), 0))
        goto end;

    /* Invalid arguments */
    if (!TEST_false(X509_set1_signature_algo(NULL, signed_alg))
        || !TEST_false(X509_set1_signature_algo(x, NULL))
        || !TEST_false(X509_set1_signature_value(NULL, sig_bytes, sig_len))
        || !TEST_false(X509_set1_signature_value(x, NULL, 1)))
        goto end;

    ret = 1;
end:
    X509_ALGOR_free(signed_alg);
    X509_ALGOR_free(unsigned_alg);
    OPENSSL_free(sig_bytes);
    X509_free(copy);
    X509_free(x);
    return ret;
}

static int test_x509_store_object_count(X509_STORE *store, int expected)
{
    STACK_OF(X509_OBJECT) *objs = X509_STORE_get1_objects(store);
    int ret = TEST_ptr(objs)
        && TEST_int_eq(sk_X509_OBJECT_num(objs), expected);

    sk_X509_OBJECT_pop_free(objs, X509_OBJECT_free);
    return ret;
}

/*
 * Test both object types with a hash-table store, an unsorted legacy stack,
 * and a sorted legacy stack. Matching objects are separated by the other type.
 */
static int test_x509_store_duplicates(int idx)
{
    int crl_test = idx % 2, mode = idx / 2;
    int i, ret = 0;
    const unsigned char *p;
    X509_STORE *store = NULL;
    STACK_OF(X509_OBJECT) *objs = NULL;
    X509 *cert = NULL, *certs[4] = { NULL };
    X509_CRL *crl = NULL, *crls[4] = { NULL };
    ASN1_TIME *last_update = NULL;

#ifdef OPENSSL_NO_DEPRECATED_4_0
    if (mode != 0)
        return TEST_skip("X509_STORE_get0_objects is disabled");
#endif

    p = certdata;
    if (!TEST_ptr(store = X509_STORE_new())
        || !TEST_ptr(cert = d2i_X509(NULL, &p, sizeof(certdata))))
        goto end;
    p = crldata;
    if (!TEST_ptr(crl = d2i_X509_CRL(NULL, &p, sizeof(crldata)))
        || !TEST_true(X509_CRL_set_issuer_name(crl,
            X509_get_subject_name(cert))))
        goto end;

    /* Decode signed objects so the CRLs have their cached fingerprints. */
    for (i = 0; i < 4; i++) {
        if (!TEST_true(ASN1_INTEGER_set(X509_get_serialNumber(cert), i + 1))
            || !TEST_int_gt(X509_sign(cert, privkey, signmd), 0)
            || !TEST_ptr(certs[i] = X509_dup(cert))
            || !TEST_ptr(last_update = ASN1_TIME_adj(NULL, 0, i, 0))
            || !TEST_true(X509_CRL_set1_lastUpdate(crl, last_update))
            || !TEST_int_gt(X509_CRL_sign(crl, privkey, signmd), 0)
            || !TEST_ptr(crls[i] = X509_CRL_dup(crl)))
            goto end;
        ASN1_TIME_free(last_update);
        last_update = NULL;
    }

#ifndef OPENSSL_NO_DEPRECATED_4_0
    if (mode != 0 && !TEST_ptr(objs = X509_STORE_get0_objects(store)))
        goto end;
#endif

    for (i = 0; i < 4; i++) {
        if (!TEST_true(crl_test ? X509_STORE_add_crl(store, crls[i])
                                : X509_STORE_add_cert(store, certs[i])))
            goto end;
        if (i == 0
            && !TEST_true(crl_test ? X509_STORE_add_cert(store, certs[0])
                                   : X509_STORE_add_crl(store, crls[0])))
            goto end;
    }
    if (!test_x509_store_object_count(store, 5))
        goto end;
    if (mode != 0 && !TEST_false(sk_X509_OBJECT_is_sorted(objs)))
        goto end;
    if (mode == 2) {
        sk_X509_OBJECT_sort(objs);
        if (!TEST_true(sk_X509_OBJECT_is_sorted(objs)))
            goto end;
    }

    for (i = 0; i < 4; i++) {
        if (!TEST_true(crl_test ? X509_STORE_add_crl(store, crls[i])
                                : X509_STORE_add_cert(store, certs[i]))
            || !test_x509_store_object_count(store, 5))
            goto end;
        /* Equal encodings at different addresses must also be duplicates. */
        if (crl_test) {
            X509_CRL_free(crl);
            crl = X509_CRL_dup(crls[i]);
            if (!TEST_ptr(crl) || !TEST_true(X509_STORE_add_crl(store, crl)))
                goto end;
        } else {
            X509_free(cert);
            cert = X509_dup(certs[i]);
            if (!TEST_ptr(cert) || !TEST_true(X509_STORE_add_cert(store, cert)))
                goto end;
        }
        if (!test_x509_store_object_count(store, 5))
            goto end;
    }
    ret = 1;

end:
    ASN1_TIME_free(last_update);
    X509_STORE_free(store);
    X509_free(cert);
    X509_CRL_free(crl);
    for (i = 0; i < 4; i++) {
        X509_free(certs[i]);
        X509_CRL_free(crls[i]);
    }
    return ret;
}

static int test_x509_verify_with_new(void)
{
    int ret;
    EVP_PKEY *pkey = NULL;
    X509 *x = NULL;

    ret = TEST_ptr(x = X509_new())
        && TEST_ptr(pkey = EVP_PKEY_new())
        && TEST_int_eq(X509_verify(x, pkey), -1)
        && TEST_int_eq(X509_verify(x, pubkey), -1);
    X509_free(x);
    EVP_PKEY_free(pkey);
    return ret;
}

/*
 * Test for Regression discussed in PR #19388
 * In order for this simple test to fail, it requires the digest used for
 * signing to be different from the alg within the loaded cert.
 */
static int test_x509_crl_tbs_cache(void)
{
    int ret;
    X509_CRL *crl = NULL;
    const unsigned char *p = crldata;

    ret = TEST_ptr(crl = d2i_X509_CRL(NULL, &p, sizeof(crldata)))
        && TEST_int_gt(X509_CRL_sign(crl, privkey, signmd), 0)
        && TEST_int_eq(X509_CRL_verify(crl, pubkey), 1);

    X509_CRL_free(crl);
    return ret;
}

static int test_asn1_item_verify(void)
{
    ERR_HANDLE *hdl = ERR_HANDLE_INITIALIZER;
    int ret = 0;
    BIO *bio = NULL;
    X509 *x509 = NULL;
    const char *certfile;
    const ASN1_BIT_STRING *sig = NULL;
    const X509_ALGOR *alg = NULL;
    EVP_PKEY *pkey;
#ifndef OPENSSL_NO_DEPRECATED_3_0
    RSA *rsa = NULL;
#endif

    if (!TEST_ptr(certfile = test_get_argument(0))
        || !TEST_ptr(bio = BIO_new_file(certfile, "r"))
        || !TEST_ptr(x509 = PEM_read_bio_X509(bio, NULL, NULL, NULL))
        || !TEST_ptr(pkey = X509_get0_pubkey(x509)))
        goto err;

#ifndef OPENSSL_NO_DEPRECATED_3_0
    /* Issue #24575 requires legacy key but the test is useful anyway */
    if (!TEST_ptr(rsa = EVP_PKEY_get1_RSA(pkey)))
        goto err;

    if (!TEST_int_gt(EVP_PKEY_set1_RSA(pkey, rsa), 0))
        goto err;
#endif

    X509_get0_signature(&sig, &alg, x509);

    if (!TEST_int_gt(ASN1_item_verify(ASN1_ITEM_rptr(X509_CINF),
                         alg, sig,
                         &x509->cert_info, pkey),
            0))
        goto err;

    ERR_HANDLE_set_mark(&hdl);
    if (!TEST_int_lt(ASN1_item_verify(ASN1_ITEM_rptr(X509_CINF),
                         alg, sig,
                         NULL, pkey),
            0)) {
        ERR_HANDLE_clear_last_mark(&hdl);
        goto err;
    }
    ERR_HANDLE_pop_to_mark(&hdl);

    ret = 1;

err:
#ifndef OPENSSL_NO_DEPRECATED_3_0
    RSA_free(rsa);
#endif
    X509_free(x509);
    BIO_free(bio);
    return ret;
}

/* Load the self-signed certificate passed on the command line. */
static X509 *load_arg_cert(void)
{
    const char *certfile;
    BIO *bio;
    X509 *x509;

    if ((certfile = test_get_argument(0)) == NULL
        || (bio = BIO_new_file(certfile, "r")) == NULL)
        return NULL;
    x509 = PEM_read_bio_X509(bio, NULL, NULL, NULL);
    BIO_free(bio);
    return x509;
}

/* Trigger memory failures during certificate self-signature verification. */
static int test_x509_asn1_item_verify_mfail(void)
{
    X509 *x509;
    EVP_PKEY *pkey;
    const ASN1_BIT_STRING *sig = NULL;
    const X509_ALGOR *alg = NULL;

    if (!TEST_ptr(x509 = load_arg_cert())
        || !TEST_ptr(pkey = X509_get0_pubkey(x509))) {
        X509_free(x509);
        return -1;
    }
    X509_get0_signature(&sig, &alg, x509);

    MFAIL_start();
    (void)ASN1_item_verify(ASN1_ITEM_rptr(X509_CINF), alg, sig,
        &x509->cert_info, pkey);
    MFAIL_end();

    X509_free(x509);
    return 1;
}

/* Trigger memory failures while hashing the issuer name. */
static int test_x509_issuer_name_hash_mfail(void)
{
    X509 *x509;
    int ret = -1;

    if (!TEST_ptr(x509 = load_arg_cert()))
        return -1;

    MFAIL_start();
    ret = X509_issuer_name_hash(x509) != 0 ? 1 : 0;
    MFAIL_end();

    X509_free(x509);
    return ret;
}

static int test_x509_delete_last_extension(void)
{
    int ret = 0;
    X509 *x509 = NULL;
    X509_EXTENSION *ext = NULL;
    ASN1_OBJECT *obj = NULL;

    if (!TEST_ptr((x509 = X509_new()))
        /* Initially, there are no extensions and thus no extension list. */
        || !TEST_ptr_null(X509_get0_extensions(x509))
        /* Add an extension. */
        || !TEST_ptr((ext = X509_EXTENSION_new()))
        || !TEST_ptr((obj = OBJ_nid2obj(NID_subject_key_identifier)))
        || !TEST_int_eq(X509_EXTENSION_set_object(ext, obj), 1)
        || !TEST_int_eq(X509_add_ext(x509, ext, -1), 1)
        /* There should now be an extension list. */
        || !TEST_ptr(X509_get0_extensions(x509))
        || !TEST_int_eq(sk_X509_EXTENSION_num(X509_get0_extensions(x509)), 1))
        goto err;

    /* Delete the extension. */
    X509_EXTENSION_free(X509_delete_ext(x509, 0));

    /* The extension list should be NULL again. */
    if (!TEST_ptr_null(X509_get0_extensions(x509)))
        goto err;

    ret = 1;

err:
    X509_free(x509);
    X509_EXTENSION_free(ext);
    return ret;
}

static int test_x509_crl_delete_last_extension(void)
{
    int ret = 0;
    X509_CRL *crl = NULL;
    X509_EXTENSION *ext = NULL;
    ASN1_OBJECT *obj = NULL;

    if (!TEST_ptr((crl = X509_CRL_new()))
        /* Initially, there are no extensions and thus no extension list. */
        || !TEST_ptr_null(X509_CRL_get0_extensions(crl))
        /* Add an extension. */
        || !TEST_ptr((ext = X509_EXTENSION_new()))
        || !TEST_ptr((obj = OBJ_nid2obj(NID_subject_key_identifier)))
        || !TEST_int_eq(X509_EXTENSION_set_object(ext, obj), 1)
        || !TEST_int_eq(X509_CRL_add_ext(crl, ext, -1), 1)
        /* There should now be an extension list. */
        || !TEST_ptr(X509_CRL_get0_extensions(crl))
        || !TEST_int_eq(sk_X509_EXTENSION_num(X509_CRL_get0_extensions(crl)),
            1))
        goto err;

    /* Delete the extension. */
    X509_EXTENSION_free(X509_CRL_delete_ext(crl, 0));

    /* The extension list should be NULL again. */
    if (!TEST_ptr_null(X509_CRL_get0_extensions(crl)))
        goto err;

    ret = 1;

err:
    X509_CRL_free(crl);
    X509_EXTENSION_free(ext);
    return ret;
}

static int test_x509_revoked_delete_last_extension(void)
{
    int ret = 0;
    X509_REVOKED *rev = NULL;
    X509_EXTENSION *ext = NULL;
    ASN1_OBJECT *obj = NULL;

    if (!TEST_ptr((rev = X509_REVOKED_new()))
        /* Initially, there are no extensions and thus no extension list. */
        || !TEST_ptr_null(X509_REVOKED_get0_extensions(rev))
        /* Add an extension. */
        || !TEST_ptr((ext = X509_EXTENSION_new()))
        || !TEST_ptr((obj = OBJ_nid2obj(NID_subject_key_identifier)))
        || !TEST_int_eq(X509_EXTENSION_set_object(ext, obj), 1)
        || !TEST_int_eq(X509_REVOKED_add_ext(rev, ext, -1), 1)
        /* There should now be an extension list. */
        || !TEST_ptr(X509_REVOKED_get0_extensions(rev))
        || !TEST_int_eq(sk_X509_EXTENSION_num(X509_REVOKED_get0_extensions(rev)), 1))
        goto err;

    /* Delete the extension. */
    X509_EXTENSION_free(X509_REVOKED_delete_ext(rev, 0));

    /* The extension list should be NULL again. */
    if (!TEST_ptr_null(X509_REVOKED_get0_extensions(rev)))
        goto err;

    ret = 1;

err:
    X509_REVOKED_free(rev);
    X509_EXTENSION_free(ext);
    return ret;
}

static int test_drop_empty_cert_keyids(void)
{
    static const unsigned char commonName[] = "test";
    BIO *bio = NULL;
    CONF *conf = NULL;
    X509 *x = NULL;
    X509_NAME *subject = NULL;
    X509_NAME_ENTRY *name_entry = NULL;
    X509_EXTENSION *ext = NULL;
    const STACK_OF(X509_EXTENSION) *exts;
    X509V3_CTX ctx;
    int ret = 0;

    if (!TEST_ptr(x = X509_new())
        || !TEST_int_eq(X509_set_version(x, X509_VERSION_3), 1)
        || !TEST_int_eq(ASN1_INTEGER_set(X509_get_serialNumber(x), 1), 1)
        || !TEST_ptr(subject = X509_NAME_new()))
        goto err;

    name_entry = X509_NAME_ENTRY_create_by_NID(NULL, NID_commonName,
        MBSTRING_ASC, commonName, -1);
    if (!TEST_ptr(name_entry)
        || !TEST_int_eq(X509_NAME_add_entry(subject, name_entry, -1, 0), 1)
        || !TEST_int_eq(X509_set_subject_name(x, subject), 1)
        || !TEST_int_eq(X509_set_issuer_name(x, subject), 1)
        || !TEST_ptr(X509_gmtime_adj(X509_getm_notBefore(x), 0))
        || !TEST_ptr(X509_gmtime_adj(X509_getm_notAfter(x), 24 * 3600))
        || !TEST_int_eq(X509_set_pubkey(x, pubkey), 1))
        goto err;

    /*
     * Check that X509_add_ext() does not create non-NULL empty stack when
     * adding an ignored extension (from initial NULL state).
     */
    X509V3_set_ctx(&ctx, x, x, NULL, NULL, X509V3_CTX_REPLACE);
    if (!TEST_ptr(ext = X509V3_EXT_conf(NULL, &ctx, "subjectKeyIdentifier", "none"))
        || !TEST_int_eq(X509_add_ext(x, ext, -1), 1)
        || !TEST_ptr_null(X509_get0_extensions(x)))
        goto err;

    /* Add non-empty SKID */
    if (!TEST_ptr(bio = BIO_new(BIO_s_mem()))
        || !TEST_int_ge(BIO_printf(bio, "subjectKeyIdentifier = hash\n"), 0)
        || !TEST_ptr(conf = NCONF_new(NULL))
        || !TEST_int_gt(NCONF_load_bio(conf, bio, NULL), 0))
        goto err;
    (void)BIO_reset(bio);

    X509V3_set_nconf(&ctx, conf);
    if (!TEST_true(X509V3_EXT_add_nconf(conf, &ctx, "default", x))
        || !TEST_ptr(exts = X509_get0_extensions(x))
        || !TEST_int_eq(sk_X509_EXTENSION_num(exts), 1))
        goto err;

    /* Request "empty" SKID in order to drop any previous value */
    NCONF_free(conf);
    if (!TEST_ptr(conf = NCONF_new(NULL))
        || !TEST_int_ge(BIO_printf(bio, "subjectKeyIdentifier = none\n"), 0)
        || !TEST_int_gt(NCONF_load_bio(conf, bio, NULL), 0))
        goto err;

    X509V3_set_nconf(&ctx, conf);
    if (!TEST_true(X509V3_EXT_add_nconf(conf, &ctx, "default", x))
        || !TEST_int_gt(X509_sign(x, privkey, signmd), 0)
        || !TEST_ptr_null(X509_get0_extensions(x)))
        goto err;

    /*
     * Now check that a non-empty extension is actually added via
     * X509_add_ext().
     */
    X509_EXTENSION_free(ext);
    if (!TEST_ptr(ext = X509V3_EXT_conf(NULL, &ctx, "subjectKeyIdentifier", "hash"))
        || !TEST_int_eq(X509_add_ext(x, ext, -1), 1)
        || !TEST_int_gt(X509_sign(x, privkey, signmd), 0)
        || !TEST_ptr(exts = X509_get0_extensions(x))
        || !TEST_int_eq(sk_X509_EXTENSION_num(exts), 1))
        goto err;

    ret = 1;
err:
    BIO_free(bio);
    NCONF_free(conf);
    X509_NAME_ENTRY_free(name_entry);
    X509_NAME_free(subject);
    X509_EXTENSION_free(ext);
    X509_free(x);
    return ret;
}

static int test_drop_empty_csr_keyids(void)
{
    static const unsigned char commonName[] = "test";
    BIO *bio = NULL;
    CONF *conf = NULL;
    X509_REQ *x = NULL;
    X509_NAME *subject = NULL;
    X509_NAME_ENTRY *name_entry = NULL;
    X509_EXTENSION *ext = NULL;
    STACK_OF(X509_EXTENSION) *exts = NULL;
    X509V3_CTX ctx;
    int ret = 0;

    if (!TEST_ptr(x = X509_REQ_new())
        || !TEST_int_eq(X509_REQ_set_version(x, X509_REQ_VERSION_1), 1)
        || !TEST_ptr(subject = X509_NAME_new()))
        goto err;

    name_entry = X509_NAME_ENTRY_create_by_NID(NULL, NID_commonName,
        MBSTRING_ASC, commonName, -1);
    if (!TEST_ptr(name_entry)
        || !TEST_int_eq(X509_NAME_add_entry(subject, name_entry, -1, 0), 1)
        || !TEST_int_eq(X509_REQ_set_subject_name(x, subject), 1)
        || !TEST_int_eq(X509_REQ_set_pubkey(x, pubkey), 1))
        goto err;

    /* Add non-empty SKID, CSRs have no issuer, so no AKID */
    if (!TEST_ptr(bio = BIO_new(BIO_s_mem()))
        || !TEST_int_ge(BIO_printf(bio, "subjectKeyIdentifier = hash\n"), 0)
        || !TEST_ptr(conf = NCONF_new(NULL))
        || !TEST_int_gt(NCONF_load_bio(conf, bio, NULL), 0))
        goto err;
    (void)BIO_reset(bio);

    X509V3_set_ctx(&ctx, NULL, NULL, x, NULL, X509V3_CTX_REPLACE);
    X509V3_set_nconf(&ctx, conf);
    if (!TEST_true(X509V3_EXT_REQ_add_nconf(conf, &ctx, "default", x))
        || !TEST_int_eq(X509_REQ_get_attr_count(x), 1)
        || !TEST_ptr(exts = X509_REQ_get_extensions(x))
        || !TEST_int_eq(sk_X509_EXTENSION_num(exts), 1))
        goto err;
    sk_X509_EXTENSION_pop_free(exts, X509_EXTENSION_free);
    exts = NULL;

    /* Request an "empty" SKID in order to drop the previous SKID */
    NCONF_free(conf);
    if (!TEST_ptr(conf = NCONF_new(NULL))
        || !TEST_int_ge(BIO_printf(bio, "subjectKeyIdentifier = none\n"), 0)
        || !TEST_int_gt(NCONF_load_bio(conf, bio, NULL), 0))
        goto err;

    X509V3_set_nconf(&ctx, conf);
    if (!TEST_true(X509V3_EXT_REQ_add_nconf(conf, &ctx, "default", x))
        || !TEST_int_gt(X509_REQ_sign(x, privkey, signmd), 0)
        || !TEST_int_eq(X509_REQ_get_attr_count(x), 0))
        goto err;

    ret = 1;

err:
    BIO_free(bio);
    NCONF_free(conf);
    X509_NAME_ENTRY_free(name_entry);
    X509_NAME_free(subject);
    X509_EXTENSION_free(ext);
    sk_X509_EXTENSION_pop_free(exts, X509_EXTENSION_free);
    X509_REQ_free(x);
    return ret;
}

/*
 * TPM 1.2 Endorsement Key certificate with a NID_rsaesOaep
 * SubjectPublicKeyInfo AlgorithmIdentifier (per TCG Credential
 * Profiles V1.2 section 3.2.7).  The AlgorithmIdentifier carries
 * a TCG-specific pSourceAlgorithm ("TCPA") in its parameters,
 * which we deliberately do not interpret.  The key body itself
 * is a standard RSAPublicKey.
 */
static const char *kRsaesOaepCert[] = {
    "-----BEGIN CERTIFICATE-----\n",
    "MIIDhDCCAmygAwIBAgIUBchBXcXPAWxNMJEsLXEXHv/eVZswDQYJKoZIhvcNAQEL\n",
    "BQAwVTELMAkGA1UEBhMCQ0gxHjAcBgNVBAoTFVNUTWljcm9lbGVjdHJvbmljcyBO\n",
    "VjEmMCQGA1UEAxMdU1RNIFRQTSBFSyBJbnRlcm1lZGlhdGUgQ0EgMDIwHhcNMjEw\n",
    "OTA0MDAwMDAwWhcNMzEwOTA0MDAwMDAwWjAAMIIBNzAiBgkqhkiG9w0BAQcwFaIT\n",
    "MBEGCSqGSIb3DQEBCQQEVENQQQOCAQ8AMIIBCgKCAQEAxpd3DnecpD87acEsYp4J\n",
    "stM2q5Ss3CkjAP2Ei8yGjbO6DG/6WBIZjTdI5RfIcInoqN4QMso94vm8VqijdRI+\n",
    "Zo5hLTCPLKXYwa6UG5yIPZ3ENQdhgZWeEPWe+pp9VUwz8wi78Ifk+CCV6Xp/5kQi\n",
    "DCsR+RYbOVb9QgR6kjq+cx1z8YFp5u+k3Pl9tMq9xgIp5E6hT2MaS12KnoN8+hYI\n",
    "mfCYVnpzBeQaHDp1KUoyDK6xGt86VxB0QyRbniHI38qgQL6qhO7z96aQ0pNGoQde\n",
    "QUxFf/sETurQ5zSf+3btnS8afjxdVBKzj3isv5BaQrt0mdB7+3XWD+ASda33SY12\n",
    "6wIDAQABo4GLMIGIMB8GA1UdIwQYMBaAFFcfgGtHzOeb+jWUfO2IuNEAWuCeMEIG\n",
    "A1UdIAQ7MDkwNwYEVR0gADAvMC0GCCsGAQUFBwIBFiFodHRwOi8vd3d3LnN0LmNv\n",
    "bS9UUE0vcmVwb3NpdG9yeS8wDAYDVR0TAQH/BAIwADATBgNVHSUBAf8ECTAHBgVn\n",
    "gQUIATANBgkqhkiG9w0BAQsFAAOCAQEAMOhFPNcebyCRFOBztlWhmDb2DHTCD0nC\n",
    "DVobH4WZJXGf4bkYNO3mOLyWtHEVzb36kiq7enh3f/eGhDPwKB8axlozpR5KAvER\n",
    "szKNO8iLGOjuYzI2A4DazkttczFfzSB9QDgJrwTNEfIJtwRm2HQSiL0zzuEQOnaS\n",
    "UWyt/iKn4/34BjEeaw4/Ld7+f06LXqSr18SUr0LTB2kk+Zzf0Och1C+G1CNLgJMM\n",
    "MNQikAv0xdaOMX3HzA+phFlLbw/x8sboMlzmrbr92a/4Fp5WvmOSHH3ciwTtbAQn\n",
    "A2TfExNOaKD2BG5FnB7c66puw2/yVxhveocQYgmT9XtMrNX00vEZJQ==\n",
    "-----END CERTIFICATE-----\n",
    NULL
};

/*
 * Verify that a SubjectPublicKeyInfo with an id-RSAES-OAEP
 * AlgorithmIdentifier decodes to an RSA EVP_PKEY via both the
 * provider decoder path (exercised by X509_from_strings() +
 * X509_get0_pubkey()) and the legacy type-specific path
 * (exercised by d2i_RSA_PUBKEY() when available).
 */
static int test_rsaesoaep_spki(void)
{
    int ret = 0;
    X509 *cert = NULL;
    EVP_PKEY *pkey = NULL;
#ifndef OPENSSL_NO_DEPRECATED_3_0
    const X509_PUBKEY *xpk = NULL;
    unsigned char *spki_der = NULL, *q;
    const unsigned char *p;
    int spki_len;
    RSA *rsa = NULL;
#endif

    /* Provider / OSSL_DECODER path. */
    if (!TEST_ptr(cert = X509_from_strings(kRsaesOaepCert))
        || !TEST_ptr(pkey = X509_get0_pubkey(cert))
        || !TEST_int_eq(EVP_PKEY_get_base_id(pkey), EVP_PKEY_RSA)
        || !TEST_int_ge(EVP_PKEY_get_bits(pkey), 2048))
        goto err;

#ifndef OPENSSL_NO_DEPRECATED_3_0
    /*
     * Legacy path: d2i_RSA_PUBKEY() routes through
     * ossl_d2i_PUBKEY_legacy() which sets flag_force_legacy=1,
     * so this exercises the NID_rsaesOaep -> NID_rsaEncryption
     * remap in x509_pubkey_decode().
     */
    if (!TEST_ptr(xpk = X509_get_X509_PUBKEY(cert))
        || !TEST_int_gt((spki_len = i2d_X509_PUBKEY(xpk, NULL)), 0)
        || !TEST_ptr(spki_der = OPENSSL_malloc(spki_len)))
        goto err;
    q = spki_der;
    if (!TEST_int_eq(i2d_X509_PUBKEY(xpk, &q), spki_len))
        goto err;
    p = spki_der;
    if (!TEST_ptr(rsa = d2i_RSA_PUBKEY(NULL, &p, spki_len))
        || !TEST_int_ge(RSA_bits(rsa), 2048))
        goto err;
#endif

    ret = 1;
err:
#ifndef OPENSSL_NO_DEPRECATED_3_0
    RSA_free(rsa);
    OPENSSL_free(spki_der);
#endif
    X509_free(cert);
    return ret;
}

/*
 * nameConstraints extnValue contents with one empty directoryName subtree.
 * Empty X509_NAME has canon_enc == NULL / canon_enclen == 0.
 *
 *   SEQUENCE { [0|1] { SEQUENCE { [4] { SEQUENCE {} } } } }
 */
static const unsigned char nc_excluded_empty_dirname[] = {
    0x30, 0x08, 0xa1, 0x06, 0x30, 0x04, 0xa4, 0x02, 0x30, 0x00
};
static const unsigned char nc_permitted_empty_dirname[] = {
    0x30, 0x08, 0xa0, 0x06, 0x30, 0x04, 0xa4, 0x02, 0x30, 0x00
};

/* Decode a raw nameConstraints extnValue into a NAME_CONSTRAINTS object. */
static NAME_CONSTRAINTS *nc_empty_dirname_from_der(const unsigned char *der,
    unsigned int der_len)
{
    NAME_CONSTRAINTS *nc = NULL;
    ASN1_OCTET_STRING *os = NULL;
    X509_EXTENSION *ext = NULL;

    os = ASN1_OCTET_STRING_new();
    if (!TEST_ptr(os)
        || !TEST_true(ASN1_OCTET_STRING_set(os, der, der_len)))
        goto end;
    ext = X509_EXTENSION_create_by_NID(NULL, NID_name_constraints,
        1 /* critical */, os);
    if (!TEST_ptr(ext))
        goto end;
    nc = X509V3_EXT_d2i(ext);

end:
    X509_EXTENSION_free(ext);
    ASN1_OCTET_STRING_free(os);
    return nc;
}

/* Build a minimal certificate with a non-empty subject DN. */
static X509 *nc_empty_dirname_subject(const char *cn)
{
    X509 *x = NULL;
    X509_NAME *nm = NULL;

    if (!TEST_ptr(x = X509_new()))
        goto err;
    nm = X509_NAME_new();
    if (!TEST_ptr(nm)
        || !TEST_true(X509_NAME_add_entry_by_txt(nm, "CN", MBSTRING_ASC,
            (const unsigned char *)cn, -1, -1, 0))
        || !TEST_true(X509_set_subject_name(x, nm)))
        goto err;
    X509_NAME_free(nm);
    return x;

err:
    X509_NAME_free(nm);
    X509_free(x);
    return NULL;
}

/* Check an empty directoryName constraint against a non-empty subject DN. */
static int nc_check_empty_dirname(const unsigned char *der, unsigned int der_len,
    int expected)
{
    int ok = 0;
    NAME_CONSTRAINTS *nc = NULL;
    X509 *x = NULL;

    if (!TEST_ptr(nc = nc_empty_dirname_from_der(der, der_len))
        || !TEST_ptr(x = nc_empty_dirname_subject("leaf.example"))
        || !TEST_int_eq(NAME_CONSTRAINTS_check(x, nc), expected))
        goto end;

    ok = 1;

end:
    X509_free(x);
    NAME_CONSTRAINTS_free(nc);
    return ok;
}

/* Empty excluded directoryName matches the subject DN: excluded violation. */
static int test_nc_empty_dirname_excluded(void)
{
    return nc_check_empty_dirname(nc_excluded_empty_dirname,
        sizeof(nc_excluded_empty_dirname), X509_V_ERR_EXCLUDED_VIOLATION);
}

/* Empty permitted directoryName matches the subject DN: permitted. */
static int test_nc_empty_dirname_permitted(void)
{
    return nc_check_empty_dirname(nc_permitted_empty_dirname,
        sizeof(nc_permitted_empty_dirname), X509_V_OK);
}

/*
 * An entry that cannot be converted to canonical form is refused, and the name
 * is left as it was, so the name keeps a current encoding.
 */
static int test_x509_name_canon_failure_cache(void)
{
    static const unsigned char invalid_utf8[] = { 0xc0, 0xaf };
    int ret = 0;
    X509 *cert = NULL;
    X509_NAME *empty = NULL;
    X509_STORE *store = NULL;

    if (!TEST_ptr(cert = X509_new())
        || !TEST_ptr(empty = X509_NAME_new())
        || !TEST_ptr(store = X509_STORE_new())
        || !TEST_false(X509_NAME_add_entry_by_txt(cert->cert_info.subject,
            "CN", V_ASN1_UTF8STRING, invalid_utf8, sizeof(invalid_utf8), -1,
            0))
        || !TEST_int_eq(X509_NAME_entry_count(cert->cert_info.subject), 0)
        || !TEST_int_gt(i2d_X509_NAME(cert->cert_info.subject, NULL), 0)
        || !TEST_int_eq(X509_NAME_cmp(cert->cert_info.subject, empty), 0)
        || !TEST_true(X509_STORE_add_cert(store, cert)))
        goto end;

    ret = 1;

end:
    ERR_clear_error();
    X509_STORE_free(store);
    X509_NAME_free(empty);
    X509_free(cert);
    return ret;
}

static X509_NAME *canon_hash_name(const char *org, const char *cn)
{
    X509_NAME *nm = X509_NAME_new();

    if (nm == NULL
        || !X509_NAME_add_entry_by_txt(nm, "O", MBSTRING_ASC,
            (const unsigned char *)org, -1, -1, 0)
        || !X509_NAME_add_entry_by_txt(nm, "CN", MBSTRING_ASC,
            (const unsigned char *)cn, -1, -1, 0)) {
        X509_NAME_free(nm);
        return NULL;
    }
    return nm;
}

/* Whether |store| holds a certificate with the subject |nm|. */
static int canon_hash_lookup(X509_STORE *store, const X509_NAME *nm)
{
    X509_STORE_CTX *ctx = X509_STORE_CTX_new();
    X509_OBJECT *obj = X509_OBJECT_new();
    int found = -1;

    if (ctx != NULL && obj != NULL
        && X509_STORE_CTX_init(ctx, store, NULL, NULL))
        found = X509_STORE_CTX_get_by_subject(ctx, X509_LU_X509, nm, obj);
    X509_OBJECT_free(obj);
    X509_STORE_CTX_free(ctx);
    return found;
}

/*
 * A refused entry leaves the name as it was, and so does a valid entry that
 * is added as a new RDN and then deleted again.
 */
static int test_x509_name_change_keeps_name(void)
{
    static const unsigned char invalid_utf8[] = { 0xc0, 0xaf };
    static const unsigned char unit[] = "Unit";
    int ret = 0, len;
    unsigned char *der_before = NULL, *der_after = NULL, *p = NULL;
    uint64_t hash_before;
    X509_NAME *nm = NULL, *copy = NULL;
    X509_NAME_ENTRY *bad = NULL, *good = NULL, *removed = NULL;

    if (!TEST_ptr(nm = canon_hash_name("Org", "Name"))
        || !TEST_ptr(copy = canon_hash_name("Org", "Name"))
        || !TEST_ptr(bad = X509_NAME_ENTRY_create_by_txt(NULL, "OU",
                         V_ASN1_UTF8STRING, invalid_utf8, sizeof(invalid_utf8)))
        || !TEST_ptr(good = X509_NAME_ENTRY_create_by_txt(NULL, "OU",
                         V_ASN1_UTF8STRING, unit, sizeof(unit) - 1))
        || !TEST_int_gt(len = i2d_X509_NAME(nm, NULL), 0)
        || !TEST_ptr(der_before = OPENSSL_malloc(len))
        || !TEST_ptr(der_after = OPENSSL_malloc(len)))
        goto end;
    hash_before = nm->canon_hash;
    p = der_before;
    if (!TEST_int_eq(i2d_X509_NAME(nm, &p), len))
        goto end;

    /* Refused: the entries, their sets, the encoding and the hash are kept. */
    if (!TEST_int_eq(X509_NAME_add_entry(nm, bad, 1, 0), 0)
        || !TEST_int_eq(X509_NAME_entry_count(nm), 2)
        || !TEST_int_eq(X509_NAME_ENTRY_set(X509_NAME_get_entry(nm, 0)), 0)
        || !TEST_int_eq(X509_NAME_ENTRY_set(X509_NAME_get_entry(nm, 1)), 1)
        || !TEST_uint64_t_eq(nm->canon_hash, hash_before))
        goto end;
    p = der_after;
    if (!TEST_int_eq(i2d_X509_NAME(nm, &p), len)
        || !TEST_mem_eq(der_after, len, der_before, len)
        || !TEST_int_eq(X509_NAME_cmp(nm, copy), 0))
        goto end;

    /* Accepted as a new RDN before index 1, so the later RDN is renumbered. */
    if (!TEST_int_eq(X509_NAME_add_entry(nm, good, 1, 0), 1)
        || !TEST_int_eq(X509_NAME_ENTRY_set(X509_NAME_get_entry(nm, 2)), 2)
        || !TEST_int_ne(X509_NAME_cmp(nm, copy), 0))
        goto end;
    /* Deleted again: the renumbering is undone and the name is as it was. */
    if (!TEST_ptr(removed = X509_NAME_delete_entry(nm, 1))
        || !TEST_int_eq(X509_NAME_ENTRY_set(X509_NAME_get_entry(nm, 1)), 1)
        || !TEST_uint64_t_eq(nm->canon_hash, hash_before)
        || !TEST_int_eq(X509_NAME_cmp(nm, copy), 0))
        goto end;
    p = der_after;
    if (!TEST_int_eq(i2d_X509_NAME(nm, &p), len)
        || !TEST_mem_eq(der_after, len, der_before, len))
        goto end;

    ret = 1;

end:
    X509_NAME_ENTRY_free(removed);
    X509_NAME_ENTRY_free(good);
    X509_NAME_ENTRY_free(bad);
    X509_NAME_free(copy);
    X509_NAME_free(nm);
    OPENSSL_free(der_after);
    OPENSSL_free(der_before);
    return ret;
}

/* A new name encodes as the empty SEQUENCE, as does its decoded copy. */
static int test_x509_name_empty_encoding(void)
{
    static const unsigned char empty_der[] = { 0x30, 0x00 };
    const unsigned char *in = empty_der;
    unsigned char out[sizeof(empty_der)];
    unsigned char *q = out;
    X509_NAME *nm = NULL, *decoded = NULL;
    int ret = 0;

    if (!TEST_ptr(nm = X509_NAME_new())
        || !TEST_int_eq(i2d_X509_NAME(nm, &q), (int)sizeof(empty_der))
        || !TEST_mem_eq(out, sizeof(out), empty_der, sizeof(empty_der))
        || !TEST_ptr(decoded = d2i_X509_NAME(NULL, &in, sizeof(empty_der)))
        || !TEST_int_eq(X509_NAME_cmp(nm, decoded), 0)
        || !TEST_uint64_t_eq(nm->canon_hash, decoded->canon_hash))
        goto end;

    ret = 1;

end:
    X509_NAME_free(decoded);
    X509_NAME_free(nm);
    return ret;
}

/*
 * With each allocation failing in turn, X509_NAME_add_entry_by_txt() either
 * adds the entry, or returns 0 and leaves the name as it was. Either way the
 * name is current: its encoding and hash match its entries.
 */
static int test_x509_name_add_mfail(void)
{
    X509_NAME *nm = NULL, *expected = NULL, *copy = NULL;
    unsigned char *der = NULL, *der_now = NULL, *p = NULL;
    int len, nmlen, added, ret = -1;

    if (!TEST_ptr(nm = canon_hash_name("Org", "Name"))
        || !TEST_ptr(copy = canon_hash_name("Org", "Name"))
        || !TEST_ptr(expected = canon_hash_name("Org", "Name"))
        || !TEST_true(X509_NAME_add_entry_by_txt(expected, "OU", MBSTRING_ASC,
            (const unsigned char *)"Unit", -1, -1, -1))
        || !TEST_int_gt(len = i2d_X509_NAME(copy, NULL), 0)
        || !TEST_ptr(der = OPENSSL_malloc(len)))
        goto end;
    p = der;
    if (!TEST_int_eq(i2d_X509_NAME(copy, &p), len))
        goto end;

    MFAIL_start();
    added = X509_NAME_add_entry_by_txt(nm, "OU", MBSTRING_ASC,
        (const unsigned char *)"Unit", -1, -1, -1);
    MFAIL_end();

    if (added) {
        if (!TEST_int_eq(X509_NAME_entry_count(nm), 3)
            || !TEST_int_eq(X509_NAME_cmp(nm, expected), 0)
            || !TEST_uint64_t_eq(nm->canon_hash, expected->canon_hash))
            goto end;
    } else {
        if (!TEST_int_eq(X509_NAME_entry_count(nm), 2)
            || !TEST_int_eq(X509_NAME_cmp(nm, copy), 0)
            || !TEST_uint64_t_eq(nm->canon_hash, copy->canon_hash))
            goto end;
    }

    /* Either way the encoding is current and matches the entries. */
    if (!TEST_int_gt(nmlen = i2d_X509_NAME(nm, NULL), 0)
        || !TEST_ptr(der_now = OPENSSL_malloc(nmlen)))
        goto end;
    p = der_now;
    if (!TEST_int_eq(i2d_X509_NAME(nm, &p), nmlen))
        goto end;
    if (added) {
        unsigned char *exp_der = NULL;
        int explen = i2d_X509_NAME(expected, &exp_der);
        int same = TEST_int_gt(explen, 0)
            && TEST_mem_eq(der_now, nmlen, exp_der, explen);

        OPENSSL_free(exp_der);
        if (!same)
            goto end;
    } else if (!TEST_mem_eq(der_now, nmlen, der, len)) {
        goto end;
    }

    /*
     * The return value follows the malloc failure contract: 0 when an
     * allocation failure made the call fail, and -1 for any other failure.
     */
    ret = added ? 1 : (mfail_was_triggered() ? 0 : -1);

end:
    X509_NAME_free(expected);
    X509_NAME_free(copy);
    X509_NAME_free(nm);
    OPENSSL_free(der_now);
    OPENSSL_free(der);
    return ret;
}

/*
 * With each allocation failing in turn, X509_NAME_delete_entry() either removes
 * the entry, renumbering the sets, or returns NULL and leaves the name as it
 * was. Either way the name is current: its encoding and hash match its entries.
 */
static int test_x509_name_delete_mfail(void)
{
    X509_NAME *nm = NULL, *expected = NULL, *copy = NULL;
    X509_NAME_ENTRY *removed = NULL;
    unsigned char *der = NULL, *der_now = NULL, *p = NULL;
    int len, nmlen, ret = -1;

    if (!TEST_ptr(nm = canon_hash_name("Org", "Name"))
        || !TEST_ptr(copy = canon_hash_name("Org", "Name"))
        || !TEST_ptr(expected = X509_NAME_new())
        || !TEST_true(X509_NAME_add_entry_by_txt(expected, "CN",
            MBSTRING_ASC, (const unsigned char *)"Name", -1, -1, 0))
        || !TEST_int_gt(len = i2d_X509_NAME(copy, NULL), 0)
        || !TEST_ptr(der = OPENSSL_malloc(len)))
        goto end;
    p = der;
    if (!TEST_int_eq(i2d_X509_NAME(copy, &p), len))
        goto end;

    /* Deleting entry 0 renumbers the set of the entry after it. */
    MFAIL_start();
    removed = X509_NAME_delete_entry(nm, 0);
    MFAIL_end();

    if (removed != NULL) {
        if (!TEST_int_eq(X509_NAME_entry_count(nm), 1)
            || !TEST_int_eq(X509_NAME_ENTRY_set(X509_NAME_get_entry(nm, 0)), 0)
            || !TEST_int_eq(X509_NAME_cmp(nm, expected), 0)
            || !TEST_uint64_t_eq(nm->canon_hash, expected->canon_hash))
            goto end;
    } else {
        if (!TEST_int_eq(X509_NAME_entry_count(nm), 2)
            || !TEST_int_eq(X509_NAME_ENTRY_set(X509_NAME_get_entry(nm, 0)), 0)
            || !TEST_int_eq(X509_NAME_ENTRY_set(X509_NAME_get_entry(nm, 1)), 1)
            || !TEST_int_eq(X509_NAME_cmp(nm, copy), 0)
            || !TEST_uint64_t_eq(nm->canon_hash, copy->canon_hash))
            goto end;
    }

    /* Either way the encoding is current and matches the entries. */
    if (!TEST_int_gt(nmlen = i2d_X509_NAME(nm, NULL), 0)
        || !TEST_ptr(der_now = OPENSSL_malloc(nmlen)))
        goto end;
    p = der_now;
    if (!TEST_int_eq(i2d_X509_NAME(nm, &p), nmlen))
        goto end;
    if (removed != NULL) {
        unsigned char *exp_der = NULL;
        int explen = i2d_X509_NAME(expected, &exp_der);
        int same = TEST_int_gt(explen, 0)
            && TEST_mem_eq(der_now, nmlen, exp_der, explen);

        OPENSSL_free(exp_der);
        if (!same)
            goto end;
    } else if (!TEST_mem_eq(der_now, nmlen, der, len)) {
        goto end;
    }

    /*
     * The return value follows the malloc failure contract: 0 when an
     * allocation failure made the call fail, and -1 for any other failure.
     */
    ret = removed != NULL ? 1 : (mfail_was_triggered() ? 0 : -1);

end:
    X509_NAME_ENTRY_free(removed);
    X509_NAME_free(expected);
    X509_NAME_free(copy);
    X509_NAME_free(nm);
    OPENSSL_free(der_now);
    OPENSSL_free(der);
    return ret;
}

/*
 * The hash kept with a name's canonical encoding follows that encoding: equal
 * for names that compare equal, renewed when the name changes, and it is
 * what an X509_STORE finds the name by.
 */
static int test_x509_name_canon_hash(void)
{
    X509_NAME *a = NULL, *b = NULL, *c = NULL, *dup = NULL;
    X509_NAME *empty1 = NULL, *empty2 = NULL;
    X509_NAME_ENTRY *ne = NULL;
    X509 *cert = NULL, *anon = NULL;
    X509_STORE *store = NULL;
    uint64_t hash_a;
    int ret = 0;

    /* |a| and |b| differ in case and white space only */
    if (!TEST_ptr(a = canon_hash_name("Example Org", "Test  Name"))
        || !TEST_ptr(b = canon_hash_name("example ORG", " test name "))
        || !TEST_ptr(c = canon_hash_name("Example Org", "Test Name 2"))
        || !TEST_ptr(empty1 = X509_NAME_new())
        || !TEST_ptr(empty2 = X509_NAME_new())
        || !TEST_int_gt(i2d_X509_NAME(a, NULL), 0)
        || !TEST_int_gt(i2d_X509_NAME(b, NULL), 0)
        || !TEST_int_gt(i2d_X509_NAME(c, NULL), 0)
        || !TEST_int_gt(i2d_X509_NAME(empty1, NULL), 0)
        || !TEST_int_gt(i2d_X509_NAME(empty2, NULL), 0)
        || !TEST_ptr(dup = X509_NAME_dup(a)))
        goto end;

    hash_a = a->canon_hash;
    if (!TEST_int_eq(X509_NAME_cmp(a, b), 0)
        || !TEST_uint64_t_eq(b->canon_hash, hash_a)
        || !TEST_uint64_t_eq(dup->canon_hash, hash_a)
        || !TEST_uint64_t_ne(c->canon_hash, hash_a)
        || !TEST_ptr_null(empty1->canon_enc)
        || !TEST_uint64_t_eq(empty1->canon_hash, empty2->canon_hash)
        || !TEST_uint64_t_ne(empty1->canon_hash, hash_a))
        goto end;

    /* A changed name gets a new hash, and the old one back when restored */
    if (!TEST_true(X509_NAME_add_entry_by_txt(b, "OU", MBSTRING_ASC,
            (const unsigned char *)"Unit", -1, -1, 0))
        || !TEST_int_gt(i2d_X509_NAME(b, NULL), 0)
        || !TEST_uint64_t_ne(b->canon_hash, hash_a)
        || !TEST_ptr(ne = X509_NAME_delete_entry(b, 2))
        || !TEST_int_gt(i2d_X509_NAME(b, NULL), 0)
        || !TEST_uint64_t_eq(b->canon_hash, hash_a))
        goto end;
    X509_NAME_ENTRY_free(ne);
    ne = NULL;

    /* An emptied name hashes as an empty one */
    while (X509_NAME_entry_count(dup) > 0)
        X509_NAME_ENTRY_free(X509_NAME_delete_entry(dup, 0));
    if (!TEST_int_gt(i2d_X509_NAME(dup, NULL), 0)
        || !TEST_uint64_t_eq(dup->canon_hash, empty1->canon_hash))
        goto end;

    /* The store finds certificates by any name equal to their subject */
    if (!TEST_ptr(cert = X509_new())
        || !TEST_ptr(anon = X509_new())
        || !TEST_ptr(store = X509_STORE_new())
        || !TEST_true(X509_set_subject_name(cert, a))
        || !TEST_true(ASN1_INTEGER_set(X509_get_serialNumber(anon), 2))
        || !TEST_int_eq(canon_hash_lookup(store, a), 0)
        || !TEST_true(X509_STORE_add_cert(store, cert))
        || !TEST_int_eq(canon_hash_lookup(store, a), 1)
        || !TEST_int_eq(canon_hash_lookup(store, b), 1)
        || !TEST_int_eq(canon_hash_lookup(store, c), 0)
        || !TEST_int_eq(canon_hash_lookup(store, empty1), 0)
        || !TEST_true(X509_STORE_add_cert(store, anon))
        || !TEST_int_eq(canon_hash_lookup(store, empty1), 1)
        || !TEST_int_eq(canon_hash_lookup(store, dup), 1))
        goto end;

    /*
     * A changed name carries its new hash at once, so the store never sees a
     * stale one, and the old hash returns when the change is undone.
     */
    if (!TEST_true(X509_NAME_add_entry_by_txt(b, "OU", MBSTRING_ASC,
            (const unsigned char *)"Unit", -1, -1, 0))
        || !TEST_uint64_t_ne(b->canon_hash, hash_a)
        || !TEST_int_eq(canon_hash_lookup(store, b), 0)
        || !TEST_ptr(ne = X509_NAME_delete_entry(b, 2))
        || !TEST_uint64_t_eq(b->canon_hash, hash_a)
        || !TEST_int_eq(canon_hash_lookup(store, b), 1))
        goto end;

    /* The hash only narrows the search: a name found by it is compared */
    c->canon_hash = hash_a;
    if (!TEST_int_eq(canon_hash_lookup(store, c), 0))
        goto end;

    ret = 1;
end:
    X509_NAME_ENTRY_free(ne);
    X509_STORE_free(store);
    X509_free(cert);
    X509_free(anon);
    X509_NAME_free(a);
    X509_NAME_free(b);
    X509_NAME_free(c);
    X509_NAME_free(dup);
    X509_NAME_free(empty1);
    X509_NAME_free(empty2);
    return ret;
}

static int test_x509_attribute_i2d_mfail(void)
{
    static const unsigned char value1[] = "first";
    static const unsigned char value2[] = "second";
    X509_ATTRIBUTE *attr = NULL;
    unsigned char *der = NULL;
    int len, ret = -1;

    if (!TEST_ptr(attr = X509_ATTRIBUTE_create_by_NID(NULL, NID_commonName,
                      V_ASN1_UTF8STRING, value1, sizeof(value1) - 1))
        || !TEST_true(X509_ATTRIBUTE_set1_data(attr, V_ASN1_UTF8STRING,
            value2, sizeof(value2) - 1)))
        goto end;

    MFAIL_start();
    len = i2d_X509_ATTRIBUTE(attr, &der);
    MFAIL_end();

    if (len <= 0)
        ret = der == NULL ? 0 : -1;
    else
        ret = der != NULL ? 1 : -1;

end:
    OPENSSL_free(der);
    X509_ATTRIBUTE_free(attr);
    return ret;
}

static PKCS7 *make_two_digest_pkcs7(void)
{
    PKCS7 *p7 = NULL;
    X509_ALGOR *alg = NULL;

    if (!TEST_ptr(p7 = PKCS7_new())
        || !TEST_true(PKCS7_set_type(p7, NID_pkcs7_signed))
        || !TEST_true(PKCS7_content_new(p7, NID_pkcs7_data))
        || !TEST_ptr(alg = X509_ALGOR_new())
        || !TEST_true(X509_ALGOR_set_md(alg, EVP_sha256()))
        || !TEST_int_gt(sk_X509_ALGOR_push(p7->d.sign->md_algs, alg), 0))
        goto end;
    alg = NULL;

    if (!TEST_ptr(alg = X509_ALGOR_new())
        || !TEST_true(X509_ALGOR_set_md(alg, EVP_sha384()))
        || !TEST_int_gt(sk_X509_ALGOR_push(p7->d.sign->md_algs, alg), 0))
        goto end;
    alg = NULL;

    return p7;

end:
    X509_ALGOR_free(alg);
    PKCS7_free(p7);
    return NULL;
}

static int test_pkcs7_digest_set_i2d_mfail(void)
{
    PKCS7 *p7 = NULL;
    unsigned char *der = NULL, *p;
    int len, outlen, ret = -1;

    if (!TEST_ptr(p7 = make_two_digest_pkcs7()))
        goto end;

    len = i2d_PKCS7(p7, NULL);
    if (!TEST_int_gt(len, 0) || !TEST_ptr(der = OPENSSL_malloc(len)))
        goto end;
    p = der;

    MFAIL_start();
    outlen = i2d_PKCS7(p7, &p);
    MFAIL_end();

    if (outlen <= 0)
        ret = 0;
    else
        ret = outlen == len && p == der + len ? 1 : -1;

end:
    OPENSSL_free(der);
    PKCS7_free(p7);
    return ret;
}

static int test_pkcs7_digest_set_stream_mfail(void)
{
    static const unsigned char content[] = "stream content";
    PKCS7 *p7 = NULL, *expected_p7 = NULL;
    BIO *in = NULL, *out = NULL;
    BIO *expected_in = NULL, *expected_out = NULL;
    char *data = NULL, *expected_data = NULL;
    long len, expected_len;
    int outlen, ret = -1;

    if (!TEST_ptr(expected_p7 = make_two_digest_pkcs7())
        || !TEST_ptr(expected_in = BIO_new_mem_buf(content,
                         sizeof(content) - 1))
        || !TEST_ptr(expected_out = BIO_new(BIO_s_mem()))
        || !TEST_true(i2d_PKCS7_bio_stream(expected_out, expected_p7,
            expected_in,
            SMIME_STREAM | PKCS7_BINARY))
        || !TEST_long_gt(expected_len = BIO_get_mem_data(expected_out,
                             &expected_data),
            0)
        || !TEST_ptr(p7 = make_two_digest_pkcs7())
        || !TEST_ptr(in = BIO_new_mem_buf(content, sizeof(content) - 1))
        || !TEST_ptr(out = BIO_new(BIO_s_mem())))
        goto end;

    MFAIL_start();
    outlen = i2d_PKCS7_bio_stream(out, p7, in,
        SMIME_STREAM | PKCS7_BINARY);
    MFAIL_end();

    if (outlen <= 0) {
        ret = 0;
    } else {
        len = BIO_get_mem_data(out, &data);
        if (!TEST_long_eq(len, expected_len)
            || !TEST_mem_eq(data, len, expected_data, expected_len))
            ret = -1;
        else
            ret = 1;
    }

end:
    BIO_free(out);
    BIO_free(in);
    PKCS7_free(p7);
    BIO_free(expected_out);
    BIO_free(expected_in);
    PKCS7_free(expected_p7);
    return ret;
}

OPT_TEST_DECLARE_USAGE("<pss-self-signed-cert.pem>\n")

int setup_tests(void)
{
    const unsigned char *p;
    size_t cnt;

    cnt = test_get_argument_count();
    if (cnt != 1) {
        TEST_error("Must specify a certificate file self-signed with RSA-PSS.\n");
        return 0;
    }

    p = pubkeydata;
    pubkey = d2i_PUBKEY(NULL, &p, sizeof(pubkeydata));

    p = privkeydata;
    privkey = d2i_PrivateKey(EVP_PKEY_EC, NULL, &p, sizeof(privkeydata));

    if (pubkey == NULL || privkey == NULL) {
        BIO_printf(bio_err, "Failed to create keys\n");
        return 0;
    }

    /* Note this digest is different from the certificate digest */
    signmd = EVP_MD_fetch(NULL, "SHA384", NULL);
    if (signmd == NULL) {
        BIO_printf(bio_err, "Failed to fetch digest\n");
        return 0;
    }

    ADD_TEST(test_x509_tbs_cache);
    ADD_TEST(test_x509_set_signature);
    ADD_TEST(test_x509_crl_tbs_cache);
    ADD_ALL_TESTS(test_x509_store_duplicates, 6);
    ADD_TEST(test_asn1_item_verify);
    ADD_MFAIL_NO_CHECK_TEST(test_x509_asn1_item_verify_mfail);
    ADD_MFAIL_TEST(test_x509_issuer_name_hash_mfail);
    ADD_TEST(test_x509_delete_last_extension);
    ADD_TEST(test_x509_crl_delete_last_extension);
    ADD_TEST(test_x509_revoked_delete_last_extension);
    ADD_TEST(test_drop_empty_cert_keyids);
    ADD_TEST(test_drop_empty_csr_keyids);
    ADD_TEST(test_rsaesoaep_spki);
    ADD_TEST(test_x509_verify_with_new);
    ADD_TEST(test_nc_empty_dirname_excluded);
    ADD_TEST(test_nc_empty_dirname_permitted);
    ADD_TEST(test_x509_name_canon_failure_cache);
    ADD_TEST(test_x509_name_change_keeps_name);
    ADD_TEST(test_x509_name_empty_encoding);
    ADD_TEST(test_x509_name_canon_hash);
    ADD_MFAIL_TEST(test_x509_name_add_mfail);
    ADD_MFAIL_TEST(test_x509_name_delete_mfail);
    ADD_MFAIL_TEST(test_x509_attribute_i2d_mfail);
    ADD_MFAIL_TEST(test_pkcs7_digest_set_i2d_mfail);
    ADD_MFAIL_NO_CHECK_TEST(test_pkcs7_digest_set_stream_mfail);
    return 1;
}

void cleanup_tests(void)
{
    EVP_MD_free(signmd);
    EVP_PKEY_free(pubkey);
    EVP_PKEY_free(privkey);
}
