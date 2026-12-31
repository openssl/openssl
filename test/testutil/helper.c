/*
 * Copyright 2020-2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */
#include <time.h>
#include <limits.h>

#include <openssl/asn1t.h>
#include <openssl/posix_time.h>
#include <openssl/crypto.h>
#include <openssl/x509v3.h>

#include "../testutil.h"

X509 *make_test_cert(OSSL_LIB_CTX *libctx, EVP_PKEY *pkey, const char *cn,
    const X509 *issuer, EVP_PKEY *issuer_key, ASN1_OCTET_STRING *skid, int eku_nid)
{
    X509 *cert = NULL;
    X509_NAME *name = NULL;
    X509_EXTENSION *bc = NULL;
    EXTENDED_KEY_USAGE *eku = NULL;
    int ok = 0;

    if (!TEST_ptr(cert = X509_new_ex(libctx, NULL))
        || !TEST_true(X509_set_version(cert, X509_VERSION_3))
        || !TEST_true(ASN1_INTEGER_set(X509_get_serialNumber(cert), issuer == NULL ? 1 : 2))
        || !TEST_ptr(X509_gmtime_adj(X509_getm_notBefore(cert), 0))
        || !TEST_ptr(X509_gmtime_adj(X509_getm_notAfter(cert), 60 * 60 * 24))
        || !TEST_true(X509_set_pubkey(cert, pkey))
        || !TEST_ptr(name = X509_NAME_new())
        || !TEST_true(X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
            (const unsigned char *)cn, -1, -1, 0))
        || !TEST_true(X509_set_subject_name(cert, name))
        || !TEST_true(X509_set_issuer_name(cert,
            issuer == NULL ? name : X509_get_subject_name(issuer))))
        goto end;
    if (issuer == NULL /* self-signed CA cert */
        && (!TEST_ptr(bc = X509V3_EXT_conf_nid(NULL, NULL, NID_basic_constraints,
                          "critical,CA:TRUE"))
            || !TEST_true(X509_add_ext(cert, bc, -1))))
        goto end;
    if (skid != NULL
        && !TEST_int_eq(X509_add1_ext_i2d(cert, NID_subject_key_identifier, skid, 0, 0), 1))
        goto end;
    if (eku_nid != NID_undef
        && (!TEST_ptr(eku = sk_ASN1_OBJECT_new_null())
            || !TEST_true(sk_ASN1_OBJECT_push(eku, OBJ_nid2obj(eku_nid)))
            || !TEST_int_eq(X509_add1_ext_i2d(cert, NID_ext_key_usage, eku, 0, 0), 1)))
        goto end;
    ok = TEST_int_gt(X509_sign(cert, issuer_key, EVP_sha256()), 0);

end:
    sk_ASN1_OBJECT_free(eku);
    X509_EXTENSION_free(bc);
    X509_NAME_free(name);
    if (!ok) {
        X509_free(cert);
        cert = NULL;
    }
    return cert;
}

int test_strtoint(const char *value, int *result)
{
    unsigned long ul;

    if (!OPENSSL_strtoul(value, NULL, 10, &ul) || ul > INT_MAX)
        return 0;
    *result = (int)ul;
    return 1;
}

int test_asn1_string_to_time_t(const char *asn1_string, time_t *out_time_t)
{
    int ret = 0;
    ASN1_TIME *timestamp_asn1 = NULL;
    struct tm timestamp_tm;

    timestamp_asn1 = ASN1_TIME_new();
    if (timestamp_asn1 == NULL)
        goto err;

    if (!ASN1_TIME_set_string(timestamp_asn1, asn1_string))
        goto err;

    if (!(ASN1_TIME_to_tm(timestamp_asn1, &timestamp_tm)))
        goto err;

    if (!OPENSSL_timegm(&timestamp_tm, out_time_t))
        goto err;

    ret = 1;

err:
    ASN1_TIME_free(timestamp_asn1);
    return ret;
}
