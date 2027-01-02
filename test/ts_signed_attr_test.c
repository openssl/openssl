/*
 * Copyright 2027 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include <openssl/ess.h>
#include <openssl/pem.h>
#include <openssl/ts.h>
#include "internal/nelem.h"
#include "testutil.h"

static TS_RESP *original;
static TS_REQ *request;
static X509 *signer;
static EVP_PKEY *key;
static const char *cafile;

enum mutation {
    NONE,
    DUPLICATE,
    MULTIVALUE,
    EMPTY
};

static const struct {
    int v1, v2;
    int nid;
    enum mutation mutation;
} cases[] = {
    /* Valid v2-only, v1-only and both-version controls. */
    { 0, 1, NID_undef, NONE },
    { 1, 0, NID_undef, NONE },
    { 1, 1, NID_undef, NONE },
    /* Invalid cardinality cannot be masked by a valid other version. */
    { 1, 1, NID_id_smime_aa_signingCertificate, DUPLICATE },
    { 1, 1, NID_id_smime_aa_signingCertificateV2, DUPLICATE },
    { 1, 1, NID_id_smime_aa_signingCertificate, MULTIVALUE },
    { 1, 1, NID_id_smime_aa_signingCertificateV2, MULTIVALUE },
    { 1, 1, NID_id_smime_aa_signingCertificate, EMPTY },
    { 1, 1, NID_id_smime_aa_signingCertificateV2, EMPTY },
    /* Reject duplicates and multiple values without the other version too. */
    { 1, 0, NID_id_smime_aa_signingCertificate, DUPLICATE },
    { 0, 1, NID_id_smime_aa_signingCertificateV2, DUPLICATE },
    { 1, 0, NID_id_smime_aa_signingCertificate, MULTIVALUE },
    { 0, 1, NID_id_smime_aa_signingCertificateV2, MULTIVALUE },
    { 1, 0, NID_id_smime_aa_signingCertificate, EMPTY },
    { 0, 1, NID_id_smime_aa_signingCertificateV2, EMPTY }
};

static int add_signing_cert_v1(PKCS7_SIGNER_INFO *si)
{
    ESS_SIGNING_CERT *sc = NULL;
    unsigned char *der = NULL;
    int len, ret = 0;

    if (!TEST_ptr(sc = OSSL_ESS_signing_cert_new_init(signer, NULL, 0))
        || !TEST_int_gt(len = i2d_ESS_SIGNING_CERT(sc, &der), 0)
        || !TEST_ptr(X509at_add1_attr_by_NID(&si->auth_attr,
            NID_id_smime_aa_signingCertificate, V_ASN1_SEQUENCE, der, len)))
        goto end;
    ret = 1;
end:
    OPENSSL_free(der);
    ESS_SIGNING_CERT_free(sc);
    return ret;
}

static int change_cardinality(STACK_OF(X509_ATTRIBUTE) *attrs, int nid,
    enum mutation mutation)
{
    X509_ATTRIBUTE *attr, *newattr = NULL;
    const ASN1_TYPE *value;
    int pos, ret = 0;

    pos = X509at_get_attr_by_NID(attrs, nid, -1);
    if (!TEST_int_ge(pos, 0)
        || !TEST_ptr(attr = X509at_get_attr(attrs, pos))
        || !TEST_ptr(value = X509_ATTRIBUTE_get0_type(attr, 0)))
        goto end;

    if (mutation == DUPLICATE) {
        /* Bypass the addition API's existing duplicate protection. */
        if (!TEST_ptr(newattr = X509_ATTRIBUTE_dup(attr))
            || !TEST_true(sk_X509_ATTRIBUTE_push(attrs, newattr)))
            goto end;
        newattr = NULL;
    } else if (mutation == MULTIVALUE) {
        if (!TEST_true(X509_ATTRIBUTE_set1_data(attr, V_ASN1_SEQUENCE,
                value->value.sequence, -1)))
            goto end;
    } else {
        if (!TEST_ptr(newattr = X509_ATTRIBUTE_new())
            || !TEST_true(X509_ATTRIBUTE_set1_object(newattr, OBJ_nid2obj(nid))))
            goto end;
        X509_ATTRIBUTE_free(X509at_delete_attr(attrs, pos));
        if (!TEST_true(sk_X509_ATTRIBUTE_push(attrs, newattr)))
            goto end;
        newattr = NULL;
    }
    ret = 1;
end:
    X509_ATTRIBUTE_free(newattr);
    return ret;
}

static int test_ts_signed_attr_cardinality(int idx)
{
    TS_RESP *resp = NULL, *decoded = NULL;
    TS_VERIFY_CTX *ctx = NULL;
    PKCS7 *token;
    PKCS7_SIGNER_INFO *si;
    STACK_OF(X509_ATTRIBUTE) *attrs;
    X509_STORE *store = NULL;
    int pos, ret = 0;

    if (!TEST_ptr(resp = TS_RESP_dup(original))
        || !TEST_ptr(token = TS_RESP_get_token(resp))
        || !TEST_ptr(si = sk_PKCS7_SIGNER_INFO_value(PKCS7_get_signer_info(token), 0))
        || !TEST_ptr(attrs = PKCS7_get_signed_attributes(si)))
        goto end;
    /* The recipe produces a valid response containing signingCertificateV2. */
    pos = X509at_get_attr_by_NID(attrs, NID_id_smime_aa_signingCertificateV2, -1);
    if (!TEST_int_ge(pos, 0))
        goto end;
    if (!cases[idx].v2)
        X509_ATTRIBUTE_free(X509at_delete_attr(attrs, pos));
    if (cases[idx].v1 && !add_signing_cert_v1(si))
        goto end;
    if (cases[idx].mutation != NONE
        && !change_cardinality(attrs, cases[idx].nid, cases[idx].mutation))
        goto end;

    /* Re-sign all modified attributes with the local TSA private key. */
    if (!TEST_ptr_null(si->pkey) || !TEST_true(EVP_PKEY_up_ref(key)))
        goto end;
    si->pkey = key;
    if (!TEST_true(PKCS7_SIGNER_INFO_sign(si))
        || !TEST_ptr(decoded = TS_RESP_dup(resp))
        || !TEST_ptr(ctx = TS_REQ_to_TS_VERIFY_CTX(request, NULL))
        || !TEST_ptr(store = X509_STORE_new())
        || !TEST_true(X509_STORE_load_file(store, cafile))
        || !TEST_true(TS_VERIFY_CTX_set0_store(ctx, store)))
        goto end;
    store = NULL;
    TS_VERIFY_CTX_add_flags(ctx, TS_VFY_SIGNATURE);
    if (cases[idx].mutation == NONE) {
        ret = TEST_true(TS_RESP_verify_response(ctx, decoded));
    } else {
        ret = TEST_false(TS_RESP_verify_response(ctx, decoded))
            && TEST_int_eq(ERR_GET_LIB(ERR_peek_last_error()), ERR_LIB_TS)
            && TEST_int_eq(ERR_GET_REASON(ERR_peek_last_error()),
                TS_R_ESS_SIGNING_CERTIFICATE_ERROR);
    }
end:
    X509_STORE_free(store);
    TS_VERIFY_CTX_free(ctx);
    TS_RESP_free(decoded);
    TS_RESP_free(resp);
    return ret;
}

int setup_tests(void)
{
    BIO *bio = NULL;
    const char *respfile, *reqfile, *certfile, *keyfile;
    int ret = 0;

    if (!test_skip_common_options()
        || !TEST_ptr(respfile = test_get_argument(0))
        || !TEST_ptr(reqfile = test_get_argument(1))
        || !TEST_ptr(certfile = test_get_argument(2))
        || !TEST_ptr(keyfile = test_get_argument(3))
        || !TEST_ptr(cafile = test_get_argument(4)))
        return 0;
    if (!TEST_ptr(bio = BIO_new_file(respfile, "rb"))
        || !TEST_ptr(original = d2i_TS_RESP_bio(bio, NULL)))
        goto end;
    BIO_free(bio);
    bio = NULL;
    if (!TEST_ptr(bio = BIO_new_file(reqfile, "rb"))
        || !TEST_ptr(request = d2i_TS_REQ_bio(bio, NULL)))
        goto end;
    BIO_free(bio);
    bio = NULL;
    if (!TEST_ptr(bio = BIO_new_file(certfile, "r"))
        || !TEST_ptr(signer = PEM_read_bio_X509(bio, NULL, NULL, NULL)))
        goto end;
    BIO_free(bio);
    bio = NULL;
    if (!TEST_ptr(bio = BIO_new_file(keyfile, "r"))
        || !TEST_ptr(key = PEM_read_bio_PrivateKey(bio, NULL, NULL, NULL)))
        goto end;
    ADD_ALL_TESTS(test_ts_signed_attr_cardinality, OSSL_NELEM(cases));
    ret = 1;
end:
    BIO_free(bio);
    return ret;
}

void cleanup_tests(void)
{
    TS_RESP_free(original);
    TS_REQ_free(request);
    X509_free(signer);
    EVP_PKEY_free(key);
}
