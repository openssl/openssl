/*
 * Copyright 2024-2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include "testutil.h"

static char *certsDir = NULL;

/*
 * Test for the missing X509 version check discussed in issue #5738 and
 * added in PR #24677.
 * This test tries to verify a malformed CSR with the X509 version set
 * version 6, instead of 1. As this request is malformed, even its
 * signature is valid, the verification must fail.
 */
static int test_x509_req_detect_invalid_version(void)
{
    char *certFilePath;
    BIO *bio = NULL;
    EVP_PKEY *pkey = NULL;
    X509_REQ *req = NULL;
    int ret = 0;

    certFilePath = test_mk_file_path(certsDir, "x509-req-detect-invalid-version.pem");
    if (certFilePath == NULL)
        goto err;
    if (!TEST_ptr(bio = BIO_new_file(certFilePath, "r")))
        goto err;
    req = PEM_read_bio_X509_REQ(bio, NULL, 0, NULL);
    if (req == NULL) {
        ret = 1; /* success, reading PEM with invalid CSR data is allowed to fail. */
        goto err;
    }
    if (!TEST_ptr(pkey = X509_REQ_get_pubkey(req)))
        goto err;
    /* Verification MUST fail at this point. ret != 1. */
    if (!TEST_int_ne(X509_REQ_verify(req, pkey), 1))
        goto err;
    ret = 1; /* success */
err:
    EVP_PKEY_free(pkey);
    X509_REQ_free(req);
    BIO_free(bio);
    OPENSSL_free(certFilePath);
    return ret;
}

/*
 * A newly created CSR must already have its mandatory PKCS#10 version set
 * to v1(0) so that signing it produces a request that can be verified.
 */
static int test_x509_req_new_version(void)
{
    X509_REQ *req = NULL;
    EVP_PKEY *pkey = NULL;
    int ret = 0;

    if (!TEST_ptr(req = X509_REQ_new())
        || !TEST_long_eq(X509_REQ_get_version(req), X509_REQ_VERSION_1)
        || !TEST_ptr(pkey = EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)2048))
        || !TEST_true(X509_REQ_set_pubkey(req, pkey))
        || !TEST_int_gt(X509_REQ_sign(req, pkey, EVP_sha256()), 0)
        || !TEST_int_gt(X509_REQ_verify(req, pkey), 0))
        goto err;
    ret = 1;
err:
    X509_REQ_free(req);
    EVP_PKEY_free(pkey);
    return ret;
}

/*
 * X509_to_X509_REQ() relies on X509_REQ_new() setting the mandatory
 * PKCS#10 version.  Check the returned request directly, before any
 * DER round trip can mask the problem.
 */
static int test_x509_to_x509_req_version(void)
{
    X509 *cert = NULL;
    X509_REQ *req = NULL;
    EVP_PKEY *pkey = NULL;
    int ret = 0;

    if (!TEST_ptr(pkey = EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)2048))
        || !TEST_ptr(cert = X509_new())
        || !TEST_true(X509_set_pubkey(cert, pkey))
        || !TEST_ptr(req = X509_to_X509_REQ(cert, pkey, EVP_sha256()))
        || !TEST_long_eq(X509_REQ_get_version(req), X509_REQ_VERSION_1)
        || !TEST_int_gt(X509_REQ_verify(req, pkey), 0))
        goto err;
    ret = 1;
err:
    X509_REQ_free(req);
    X509_free(cert);
    EVP_PKEY_free(pkey);
    return ret;
}

static int add_ext(STACK_OF(X509_EXTENSION) *sk, int nid, char *value)
{
    X509_EXTENSION *ex;
    ex = X509V3_EXT_conf_nid(NULL, NULL, nid, value);
    if (!ex)
        return 0;
    if (sk_X509_EXTENSION_push(sk, ex) <= 0) {
        X509_EXTENSION_free(ex);
        return 0;
    }

    return 1;
}

static int test_x509_req_add_exts(void)
{
    X509_REQ *x = NULL;
    STACK_OF(X509_EXTENSION) *exts = NULL;
    EVP_PKEY_CTX *ctx = NULL;
    EVP_PKEY *pkey = NULL;
    int ret = 0;
    int nid = NID_undef;
    OSSL_PARAM params[2];
    size_t bits = 2048;

    params[0] = OSSL_PARAM_construct_size_t(OSSL_PKEY_PARAM_RSA_BITS, &bits);
    params[1] = OSSL_PARAM_construct_end();

    ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
    if (ctx == NULL
        || EVP_PKEY_keygen_init(ctx) <= 0
        || EVP_PKEY_CTX_set_params(ctx, params) <= 0
        || EVP_PKEY_keygen(ctx, &pkey) <= 0
        || (x = X509_REQ_new()) == NULL
        || X509_REQ_set_pubkey(x, pkey) <= 0)
        goto err;

    exts = sk_X509_EXTENSION_new_null();
    if (!TEST_ptr(exts))
        goto err;

    /*
     * For request extensions they are all packed in a single attribute. We
     * save them in a STACK and add them all at once later...
     */

    if (!TEST_int_eq(add_ext(exts, NID_netscape_cert_type, "client,email"), 1)
        || !TEST_int_eq(add_ext(exts, NID_subject_alt_name, "email:steve@openssl.org"), 1)
        || !TEST_int_eq(add_ext(exts, NID_crl_distribution_points, "URI:http://example.org"), 1)
        /* These tests require some underlying config but we just check that we don't crash */
        || !TEST_int_eq(add_ext(exts, NID_proxyCertInfo, "text:xxx"), 0)
        || !TEST_int_eq(add_ext(exts, NID_certificate_policies, "xxx:yyy"), 0)
        /* Some Netscape specific extensions */
        || !TEST_int_eq(add_ext(exts, NID_netscape_cert_type, "client,email"), 1))
        goto err;

    /* Maybe even add our own extension based on existing */
    nid = OBJ_create("1.2.3.4", "MyAlias", "My Test Alias Extension");
    if (!TEST_int_ne(nid, NID_undef)
        || !TEST_int_gt(X509V3_EXT_add_alias(nid, NID_netscape_comment), 0)
        || !TEST_int_eq(add_ext(exts, nid, "example comment alias"), 1)
        || !TEST_int_eq(X509_REQ_add_extensions(x, exts), 1))
        goto err;

    if (!X509_REQ_sign(x, pkey, EVP_sha256()))
        goto err;

    ret = 1;
err:
    EVP_PKEY_CTX_free(ctx);

    X509_REQ_free(x);
    EVP_PKEY_free(pkey);
    sk_X509_EXTENSION_pop_free(exts, X509_EXTENSION_free);

    return ret;
}
OPT_TEST_DECLARE_USAGE("certdir\n")

int setup_tests(void)
{
    if (!test_skip_common_options()) {
        TEST_error("Error parsing test options\n");
        return 0;
    }
    if (!TEST_ptr(certsDir = test_get_argument(0)))
        return 0;

    ADD_TEST(test_x509_req_new_version);
    ADD_TEST(test_x509_to_x509_req_version);
    ADD_TEST(test_x509_req_detect_invalid_version);
    ADD_TEST(test_x509_req_add_exts);
    return 1;
}

void cleanup_tests(void)
{
}
