/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/provider.h>
#include <openssl/x509.h>

#include "testutil.h"

static char *csrFilePath = NULL;
static OSSL_PROVIDER *nullprov = NULL;

/*
 * A request whose public key cannot be decoded (here because the default
 * library context only has the null provider loaded) must still duplicate
 * successfully.  The tolerated decode failure must not be left on the error
 * queue: callers commonly treat a non-empty queue as a failure.
 */
static int test_x509_req_dup_undecodable_pubkey(void)
{
    BIO *bio = NULL;
    X509_REQ *req = NULL, *dup = NULL;
    int ret = 0;

    if (!TEST_ptr(bio = BIO_new_file(csrFilePath, "r"))
        || !TEST_ptr(req = PEM_read_bio_X509_REQ(bio, NULL, 0, NULL))
        || !TEST_ptr_null(X509_REQ_get0_pubkey(req)))
        goto err;

    ERR_clear_error();
    if (!TEST_ptr(dup = X509_REQ_dup(req)))
        goto err;
    if (!TEST_ulong_eq(ERR_peek_error(), 0))
        goto err;
    ret = 1;
err:
    X509_REQ_free(dup);
    X509_REQ_free(req);
    BIO_free(bio);
    return ret;
}

OPT_TEST_DECLARE_USAGE("csrfile\n")

int setup_tests(void)
{
    if (!test_skip_common_options()) {
        TEST_error("Error parsing test options\n");
        return 0;
    }
    if (!TEST_ptr(csrFilePath = test_get_argument(0)))
        return 0;
    /*
     * Load the null provider into the default library context so that the
     * request's SubjectPublicKeyInfo cannot be decoded.
     */
    if (!test_get_libctx(NULL, &nullprov, NULL, NULL, NULL))
        return 0;

    ADD_TEST(test_x509_req_dup_undecodable_pubkey);
    return 1;
}

void cleanup_tests(void)
{
    OSSL_PROVIDER_unload(nullprov);
}
