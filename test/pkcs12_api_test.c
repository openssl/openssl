/*
 * Copyright 2022-2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

/* The deprecated PKCS7-typed PKCS#12 functions are tested here */
#define OPENSSL_SUPPRESS_DEPRECATED

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <limits.h>

#include "internal/nelem.h"
#include "internal/safe_math.h"

#include <openssl/pkcs12.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <openssl/pem.h>

#include "testutil.h"
#include "helpers/pkcs12.h"

static OSSL_LIB_CTX *testctx = NULL;
static OSSL_PROVIDER *nullprov = NULL;

OSSL_SAFE_MATH_SIGNED(int, int)

static int test_null_args(void)
{
    return TEST_false(PKCS12_parse(NULL, NULL, NULL, NULL, NULL));
}

static PKCS12 *PKCS12_load(const char *fpath)
{
    BIO *bio = NULL;
    PKCS12 *p12 = NULL;

    bio = BIO_new_file(fpath, "rb");
    if (!TEST_ptr(bio))
        goto err;

    p12 = PKCS12_init_ex(NID_pkcs7_data, testctx, "provider=default");
    if (!TEST_ptr(p12))
        goto err;

    if (!TEST_true(p12 == d2i_PKCS12_bio(bio, &p12)))
        goto err;

    BIO_free(bio);

    return p12;

err:
    BIO_free(bio);
    PKCS12_free(p12);
    return NULL;
}

static const char *in_file = NULL;
static const char *in_pass = "";
static int has_key = 0;
static int has_cert = 0;
static int has_ca = 0;
static int version_pass = 1;
static int expected_ca_count = -1;
static const char *expected_cert_file = NULL;
static const char *expected_ca_file = NULL;
static const char *expected_key_file = NULL;
static int mismatched_key_pass = 0;
static int num_skeys = 0;

static int changepass(PKCS12 *p12, EVP_PKEY *key, X509 *cert, STACK_OF(X509) *ca)
{
    int ret = 0;
    PKCS12 *p12new = NULL;
    EVP_PKEY *key2 = NULL;
    X509 *cert2 = NULL;
    STACK_OF(X509) *ca2 = NULL;
    BIO *bio = NULL;

    if (!TEST_true(PKCS12_newpass(p12, in_pass, "NEWPASS")))
        goto err;
    if (!TEST_ptr(bio = BIO_new(BIO_s_mem())))
        goto err;
    if (!TEST_true(i2d_PKCS12_bio(bio, p12)))
        goto err;
    if (!TEST_ptr(p12new = PKCS12_init_ex(NID_pkcs7_data, testctx, "provider=default")))
        goto err;
    if (!TEST_ptr(d2i_PKCS12_bio(bio, &p12new)))
        goto err;
    if (!TEST_true(PKCS12_parse(p12new, "NEWPASS", &key2, &cert2, &ca2)))
        goto err;
    if (has_key) {
        if (!TEST_ptr(key2) || !TEST_int_eq(EVP_PKEY_eq(key, key2), 1))
            goto err;
    }
    if (has_cert) {
        if (!TEST_ptr(cert2) || !TEST_int_eq(X509_cmp(cert, cert2), 0))
            goto err;
    }
    ret = 1;
err:
    BIO_free(bio);
    PKCS12_free(p12new);
    EVP_PKEY_free(key2);
    X509_free(cert2);
    OSSL_STACK_OF_X509_free(ca2);
    return ret;
}

static int pkcs12_parse_test(void)
{
    int ret = 0;
    PKCS12 *p12 = NULL;
    EVP_PKEY *key = NULL;
    X509 *cert = NULL;
    STACK_OF(X509) *ca = NULL;

    if (mismatched_key_pass)
        return TEST_skip("not applicable with mismatched key password");

    if (in_file != NULL) {
        p12 = PKCS12_load(in_file);
        if (!TEST_ptr(p12))
            goto err;

        if (!TEST_int_eq(PKCS12_check_version(p12), version_pass))
            goto err;
        if (!TEST_true(PKCS12_parse(p12, in_pass, &key, &cert, &ca)))
            goto err;

        if ((has_key && !TEST_ptr(key)) || (!has_key && !TEST_ptr_null(key)))
            goto err;
        if ((has_cert && !TEST_ptr(cert)) || (!has_cert && !TEST_ptr_null(cert)))
            goto err;
        if ((has_ca && !TEST_ptr(ca)) || (!has_ca && !TEST_ptr_null(ca)))
            goto err;
        if (has_key && !changepass(p12, key, cert, ca))
            goto err;
    }
    ret = 1;
err:
    PKCS12_free(p12);
    EVP_PKEY_free(key);
    X509_free(cert);
    OSSL_STACK_OF_X509_free(ca);
    return TEST_true(ret);
}

static int test_parse_combinations(int idx)
{
    int ret = 0;
    PKCS12 *p12 = NULL;
    EVP_PKEY *key = NULL;
    X509 *cert = NULL;
    STACK_OF(X509) *ca = NULL;
    int want_key = (idx >> 2) & 1;
    int want_cert = (idx >> 1) & 1;
    int want_ca = idx & 1;

    if (in_file == NULL || !has_key || !has_cert)
        return 1;

    if (!TEST_int_ge(expected_ca_count, 0))
        return TEST_skip("test_parse_combinations requires -ca-count parameter");

    TEST_info("combination %d: want_key=%d want_cert=%d want_ca=%d",
        idx, want_key, want_cert, want_ca);

    if (!TEST_ptr(p12 = PKCS12_load(in_file)))
        goto err;
    if (!TEST_true(PKCS12_parse(p12, in_pass,
            want_key ? &key : NULL,
            want_cert ? &cert : NULL,
            want_ca ? &ca : NULL)))
        goto err;

    if (want_key) {
        if (!TEST_ptr(key))
            goto err;
    }

    if (want_cert) {
        /*
         * PKCS12_parse only sets *cert when the key is also requested and
         * found, because it matches certs against *pkey.
         */
        if (want_key) {
            if (!TEST_ptr(cert))
                goto err;
        } else {
            if (!TEST_ptr_null(cert))
                goto err;
        }
    }

    if (want_ca) {
        int actual_ca_count = ca == NULL ? 0 : sk_X509_num(ca);
        int expected_count = expected_ca_count;

        /*
         * The matching cert is only excluded from the CA stack when both
         * key and cert pointers are provided.  Otherwise it ends up in CA.
         */
        if (!want_key || !want_cert)
            expected_count++;

        if (!TEST_int_eq(actual_ca_count, expected_count))
            goto err;
    }

    ret = 1;
err:
    if (!ret)
        TEST_info("failed combination %d: want_key=%d want_cert=%d want_ca=%d",
            idx, want_key, want_cert, want_ca);
    PKCS12_free(p12);
    EVP_PKEY_free(key);
    X509_free(cert);
    OSSL_STACK_OF_X509_free(ca);
    return ret;
}

/*
 * If appending an additional certificate to the CA stack fails,
 * PKCS12_parse() should free its own allocated CA stack.
 */
static int pkcs12_parse_mfail_test(void)
{
    int ret;
    PKCS12 *p12 = NULL;
    STACK_OF(X509) *ca = NULL;

    if (!TEST_ptr(p12 = PKCS12_load(in_file)))
        return -1;

    MFAIL_start();
    ret = PKCS12_parse(p12, in_pass, NULL, NULL, &ca);
    MFAIL_end();

    if (ret == 0 && !TEST_ptr_null(ca))
        ret = -1;

    /*
     * Only free the stack on success, since PKCS12_parse()
     * should free its own allocated stack on failure.
     */
    if (ret == 1)
        OSSL_STACK_OF_X509_free(ca);

    PKCS12_free(p12);
    return ret;
}

/*
 * If appending an additional certificate to the CA stack fails,
 * PKCS12_parse() should leave the original CA stack unmodified.
 */
static int pkcs12_parse_existing_ca_mfail_test(void)
{
    int i, ret = -1;
    PKCS12 *p12 = NULL;
    STACK_OF(X509) *ca = NULL, *initial_ca = NULL;
    X509 *initial_certs[3] = { NULL };

    if (!TEST_ptr(p12 = PKCS12_load(in_file))
        || !TEST_ptr(ca = sk_X509_new_null()))
        goto err;

    for (i = 0; i < 3; i++) {
        if (!TEST_ptr(initial_certs[i] = X509_new()))
            goto err;

        if (!TEST_true(sk_X509_push(ca, initial_certs[i]))) {
            X509_free(initial_certs[i]);
            goto err;
        }
    }
    initial_ca = ca;

    MFAIL_start();
    ret = PKCS12_parse(p12, in_pass, NULL, NULL, &ca);
    MFAIL_end();

    if (ret == 0
        && (!TEST_ptr_eq(ca, initial_ca)
            || !TEST_int_eq(sk_X509_num(ca), 3)
            || !TEST_ptr_eq(sk_X509_value(ca, 0), initial_certs[0])
            || !TEST_ptr_eq(sk_X509_value(ca, 1), initial_certs[1])
            || !TEST_ptr_eq(sk_X509_value(ca, 2), initial_certs[2])))
        ret = -1;

err:
    PKCS12_free(p12);
    OSSL_STACK_OF_X509_free(ca);
    return ret;
}

static int pkcs12_create_cb(PKCS12_SAFEBAG *bag, void *cbarg)
{
    int cb_ret = *((int *)cbarg);
    return cb_ret;
}

static PKCS12 *pkcs12_create_ex2_setup(EVP_PKEY **key, X509 **cert, STACK_OF(X509) **ca)
{
    PKCS12 *p12 = NULL;
    p12 = PKCS12_load("out6.p12");
    if (!TEST_ptr(p12))
        goto err;

    if (!TEST_true(PKCS12_parse(p12, "", key, cert, ca)))
        goto err;

    return p12;
err:
    PKCS12_free(p12);
    return NULL;
}

static int pkcs12_create_ex2_test(int test)
{
    int ret = 0, cb_ret = 0;
    PKCS12 *ptr = NULL, *p12 = NULL;
    EVP_PKEY *key = NULL;
    X509 *cert = NULL;
    STACK_OF(X509) *ca = NULL;

    p12 = pkcs12_create_ex2_setup(&key, &cert, &ca);
    if (!TEST_ptr(p12))
        goto err;

    if (test == 0) {
        /* Confirm PKCS12_create_ex2 returns NULL */
        ptr = PKCS12_create_ex2(NULL, NULL, NULL,
            NULL, NULL, NID_undef, NID_undef,
            0, 0, 0,
            testctx, NULL,
            NULL, NULL);
        if (!TEST_ptr_null(ptr))
            goto err;

        /* Can't proceed without a valid cert at least */
        if (!TEST_ptr(cert))
            goto err;

        /* Specified call back called - return success */
        cb_ret = 1;
        ptr = PKCS12_create_ex2(NULL, NULL, NULL,
            cert, NULL, NID_undef, NID_undef,
            0, 0, 0,
            testctx, NULL,
            pkcs12_create_cb, (void *)&cb_ret);
        /* PKCS12 successfully created */
        if (!TEST_ptr(ptr))
            goto err;
    } else if (test == 1) {
        /* Specified call back called - return error*/
        cb_ret = -1;
        ptr = PKCS12_create_ex2(NULL, NULL, NULL,
            cert, NULL, NID_undef, NID_undef,
            0, 0, 0,
            testctx, NULL,
            pkcs12_create_cb, (void *)&cb_ret);
        /* PKCS12 not created */
        if (!TEST_ptr_null(ptr))
            goto err;
    } else if (test == 2) {
        /* Specified call back called - return failure */
        cb_ret = 0;
        ptr = PKCS12_create_ex2(NULL, NULL, NULL,
            cert, NULL, NID_undef, NID_undef,
            0, 0, 0,
            testctx, NULL,
            pkcs12_create_cb, (void *)&cb_ret);
        /* PKCS12 successfully created */
        if (!TEST_ptr(ptr))
            goto err;
    }

    ret = 1;
err:
    PKCS12_free(p12);
    PKCS12_free(ptr);
    EVP_PKEY_free(key);
    X509_free(cert);
    OSSL_STACK_OF_X509_free(ca);
    return TEST_true(ret);
}

static int test_parse_ex_libctx(int idx)
{
    int ret = 0;
    BIO *bio = NULL;
    PKCS12 *p12 = NULL;
    PKCS12_PARSE_CTX *ctx = NULL;
    EVP_PKEY *key = NULL;
    X509 *cert = NULL;
    int prebound = (idx == 0);

    if (in_file == NULL || !has_key || !has_cert || mismatched_key_pass)
        return 1;

    TEST_info("libctx propagation: %s decode", prebound ? "prebound" : "ordinary");

    bio = BIO_new_file(in_file, "rb");
    if (!TEST_ptr(bio))
        goto err;

    if (prebound) {
        p12 = PKCS12_init_ex(NID_pkcs7_data, testctx, "provider=default");
        if (!TEST_ptr(p12))
            goto err;
    }
    if (!TEST_ptr(d2i_PKCS12_bio(bio, &p12)))
        goto err;
    BIO_free(bio);
    bio = NULL;

    if (!TEST_ptr(ctx = PKCS12_PARSE_CTX_new()))
        goto err;
    PKCS12_PARSE_CTX_set_pkey(ctx, &key);
    PKCS12_PARSE_CTX_set_cert(ctx, &cert);

    if (!TEST_true(PKCS12_parse_ex(p12, in_pass, ctx,
            testctx, "provider=default")))
        goto err;

    if (!TEST_ptr(key) || !TEST_ptr(cert))
        goto err;

    ret = 1;

err:
    BIO_free(bio);
    PKCS12_PARSE_CTX_free(ctx);
    PKCS12_free(p12);
    EVP_PKEY_free(key);
    X509_free(cert);
    return ret;
}

static int test_parse_ex_skey(void)
{
    PKCS12 *p12 = NULL;
    PKCS12_PARSE_CTX *ctx = NULL;
    EVP_PKEY *pkey = NULL;
    X509 *cert = NULL;
    STACK_OF(X509) *ca = NULL;
    STACK_OF(EVP_SKEY) *skeys = NULL;
    EVP_SKEY *skey = NULL;
    const unsigned char *raw_key = NULL;
    size_t raw_key_len = 0;
    int ret = 0;

    if (in_file == NULL || mismatched_key_pass)
        return 1;

    if (!TEST_ptr(p12 = PKCS12_load(in_file)))
        goto err;

    if (!TEST_ptr(ctx = PKCS12_PARSE_CTX_new()))
        goto err;

    PKCS12_PARSE_CTX_set_pkey(ctx, &pkey);
    PKCS12_PARSE_CTX_set_cert(ctx, &cert);
    PKCS12_PARSE_CTX_set_ca(ctx, &ca);
    PKCS12_PARSE_CTX_set_skeys(ctx, &skeys);

    if (!TEST_true(PKCS12_parse_ex(p12, in_pass, ctx,
            testctx, "provider=default")))
        goto err;

    if ((has_key && !TEST_ptr(pkey)) || (!has_key && !TEST_ptr_null(pkey)))
        goto err;
    if ((has_cert && !TEST_ptr(cert)) || (!has_cert && !TEST_ptr_null(cert)))
        goto err;
    if (num_skeys > 0) {
        if (!TEST_ptr(skeys)
            || !TEST_int_eq(sk_EVP_SKEY_num(skeys), num_skeys))
            goto err;
    } else {
        if (!TEST_ptr_null(skeys))
            goto err;
    }

    if (num_skeys == 1 && skeys != NULL) {
        skey = sk_EVP_SKEY_value(skeys, 0);
        if (!TEST_ptr(skey))
            goto err;
        if (!TEST_true(EVP_SKEY_get0_raw_key(skey, &raw_key, &raw_key_len)))
            goto err;
        if (!TEST_size_t_eq(raw_key_len, 32))
            goto err;
        for (size_t i = 0; i < raw_key_len; i++) {
            if (!TEST_uchar_eq(raw_key[i], 0x41))
                goto err;
        }
        if (!TEST_str_eq(EVP_SKEY_get0_skeymgmt_name(skey), "AES"))
            goto err;
    }

    ret = 1;

err:
    PKCS12_PARSE_CTX_free(ctx);
    PKCS12_free(p12);
    EVP_PKEY_free(pkey);
    X509_free(cert);
    OSSL_STACK_OF_X509_free(ca);
    sk_EVP_SKEY_pop_free(skeys, EVP_SKEY_free);
    return ret;
}

/* Copies the authsafes of |src| to |dst| as they are, without a MAC. */
#if !defined(OPENSSL_NO_DEPRECATED_4_2)
static int copy_authsafes(const PKCS12 *src, PKCS12 *dst)
{
    STACK_OF(PKCS7) *safes;
    int ret;

    if (!TEST_ptr(safes = PKCS12_unpack_authsafes(src)))
        return 0;
    ret = TEST_true(PKCS12_pack_authsafes(dst, safes));
    sk_PKCS7_pop_free(safes, PKCS7_free);
    return ret;
}
#else
static int copy_authsafes(const PKCS12 *src, PKCS12 *dst)
{
    STACK_OF(PKCS12_AUTHSAFE) *authsafes;
    int ret;

    if (!TEST_ptr(authsafes = PKCS12_get1_authsafes(src)))
        return 0;
    ret = TEST_true(PKCS12_set1_authsafes(dst, authsafes));
    sk_PKCS12_AUTHSAFE_pop_free(authsafes, PKCS12_AUTHSAFE_free);
    return ret;
}
#endif /* !defined(OPENSSL_NO_DEPRECATED_4_2) */

static int test_parse_ex_skey_libctx(int idx)
{
    PKCS12 *src = NULL, *p12 = NULL;
    PKCS12_PARSE_CTX *ctx = NULL;
    STACK_OF(EVP_SKEY) *skeys = NULL;
    int ret = 0;

    if (in_file == NULL || num_skeys == 0)
        return 1;

    if (!TEST_ptr(src = PKCS12_load(in_file)))
        goto err;

    if (!TEST_ptr(p12 = PKCS12_init_ex(NID_pkcs7_data, testctx,
                      idx < 2 ? "provider=missing" : "provider=default")))
        goto err;

    /* Omit the MAC so the test reaches decryption of the secret bag. */
    if (!copy_authsafes(src, p12)
        || !TEST_ptr(ctx = PKCS12_PARSE_CTX_new()))
        goto err;
    PKCS12_PARSE_CTX_set_skeys(ctx, &skeys);

    if (idx < 2) {
        /* Neither NULL nor an empty query should use the stored query. */
        if (!TEST_true(PKCS12_parse_ex(p12, in_pass, ctx,
                testctx, idx == 0 ? NULL : ""))
            || !TEST_ptr(skeys)
            || !TEST_int_eq(sk_EVP_SKEY_num(skeys), num_skeys))
            goto err;
    } else {
        /* The default library context contains only the null provider. */
        if (!TEST_false(PKCS12_parse_ex(p12, in_pass, ctx,
                NULL, idx == 2 ? NULL : "provider=default"))
            || !TEST_ptr_null(skeys))
            goto err;
        ERR_clear_error();
    }

    ret = 1;
err:
    sk_EVP_SKEY_pop_free(skeys, EVP_SKEY_free);
    PKCS12_PARSE_CTX_free(ctx);
    PKCS12_free(p12);
    PKCS12_free(src);
    return ret;
}

static int pkcs12_check_version_test(void)
{
    int ret = 0;
    PKCS12 *p12 = NULL;

    if (in_file != NULL) {
        p12 = PKCS12_load(in_file);
        if (!TEST_ptr(p12))
            goto err;

        if (!TEST_int_eq(PKCS12_check_version(p12), version_pass))
            goto err;
    }
    ret = 1;
err:
    PKCS12_free(p12);
    return ret;
}

typedef enum OPTION_choice {
    OPT_ERR = -1,
    OPT_EOF = 0,
    OPT_IN_FILE,
    OPT_IN_PASS,
    OPT_IN_HAS_KEY,
    OPT_IN_HAS_CERT,
    OPT_IN_HAS_CA,
    OPT_CA_COUNT,
    OPT_EXPECTED_CERT,
    OPT_EXPECTED_CA,
    OPT_EXPECTED_KEY,
    OPT_MISMATCHED_P12,
    OPT_IN_NUM_SKEYS,
    OPT_LEGACY,
    OPT_BAD_VERSION,
    OPT_TEST_ENUM
} OPTION_CHOICE;

const OPTIONS *test_get_options(void)
{
    static const OPTIONS options[] = {
        OPT_TEST_OPTIONS_DEFAULT_USAGE,
        { "in", OPT_IN_FILE, '<', "PKCS12 input file" },
        { "pass", OPT_IN_PASS, 's', "PKCS12 input file password" },
        { "has-key", OPT_IN_HAS_KEY, 'n', "Whether the input file does contain an user key" },
        { "has-cert", OPT_IN_HAS_CERT, 'n', "Whether the input file does contain an user certificate" },
        { "has-ca", OPT_IN_HAS_CA, 'n', "Whether the input file does contain other certificate" },
        { "ca-count", OPT_CA_COUNT, 'n', "Expected number of CA certificates" },
        { "expected-cert", OPT_EXPECTED_CERT, '<', "PEM file of expected main certificate" },
        { "expected-ca", OPT_EXPECTED_CA, '<', "PEM file of expected CA certificates in order" },
        { "expected-key", OPT_EXPECTED_KEY, '<', "PEM file of expected private key" },
        { "mismatched-key-pass", OPT_MISMATCHED_P12, '-', "Input has key encrypted with a different password" },
        { "num-skeys", OPT_IN_NUM_SKEYS, 'n', "Number of symmetric keys in the input file" },
        { "legacy", OPT_LEGACY, '-', "Test the legacy APIs" },
        { "badversion", OPT_BAD_VERSION, '-', "Test is expected to fail the version info check" },
        { NULL }
    };
    return options;
}

static int test_PKCS12_set_pbmac1_pbkdf2_saltlen_zero(void)
{
    int ret = 0;
    EVP_PKEY *key = NULL;
    X509 *cert = NULL;
    STACK_OF(X509) *ca = NULL;
    PKCS12 *p12 = NULL;

    if (mismatched_key_pass)
        return TEST_skip("not applicable with mismatched key password");

    if (!TEST_ptr(p12 = PKCS12_load(in_file)))
        return 0;
    if (!TEST_true(PKCS12_parse(p12, in_pass, &key, &cert, &ca)))
        goto err;
    PKCS12_free(p12);
    p12 = NULL;

    if (key == NULL && cert == NULL && ca == NULL) {
        ret = 1;
        goto err;
    }

    if (!TEST_ptr(p12 = PKCS12_create_ex2("pass", NULL, key, cert, ca,
                      NID_undef, NID_undef, 0, -1, 0,
                      testctx, NULL, NULL, NULL)))
        goto err;
    ret = TEST_true(PKCS12_set_pbmac1_pbkdf2(p12, "pass", -1, NULL, 0, 0, NULL, NULL));
err:
    PKCS12_free(p12);
    EVP_PKEY_free(key);
    X509_free(cert);
    OSSL_STACK_OF_X509_free(ca);
    return ret;
}

static int test_PKCS12_set_pbmac1_pbkdf2_invalid_saltlen(void)
{
    int ret = 0;
    unsigned char salt[8] = { 0 };
    EVP_PKEY *key = NULL;
    X509 *cert = NULL;
    STACK_OF(X509) *ca = NULL;
    PKCS12 *p12 = NULL;

    if (mismatched_key_pass)
        return TEST_skip("not applicable with mismatched key password");

    if (!TEST_ptr(p12 = PKCS12_load(in_file)))
        return 0;
    if (!TEST_true(PKCS12_parse(p12, in_pass, &key, &cert, &ca)))
        goto err;
    PKCS12_free(p12);
    p12 = NULL;

    if (key == NULL && cert == NULL && ca == NULL) {
        ret = 1;
        goto err;
    }

    if (!TEST_ptr(p12 = PKCS12_create_ex2("pass", NULL, key, cert, ca,
                      NID_undef, NID_undef, 0, -1, 0,
                      testctx, NULL, NULL, NULL)))
        goto err;
    ret = TEST_false(PKCS12_set_pbmac1_pbkdf2(p12, "pass", -1,
        salt, -1, 0, NULL, NULL));
err:
    PKCS12_free(p12);
    EVP_PKEY_free(key);
    X509_free(cert);
    OSSL_STACK_OF_X509_free(ca);
    return ret;
}

static int test_parse_cert_placement(int idx)
{
    int ret = 0, i, pos = 0;
    int want_key = (idx >> 2) & 1;
    int want_cert = (idx >> 1) & 1;
    int want_ca = idx & 1;
    int selected = want_key && want_cert ? 1 : -1;
    PKCS12 *p12 = NULL;
    EVP_PKEY *key = NULL, *exp_key = NULL;
    X509 *cert = NULL, *exp_cert = NULL;
    X509 *ordered[3];
    STACK_OF(X509) *ca = NULL, *exp_ca = NULL, *all = NULL;

    if (expected_key_file == NULL && expected_cert_file == NULL
        && expected_ca_file == NULL)
        return 1;

    if (!TEST_ptr(exp_key = load_pkey_pem(expected_key_file, testctx))
        || !TEST_ptr(exp_cert = load_cert_pem(expected_cert_file, testctx))
        || !TEST_ptr(exp_ca = load_certs_pem(expected_ca_file))
        || !TEST_int_eq(sk_X509_num(exp_ca), 2)
        || !TEST_int_ne(X509_cmp(exp_cert, sk_X509_value(exp_ca, 0)), 0)
        || !TEST_ptr(all = sk_X509_new_null()))
        goto err;

    /* extra_certs.pem contains the second match, then the unrelated cert. */
    ordered[0] = sk_X509_value(exp_ca, 1);
    ordered[1] = exp_cert;
    ordered[2] = sk_X509_value(exp_ca, 0);
    for (i = 0; i < (int)OSSL_NELEM(ordered); i++) {
        if (!TEST_int_gt(sk_X509_push(all, ordered[i]), 0))
            goto err;
    }

    /* Passing all certificates through ca preserves the chosen order. */
    p12 = PKCS12_create_ex("", NULL, exp_key, NULL, all,
        NID_undef, NID_undef, 0, -1, 0, testctx, "provider=default");
    if (!TEST_ptr(p12)
        || !TEST_true(PKCS12_parse(p12, "",
            want_key ? &key : NULL,
            want_cert ? &cert : NULL,
            want_ca ? &ca : NULL)))
        goto err;

    if (want_key
        && (!TEST_ptr(key) || !TEST_int_eq(EVP_PKEY_eq(key, exp_key), 1)))
        goto err;

    if (want_cert) {
        if (selected >= 0) {
            if (!TEST_ptr(cert)
                || !TEST_int_eq(X509_cmp(cert, exp_cert), 0))
                goto err;
        } else if (!TEST_ptr_null(cert)) {
            goto err;
        }
    }

    if (want_ca) {
        if (!TEST_ptr(ca)
            || !TEST_int_eq(sk_X509_num(ca), selected >= 0 ? 2 : 3))
            goto err;
        for (i = 0; i < (int)OSSL_NELEM(ordered); i++) {
            if (i == selected)
                continue;
            if (!TEST_int_eq(X509_cmp(sk_X509_value(ca, pos), ordered[i]), 0)) {
                TEST_info("CA cert mismatch at index %d", pos);
                goto err;
            }
            pos++;
        }
    }

    ret = 1;
err:
    if (!ret)
        TEST_info("failed placement combination %d", idx);
    PKCS12_free(p12);
    EVP_PKEY_free(key);
    EVP_PKEY_free(exp_key);
    X509_free(cert);
    X509_free(exp_cert);
    OSSL_STACK_OF_X509_free(ca);
    OSSL_STACK_OF_X509_free(exp_ca);
    sk_X509_free(all);
    return ret;
}

/*
 * Load a pre-built PKCS#12 whose MAC and cert use one password but whose
 * private key is encrypted with a different one.  Parsing without requesting
 * the key must succeed (cert lands in the CA stack); requesting it must fail.
 */
static int test_parse_mismatched_key_password(void)
{
    int ret = 0;
    PKCS12 *p12 = NULL;
    EVP_PKEY *key = NULL;
    X509 *cert = NULL;
    STACK_OF(X509) *ca = NULL;

    if (in_file == NULL || !mismatched_key_pass)
        return 1;

    p12 = PKCS12_load(in_file);
    if (!TEST_ptr(p12))
        goto err;

    /* Omitting the key pointer succeeds; cert lands in the CA stack */
    if (!TEST_true(PKCS12_parse(p12, in_pass, NULL, NULL, &ca)))
        goto err;
    if (!TEST_ptr(ca) || !TEST_int_eq(sk_X509_num(ca), 1))
        goto err;
    OSSL_STACK_OF_X509_free(ca);
    ca = NULL;

    /* Requesting the key fails: wrong password for the shrouded key bag */
    ERR_set_mark();
    if (!TEST_false(PKCS12_parse(p12, in_pass, &key, &cert, &ca)))
        goto err;
    ERR_pop_to_mark();

    ret = 1;
err:
    PKCS12_free(p12);
    EVP_PKEY_free(key);
    X509_free(cert);
    OSSL_STACK_OF_X509_free(ca);
    return ret;
}

/* (INT_MAX - 2) / 2 is the largest asclen that does not overflow asclen * 2 + 2. */
static int test_asc2uni_overflow(void)
{
    unsigned char *result = NULL;
    int unilen = 0;
    int ret = 0;

    result = OPENSSL_asc2uni("A", (INT_MAX - 2) / 2 + 1, &result, &unilen);
    if (!TEST_ptr_null(result))
        goto err;

    result = OPENSSL_asc2uni("A", (INT_MAX - 2) / 2 + 2, &result, &unilen);
    if (!TEST_ptr_null(result))
        goto err;

    result = OPENSSL_asc2uni("A", INT_MAX, &result, &unilen);
    if (!TEST_ptr_null(result))
        goto err;

    result = OPENSSL_asc2uni("", 0, &result, &unilen);
    if (!TEST_ptr(result))
        goto err;
    if (!TEST_int_eq(unilen, 2))
        goto err;

    ret = 1;
err:
    OPENSSL_free(result);
    return ret;
}

static int test_asc2uni_outputs(void)
{
    unsigned char *result = NULL;
    unsigned char *out = (unsigned char *)0x1;
    int unilen = -12345;
    int ret = 0;

    result = OPENSSL_asc2uni("A", INT_MAX, &out, &unilen);
    if (!TEST_ptr_null(result))
        goto err;
    if (!TEST_ptr_eq(out, (unsigned char *)0x1))
        goto err;
    if (!TEST_int_eq(unilen, -12345))
        goto err;

    result = OPENSSL_asc2uni("", 0, &result, &unilen);
    if (!TEST_ptr(result))
        goto err;
    if (!TEST_int_eq(unilen, 2))
        goto err;
    if (!TEST_mem_eq(result, 2, "\0\0", 2))
        goto err;

    ret = 1;
err:
    OPENSSL_free(result);
    return ret;
}

static int test_asc2uni_strlen(void)
{
    static const unsigned char expected[] = { 0x00, 0x41, 0x00, 0x42, 0x00, 0x00 };
    unsigned char *result = NULL;
    int unilen = 0;
    int ret = 0;

    result = OPENSSL_asc2uni("AB", -1, &result, &unilen);
    if (!TEST_ptr(result))
        goto err;
    if (!TEST_int_eq(unilen, 6))
        goto err;
    if (!TEST_mem_eq(result, 6, expected, sizeof(expected)))
        goto err;

    ret = 1;
err:
    OPENSSL_free(result);
    return ret;
}

/*
 * A BMPString of that size (about 2 GB) is too large to allocate in a test, so
 * this checks the arithmetic through the safe_math helpers instead.
 */
static int test_safe_math_asc2uni_boundary(void)
{
    int err = 0;
    int ulen;
    int max_valid = (INT_MAX - 2) / 2;

    ulen = safe_add_int(safe_mul_int(max_valid, 2, &err), 2, &err);
    if (!TEST_false(err))
        return 0;
    if (!TEST_int_eq(ulen, max_valid * 2 + 2))
        return 0;

    err = 0;
    ulen = safe_add_int(safe_mul_int(max_valid + 1, 2, &err), 2, &err);
    return TEST_true(err);
}

static int check_authsafe(const PKCS12_AUTHSAFE *authsafe, int nid,
    const char *pass, const unsigned char *secret, int secret_len)
{
    STACK_OF(PKCS12_SAFEBAG) *bags = NULL;
    const PKCS12_SAFEBAG *bag;
    const ASN1_TYPE *obj;
    int ret = 0;

    if (!TEST_int_eq(PKCS12_AUTHSAFE_get_type(authsafe), nid)
        || !TEST_ptr(bags = PKCS12_AUTHSAFE_get1_bags(authsafe, pass, -1,
                         testctx, NULL))
        || !TEST_int_eq(sk_PKCS12_SAFEBAG_num(bags), 1)
        || !TEST_ptr(bag = sk_PKCS12_SAFEBAG_value(bags, 0))
        || !TEST_int_eq(PKCS12_SAFEBAG_get_nid(bag), NID_secretBag)
        || !TEST_ptr(obj = PKCS12_SAFEBAG_get0_bag_obj(bag))
        || !TEST_int_eq(obj->type, V_ASN1_OCTET_STRING)
        || !TEST_mem_eq(ASN1_STRING_get0_data(obj->value.octet_string),
            ASN1_STRING_get_length(obj->value.octet_string),
            secret, secret_len))
        goto err;
    ret = 1;
err:
    sk_PKCS12_SAFEBAG_pop_free(bags, PKCS12_SAFEBAG_free);
    return ret;
}

static int test_authsafes(void)
{
    static const unsigned char secret[] = "authsafe secret";
    static const unsigned char salt[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
    STACK_OF(PKCS12_SAFEBAG) *bags = NULL, *got = NULL;
    STACK_OF(PKCS12_AUTHSAFE) *authsafes = NULL, *decoded = NULL;
    STACK_OF(PKCS12_AUTHSAFE) *copied = NULL;
    PKCS12_AUTHSAFE *authsafe = NULL;
    PKCS12 *p12 = NULL, *p12dec = NULL, *p12copy = NULL;
    const X509_ALGOR *alg;
    unsigned char *der = NULL;
    const unsigned char *p;
    int der_len, ret = 0;

    if (!TEST_ptr(PKCS12_add_secret(&bags, NID_pkcs7_data, secret,
            sizeof(secret)))
        || !TEST_true(PKCS12_add_authsafe(&authsafes, bags, -1, 0, NULL,
            testctx, NULL))
        || !TEST_true(PKCS12_add_authsafe(&authsafes, bags, NID_aes_256_cbc,
            0, "pass", testctx, NULL))
        || !TEST_ptr(authsafe = PKCS12_AUTHSAFE_new_data(bags))
        || !TEST_int_gt(sk_PKCS12_AUTHSAFE_push(authsafes, authsafe), 0))
        goto err;
    authsafe = NULL;
    if (!TEST_ptr(authsafe = PKCS12_AUTHSAFE_new_encrypted(NID_aes_128_cbc,
                      "pass", 4, salt, sizeof(salt), 0, bags, testctx, NULL))
        || !TEST_int_gt(sk_PKCS12_AUTHSAFE_push(authsafes, authsafe), 0))
        goto err;
    authsafe = NULL;

    if (!TEST_ptr(p12 = PKCS12_add_authsafes(authsafes, 0, testctx, NULL))
        || !TEST_true(PKCS12_set_mac(p12, "pass", -1, NULL, 0, 0, NULL))
        || !TEST_int_gt(der_len = i2d_PKCS12(p12, &der), 0))
        goto err;

    p = der;
    if (!TEST_ptr(p12dec = PKCS12_init_ex(NID_pkcs7_data, testctx, NULL))
        || !TEST_ptr(d2i_PKCS12(&p12dec, &p, der_len))
        || !TEST_true(PKCS12_verify_mac(p12dec, "pass", -1))
        || !TEST_ptr(decoded = PKCS12_get1_authsafes(p12dec))
        || !TEST_int_eq(sk_PKCS12_AUTHSAFE_num(decoded), 4)
        || !check_authsafe(sk_PKCS12_AUTHSAFE_value(decoded, 0),
            NID_pkcs7_data, NULL, secret, sizeof(secret))
        || !check_authsafe(sk_PKCS12_AUTHSAFE_value(decoded, 1),
            NID_pkcs7_encrypted, "pass", secret, sizeof(secret))
        || !check_authsafe(sk_PKCS12_AUTHSAFE_value(decoded, 2),
            NID_pkcs7_data, NULL, secret, sizeof(secret))
        || !check_authsafe(sk_PKCS12_AUTHSAFE_value(decoded, 3),
            NID_pkcs7_encrypted, "pass", secret, sizeof(secret)))
        goto err;

    if (!TEST_ptr_null(PKCS12_AUTHSAFE_get0_alg(sk_PKCS12_AUTHSAFE_value(decoded, 0)))
        || !TEST_ptr(alg = PKCS12_AUTHSAFE_get0_alg(sk_PKCS12_AUTHSAFE_value(decoded, 1)))
        || !TEST_int_eq(OBJ_obj2nid(alg->algorithm), NID_pbes2))
        goto err;

    ERR_set_mark();
    if (!TEST_ptr_null(got = PKCS12_AUTHSAFE_get1_bags(sk_PKCS12_AUTHSAFE_value(decoded, 1),
                           "wrong", -1, testctx, NULL))) {
        ERR_pop_to_mark();
        goto err;
    }
    ERR_pop_to_mark();

    /* Encrypted authsafes copy to another PKCS12 without decryption. */
    if (!TEST_ptr(p12copy = PKCS12_init_ex(NID_pkcs7_data, testctx, NULL))
        || !TEST_true(PKCS12_set1_authsafes(p12copy, decoded))
        || !TEST_ptr(copied = PKCS12_get1_authsafes(p12copy))
        || !TEST_int_eq(sk_PKCS12_AUTHSAFE_num(copied), 4)
        || !check_authsafe(sk_PKCS12_AUTHSAFE_value(copied, 3),
            NID_pkcs7_encrypted, "pass", secret, sizeof(secret)))
        goto err;

    ret = 1;
err:
    sk_PKCS12_SAFEBAG_pop_free(got, PKCS12_SAFEBAG_free);
    sk_PKCS12_SAFEBAG_pop_free(bags, PKCS12_SAFEBAG_free);
    PKCS12_AUTHSAFE_free(authsafe);
    sk_PKCS12_AUTHSAFE_pop_free(authsafes, PKCS12_AUTHSAFE_free);
    sk_PKCS12_AUTHSAFE_pop_free(decoded, PKCS12_AUTHSAFE_free);
    sk_PKCS12_AUTHSAFE_pop_free(copied, PKCS12_AUTHSAFE_free);
    OPENSSL_free(der);
    PKCS12_free(p12copy);
    PKCS12_free(p12dec);
    PKCS12_free(p12);
    return ret;
}

int setup_tests(void)
{
    OPTION_CHOICE o;

    while ((o = opt_next()) != OPT_EOF) {
        switch (o) {
        case OPT_IN_FILE:
            in_file = opt_arg();
            break;
        case OPT_IN_PASS:
            in_pass = opt_arg();
            break;
        case OPT_LEGACY:
            break;
        case OPT_IN_HAS_KEY:
            has_key = opt_int_arg();
            break;
        case OPT_IN_HAS_CERT:
            has_cert = opt_int_arg();
            break;
        case OPT_IN_HAS_CA:
            has_ca = opt_int_arg();
            break;
        case OPT_CA_COUNT:
            expected_ca_count = opt_int_arg();
            break;
        case OPT_EXPECTED_CERT:
            expected_cert_file = opt_arg();
            break;
        case OPT_EXPECTED_CA:
            expected_ca_file = opt_arg();
            break;
        case OPT_EXPECTED_KEY:
            expected_key_file = opt_arg();
            break;
        case OPT_MISMATCHED_P12:
            mismatched_key_pass = 1;
            break;
        case OPT_IN_NUM_SKEYS:
            num_skeys = opt_int_arg();
            break;
        case OPT_BAD_VERSION:
            version_pass = 0;
            break;
        case OPT_TEST_CASES:
            break;
        default:
            return 0;
        }
    }

    if (!test_get_libctx(&testctx, &nullprov, NULL, NULL, NULL)) {
        OSSL_LIB_CTX_free(testctx);
        testctx = NULL;
        return 0;
    }

    ADD_TEST(pkcs12_check_version_test);
    if (version_pass) {
        ADD_TEST(test_null_args);
        ADD_TEST(pkcs12_parse_test);
        ADD_ALL_TESTS(test_parse_combinations, 8);
        ADD_ALL_TESTS(test_parse_cert_placement, 8);
        ADD_TEST(test_parse_mismatched_key_password);
        ADD_MFAIL_NO_CHECK_TEST(pkcs12_parse_mfail_test);
        ADD_MFAIL_NO_CHECK_TEST(pkcs12_parse_existing_ca_mfail_test);
        ADD_ALL_TESTS(pkcs12_create_ex2_test, 3);
        ADD_TEST(test_PKCS12_set_pbmac1_pbkdf2_saltlen_zero);
        ADD_TEST(test_PKCS12_set_pbmac1_pbkdf2_invalid_saltlen);
        ADD_TEST(test_parse_ex_skey);
        ADD_ALL_TESTS(test_parse_ex_libctx, 2);
        ADD_ALL_TESTS(test_parse_ex_skey_libctx, 4);
        ADD_TEST(test_asc2uni_overflow);
        ADD_TEST(test_asc2uni_outputs);
        ADD_TEST(test_asc2uni_strlen);
        ADD_TEST(test_safe_math_asc2uni_boundary);
        ADD_TEST(test_authsafes);
    }
    return 1;
}

void cleanup_tests(void)
{
    OSSL_LIB_CTX_free(testctx);
    OSSL_PROVIDER_unload(nullprov);
}
