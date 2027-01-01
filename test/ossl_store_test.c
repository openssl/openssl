/*
 * Copyright 2020-2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

/* We need to use some deprecated APIs */
#define OPENSSL_SUPPRESS_DEPRECATED

#include <string.h>
#include <limits.h>
#include <openssl/store.h>
#include <openssl/ui.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <openssl/provider.h>
#include <openssl/x509.h>
#include <openssl/evp.h>
#include <openssl/bio.h>
#include "testutil.h"
#include "fake_storeprov.h"

#ifndef PATH_MAX
#if defined(_WIN32) && defined(_MAX_PATH)
#define PATH_MAX _MAX_PATH
#else
#define PATH_MAX 4096
#endif
#endif

typedef enum OPTION_choice {
    OPT_ERR = -1,
    OPT_EOF = 0,
    OPT_INPUTDIR,
    OPT_INFILE,
    OPT_SM2FILE,
    OPT_DATADIR,
    OPT_TEST_ENUM
} OPTION_CHOICE;

static const char *inputdir = NULL;
static const char *infile = NULL;
static const char *sm2file = NULL;
static const char *datadir = NULL;

static OSSL_LIB_CTX *fake_libctx = NULL;
static OSSL_PROVIDER *fake_prov = NULL;

static int test_store_open(void)
{
    int ret = 0;
    OSSL_STORE_CTX *sctx = NULL, *sctx2 = NULL;
    OSSL_STORE_SEARCH *search = NULL;
    UI_METHOD *ui_method = NULL;
    char *input = test_mk_file_path(inputdir, infile);

    ret = TEST_ptr(input)
        && TEST_ptr(search = OSSL_STORE_SEARCH_by_alias("nothing"))
        && TEST_ptr(ui_method = UI_create_method("DummyUI"))
        && TEST_ptr(sctx = OSSL_STORE_open_ex(input, NULL, NULL, ui_method,
                        NULL, NULL, NULL, NULL))
        && TEST_true(OSSL_STORE_supports_search(sctx, OSSL_STORE_SEARCH_BY_NAME))
        && TEST_false(OSSL_STORE_supports_search(sctx,
            OSSL_STORE_SEARCH_BY_KEY_FINGERPRINT))
        && TEST_false(OSSL_STORE_find(sctx, NULL))
        && TEST_true(OSSL_STORE_find(sctx, search))
        && TEST_ptr(sctx2 = OSSL_STORE_open(input, ui_method, NULL,
                        NULL, NULL));
    UI_destroy_method(ui_method);
    OSSL_STORE_SEARCH_free(search);
    OSSL_STORE_close(sctx);
    OSSL_STORE_close(sctx2);
    OPENSSL_free(input);
    return ret;
}

/* Running out of objects must not be flagged as a load error */
static int load_until_eof(OSSL_STORE_CTX *sctx, int expected)
{
    OSSL_STORE_INFO *info;
    int count = 0;

    while ((info = OSSL_STORE_load(sctx)) != NULL) {
        count++;
        OSSL_STORE_INFO_free(info);
    }
    return TEST_int_eq(count, expected)
        && TEST_true(OSSL_STORE_eof(sctx))
        && TEST_false(OSSL_STORE_error(sctx));
}

static int test_store_load_file_eof(void)
{
    OSSL_STORE_CTX *sctx = NULL;
    char *input = test_mk_file_path(inputdir, infile);
    int ret;

    ret = TEST_ptr(input)
        && TEST_ptr(sctx = OSSL_STORE_open(input, NULL, NULL, NULL, NULL))
        && load_until_eof(sctx, 1);
    OSSL_STORE_close(sctx);
    OPENSSL_free(input);
    return ret;
}

static int test_store_load_dir_eof(void)
{
    OSSL_STORE_CTX *sctx = NULL;
    OSSL_STORE_SEARCH *search = NULL;
    X509_NAME *name = NULL;
    int ret;

    /* No entry of the directory matches the name, so nothing is loaded */
    ret = TEST_ptr(name = X509_NAME_new())
        && TEST_true(X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
            (const unsigned char *)"nothing", -1, -1, 0))
        && TEST_ptr(search = OSSL_STORE_SEARCH_by_name(name))
        && TEST_ptr(sctx = OSSL_STORE_open(datadir, NULL, NULL, NULL, NULL))
        && TEST_true(OSSL_STORE_find(sctx, search))
        && load_until_eof(sctx, 0);
    OSSL_STORE_close(sctx);
    OSSL_STORE_SEARCH_free(search);
    X509_NAME_free(name);
    return ret;
}

/* An object that cannot be loaded is an error even at the end of the data */
static int test_store_load_bad_object_eof(void)
{
    static const char input[] = "-----BEGIN CERTIFICATE-----\nAAAA\n"
                                "-----END CERTIFICATE-----";
    OSSL_STORE_CTX *sctx = NULL;
    BIO *bio = NULL;
    int ret;

    ERR_clear_error();
    ret = TEST_ptr(bio = BIO_new_mem_buf(input, sizeof(input) - 1))
        && TEST_ptr(sctx = OSSL_STORE_attach(bio, "file", NULL, NULL, NULL,
                        NULL, NULL, NULL, NULL))
        && TEST_ptr_null(OSSL_STORE_load(sctx))
        && TEST_true(OSSL_STORE_eof(sctx))
        && TEST_true(OSSL_STORE_error(sctx))
        && TEST_ulong_ne(ERR_peek_error(), 0);
    ERR_clear_error();
    OSSL_STORE_close(sctx);
    BIO_free(bio);
    return ret;
}

#ifndef OPENSSL_NO_WINSTORE
/*
 * This is the one of the root certificate authorities from the
 * microsoft cert store.  We use it to extract the subject name
 * so that we can search for it in the store
 */
static const unsigned char mscert[] = {
    0x30, 0x82, 0x01, 0x3b, 0x30, 0x81, 0xee, 0xa0, 0x03, 0x02, 0x01, 0x02,
    0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x30, 0x81,
    0x88, 0x31, 0x0b, 0x30, 0x09, 0x06, 0x03, 0x55, 0x04, 0x06, 0x13, 0x02,
    0x55, 0x53, 0x31, 0x13, 0x30, 0x11, 0x06, 0x03, 0x55, 0x04, 0x08, 0x13,
    0x0a, 0x57, 0x61, 0x73, 0x68, 0x69, 0x6e, 0x67, 0x74, 0x6f, 0x6e, 0x31,
    0x10, 0x30, 0x0e, 0x06, 0x03, 0x55, 0x04, 0x07, 0x13, 0x07, 0x52, 0x65,
    0x64, 0x6d, 0x6f, 0x6e, 0x64, 0x31, 0x1e, 0x30, 0x1c, 0x06, 0x03, 0x55,
    0x04, 0x0a, 0x13, 0x15, 0x4d, 0x69, 0x63, 0x72, 0x6f, 0x73, 0x6f, 0x66,
    0x74, 0x20, 0x43, 0x6f, 0x72, 0x70, 0x6f, 0x72, 0x61, 0x74, 0x69, 0x6f,
    0x6e, 0x31, 0x32, 0x30, 0x30, 0x06, 0x03, 0x55, 0x04, 0x03, 0x13, 0x29,
    0x4d, 0x69, 0x63, 0x72, 0x6f, 0x73, 0x6f, 0x66, 0x74, 0x20, 0x52, 0x6f,
    0x6f, 0x74, 0x20, 0x43, 0x65, 0x72, 0x74, 0x69, 0x66, 0x69, 0x63, 0x61,
    0x74, 0x65, 0x20, 0x41, 0x75, 0x74, 0x68, 0x6f, 0x72, 0x69, 0x74, 0x79,
    0x20, 0x32, 0x30, 0x31, 0x31, 0x30, 0x20, 0x17, 0x0d, 0x32, 0x35, 0x30,
    0x34, 0x32, 0x39, 0x30, 0x35, 0x34, 0x33, 0x33, 0x30, 0x5a, 0x18, 0x0f,
    0x32, 0x31, 0x32, 0x35, 0x30, 0x34, 0x32, 0x39, 0x30, 0x35, 0x34, 0x33,
    0x33, 0x30, 0x5a, 0x30, 0x00, 0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b,
    0x65, 0x70, 0x03, 0x21, 0x00, 0x21, 0x86, 0x38, 0x28, 0x7d, 0xad, 0x35,
    0xad, 0xc3, 0x91, 0x07, 0x41, 0x65, 0x02, 0xe1, 0x72, 0x79, 0xf4, 0x0d,
    0xd5, 0xe2, 0xbb, 0xba, 0xd8, 0x81, 0x06, 0xad, 0xa0, 0x7b, 0x2a, 0x41,
    0x09, 0xa3, 0x02, 0x30, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70,
    0x03, 0x41, 0x00, 0x2e, 0xbb, 0xb9, 0x55, 0x59, 0x24, 0xb0, 0xdb, 0x18,
    0xd0, 0xb4, 0xa6, 0x8b, 0xa8, 0xbf, 0x4c, 0xbd, 0x83, 0x27, 0xe7, 0xc2,
    0xc8, 0x13, 0xc2, 0x81, 0xbe, 0xdf, 0x04, 0x7b, 0x09, 0x87, 0x08, 0x53,
    0x97, 0xd6, 0x7c, 0xb7, 0x6c, 0xa6, 0x78, 0x63, 0x3c, 0x27, 0x29, 0x81,
    0x85, 0xd0, 0x73, 0x92, 0x2d, 0x5c, 0x33, 0x8e, 0x88, 0x18, 0x9b, 0x1c,
    0xcf, 0xc3, 0x4a, 0xf0, 0x82, 0x05, 0x05
};
#define TEST_CERT_LEN 1521

static int test_store_open_winstore(void)
{
    int ret = 0;
    OSSL_STORE_CTX *sctx = NULL;
    OSSL_STORE_SEARCH *search = NULL;
    UI_METHOD *ui_method = NULL;
    OSSL_STORE_INFO *info = NULL;
    X509 *testcert = NULL;
    const unsigned char *certptr = mscert;

    /*
     * Test the winstore, by opening it, searching for the MS root certificate
     * and ensure that it was found.  Note that we have to search by
     * subject name, as winstore only allows searches by that method
     */
    ret = TEST_ptr(testcert = d2i_X509(NULL, &certptr, TEST_CERT_LEN))
        && TEST_ptr(search = OSSL_STORE_SEARCH_by_name(X509_get_issuer_name(testcert)))
        && TEST_ptr(ui_method = UI_create_method("DummyUI"))
        && TEST_ptr(sctx = OSSL_STORE_open_ex("org.openssl.winstore:", NULL,
                        NULL, ui_method, NULL, NULL,
                        NULL, NULL))
        && TEST_true(OSSL_STORE_find(sctx, search))
        && TEST_ptr(info = OSSL_STORE_load(sctx));
    UI_destroy_method(ui_method);
    OSSL_STORE_INFO_free(info);
    OSSL_STORE_SEARCH_free(search);
    OSSL_STORE_close(sctx);
    X509_free(testcert);
    return ret;
}
#endif

static int test_store_search_by_key_fingerprint_fail(void)
{
    int ret;
    OSSL_STORE_SEARCH *search = NULL;

    ret = TEST_ptr_null(search = OSSL_STORE_SEARCH_by_key_fingerprint(
                            EVP_sha256(), NULL, 0));
    OSSL_STORE_SEARCH_free(search);
    return ret;
}

static int get_params(const char *uri, const char *type)
{
    EVP_PKEY *pkey = NULL;
    OSSL_STORE_CTX *ctx = NULL;
    OSSL_STORE_INFO *info;
    int ret = 0;

    ctx = OSSL_STORE_open_ex(uri, NULL, NULL, NULL, NULL, NULL, NULL, NULL);
    if (!TEST_ptr(ctx))
        goto err;

    while (!OSSL_STORE_eof(ctx)
        && (info = OSSL_STORE_load(ctx)) != NULL
        && pkey == NULL) {
        if (OSSL_STORE_INFO_get_type(info) == OSSL_STORE_INFO_PARAMS) {
            pkey = OSSL_STORE_INFO_get1_PARAMS(info);
        }
        OSSL_STORE_INFO_free(info);
        info = NULL;
    }

    if (pkey != NULL)
        ret = EVP_PKEY_is_a(pkey, type);
    EVP_PKEY_free(pkey);

err:
    OSSL_STORE_close(ctx);
    return ret;
}

static int test_store_get_params(int idx)
{
    const char *type;
    const char *urifmt;
    char uri[PATH_MAX];

    switch (idx) {
#ifndef OPENSSL_NO_DH
    case 0:
        type = "DH";
        break;
    case 1:
        type = "DHX";
        break;
#else
    case 0:
    case 1:
        return 1;
#endif
    case 2:
#ifndef OPENSSL_NO_DSA
        type = "DSA";
        break;
#else
        return 1;
#endif
    default:
        TEST_error("Invalid test index");
        return 0;
    }

    urifmt = "%s/%s-params.pem";
#ifdef __VMS
    {
        char datadir_end = datadir[strlen(datadir) - 1];

        if (datadir_end == ':' || datadir_end == ']' || datadir_end == '>')
            urifmt = "%s%s-params.pem";
    }
#endif
    {
        int n = snprintf(uri, sizeof(uri), urifmt, datadir, type);

        if (!TEST_true(n > 0 && (size_t)n < sizeof(uri)))
            return 0;
    }

    TEST_info("Testing uri: %s", uri);
    if (!TEST_true(get_params(uri, type)))
        return 0;

    return 1;
}

/*
 * This test verifies that calling OSSL_STORE_ATTACH does not set an
 * "unregistered scheme" error when called.
 */
static int test_store_attach_unregistered_scheme(void)
{
    int ret;
    OSSL_STORE_CTX *store_ctx = NULL;
    OSSL_PROVIDER *provider = NULL;
    OSSL_LIB_CTX *libctx = NULL;
    BIO *bio = NULL;
    char *input = test_mk_file_path(inputdir, sm2file);

    ret = TEST_ptr(input)
        && TEST_ptr(libctx = OSSL_LIB_CTX_new())
        && TEST_ptr(provider = OSSL_PROVIDER_load(libctx, "default"))
        && TEST_ptr(bio = BIO_new_file(input, "r"))
        && TEST_ptr(store_ctx = OSSL_STORE_attach(bio, "file", libctx, NULL,
                        NULL, NULL, NULL, NULL, NULL))
        && TEST_int_ne(ERR_GET_LIB(ERR_peek_error()), ERR_LIB_OSSL_STORE)
        && TEST_int_ne(ERR_GET_REASON(ERR_peek_error()),
            OSSL_STORE_R_UNREGISTERED_SCHEME);

    BIO_free(bio);
    OSSL_STORE_close(store_ctx);
    OSSL_PROVIDER_unload(provider);
    OSSL_LIB_CTX_free(libctx);
    OPENSSL_free(input);
    return ret;
}

static int test_store_attach_load_mfail(void)
{
    const unsigned char input[] = { 0x30, 0x00 };
    BIO *bio = NULL;
    OSSL_STORE_CTX *store_ctx = NULL;
    OSSL_STORE_INFO *info = NULL;
    int ret = 0;

    if (!TEST_ptr(bio = BIO_new_mem_buf(input, sizeof(input))))
        goto err;

    MFAIL_start();
    store_ctx = OSSL_STORE_attach(bio, "file",
        NULL, NULL, NULL, NULL, NULL, NULL, NULL);
    if (store_ctx != NULL)
        info = OSSL_STORE_load(store_ctx);
    MFAIL_end();

    ret = 1;

err:
    OSSL_STORE_INFO_free(info);
    OSSL_STORE_close(store_ctx);
    BIO_free(bio);
    return ret;
}

static int test_store_attach_invalid_params(void)
{
    const unsigned char input[] = { 0 };
    char invalid_expect[] = "invalid";
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_STORE_PARAM_EXPECT, invalid_expect, 0),
        OSSL_PARAM_END
    };
    BIO *bio = NULL;
    int ret = 0;

    if (!TEST_ptr(bio = BIO_new_mem_buf(input, sizeof(input))))
        goto err;

    ret = TEST_ptr_null(OSSL_STORE_attach(bio, "file",
        NULL, NULL, NULL, NULL, params, NULL, NULL));

err:
    BIO_free(bio);
    return ret;
}

static int test_store_delete_null_uri(void)
{
    /* Passing NULL uri must return 0, not crash */
    return TEST_int_eq(OSSL_STORE_delete(NULL, NULL, NULL, NULL, NULL, NULL), 0);
}

static int test_fake_store_names(void)
{
    OSSL_STORE_CTX *sctx = NULL;
    OSSL_STORE_INFO *info = NULL;
    char *name = NULL, *desc = NULL;
    int ret = 0;

    /* The authority prefix (//) invalidates the implicit 'file' scheme */
    if (!TEST_ptr(sctx = OSSL_STORE_open_ex("fake://" FAKE_STORE_CMD_ONE_NAME,
                      fake_libctx, FAKE_STORE_FETCH_PROPS,
                      NULL, NULL, NULL, NULL, NULL))
        || !TEST_true(OSSL_STORE_expect(sctx, OSSL_STORE_INFO_NAME))
        || !TEST_ptr(info = OSSL_STORE_load(sctx)))
        goto err;

    if (!TEST_int_eq(OSSL_STORE_INFO_get_type(info), OSSL_STORE_INFO_NAME)
        || !TEST_str_eq(OSSL_STORE_INFO_get0_NAME(info), "name1")
        || !TEST_str_eq(OSSL_STORE_INFO_get0_NAME_description(info), "desc1")
        || !TEST_ptr(name = OSSL_STORE_INFO_get1_NAME(info))
        || !TEST_str_eq(name, "name1")
        || !TEST_ptr(desc = OSSL_STORE_INFO_get1_NAME_description(info))
        || !TEST_str_eq(desc, "desc1")
        || !TEST_ptr(OSSL_STORE_INFO_get0_data(OSSL_STORE_INFO_NAME, info))
        || !TEST_ptr_null(OSSL_STORE_INFO_get0_data(OSSL_STORE_INFO_CERT,
            info)))
        goto err;

    /* Wrong-type accessors must fail cleanly */
    if (!TEST_ptr_null(OSSL_STORE_INFO_get0_PARAMS(info))
        || !TEST_ptr_null(OSSL_STORE_INFO_get1_PARAMS(info))
        || !TEST_ptr_null(OSSL_STORE_INFO_get0_PUBKEY(info))
        || !TEST_ptr_null(OSSL_STORE_INFO_get1_PUBKEY(info))
        || !TEST_ptr_null(OSSL_STORE_INFO_get0_PKEY(info))
        || !TEST_ptr_null(OSSL_STORE_INFO_get1_PKEY(info))
        || !TEST_ptr_null(OSSL_STORE_INFO_get0_CERT(info))
        || !TEST_ptr_null(OSSL_STORE_INFO_get1_CERT(info))
        || !TEST_ptr_null(OSSL_STORE_INFO_get0_CRL(info))
        || !TEST_ptr_null(OSSL_STORE_INFO_get1_CRL(info))
        || !TEST_ptr_null(OSSL_STORE_INFO_get0_SKEY(info))
        || !TEST_ptr_null(OSSL_STORE_INFO_get1_SKEY(info)))
        goto err;

    if (!TEST_true(OSSL_STORE_eof(sctx))
        || !TEST_ptr_null(OSSL_STORE_load(sctx))
        || !TEST_false(OSSL_STORE_error(sctx)))
        goto err;

    ret = 1;
err:
    OPENSSL_free(name);
    OPENSSL_free(desc);
    OSSL_STORE_INFO_free(info);
    OSSL_STORE_close(sctx);
    return ret;
}

static int test_fake_store_open_ex(void)
{
    OSSL_STORE_CTX *sctx = NULL;
    OSSL_STORE_INFO *info = NULL;
    OSSL_PARAM params[2];
    int expect = OSSL_STORE_INFO_NAME;
    int ret = 0;

    params[0] = OSSL_PARAM_construct_int(OSSL_STORE_PARAM_EXPECT, &expect);
    params[1] = OSSL_PARAM_construct_end();

    fake_store_clear_state();
    if (!TEST_ptr(sctx = OSSL_STORE_open_ex(
                      FAKE_STORE_SCHEME_OPEN_EX ":" FAKE_STORE_CMD_ONE_NAME,
                      fake_libctx, FAKE_STORE_FETCH_PROPS, NULL, NULL,
                      params, NULL, NULL))
        || !TEST_true(fake_store_get_seen_params() & FAKE_STORE_SEEN_EXPECT)
        || !TEST_ptr(info = OSSL_STORE_load(sctx))
        || !TEST_str_eq(OSSL_STORE_INFO_get0_NAME(info), "name1"))
        goto err;

    /* Both open_ex() failure modes must result in a failed open */
    if (!TEST_ptr_null(OSSL_STORE_open_ex(
            FAKE_STORE_SCHEME_OPEN_EX ":" FAKE_STORE_CMD_OPEN_FAIL,
            fake_libctx, FAKE_STORE_FETCH_PROPS, NULL, NULL,
            params, NULL, NULL))
        || !TEST_ptr_null(OSSL_STORE_open_ex(
            FAKE_STORE_SCHEME_OPEN_EX ":" FAKE_STORE_CMD_PARAMS_FAIL,
            fake_libctx, FAKE_STORE_FETCH_PROPS, NULL, NULL,
            params, NULL, NULL)))
        goto err;

    ret = 1;
err:
    OSSL_STORE_INFO_free(info);
    OSSL_STORE_close(sctx);
    return ret;
}

static int test_fake_store_params(void)
{
    OSSL_STORE_CTX *sctx = NULL;
    OSSL_PARAM params[2];
    char propq[] = FAKE_STORE_FETCH_PROPS;
    int expect = OSSL_STORE_INFO_NAME;
    int ret = 0;

    /* Properties in params take precedence over the propq argument */
    params[0] = OSSL_PARAM_construct_utf8_string(OSSL_STORE_PARAM_PROPERTIES,
        propq, 0);
    params[1] = OSSL_PARAM_construct_end();
    fake_store_clear_state();
    if (!TEST_ptr(sctx = OSSL_STORE_open_ex(
                      FAKE_STORE_SCHEME ":" FAKE_STORE_CMD_ONE_NAME,
                      fake_libctx, FAKE_STORE_FETCH_PROPS, NULL, NULL,
                      params, NULL, NULL))
        || !TEST_true(fake_store_get_seen_params()
            & FAKE_STORE_SEEN_PROPERTIES))
        goto err;
    OSSL_STORE_close(sctx);
    sctx = NULL;

    /* A set_ctx_params failure at open time must make the open fail */
    params[0] = OSSL_PARAM_construct_int(OSSL_STORE_PARAM_EXPECT, &expect);
    if (!TEST_ptr_null(OSSL_STORE_open_ex(
            FAKE_STORE_SCHEME ":" FAKE_STORE_CMD_PARAMS_FAIL,
            fake_libctx, FAKE_STORE_FETCH_PROPS, NULL, NULL,
            params, NULL, NULL)))
        goto err;

    ret = 1;
err:
    OSSL_STORE_close(sctx);
    return ret;
}

static int test_fake_store_find(void)
{
    OSSL_STORE_CTX *sctx = NULL;
    OSSL_STORE_SEARCH *search = NULL;
    X509_NAME *nm = NULL;
    ASN1_INTEGER *serial = NULL;
    unsigned char fingerprint[32] = { 0 };
    const unsigned char *bytes = NULL;
    size_t len = 0;
    int ret = 0;

    if (!TEST_ptr(sctx = OSSL_STORE_open_ex(
                      FAKE_STORE_SCHEME ":" FAKE_STORE_CMD_ONE_NAME,
                      fake_libctx, FAKE_STORE_FETCH_PROPS,
                      NULL, NULL, NULL, NULL, NULL)))
        goto err;

    if (!TEST_true(OSSL_STORE_supports_search(sctx, OSSL_STORE_SEARCH_BY_NAME))
        || !TEST_true(OSSL_STORE_supports_search(sctx,
            OSSL_STORE_SEARCH_BY_ISSUER_SERIAL))
        || !TEST_true(OSSL_STORE_supports_search(sctx,
            OSSL_STORE_SEARCH_BY_KEY_FINGERPRINT))
        || !TEST_true(OSSL_STORE_supports_search(sctx,
            OSSL_STORE_SEARCH_BY_ALIAS)))
        goto err;

    if (!TEST_ptr(nm = X509_NAME_new())
        || !TEST_true(X509_NAME_add_entry_by_txt(nm, "CN", MBSTRING_ASC,
            (const unsigned char *)"fake", -1, -1, 0))
        || !TEST_ptr(serial = ASN1_INTEGER_new())
        || !TEST_true(ASN1_INTEGER_set(serial, 42)))
        goto err;

    fake_store_clear_state();
    if (!TEST_ptr(search = OSSL_STORE_SEARCH_by_name(nm))
        || !TEST_int_eq(OSSL_STORE_SEARCH_get_type(search),
            OSSL_STORE_SEARCH_BY_NAME)
        || !TEST_ptr_eq(OSSL_STORE_SEARCH_get0_name(search), nm)
        || !TEST_true(OSSL_STORE_find(sctx, search))
        || !TEST_true(fake_store_get_seen_params() & FAKE_STORE_SEEN_SUBJECT))
        goto err;
    OSSL_STORE_SEARCH_free(search);
    search = NULL;

    fake_store_clear_state();
    if (!TEST_ptr(search = OSSL_STORE_SEARCH_by_issuer_serial(nm, serial))
        || !TEST_int_eq(OSSL_STORE_SEARCH_get_type(search),
            OSSL_STORE_SEARCH_BY_ISSUER_SERIAL)
        || !TEST_ptr_eq(OSSL_STORE_SEARCH_get0_serial(search), serial)
        || !TEST_true(OSSL_STORE_find(sctx, search))
        || !TEST_true(fake_store_get_seen_params() & FAKE_STORE_SEEN_ISSUER)
        || !TEST_true(fake_store_get_seen_params() & FAKE_STORE_SEEN_SERIAL))
        goto err;
    OSSL_STORE_SEARCH_free(search);
    search = NULL;

    fake_store_clear_state();
    if (!TEST_ptr(search = OSSL_STORE_SEARCH_by_key_fingerprint(EVP_sha256(),
                      fingerprint, sizeof(fingerprint)))
        || !TEST_int_eq(OSSL_STORE_SEARCH_get_type(search),
            OSSL_STORE_SEARCH_BY_KEY_FINGERPRINT)
        || !TEST_ptr_eq(OSSL_STORE_SEARCH_get0_digest(search), EVP_sha256())
        || !TEST_ptr(bytes = OSSL_STORE_SEARCH_get0_bytes(search, &len))
        || !TEST_ptr_eq(bytes, fingerprint)
        || !TEST_size_t_eq(len, sizeof(fingerprint))
        || !TEST_true(OSSL_STORE_find(sctx, search))
        || !TEST_true(fake_store_get_seen_params() & FAKE_STORE_SEEN_DIGEST)
        || !TEST_true(fake_store_get_seen_params()
            & FAKE_STORE_SEEN_FINGERPRINT))
        goto err;
    OSSL_STORE_SEARCH_free(search);
    search = NULL;

    fake_store_clear_state();
    if (!TEST_ptr(search = OSSL_STORE_SEARCH_by_alias("myalias"))
        || !TEST_int_eq(OSSL_STORE_SEARCH_get_type(search),
            OSSL_STORE_SEARCH_BY_ALIAS)
        || !TEST_str_eq(OSSL_STORE_SEARCH_get0_string(search), "myalias")
        || !TEST_true(OSSL_STORE_find(sctx, search))
        || !TEST_true(fake_store_get_seen_params() & FAKE_STORE_SEEN_ALIAS))
        goto err;

    ret = 1;
err:
    OSSL_STORE_SEARCH_free(search);
    X509_NAME_free(nm);
    ASN1_INTEGER_free(serial);
    OSSL_STORE_close(sctx);
    return ret;
}

static int test_fake_store_loading_started(void)
{
    OSSL_STORE_CTX *sctx = NULL;
    OSSL_STORE_INFO *info = NULL;
    OSSL_STORE_SEARCH *search = NULL;
    int ret = 0;

    if (!TEST_ptr(sctx = OSSL_STORE_open_ex(
                      FAKE_STORE_SCHEME ":" FAKE_STORE_CMD_TWO_NAMES,
                      fake_libctx, FAKE_STORE_FETCH_PROPS,
                      NULL, NULL, NULL, NULL, NULL))
        || !TEST_false(OSSL_STORE_expect(NULL, OSSL_STORE_INFO_CERT))
        || !TEST_false(OSSL_STORE_expect(sctx, -1))
        || !TEST_false(OSSL_STORE_expect(sctx, OSSL_STORE_INFO_SKEY + 1))
        || !TEST_ptr(search = OSSL_STORE_SEARCH_by_alias("myalias")))
        goto err;

    /* Once loading has started, expect() and find() must fail */
    if (!TEST_ptr(info = OSSL_STORE_load(sctx))
        || !TEST_false(OSSL_STORE_expect(sctx, OSSL_STORE_INFO_NAME))
        || !TEST_false(OSSL_STORE_find(sctx, search)))
        goto err;

    ret = 1;
err:
    OSSL_STORE_SEARCH_free(search);
    OSSL_STORE_INFO_free(info);
    OSSL_STORE_close(sctx);
    return ret;
}

static OSSL_STORE_INFO *filter_name2(OSSL_STORE_INFO *info, void *arg)
{
    int *calls = arg;

    (*calls)++;
    if (strcmp(OSSL_STORE_INFO_get0_NAME(info), "name2") == 0) {
        OSSL_STORE_INFO_free(info);
        return NULL;
    }
    return info;
}

static int test_fake_store_post_process(void)
{
    OSSL_STORE_CTX *sctx = NULL;
    OSSL_STORE_INFO *info = NULL;
    int calls = 0;
    int ret = 0;

    if (!TEST_ptr(sctx = OSSL_STORE_open_ex(
                      FAKE_STORE_SCHEME ":" FAKE_STORE_CMD_TWO_NAMES,
                      fake_libctx, FAKE_STORE_FETCH_PROPS, NULL, NULL, NULL,
                      filter_name2, &calls))
        || !TEST_ptr(info = OSSL_STORE_load(sctx))
        || !TEST_str_eq(OSSL_STORE_INFO_get0_NAME(info), "name1")
        || !TEST_int_eq(calls, 2)
        || !TEST_true(OSSL_STORE_eof(sctx)))
        goto err;

    ret = 1;
err:
    OSSL_STORE_INFO_free(info);
    OSSL_STORE_close(sctx);
    return ret;
}

static int test_fake_store_attach(void)
{
    OSSL_STORE_CTX *sctx = NULL;
    OSSL_STORE_INFO *info = NULL;
    BIO *bio = NULL;
    OSSL_PARAM params[2];
    int expect = OSSL_STORE_INFO_NAME;
    int ret = 0;

    params[0] = OSSL_PARAM_construct_int(OSSL_STORE_PARAM_EXPECT, &expect);
    params[1] = OSSL_PARAM_construct_end();

    fake_store_clear_state();
    if (!TEST_ptr(bio = BIO_new(BIO_s_mem()))
        || !TEST_ptr(sctx = OSSL_STORE_attach(bio, FAKE_STORE_SCHEME,
                         fake_libctx, FAKE_STORE_FETCH_PROPS,
                         NULL, NULL, params, NULL, NULL))
        || !TEST_true(fake_store_get_seen_params() & FAKE_STORE_SEEN_EXPECT)
        || !TEST_true(fake_store_get_seen_params()
            & FAKE_STORE_SEEN_PROPERTIES)
        || !TEST_ptr(info = OSSL_STORE_load(sctx))
        || !TEST_str_eq(OSSL_STORE_INFO_get0_NAME(info), "name1"))
        goto err;

    ret = 1;
err:
    OSSL_STORE_INFO_free(info);
    OSSL_STORE_close(sctx);
    BIO_free(bio);
    return ret;
}

static int test_fake_store_delete(void)
{
    fake_store_clear_state();
    if (!TEST_int_eq(OSSL_STORE_delete(FAKE_STORE_SCHEME ":object",
                         fake_libctx, FAKE_STORE_FETCH_PROPS,
                         NULL, NULL, NULL),
            1)
        || !TEST_str_eq(fake_store_get0_last_deleted(),
            FAKE_STORE_SCHEME ":object"))
        return 0;

    /* The fake-ex loader has no delete support */
    return TEST_int_eq(OSSL_STORE_delete(FAKE_STORE_SCHEME_OPEN_EX ":object",
                           fake_libctx, FAKE_STORE_FETCH_PROPS,
                           NULL, NULL, NULL),
        0);
}

static int test_fake_store_skey_ref(void)
{
    OSSL_STORE_CTX *sctx = NULL;
    OSSL_STORE_INFO *info = NULL;
    EVP_SKEY *skey = NULL;
    EVP_SKEY *skey2 = NULL;
    int ret = 0;

    if (!TEST_ptr(sctx = OSSL_STORE_open_ex(
                      FAKE_STORE_SCHEME ":" FAKE_STORE_CMD_SKEY_REF,
                      fake_libctx, FAKE_STORE_FETCH_PROPS,
                      NULL, NULL, NULL, NULL, NULL))
        || !TEST_true(OSSL_STORE_expect(sctx, OSSL_STORE_INFO_SKEY))
        || !TEST_ptr(info = OSSL_STORE_load(sctx)))
        goto err;

    if (!TEST_int_eq(OSSL_STORE_INFO_get_type(info), OSSL_STORE_INFO_SKEY)
        || !TEST_ptr(skey = OSSL_STORE_INFO_get0_SKEY(info))
        || !TEST_ptr(skey2 = OSSL_STORE_INFO_get1_SKEY(info))
        || !TEST_ptr(OSSL_STORE_INFO_get0_data(OSSL_STORE_INFO_SKEY, info))
        || !TEST_ptr_null(OSSL_STORE_INFO_get0_PARAMS(info))
        || !TEST_ptr_null(OSSL_STORE_INFO_get1_PARAMS(info))
        || !TEST_ptr_null(OSSL_STORE_INFO_get0_PUBKEY(info))
        || !TEST_ptr_null(OSSL_STORE_INFO_get1_PUBKEY(info))
        || !TEST_ptr_null(OSSL_STORE_INFO_get0_PKEY(info))
        || !TEST_ptr_null(OSSL_STORE_INFO_get1_PKEY(info))
        || !TEST_ptr_null(OSSL_STORE_INFO_get0_CERT(info))
        || !TEST_ptr_null(OSSL_STORE_INFO_get1_CERT(info))
        || !TEST_ptr_null(OSSL_STORE_INFO_get0_CRL(info))
        || !TEST_ptr_null(OSSL_STORE_INFO_get1_CRL(info)))
        goto err;

    if (!TEST_true(OSSL_STORE_eof(sctx))
        || !TEST_ptr_null(OSSL_STORE_load(sctx))
        || !TEST_false(OSSL_STORE_error(sctx)))
        goto err;

    ret = 1;
err:
    EVP_SKEY_free(skey2);
    OSSL_STORE_INFO_free(info);
    OSSL_STORE_close(sctx);
    return ret;
}

#ifndef OPENSSL_NO_DEPRECATED_3_0
static int test_store_legacy_loader_free(void)
{
    OSSL_STORE_LOADER *loader = NULL;

    if (!TEST_ptr(loader = OSSL_STORE_LOADER_new(NULL, "legacyfree")))
        return 0;

    OSSL_STORE_LOADER_free(loader);
    return 1;
}
#endif

const OPTIONS *test_get_options(void)
{
    static const OPTIONS test_options[] = {
        OPT_TEST_OPTIONS_DEFAULT_USAGE,
        { "dir", OPT_INPUTDIR, '/' },
        { "in", OPT_INFILE, '<' },
        { "sm2", OPT_SM2FILE, '<' },
        { "data", OPT_DATADIR, 's' },
        { NULL }
    };
    return test_options;
}

int setup_tests(void)
{
    OPTION_CHOICE o;

    while ((o = opt_next()) != OPT_EOF) {
        switch (o) {
        case OPT_INPUTDIR:
            inputdir = opt_arg();
            break;
        case OPT_INFILE:
            infile = opt_arg();
            break;
        case OPT_SM2FILE:
            sm2file = opt_arg();
            break;
        case OPT_DATADIR:
            datadir = opt_arg();
            break;
        case OPT_TEST_CASES:
            break;
        default:
        case OPT_ERR:
            return 0;
        }
    }

    if (datadir == NULL) {
        TEST_error("No data directory specified");
        return 0;
    }
    if (inputdir == NULL) {
        TEST_error("No input directory specified");
        return 0;
    }

    if (!TEST_ptr(fake_libctx = OSSL_LIB_CTX_new())
        || !TEST_ptr(fake_prov = fake_store_start(fake_libctx)))
        return 0;

    if (infile != NULL) {
        ADD_TEST(test_store_open);
        ADD_TEST(test_store_load_file_eof);
    }
    ADD_TEST(test_store_load_dir_eof);
    ADD_TEST(test_store_load_bad_object_eof);
#ifndef OPENSSL_NO_WINSTORE
    ADD_TEST(test_store_open_winstore);
#endif
    ADD_TEST(test_store_search_by_key_fingerprint_fail);
    ADD_TEST(test_store_delete_null_uri);
    ADD_MFAIL_NO_CHECK_TEST(test_store_attach_load_mfail);
    ADD_TEST(test_store_attach_invalid_params);
    ADD_ALL_TESTS(test_store_get_params, 3);
    if (sm2file != NULL)
        ADD_TEST(test_store_attach_unregistered_scheme);
    ADD_TEST(test_fake_store_names);
    ADD_TEST(test_fake_store_open_ex);
    ADD_TEST(test_fake_store_params);
    ADD_TEST(test_fake_store_find);
    ADD_TEST(test_fake_store_loading_started);
    ADD_TEST(test_fake_store_post_process);
    ADD_TEST(test_fake_store_attach);
    ADD_TEST(test_fake_store_delete);
    ADD_TEST(test_fake_store_skey_ref);
#ifndef OPENSSL_NO_DEPRECATED_3_0
    ADD_TEST(test_store_legacy_loader_free);
#endif
    return 1;
}

void cleanup_tests(void)
{
    if (fake_prov != NULL)
        fake_store_finish(fake_prov);
    OSSL_LIB_CTX_free(fake_libctx);
}
