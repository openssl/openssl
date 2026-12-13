/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include <string.h>
#include <openssl/core_dispatch.h>
#include <openssl/provider.h>
#include "testutil.h"
#include "internal/nelem.h"

/* Test that calling EVP_CipherUpdate() twice fails for AES_WRAP_PAD */
static int aeswrap_multi_update_fail_test(void)
{
    int ret = 0;
    EVP_CIPHER_CTX *ctx = NULL;
    EVP_CIPHER *cipher = NULL;
    uint8_t in[32] = { 0 }; /* multiple of 8 */
    uint8_t out[64];
    int outlen = sizeof(in) + 8;
    uint8_t key[32] = { 0 };

    if (!TEST_ptr(ctx = EVP_CIPHER_CTX_new())
        || !TEST_ptr(cipher = EVP_CIPHER_fetch(NULL, "AES-256-WRAP-PAD", NULL))
        || !TEST_int_eq(EVP_CipherInit_ex2(ctx, cipher, key, NULL, 1, NULL), 1)
        || !TEST_int_eq(EVP_CipherUpdate(ctx, out, &outlen, in, sizeof(in)), 1)
        || !TEST_int_eq(EVP_CipherUpdate(ctx, out, &outlen, in, sizeof(in)), 0))
        goto err;
    ret = 1;
err:
    EVP_CIPHER_free(cipher);
    EVP_CIPHER_CTX_free(ctx);
    return ret;
}

/* Test that an invalid input size fails when padding is not enabled */
static int aeswrap_input_size_fail_test(void)
{
    int ret = 0;
    EVP_CIPHER_CTX *ctx = NULL;
    EVP_CIPHER *cipher = NULL;
    uint8_t in[32] = { 0 }; /* multiple of 8 */
    uint8_t out[64];
    int outlen = sizeof(in) + 8;
    uint8_t key[32] = { 0 };

    if (!TEST_ptr(ctx = EVP_CIPHER_CTX_new())
        || !TEST_ptr(cipher = EVP_CIPHER_fetch(NULL, "AES-256-WRAP", NULL))
        || !TEST_int_eq(EVP_CipherInit_ex2(ctx, cipher, key, NULL, 1, NULL), 1)
        || !TEST_int_eq(EVP_CipherUpdate(ctx, out, &outlen, in, 7), 0))
        goto err;
    ret = 1;
err:
    EVP_CIPHER_free(cipher);
    EVP_CIPHER_CTX_free(ctx);
    return ret;
}

static const char *aeswrap_null_key_ciphers[] = {
    "AES-256-WRAP", "AES-256-WRAP-PAD", "AES-256-WRAP-INV"
};

/* Test that EVP_CipherUpdate fails after EVP_CipherInit_ex2 with NULL key */
static int aeswrap_null_key_init_fail_test(int idx)
{
    int ret = 0;
    EVP_CIPHER_CTX *ctx = NULL;
    EVP_CIPHER *cipher = NULL;
    uint8_t in[32] = { 0 };
    uint8_t out[64];
    int outlen = sizeof(in) + 8;

    if (!TEST_ptr(ctx = EVP_CIPHER_CTX_new())
        || !TEST_ptr(cipher = EVP_CIPHER_fetch(NULL, aeswrap_null_key_ciphers[idx], NULL))
        || !TEST_int_eq(EVP_CipherInit_ex2(ctx, cipher, NULL, NULL, 1, NULL), 1)
        || !TEST_int_eq(EVP_CipherUpdate(ctx, out, &outlen, in, sizeof(in)), 0))
        goto err;
    ret = 1;
err:
    EVP_CIPHER_free(cipher);
    EVP_CIPHER_CTX_free(ctx);
    return ret;
}

#define GUARD_BYTE 0x7f
#define GUARD_LEN 8

/*
 * Wrap with one ICV, unwrap with a different ICV so the AIV check fails.
 * The output buffer has guard bytes to detect buffer overwriting on error.
 */
static int aeswrap_unwrap_pad_overflow_test(int plaintext_len)
{
    int ret = 0;
    EVP_CIPHER_CTX *ctx = NULL;
    EVP_CIPHER *cipher = NULL;
    static const unsigned char aeswrap_test_key[16] = { 0 };
    unsigned char plaintext[16] = { 0 }, ciphertext[40], expected[24] = { 0 };
    int ct_len = 0, tmplen = 0;
    size_t out_len;
    unsigned char *out = NULL;
    static const unsigned char wrap_icv[4] = { 0xA6, 0x59, 0x59, 0xA7 };
    static const unsigned char unwrap_icv[4] = { 0xA6, 0x59, 0x59, 0xA6 };

    if (!TEST_ptr(ctx = EVP_CIPHER_CTX_new())
        || !TEST_ptr(cipher = EVP_CIPHER_fetch(NULL, "AES-128-WRAP-PAD", NULL)))
        goto err;

    if (!TEST_int_eq(EVP_CipherInit_ex2(ctx, cipher, aeswrap_test_key,
                         wrap_icv, 1, NULL),
            1)
        || !TEST_int_eq(EVP_CipherUpdate(ctx, ciphertext, &ct_len,
                            plaintext, plaintext_len),
            1)
        || !TEST_int_gt(ct_len, GUARD_LEN))
        goto err;

    out_len = (size_t)(ct_len - 8);
    if (!TEST_ptr(out = OPENSSL_malloc(out_len + GUARD_LEN)))
        goto err;
    memset(out, GUARD_BYTE, out_len + GUARD_LEN);

    if (!TEST_int_eq(EVP_CipherInit_ex2(ctx, cipher, aeswrap_test_key,
                         unwrap_icv, 0, NULL),
            1)
        || !TEST_int_eq(EVP_CipherUpdate(ctx, out, &tmplen,
                            ciphertext, ct_len),
            0))
        goto err;

    /* output area cleansed to zero, guard bytes untouched */
    memset(expected + out_len, GUARD_BYTE, GUARD_LEN);
    if (!TEST_mem_eq(out, out_len + GUARD_LEN, expected, out_len + GUARD_LEN))
        goto err;

    ret = 1;
err:
    OPENSSL_free(out);
    EVP_CIPHER_free(cipher);
    EVP_CIPHER_CTX_free(ctx);
    return ret;
}

/* 1 byte plaintext -> 16-byte ciphertext */
static int aeswrap_unwrap_pad_n1_overflow_test(void)
{
    return aeswrap_unwrap_pad_overflow_test(1);
}

/* 16 bytes plaintext -> 24-byte ciphertext */
static int aeswrap_unwrap_pad_n2_overflow_test(void)
{
    return aeswrap_unwrap_pad_overflow_test(16);
}

static const struct {
    const char *name;
    size_t inl;
    size_t outl;
} wrap_size_tests[] = {
    { "AES-128-WRAP", 16, 24 },
    { "AES-128-WRAP-PAD", 16, 24 },
    { "AES-128-WRAP-PAD", 20, 32 },
#ifndef OPENSSL_NO_DES
    { "DES3-WRAP", 16, 32 },
#endif
};

/* Wrap inl bytes with the provider update function into a buffer of outsize bytes */
static int wrap_prov_update(EVP_CIPHER *cipher, const unsigned char *key, size_t inl, size_t outsize, size_t *outl)
{
    OSSL_PROVIDER *prov = (OSSL_PROVIDER *)EVP_CIPHER_get0_provider(cipher);
    const OSSL_ALGORITHM *algs, *alg;
    const OSSL_DISPATCH *f;
    OSSL_FUNC_cipher_newctx_fn *newctx = NULL;
    OSSL_FUNC_cipher_freectx_fn *freectx = NULL;
    OSSL_FUNC_cipher_encrypt_init_fn *einit = NULL;
    OSSL_FUNC_cipher_update_fn *update = NULL;
    const char *name = EVP_CIPHER_get0_name(cipher);
    size_t namelen = strlen(name);
    unsigned char in[32] = { 0 }, *out = NULL;
    void *ctx = NULL;
    int no_cache, ret = -1;

    if (!TEST_ptr(algs = OSSL_PROVIDER_query_operation(prov, OSSL_OP_CIPHER, &no_cache)))
        return -1;
    for (alg = algs; alg->algorithm_names != NULL; alg++)
        if (OPENSSL_strncasecmp(alg->algorithm_names, name, namelen) == 0
            && (alg->algorithm_names[namelen] == ':' || alg->algorithm_names[namelen] == '\0'))
            break;
    if (!TEST_ptr(alg->algorithm_names))
        goto err;
    for (f = alg->implementation; f->function_id != 0; f++) {
        if (f->function_id == OSSL_FUNC_CIPHER_NEWCTX)
            newctx = OSSL_FUNC_cipher_newctx(f);
        else if (f->function_id == OSSL_FUNC_CIPHER_FREECTX)
            freectx = OSSL_FUNC_cipher_freectx(f);
        else if (f->function_id == OSSL_FUNC_CIPHER_ENCRYPT_INIT)
            einit = OSSL_FUNC_cipher_encrypt_init(f);
        else if (f->function_id == OSSL_FUNC_CIPHER_UPDATE)
            update = OSSL_FUNC_cipher_update(f);
    }
    if (!TEST_true(newctx != NULL && freectx != NULL && einit != NULL && update != NULL)
        || !TEST_size_t_le(inl, sizeof(in))
        /* Exact size, a write past the end is detected by ASan */
        || !TEST_ptr(out = OPENSSL_malloc(outsize))
        || !TEST_ptr(ctx = newctx(OSSL_PROVIDER_get0_provider_ctx(prov)))
        || !TEST_true(einit(ctx, key, EVP_CIPHER_get_key_length(cipher), NULL, 0, NULL)))
        goto err;

    ret = update(ctx, out, outl, outsize, in, inl);
err:
    if (ctx != NULL)
        freectx(ctx);
    OPENSSL_free(out);
    OSSL_PROVIDER_unquery_operation(prov, OSSL_OP_CIPHER, algs);
    return ret;
}

/*
 * The provider must reject an output buffer smaller than the wrapped output.
 * EVP_EncryptUpdate() and EVP_DecryptUpdate() must pass a large enough output size.
 */
static int aeswrap_output_size_test(int idx)
{
    size_t inl = wrap_size_tests[idx].inl, outl = wrap_size_tests[idx].outl, soutl = 0;
    EVP_CIPHER_CTX *ctx = NULL;
    EVP_CIPHER *cipher = NULL;
    unsigned char key[32] = { 0 }, in[32] = { 0 }, out[48], dec[48];
    int len = 0, declen = 0, ret = 0;

    if (!TEST_ptr(cipher = EVP_CIPHER_fetch(NULL, wrap_size_tests[idx].name, NULL))
        || !TEST_int_le(EVP_CIPHER_get_key_length(cipher), (int)sizeof(key))
        || !TEST_int_eq(wrap_prov_update(cipher, key, inl, outl - 1, &soutl), 0)
        || !TEST_int_eq(wrap_prov_update(cipher, key, inl, outl, &soutl), 1)
        || !TEST_size_t_eq(soutl, outl))
        goto err;

    if (!TEST_ptr(ctx = EVP_CIPHER_CTX_new())
        || !TEST_true(EVP_EncryptInit_ex2(ctx, cipher, key, NULL, NULL))
        || !TEST_true(EVP_EncryptUpdate(ctx, out, &len, in, (int)inl))
        || !TEST_size_t_eq((size_t)len, outl)
        || !TEST_true(EVP_DecryptInit_ex2(ctx, cipher, key, NULL, NULL))
        || !TEST_true(EVP_DecryptUpdate(ctx, dec, &declen, out, len))
        || !TEST_mem_eq(dec, declen, in, inl))
        goto err;

    ret = 1;
err:
    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_free(cipher);
    return ret;
}

int setup_tests(void)
{
    ADD_TEST(aeswrap_input_size_fail_test);
    ADD_TEST(aeswrap_multi_update_fail_test);
    ADD_ALL_TESTS(aeswrap_null_key_init_fail_test,
        OSSL_NELEM(aeswrap_null_key_ciphers));
    ADD_TEST(aeswrap_unwrap_pad_n1_overflow_test);
    ADD_TEST(aeswrap_unwrap_pad_n2_overflow_test);
    ADD_ALL_TESTS(aeswrap_output_size_test, OSSL_NELEM(wrap_size_tests));
    return 1;
}
