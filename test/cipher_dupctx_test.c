/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

/*
 * Test that EVP_CIPHER_CTX_copy correctly deep-copies the tlsmac buffer
 * to prevent double-free when both contexts are freed.
 * See https://github.com/openssl/openssl/issues/30548
 */

#include <string.h>
#include <openssl/evp.h>
#include <openssl/err.h>
#include <openssl/params.h>
#include <openssl/core_names.h>
#include <openssl/prov_ssl.h>
#include <openssl/provider.h>
#include "testutil.h"

static OSSL_LIB_CTX *libctx = NULL;
static OSSL_PROVIDER *defprov = NULL;
static OSSL_PROVIDER *legacyprov = NULL;

/* CBC ciphers whose dupctx must deep-copy tlsmac */
static const struct {
    const char *name;
    int legacy;
} cipher_list[] = {
    { "AES-128-CBC", 0 },
    { "AES-256-CBC", 0 },
#ifndef OPENSSL_NO_CAMELLIA
    { "CAMELLIA-128-CBC", 0 },
    { "CAMELLIA-256-CBC", 0 },
#endif
#ifndef OPENSSL_NO_ARIA
    { "ARIA-128-CBC", 0 },
    { "ARIA-256-CBC", 0 },
#endif
#ifndef OPENSSL_NO_SM4
    { "SM4-CBC", 0 },
#endif
#ifndef OPENSSL_NO_DES
    { "DES-EDE3-CBC", 0 },
    { "DES-CBC", 1 },
#endif
#ifndef OPENSSL_NO_CAST
    { "CAST5-CBC", 1 },
#endif
#ifndef OPENSSL_NO_BF
    { "BF-CBC", 1 },
#endif
#ifndef OPENSSL_NO_IDEA
    { "IDEA-CBC", 1 },
#endif
#ifndef OPENSSL_NO_SEED
    { "SEED-CBC", 1 },
#endif
};

static int get_tlsmac(EVP_CIPHER_CTX *ctx, void **mac, size_t *maclen)
{
    OSSL_PARAM params[2];

    *mac = NULL;
    params[0] = OSSL_PARAM_construct_octet_ptr(OSSL_CIPHER_PARAM_TLS_MAC,
        mac, 0);
    params[1] = OSSL_PARAM_construct_end();
    if (!EVP_CIPHER_CTX_get_params(ctx, params))
        return 0;
    *maclen = params[0].return_size;
    return 1;
}

/*
 * Test that duplicating a cipher context with a heap-allocated tlsmac
 * buffer does not cause a double-free when both contexts are freed.
 *
 * The tlsmac buffer is allocated during TLS CBC decryption via
 * ossl_cipher_tlsunpadblock -> ssl3_cbc_copy_mac -> OPENSSL_malloc.
 * Without the fix, the shallow copy in dupctx causes both the original
 * and duplicated context to share the same pointer, leading to a
 * double-free in ossl_cipher_generic_reset_ctx.
 */
static int test_dupctx_tlsmac(int idx)
{
    const char *name = cipher_list[idx].name;
    EVP_CIPHER_CTX *ctx = NULL, *dupctx = NULL;
    EVP_CIPHER *cipher = NULL;
    unsigned char key[32] = { 0 };
    unsigned char iv[16] = { 0 };
    unsigned char buf[64];
    int outl = 0;
    int ret = 0;
    unsigned int tls_ver = TLS1_VERSION;
    size_t mac_size = 20; /* SHA1 */
    OSSL_PARAM params[3];
    void *mac = NULL, *dupmac = NULL;
    size_t maclen = 0, dupmaclen = 0;
    int has_tlsmac_param;

    if (cipher_list[idx].legacy && legacyprov == NULL) {
        TEST_skip("legacy provider not available, skipping %s", name);
        return 1;
    }

    cipher = EVP_CIPHER_fetch(libctx, name, NULL);
    if (!TEST_ptr(cipher))
        goto err;

    ctx = EVP_CIPHER_CTX_new();
    if (!TEST_ptr(ctx))
        goto err;

    if (!TEST_true(EVP_DecryptInit_ex(ctx, cipher, NULL, key, iv)))
        goto err;

    /* Ciphers without TLS record support never allocate a tlsmac */
    if (OSSL_PARAM_locate_const(EVP_CIPHER_CTX_settable_params(ctx),
            OSSL_CIPHER_PARAM_TLS_VERSION)
        == NULL) {
        TEST_skip("%s has no TLS record support, skipping", name);
        ret = 1;
        goto err;
    }
    has_tlsmac_param = OSSL_PARAM_locate_const(EVP_CIPHER_CTX_gettable_params(ctx),
                           OSSL_CIPHER_PARAM_TLS_MAC)
        != NULL;

    /* Set TLS parameters to trigger tlsmac allocation */
    params[0] = OSSL_PARAM_construct_uint(OSSL_CIPHER_PARAM_TLS_VERSION,
        &tls_ver);
    params[1] = OSSL_PARAM_construct_size_t(OSSL_CIPHER_PARAM_TLS_MAC_SIZE,
        &mac_size);
    params[2] = OSSL_PARAM_construct_end();

    if (!TEST_true(EVP_CIPHER_CTX_set_params(ctx, params)))
        goto err;

    /*
     * Perform a decrypt update with enough data to trigger tlsmac
     * allocation. Buffer needs at least: block_size + mac_size + 1.
     * For AES-CBC: 16 + 20 + 1 = 37 minimum. Use 64 for safety.
     * Last byte is padding length (0 = 1 byte of padding).
     */
    memset(buf, 0, sizeof(buf));
    ERR_clear_error();
    if (!EVP_DecryptUpdate(ctx, buf, &outl, buf, sizeof(buf)))
        ERR_clear_error();

    /* The record must have left a heap-allocated MAC in the context */
    if (has_tlsmac_param
        && (!TEST_true(get_tlsmac(ctx, &mac, &maclen))
            || !TEST_ptr(mac)
            || !TEST_size_t_eq(maclen, mac_size)))
        goto err;

    /*
     * Duplicate the context. Before the fix, this created a shallow
     * copy that shared the tlsmac pointer.
     */
    dupctx = EVP_CIPHER_CTX_new();
    if (!TEST_ptr(dupctx))
        goto err;

    if (!TEST_true(EVP_CIPHER_CTX_copy(dupctx, ctx)))
        goto err;

    /*
     * The copy must own its own tlsmac buffer. If it shares the pointer,
     * freeing both contexts would double-free, so deliberately leak the
     * duplicate to report the failure instead of crashing the test run.
     * Ciphers that do not expose the tls-mac parameter rely on the
     * double-free being caught when both contexts are freed below.
     */
    if (has_tlsmac_param) {
        if (!TEST_true(get_tlsmac(dupctx, &dupmac, &dupmaclen))
            || !TEST_ptr(dupmac))
            goto err;
        if (!TEST_ptr_ne(dupmac, mac)) {
            dupctx = NULL;
            goto err;
        }
        if (!TEST_mem_eq(dupmac, dupmaclen, mac, maclen))
            goto err;
    }

    /*
     * Free both contexts. Without the fix, the second free triggers
     * a double-free on the shared tlsmac pointer.
     * With ASan enabled, this would be detected as "attempting double-free".
     */
    EVP_CIPHER_CTX_free(ctx);
    ctx = NULL;
    EVP_CIPHER_CTX_free(dupctx);
    dupctx = NULL;

    ret = 1;

err:
    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_CTX_free(dupctx);
    EVP_CIPHER_free(cipher);
    return ret;
}

int setup_tests(void)
{
    libctx = OSSL_LIB_CTX_new();
    if (!TEST_ptr(libctx))
        return 0;
    defprov = OSSL_PROVIDER_load(libctx, "default");
    if (!TEST_ptr(defprov))
        return 0;
    /* The legacy provider is optional; legacy ciphers are skipped without it */
    legacyprov = OSSL_PROVIDER_load(libctx, "legacy");

    ADD_ALL_TESTS(test_dupctx_tlsmac, OSSL_NELEM(cipher_list));
    return 1;
}

void cleanup_tests(void)
{
    OSSL_PROVIDER_unload(defprov);
    OSSL_PROVIDER_unload(legacyprov);
    OSSL_LIB_CTX_free(libctx);
}
