/*
 * Copyright 2023-2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/proverr.h>
#include <openssl/prov_ssl.h>
#include <openssl/rand.h>
#include <openssl/ssl3.h>
#include <openssl/core_names.h>
#include "testutil.h"
#include "internal/nelem.h"

/* golden list of AEAD ciphers that should end up in aead_list */
static const char *const aead_algs[] = {
    /* always present: no-aes / no-gcm / no-ccm do not exist */
    "AES-128-GCM",
    "AES-192-GCM",
    "AES-256-GCM",
    "AES-128-CCM",
    "AES-192-CCM",
    "AES-256-CCM",
#ifndef OPENSSL_NO_OCB
    "AES-128-OCB",
    "AES-192-OCB",
    "AES-256-OCB",
#endif
#ifndef OPENSSL_NO_SIV
    /* plain SIV and GCM-SIV share one guard: defltprov.c, build.info */
    "AES-128-SIV",
    "AES-192-SIV",
    "AES-256-SIV",
    "AES-128-GCM-SIV",
    "AES-192-GCM-SIV",
    "AES-256-GCM-SIV",
#endif
#if !defined(OPENSSL_NO_CHACHA) && !defined(OPENSSL_NO_POLY1305)
    "ChaCha20-Poly1305",
#endif
#ifndef OPENSSL_NO_ARIA
    "ARIA-128-GCM",
    "ARIA-192-GCM",
    "ARIA-256-GCM",
    "ARIA-128-CCM",
    "ARIA-192-CCM",
    "ARIA-256-CCM",
#endif
#ifndef OPENSSL_NO_SM4
    "SM4-GCM",
    "SM4-CCM", /* SM4 is 128-bit key only */
#endif
#ifndef OPENSSL_NO_ASCON128
    "ASCON-AEAD128",
#endif
};

/* maximum AEAD tag buffer size */
#define EVPTEST_TAG_LEN_MAX EVP_MAX_MD_SIZE

/*
 * keylen, ivlen, mode and taglen start at defaults (upper bounds)
 * and are resolved by test_evp_aead_params()
 */
typedef struct {
    const EVP_CIPHER *ciph;
    const char *name;
    int keylen;
    int ivlen;
    int mode;
    int taglen;
    unsigned int found : 1;
} AEAD_DATA;

/* populated from aead_algs[] by setup_aead_list(); same indices */
static AEAD_DATA aead_list[OSSL_NELEM(aead_algs)];

static void collect_aead_cipher_cb(EVP_CIPHER *ciph, void *arg)
{
    const char *name = NULL;
    size_t i = 0;

    size_t *unknown = arg;

    if (ciph == NULL
        /*
         * Only collect AEAD ciphers for this test file.
         *
         * Note: unlike evp_extra_test.c's cipher_list, EVP_CIPH_SIV_MODE is
         * intentionally NOT excluded here -- it's a valid AEAD mode and this
         * test file exists in part to give it real coverage.
         */
        || (EVP_CIPHER_get_flags(ciph) & EVP_CIPH_FLAG_AEAD_CIPHER) == 0
        /*
         * Exclude legacy TLS Encrypt-then-MAC (ETM) ciphers.
         *
         * These are special-purpose stitched TLS ciphers with a
         * different calling sequence that breaks this test's logic.
         */
        || EVP_CIPHER_is_a(ciph, "AES-128-CBC-HMAC-SHA1")
        || EVP_CIPHER_is_a(ciph, "AES-256-CBC-HMAC-SHA1")
        || EVP_CIPHER_is_a(ciph, "AES-128-CBC-HMAC-SHA256")
        || EVP_CIPHER_is_a(ciph, "AES-256-CBC-HMAC-SHA256")
        || EVP_CIPHER_is_a(ciph, "AES-128-CBC-HMAC-SHA1-ETM")
        || EVP_CIPHER_is_a(ciph, "AES-128-CBC-HMAC-SHA256-ETM")
        || EVP_CIPHER_is_a(ciph, "AES-128-CBC-HMAC-SHA512-ETM")
        || EVP_CIPHER_is_a(ciph, "AES-192-CBC-HMAC-SHA1-ETM")
        || EVP_CIPHER_is_a(ciph, "AES-192-CBC-HMAC-SHA256-ETM")
        || EVP_CIPHER_is_a(ciph, "AES-192-CBC-HMAC-SHA512-ETM")
        || EVP_CIPHER_is_a(ciph, "AES-256-CBC-HMAC-SHA1-ETM")
        || EVP_CIPHER_is_a(ciph, "AES-256-CBC-HMAC-SHA256-ETM")
        || EVP_CIPHER_is_a(ciph, "AES-256-CBC-HMAC-SHA512-ETM")
        /* fetch name */
        || (name = EVP_CIPHER_get0_name(ciph)) == NULL)
        return;

    for (i = 0; i < OSSL_NELEM(aead_list); i++) {
        if (OPENSSL_strcasecmp(aead_list[i].name, name) == 0) {
            aead_list[i].found = 1;
            return;
        }
    }

    /* an AEAD the golden list does not know about */
    TEST_info("collect_aead_cipher_cb: %s discovered at runtime but not in"
              " aead_algs[]",
        name);
    (*unknown)++;
}

/*
 * Populate aead_list from aead_algs[]. If anything fails here, we abort
 * since tests expect a correctly populated list rather than a partial one.
 */
static int setup_aead_list(void)
{
    AEAD_DATA *info = NULL;
    size_t i;

    for (i = 0; i < OSSL_NELEM(aead_algs); i++) {
        info = &aead_list[i];

        if (!TEST_ptr(info->ciph = EVP_CIPHER_fetch(NULL, aead_algs[i], NULL))) {
            TEST_info("setup_aead_list: %s failed to fetch", aead_algs[i]);
            return 0;
        }

        info->name = aead_algs[i];
        /* defaults, resolved later by test_evp_aead_params() */
        info->keylen = EVP_MAX_KEY_LENGTH;
        info->ivlen = EVP_MAX_IV_LENGTH;
        info->mode = -1;
        info->taglen = EVPTEST_TAG_LEN_MAX;
    }

    return 1;
}

static void cleanup_aead_list(void)
{
    size_t i;

    for (i = 0; i < OSSL_NELEM(aead_list); i++)
        EVP_CIPHER_free((EVP_CIPHER *)aead_list[i].ciph);
}

/*
 * Regression test for EVP_CIPHER_do_all_provided(),
 * combined with a sanity check for expected AEAD algs in the static list.
 * - every cipher in aead_algs[] must be discovered (tracked by found)
 * - every discovered cipher must be in aead_algs[] (tracked by unknown)
 * Meant to catch:
 * - ciphers falling out of dynamic discovery for unexpected reasons
 * - ciphers discovered dynamically for unexpected reasons
 * Could happen for reasons like build system errors, flags shifting, etc.
 */
static int test_evp_aead_provided(void)
{
    size_t i, unknown = 0;
    int testresult = 0;

    EVP_CIPHER_do_all_provided(NULL, collect_aead_cipher_cb, &unknown);

    for (i = 0; i < OSSL_NELEM(aead_list); i++) {
        if (!TEST_true(aead_list[i].found)) {
            TEST_info("test_evp_aead_provided: %s NOT dynamically discovered",
                aead_list[i].name);
            goto err;
        }
    }

    if (!TEST_size_t_eq(unknown, 0))
        goto err;

    testresult = 1;
err:
    return testresult;
}

/*
 * Every EVP-level view of an AEAD cipher must agree with the provider:
 * - OSSL_CIPHER_PARAM_KEYLEN / IVLEN / MODE via EVP_CIPHER_get_params()
 *   match EVP_CIPHER_get_key_length() / get_iv_length() / get_mode()
 * - OSSL_CIPHER_PARAM_AEAD_TAGLEN on a fresh ctx is non-zero and matches
 *   EVP_CIPHER_CTX_get_tag_length()
 * - OSSL_CIPHER_PARAM_AEAD_TAG after an encryption returns the tag with
 *   return_size set, and a size query (data NULL) reports the tag length;
 *   outside GCM, an oversized buffer succeeds and an undersized one fails
 * - all fit the fixed-size buffers used by the other tests
 *
 * Resolved values are written back into aead_list[idx].
 */
static int test_evp_aead_params(int idx)
{
    AEAD_DATA *info = &aead_list[idx];
    EVP_CIPHER_CTX *ctx = NULL;
    OSSL_PARAM params[4];
    size_t keylen = 0, ivlen = 0, taglen = 0;
    unsigned int mode = 0;
    unsigned char key[EVP_MAX_KEY_LENGTH] = { 0 };
    unsigned char iv[EVP_MAX_IV_LENGTH] = { 0 };
    unsigned char tag[EVPTEST_TAG_LEN_MAX] = { 0 };
    unsigned char tag_ctrl[EVPTEST_TAG_LEN_MAX] = { 0 };
    static const unsigned char msg[] = "aead params tag";
    unsigned char out[sizeof(msg) + EVP_MAX_BLOCK_LENGTH] = { 0 };
    int i = 0, len = 0;
    int testresult = 0;

    params[0] = OSSL_PARAM_construct_size_t(OSSL_CIPHER_PARAM_KEYLEN,
        &keylen);
    params[1] = OSSL_PARAM_construct_size_t(OSSL_CIPHER_PARAM_IVLEN,
        &ivlen);
    params[2] = OSSL_PARAM_construct_uint(OSSL_CIPHER_PARAM_MODE, &mode);
    params[3] = OSSL_PARAM_construct_end();
    if (!TEST_true(EVP_CIPHER_get_params((EVP_CIPHER *)info->ciph, params))
        || !TEST_size_t_le(keylen, EVP_MAX_KEY_LENGTH)
        || !TEST_size_t_le(ivlen, EVP_MAX_IV_LENGTH)) {
        TEST_info("%s: cipher param query", info->name);
        goto err;
    }

    if (!TEST_int_eq(EVP_CIPHER_get_key_length(info->ciph), (int)keylen)
        || !TEST_int_eq(EVP_CIPHER_get_iv_length(info->ciph), (int)ivlen)
        || !TEST_int_eq(EVP_CIPHER_get_mode(info->ciph), (int)mode)) {
        TEST_info("%s: cipher accessors disagree with param query",
            info->name);
        goto err;
    }

    if (!TEST_ptr(ctx = EVP_CIPHER_CTX_new())
        || !TEST_true(EVP_EncryptInit_ex2(ctx, info->ciph, NULL, NULL,
            NULL))) {
        TEST_info("%s: init", info->name);
        goto err;
    }

    params[0] = OSSL_PARAM_construct_size_t(OSSL_CIPHER_PARAM_AEAD_TAGLEN,
        &taglen);
    params[1] = OSSL_PARAM_construct_end();
    if (!TEST_true(EVP_CIPHER_CTX_get_params(ctx, params))
        || !TEST_size_t_gt(taglen, 0)
        || !TEST_size_t_le(taglen, EVPTEST_TAG_LEN_MAX)) {
        TEST_info("%s: taglen param query", info->name);
        goto err;
    }

    if (!TEST_int_eq(EVP_CIPHER_CTX_get_tag_length(ctx), (int)taglen)) {
        TEST_info("%s: taglen accessor disagrees with param query",
            info->name);
        goto err;
    }

    info->keylen = (int)keylen;
    info->ivlen = (int)ivlen;
    info->mode = (int)mode;
    info->taglen = (int)taglen;

    for (i = 0; i < info->keylen; i++)
        key[i] = (unsigned char)(0xA0 + i);
    for (i = 0; i < info->ivlen; i++)
        iv[i] = (unsigned char)(0xB0 + i);

    EVP_CIPHER_CTX_free(ctx);
    if (!TEST_ptr(ctx = EVP_CIPHER_CTX_new())
        || !TEST_true(EVP_EncryptInit_ex2(ctx, info->ciph, key, iv, NULL))
        || (info->mode == EVP_CIPH_CCM_MODE
            && !TEST_true(EVP_EncryptUpdate(ctx, NULL, &len, NULL,
                (int)sizeof(msg) - 1)))
        || !TEST_true(EVP_EncryptUpdate(ctx, out, &len, msg,
            (int)sizeof(msg) - 1))
        || !TEST_true(EVP_EncryptFinal_ex(ctx, out + len, &len))) {
        TEST_info("%s: tag encrypt", info->name);
        goto err;
    }

    if (!TEST_true(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG,
            (int)taglen, tag_ctrl))) {
        TEST_info("%s: ctrl tag read", info->name);
        goto err;
    }

    params[0] = OSSL_PARAM_construct_octet_string(OSSL_CIPHER_PARAM_AEAD_TAG,
        tag, taglen);
    params[1] = OSSL_PARAM_construct_end();
    if (!TEST_true(EVP_CIPHER_CTX_get_params(ctx, params))
        || !TEST_true(OSSL_PARAM_modified(params))
        || !TEST_size_t_eq(params[0].return_size, taglen)
        || !TEST_mem_eq(tag, taglen, tag_ctrl, taglen)) {
        TEST_info("%s: tag param query", info->name);
        goto err;
    }

    /* GCM reads may return a prefix of the tag, so it is excluded here */
    if (info->mode != EVP_CIPH_GCM_MODE) {
        params[0] = OSSL_PARAM_construct_octet_string(
            OSSL_CIPHER_PARAM_AEAD_TAG, tag, taglen + 1);
        params[1] = OSSL_PARAM_construct_end();
        if (!TEST_true(EVP_CIPHER_CTX_get_params(ctx, params))
            || !TEST_size_t_eq(params[0].return_size, taglen)
            || !TEST_mem_eq(tag, taglen, tag_ctrl, taglen)) {
            TEST_info("%s: tag param query, oversized buffer", info->name);
            goto err;
        }

        ERR_clear_error();
        params[0] = OSSL_PARAM_construct_octet_string(
            OSSL_CIPHER_PARAM_AEAD_TAG, tag, taglen - 1);
        params[1] = OSSL_PARAM_construct_end();
        if (!TEST_false(EVP_CIPHER_CTX_get_params(ctx, params))
            || !TEST_size_t_eq(params[0].return_size, taglen)) {
            TEST_info("%s: tag param query, undersized buffer", info->name);
            goto err;
        }
        ERR_clear_error();
    }

    params[0] = OSSL_PARAM_construct_octet_string(OSSL_CIPHER_PARAM_AEAD_TAG,
        NULL, taglen);
    params[1] = OSSL_PARAM_construct_end();
    if (!TEST_true(EVP_CIPHER_CTX_get_params(ctx, params))
        || !TEST_size_t_eq(params[0].return_size, taglen)) {
        TEST_info("%s: tag size query", info->name);
        goto err;
    }

    params[0] = OSSL_PARAM_construct_octet_string(
        OSSL_CIPHER_PARAM_AEAD_TAG, NULL, 0);
    params[1] = OSSL_PARAM_construct_end();
    if (!TEST_true(EVP_CIPHER_CTX_get_params(ctx, params))
        || !TEST_size_t_eq(params[0].return_size, taglen)) {
        TEST_info("%s: tag size query, data_size 0", info->name);
        goto err;
    }

    testresult = 1;
err:
    EVP_CIPHER_CTX_free(ctx);
    return testresult;
}

/*
 * CCM requires the total payload length to be declared up front (via an
 * EVP_CipherUpdate call with a NULL input buffer) before AAD or payload
 * can be processed. For a zero-length payload test, this declares a
 * length of 0, then feeds in AAD. For all other AEAD modes this is a
 * no-op.
 */
static int prepare_ccm_no_payload(EVP_CIPHER_CTX *ctx,
    const AEAD_DATA *info)
{
    static const unsigned char aad[] = "CCM empty-payload Final regression";
    int outlen = 0;

    if (info->mode != EVP_CIPH_CCM_MODE)
        return 1;

    return EVP_CipherUpdate(ctx, NULL, &outlen, NULL, 0) > 0
        && EVP_CipherUpdate(ctx, NULL, &outlen, aad,
               (int)sizeof(aad) - 1)
        > 0;
}

/*-
 * A zero-length AEAD message driven through the one-shot EVP_Cipher() interface
 * must agree with the streaming EVP_CipherFinal_ex() path. This checks:
 * - an empty message yields the same tag via both interfaces
 * - the true tag passes verification on decrypt
 * - the modified tag fails verification on decrypt
 * For CCM, each operation declares a zero payload length and supplies AAD, but
 * deliberately omits the payload Update that would otherwise authenticate it.
 */
static int test_evp_oneshot_aead_zerolen(int idx)
{
    const AEAD_DATA *info = &aead_list[idx];
    EVP_CIPHER_CTX *ctx_stream = NULL; /* reference: final only */
    EVP_CIPHER_CTX *ctx_oneshot = NULL; /* encrypt via EVP_Cipher(in == NULL) */
    EVP_CIPHER_CTX *ctx_dec = NULL; /* decrypt via EVP_Cipher(in == NULL) */
    EVP_CIPHER_CTX *ctx_dec_bad = NULL; /* decrypt with a corrupted tag */
    EVP_CIPHER_CTX *ctx_dec_s = NULL; /* streaming decrypt */
    EVP_CIPHER_CTX *ctx_dec_s_bad = NULL; /* streaming decrypt, corrupted tag */

    OSSL_PARAM get_tagparams[2];
    OSSL_PARAM set_tagparams[2];

    int taglen = info->taglen;
    unsigned char key[EVP_MAX_KEY_LENGTH] = { 0 };
    unsigned char iv[EVP_MAX_IV_LENGTH] = { 0 };

    unsigned char ct[16] = { 0 }; /* scratch out; AEAD finalize writes no data */

    unsigned char tag_stream[EVPTEST_TAG_LEN_MAX] = { 0 };
    unsigned char tag_oneshot[EVPTEST_TAG_LEN_MAX] = { 0 };
    unsigned char tag_bad[EVPTEST_TAG_LEN_MAX] = { 0 };

    int i = 0, finlen = 0, testresult = 0;

    for (i = 0; i < info->keylen; i++)
        key[i] = (unsigned char)(0xA0 + i);
    for (i = 0; i < info->ivlen; i++)
        iv[i] = (unsigned char)(0xB0 + i);

    /* reference: streaming finalize of an empty message */
    if (!TEST_ptr(ctx_stream = EVP_CIPHER_CTX_new())
        || !TEST_true(EVP_EncryptInit_ex2(ctx_stream, info->ciph, key, iv,
            NULL))
        || !TEST_true(prepare_ccm_no_payload(ctx_stream, info))
        || !TEST_true(EVP_EncryptFinal_ex(ctx_stream, ct, &finlen))) {
        TEST_info("stream encrypt final (reference) failed: idx=%d cipher=%s"
                  " mode=%d keylen=%d ivlen=%d taglen=%d",
            idx, info->name, info->mode, info->keylen, info->ivlen,
            taglen);
        goto err;
    }

    get_tagparams[0] = OSSL_PARAM_construct_octet_string(OSSL_CIPHER_PARAM_AEAD_TAG,
        tag_stream, taglen);
    get_tagparams[1] = OSSL_PARAM_construct_end();
    if (!TEST_true(EVP_CIPHER_CTX_get_params(ctx_stream, get_tagparams))) {
        TEST_info("stream get tag failed: idx=%d cipher=%s"
                  " mode=%d keylen=%d ivlen=%d taglen=%d",
            idx, info->name, info->mode, info->keylen, info->ivlen,
            taglen);
        goto err;
    }

    /* one-shot encrypt: finalize the empty message with in == NULL */
    if (!TEST_ptr(ctx_oneshot = EVP_CIPHER_CTX_new())
        || !TEST_true(EVP_EncryptInit_ex2(ctx_oneshot, info->ciph, key, iv,
            NULL))
        || !TEST_true(prepare_ccm_no_payload(ctx_oneshot, info))
        || !TEST_int_ge(EVP_Cipher(ctx_oneshot, ct, NULL, 0), 0)) {
        TEST_info("one-shot encrypt final failed: idx=%d cipher=%s"
                  " mode=%d keylen=%d ivlen=%d taglen=%d",
            idx, info->name, info->mode, info->keylen, info->ivlen,
            taglen);
        goto err;
    }

    get_tagparams[0] = OSSL_PARAM_construct_octet_string(OSSL_CIPHER_PARAM_AEAD_TAG,
        tag_oneshot, taglen);
    if (!TEST_true(EVP_CIPHER_CTX_get_params(ctx_oneshot, get_tagparams))
        || !TEST_mem_eq(tag_oneshot, taglen, tag_stream, taglen)) {
        TEST_info("one-shot get tag / compare failed: idx=%d cipher=%s"
                  " mode=%d keylen=%d ivlen=%d taglen=%d",
            idx, info->name, info->mode, info->keylen, info->ivlen,
            taglen);
        goto err;
    }

    /* one-shot decrypt: the correct tag must verify via in == NULL */
    set_tagparams[0] = OSSL_PARAM_construct_octet_string(OSSL_CIPHER_PARAM_AEAD_TAG,
        tag_stream, taglen);
    set_tagparams[1] = OSSL_PARAM_construct_end();
    if (!TEST_ptr(ctx_dec = EVP_CIPHER_CTX_new())
        || !TEST_true(EVP_DecryptInit_ex2(ctx_dec, info->ciph, key, iv, NULL))
        || !TEST_true(EVP_CIPHER_CTX_set_params(ctx_dec, set_tagparams))
        || !TEST_true(prepare_ccm_no_payload(ctx_dec, info))
        || !TEST_int_ge(EVP_Cipher(ctx_dec, ct, NULL, 0), 0)) {
        TEST_info("one-shot decrypt, good tag failed: idx=%d cipher=%s"
                  " mode=%d keylen=%d ivlen=%d taglen=%d",
            idx, info->name, info->mode, info->keylen, info->ivlen,
            taglen);
        goto err;
    }

    /*
     * ...and a corrupted tag must be rejected. EVP_Cipher() returns < 0 on a
     * failed one-shot, so a non-negative result here means verification was
     * skipped or wrongly accepted the bad tag.
     */
    memcpy(tag_bad, tag_stream, taglen);
    tag_bad[0] ^= 0x01;
    set_tagparams[0] = OSSL_PARAM_construct_octet_string(OSSL_CIPHER_PARAM_AEAD_TAG,
        tag_bad, taglen);
    if (!TEST_ptr(ctx_dec_bad = EVP_CIPHER_CTX_new())
        || !TEST_true(EVP_DecryptInit_ex2(ctx_dec_bad, info->ciph, key, iv,
            NULL))
        || !TEST_true(EVP_CIPHER_CTX_set_params(ctx_dec_bad, set_tagparams))
        || !TEST_true(prepare_ccm_no_payload(ctx_dec_bad, info))
        || !TEST_int_lt(EVP_Cipher(ctx_dec_bad, ct, NULL, 0), 0)) {
        TEST_info("one-shot decrypt, bad tag failed: idx=%d cipher=%s"
                  " mode=%d keylen=%d ivlen=%d taglen=%d",
            idx, info->name, info->mode, info->keylen, info->ivlen,
            taglen);
        goto err;
    }

    /* streaming decrypt: the correct tag must verify via EVP_DecryptFinal_ex */
    set_tagparams[0] = OSSL_PARAM_construct_octet_string(OSSL_CIPHER_PARAM_AEAD_TAG,
        tag_stream, taglen);
    if (!TEST_ptr(ctx_dec_s = EVP_CIPHER_CTX_new())
        || !TEST_true(EVP_DecryptInit_ex2(ctx_dec_s, info->ciph, key, iv,
            NULL))
        || !TEST_true(EVP_CIPHER_CTX_set_params(ctx_dec_s, set_tagparams))
        || !TEST_true(prepare_ccm_no_payload(ctx_dec_s, info))
        || !TEST_true(EVP_DecryptFinal_ex(ctx_dec_s, ct, &finlen))) {
        TEST_info("stream decrypt, good tag failed: idx=%d cipher=%s"
                  " mode=%d keylen=%d ivlen=%d taglen=%d",
            idx, info->name, info->mode, info->keylen, info->ivlen,
            taglen);
        goto err;
    }

    /* streaming decrypt: a corrupted tag must be rejected */
    set_tagparams[0] = OSSL_PARAM_construct_octet_string(OSSL_CIPHER_PARAM_AEAD_TAG,
        tag_bad, taglen);
    if (!TEST_ptr(ctx_dec_s_bad = EVP_CIPHER_CTX_new())
        || !TEST_true(EVP_DecryptInit_ex2(ctx_dec_s_bad, info->ciph, key, iv,
            NULL))
        || !TEST_true(EVP_CIPHER_CTX_set_params(ctx_dec_s_bad, set_tagparams))
        || !TEST_true(prepare_ccm_no_payload(ctx_dec_s_bad, info))
        || !TEST_false(EVP_DecryptFinal_ex(ctx_dec_s_bad, ct, &finlen))) {
        TEST_info("stream decrypt, bad tag failed: idx=%d cipher=%s"
                  " mode=%d keylen=%d ivlen=%d taglen=%d",
            idx, info->name, info->mode, info->keylen, info->ivlen,
            taglen);
        goto err;
    }

    testresult = 1;
err:
    EVP_CIPHER_CTX_free(ctx_stream);
    EVP_CIPHER_CTX_free(ctx_oneshot);
    EVP_CIPHER_CTX_free(ctx_dec);
    EVP_CIPHER_CTX_free(ctx_dec_bad);
    EVP_CIPHER_CTX_free(ctx_dec_s);
    EVP_CIPHER_CTX_free(ctx_dec_s_bad);
    return testresult;
}

/*-
 * AAD supplied through the one-shot EVP_Cipher() interface (out == NULL)
 * must agree with the streaming Update/Final path:
 * - the same ciphertext and tag via both interfaces
 * - the tag passes verification on a one-shot decrypt
 * For CCM, each operation declares the payload length first.
 */
static int test_evp_oneshot_aead_aad(int idx)
{
    const AEAD_DATA *info = &aead_list[idx];
    EVP_CIPHER_CTX *ctx_stream = NULL; /* reference: Update and Final */
    EVP_CIPHER_CTX *ctx_oneshot = NULL; /* encrypt via EVP_Cipher() */
    EVP_CIPHER_CTX *ctx_dec = NULL; /* decrypt via EVP_Cipher() */

    OSSL_PARAM tagparams[2];

    int taglen = info->taglen;
    unsigned char key[EVP_MAX_KEY_LENGTH] = { 0 };
    unsigned char iv[EVP_MAX_IV_LENGTH] = { 0 };
    unsigned char tag_stream[EVPTEST_TAG_LEN_MAX] = { 0 };
    unsigned char tag_oneshot[EVPTEST_TAG_LEN_MAX] = { 0 };

    static const unsigned char aad[] = "one-shot AAD regression";
    static const unsigned char msg[] = "one-shot payload";
    unsigned char ct_stream[sizeof(msg) + EVP_MAX_BLOCK_LENGTH] = { 0 };
    unsigned char ct_oneshot[sizeof(msg) + EVP_MAX_BLOCK_LENGTH] = { 0 };
    unsigned char pt[sizeof(msg) + EVP_MAX_BLOCK_LENGTH] = { 0 };

    int i = 0, len = 0, finlen = 0, testresult = 0;

    for (i = 0; i < info->keylen; i++)
        key[i] = (unsigned char)(0xA0 + i);
    for (i = 0; i < info->ivlen; i++)
        iv[i] = (unsigned char)(0xB0 + i);

    /* reference: Init, (CCM len), AAD, Update, Final */
    if (!TEST_ptr(ctx_stream = EVP_CIPHER_CTX_new())
        || !TEST_true(EVP_EncryptInit_ex2(ctx_stream, info->ciph, key, iv,
            NULL))
        || (info->mode == EVP_CIPH_CCM_MODE
            && !TEST_true(EVP_EncryptUpdate(ctx_stream, NULL, &len, NULL,
                sizeof(msg))))
        || !TEST_true(EVP_EncryptUpdate(ctx_stream, NULL, &len, aad,
            sizeof(aad)))
        || !TEST_true(EVP_EncryptUpdate(ctx_stream, ct_stream, &len, msg,
            sizeof(msg)))
        || !TEST_true(EVP_EncryptFinal_ex(ctx_stream, ct_stream + len,
            &finlen))) {
        TEST_info("%s: stream encrypt", info->name);
        goto err;
    }

    tagparams[0] = OSSL_PARAM_construct_octet_string(OSSL_CIPHER_PARAM_AEAD_TAG,
        tag_stream, taglen);
    tagparams[1] = OSSL_PARAM_construct_end();
    if (!TEST_true(EVP_CIPHER_CTX_get_params(ctx_stream, tagparams))) {
        TEST_info("%s: stream get tag", info->name);
        goto err;
    }

    /* one-shot encrypt: (CCM len), AAD with out == NULL, payload, finalize */
    if (!TEST_ptr(ctx_oneshot = EVP_CIPHER_CTX_new())
        || !TEST_true(EVP_EncryptInit_ex2(ctx_oneshot, info->ciph, key, iv,
            NULL))
        || (info->mode == EVP_CIPH_CCM_MODE
            && !TEST_true(EVP_EncryptUpdate(ctx_oneshot, NULL, &len, NULL,
                sizeof(msg))))
        || !TEST_int_ge(EVP_Cipher(ctx_oneshot, NULL, aad, sizeof(aad)), 0)
        || !TEST_int_ge(EVP_Cipher(ctx_oneshot, ct_oneshot, msg, sizeof(msg)),
            0)
        || !TEST_int_ge(EVP_Cipher(ctx_oneshot, ct_oneshot + sizeof(msg),
                            NULL, 0),
            0)) {
        TEST_info("%s: one-shot encrypt", info->name);
        goto err;
    }

    tagparams[0] = OSSL_PARAM_construct_octet_string(OSSL_CIPHER_PARAM_AEAD_TAG,
        tag_oneshot, taglen);
    if (!TEST_true(EVP_CIPHER_CTX_get_params(ctx_oneshot, tagparams))
        || !TEST_mem_eq(ct_oneshot, sizeof(msg), ct_stream, sizeof(msg))
        || !TEST_mem_eq(tag_oneshot, taglen, tag_stream, taglen)) {
        TEST_info("%s: one-shot get tag / compare", info->name);
        goto err;
    }

    /* one-shot decrypt: the reference tag must verify */
    tagparams[0] = OSSL_PARAM_construct_octet_string(OSSL_CIPHER_PARAM_AEAD_TAG,
        tag_stream, taglen);
    if (!TEST_ptr(ctx_dec = EVP_CIPHER_CTX_new())
        || !TEST_true(EVP_DecryptInit_ex2(ctx_dec, info->ciph, key, iv, NULL))
        || !TEST_true(EVP_CIPHER_CTX_set_params(ctx_dec, tagparams))
        || (info->mode == EVP_CIPH_CCM_MODE
            && !TEST_true(EVP_DecryptUpdate(ctx_dec, NULL, &len, NULL,
                sizeof(msg))))
        || !TEST_int_ge(EVP_Cipher(ctx_dec, NULL, aad, sizeof(aad)), 0)
        || !TEST_int_ge(EVP_Cipher(ctx_dec, pt, ct_stream, sizeof(msg)), 0)
        || !TEST_int_ge(EVP_Cipher(ctx_dec, pt + sizeof(msg), NULL, 0), 0)
        || !TEST_mem_eq(pt, sizeof(msg), msg, sizeof(msg))) {
        TEST_info("%s: one-shot decrypt", info->name);
        goto err;
    }

    testresult = 1;
err:
    EVP_CIPHER_CTX_free(ctx_stream);
    EVP_CIPHER_CTX_free(ctx_oneshot);
    EVP_CIPHER_CTX_free(ctx_dec);
    return testresult;
}

/*-
 * EVP_Cipher(ctx, out, in, 0), an empty payload call, made between two AAD
 * updates must not change what is authenticated.
 *
 * Reference: Init, AAD in two fragments, payload, Final.
 * Under test, on encrypt and on decrypt: the same calls with the empty call
 * between the AAD fragments. The first fragment is a single byte, so
 * the empty call is on a state w partial AAD block pending.
 *
 * Encrypt must give the reference ciphertext and tag, and decrypt must
 * accept the reference tag.
 */
static int test_evp_aead_empty_payload_streaming(int idx)
{
    const AEAD_DATA *info = &aead_list[idx];
    EVP_CIPHER_CTX *ctx_ref = NULL; /* reference: no empty call */
    EVP_CIPHER_CTX *ctx_enc = NULL; /* encrypt with the empty call */
    EVP_CIPHER_CTX *ctx_dec = NULL; /* decrypt with the empty call */

    OSSL_PARAM tagparams[2];

    int taglen = info->taglen;
    uint8_t key[EVP_MAX_KEY_LENGTH] = { 0 };
    uint8_t iv[EVP_MAX_IV_LENGTH] = { 0 };
    uint8_t tag_ref[EVPTEST_TAG_LEN_MAX] = { 0 };
    uint8_t tag[EVPTEST_TAG_LEN_MAX] = { 0 };

    static const uint8_t aad[] = "associated data in two fragments";
    static const uint8_t msg[] = "payload after the AAD";
    uint8_t ct_ref[sizeof(msg) + EVP_MAX_BLOCK_LENGTH] = { 0 };
    uint8_t ct[sizeof(msg) + EVP_MAX_BLOCK_LENGTH] = { 0 };
    uint8_t pt[sizeof(msg) + EVP_MAX_BLOCK_LENGTH] = { 0 };

    int i = 0, len = 0, finlen = 0, testresult = 0;

    for (i = 0; i < info->keylen; i++)
        key[i] = (uint8_t)(0xA0 + i);
    for (i = 0; i < info->ivlen; i++)
        iv[i] = (uint8_t)(0xB0 + i);

    /* reference: Init, AAD in two fragments, Update, Final, get tag */
    tagparams[0] = OSSL_PARAM_construct_octet_string(OSSL_CIPHER_PARAM_AEAD_TAG,
        tag_ref, taglen);
    tagparams[1] = OSSL_PARAM_construct_end();
    if (!TEST_ptr(ctx_ref = EVP_CIPHER_CTX_new())
        || !TEST_true(EVP_EncryptInit_ex2(ctx_ref, info->ciph, key, iv, NULL))
        || !TEST_true(EVP_EncryptUpdate(ctx_ref, NULL, &len, aad, 1))
        || !TEST_true(EVP_EncryptUpdate(ctx_ref, NULL, &len, aad + 1,
            sizeof(aad) - 1))
        || !TEST_true(EVP_EncryptUpdate(ctx_ref, ct_ref, &len, msg,
            sizeof(msg)))
        || !TEST_true(EVP_EncryptFinal_ex(ctx_ref, ct_ref + len, &finlen))
        || !TEST_true(EVP_CIPHER_CTX_get_params(ctx_ref, tagparams))) {
        TEST_info("%s: reference encrypt", info->name);
        goto err;
    }

    /* encrypt: identical to the ref, but w empty call between fragments */
    tagparams[0] = OSSL_PARAM_construct_octet_string(OSSL_CIPHER_PARAM_AEAD_TAG,
        tag, taglen);
    if (!TEST_ptr(ctx_enc = EVP_CIPHER_CTX_new())
        || !TEST_true(EVP_EncryptInit_ex2(ctx_enc, info->ciph, key, iv, NULL))
        || !TEST_true(EVP_EncryptUpdate(ctx_enc, NULL, &len, aad, 1))
        || !TEST_int_eq(EVP_Cipher(ctx_enc, ct, msg, 0), 0)
        || !TEST_true(EVP_EncryptUpdate(ctx_enc, NULL, &len, aad + 1,
            sizeof(aad) - 1))
        || !TEST_true(EVP_EncryptUpdate(ctx_enc, ct, &len, msg, sizeof(msg)))
        || !TEST_true(EVP_EncryptFinal_ex(ctx_enc, ct + len, &finlen))
        || !TEST_true(EVP_CIPHER_CTX_get_params(ctx_enc, tagparams))
        || !TEST_mem_eq(ct, sizeof(msg), ct_ref, sizeof(msg))
        || !TEST_mem_eq(tag, taglen, tag_ref, taglen)) {
        TEST_info("%s: encrypt with the empty call", info->name);
        goto err;
    }

    /* decrypt: the same calls, against the reference ciphertext and tag */
    tagparams[0] = OSSL_PARAM_construct_octet_string(OSSL_CIPHER_PARAM_AEAD_TAG,
        tag_ref, taglen);
    if (!TEST_ptr(ctx_dec = EVP_CIPHER_CTX_new())
        || !TEST_true(EVP_DecryptInit_ex2(ctx_dec, info->ciph, key, iv, NULL))
        || !TEST_true(EVP_CIPHER_CTX_set_params(ctx_dec, tagparams))
        || !TEST_true(EVP_DecryptUpdate(ctx_dec, NULL, &len, aad, 1))
        || !TEST_int_eq(EVP_Cipher(ctx_dec, pt, ct_ref, 0), 0)
        || !TEST_true(EVP_DecryptUpdate(ctx_dec, NULL, &len, aad + 1,
            sizeof(aad) - 1))
        || !TEST_true(EVP_DecryptUpdate(ctx_dec, pt, &len, ct_ref, sizeof(msg)))
        || !TEST_true(EVP_DecryptFinal_ex(ctx_dec, pt + len, &finlen))
        || !TEST_mem_eq(pt, sizeof(msg), msg, sizeof(msg))) {
        TEST_info("%s: decrypt with the empty call", info->name);
        goto err;
    }

    testresult = 1;
err:
    EVP_CIPHER_CTX_free(ctx_ref);
    EVP_CIPHER_CTX_free(ctx_enc);
    EVP_CIPHER_CTX_free(ctx_dec);
    return testresult;
}

/*-
 * Two-pass modes take the whole payload in a single call, so for them
 * EVP_Cipher(ctx, out, in, 0) is the message, and it is the empty message.
 *
 * Reference: Init, (CCM len), AAD, Final.
 * Under test, on encrypt and on decrypt: the same calls with the empty call
 * after the AAD, then one more AAD update.
 *
 * Encrypt must give the reference tag, and decrypt must accept it. Both must
 * refuse the AAD after the call: on decrypt, it would not be authenticated.
 */
static int test_evp_aead_empty_payload_twopass(int idx)
{
    const AEAD_DATA *info = &aead_list[idx];
    EVP_CIPHER_CTX *ctx_ref = NULL; /* reference: no empty call */
    EVP_CIPHER_CTX *ctx_enc = NULL; /* encrypt with the empty call */
    EVP_CIPHER_CTX *ctx_dec = NULL; /* decrypt with the empty call */

    OSSL_PARAM tagparams[2];

    int taglen = info->taglen;
    uint8_t key[EVP_MAX_KEY_LENGTH] = { 0 };
    uint8_t iv[EVP_MAX_IV_LENGTH] = { 0 };
    uint8_t tag_ref[EVPTEST_TAG_LEN_MAX] = { 0 };
    uint8_t tag[EVPTEST_TAG_LEN_MAX] = { 0 };

    static const uint8_t aad[] = "associated data";
    static const uint8_t msg[] = "";
    uint8_t ct[EVP_MAX_BLOCK_LENGTH] = { 0 };
    uint8_t pt[EVP_MAX_BLOCK_LENGTH] = { 0 };

    int i = 0, len = 0, finlen = 0, testresult = 0;

    for (i = 0; i < info->keylen; i++)
        key[i] = (uint8_t)(0xA0 + i);
    for (i = 0; i < info->ivlen; i++)
        iv[i] = (uint8_t)(0xB0 + i);

    /* reference: Init, (CCM len), AAD, Final, get tag */
    tagparams[0] = OSSL_PARAM_construct_octet_string(OSSL_CIPHER_PARAM_AEAD_TAG,
        tag_ref, taglen);
    tagparams[1] = OSSL_PARAM_construct_end();
    if (!TEST_ptr(ctx_ref = EVP_CIPHER_CTX_new())
        || !TEST_true(EVP_EncryptInit_ex2(ctx_ref, info->ciph, key, iv, NULL))
        || (info->mode == EVP_CIPH_CCM_MODE
            && !TEST_true(EVP_EncryptUpdate(ctx_ref, NULL, &len, NULL, 0)))
        || !TEST_true(EVP_EncryptUpdate(ctx_ref, NULL, &len, aad, sizeof(aad)))
        || !TEST_true(EVP_EncryptFinal_ex(ctx_ref, ct, &finlen))
        || !TEST_true(EVP_CIPHER_CTX_get_params(ctx_ref, tagparams))) {
        TEST_info("%s: reference encrypt", info->name);
        goto err;
    }

    /* encrypt: identical to the ref, but w empty call, then late AAD */
    tagparams[0] = OSSL_PARAM_construct_octet_string(OSSL_CIPHER_PARAM_AEAD_TAG,
        tag, taglen);
    if (!TEST_ptr(ctx_enc = EVP_CIPHER_CTX_new())
        || !TEST_true(EVP_EncryptInit_ex2(ctx_enc, info->ciph, key, iv, NULL))
        || (info->mode == EVP_CIPH_CCM_MODE
            && !TEST_true(EVP_EncryptUpdate(ctx_enc, NULL, &len, NULL, 0)))
        || !TEST_true(EVP_EncryptUpdate(ctx_enc, NULL, &len, aad, sizeof(aad)))
        || !TEST_int_eq(EVP_Cipher(ctx_enc, ct, msg, 0), 0)
        || !TEST_false(EVP_EncryptUpdate(ctx_enc, NULL, &len, aad, sizeof(aad)))
        || !TEST_true(EVP_EncryptFinal_ex(ctx_enc, ct, &finlen))
        || !TEST_true(EVP_CIPHER_CTX_get_params(ctx_enc, tagparams))
        || !TEST_mem_eq(tag, taglen, tag_ref, taglen)) {
        TEST_info("%s: encrypt with the empty call", info->name);
        goto err;
    }

    /* decrypt: the same calls, against the reference tag */
    tagparams[0] = OSSL_PARAM_construct_octet_string(OSSL_CIPHER_PARAM_AEAD_TAG,
        tag_ref, taglen);
    if (!TEST_ptr(ctx_dec = EVP_CIPHER_CTX_new())
        || !TEST_true(EVP_DecryptInit_ex2(ctx_dec, info->ciph, key, iv, NULL))
        || !TEST_true(EVP_CIPHER_CTX_set_params(ctx_dec, tagparams))
        || (info->mode == EVP_CIPH_CCM_MODE
            && !TEST_true(EVP_DecryptUpdate(ctx_dec, NULL, &len, NULL, 0)))
        || !TEST_true(EVP_DecryptUpdate(ctx_dec, NULL, &len, aad, sizeof(aad)))
        || !TEST_int_eq(EVP_Cipher(ctx_dec, pt, ct, 0), 0)
        || !TEST_false(EVP_DecryptUpdate(ctx_dec, NULL, &len, aad, sizeof(aad)))
        || !TEST_true(EVP_DecryptFinal_ex(ctx_dec, pt, &finlen))) {
        TEST_info("%s: decrypt with the empty call", info->name);
        goto err;
    }

    testresult = 1;
err:
    ERR_clear_error();
    EVP_CIPHER_CTX_free(ctx_ref);
    EVP_CIPHER_CTX_free(ctx_enc);
    EVP_CIPHER_CTX_free(ctx_dec);
    return testresult;
}

/* CCM, SIV and GCM-SIV are two-pass, the other modes stream the payload */
static int test_evp_aead_empty_payload(int idx)
{
    const AEAD_DATA *info = &aead_list[idx];

    if (info->mode == EVP_CIPH_CCM_MODE
        || info->mode == EVP_CIPH_SIV_MODE
        || info->mode == EVP_CIPH_GCM_SIV_MODE)
        return test_evp_aead_empty_payload_twopass(idx);
    return test_evp_aead_empty_payload_streaming(idx);
}

/*
 * With AEAD ciphers, associated data must precede the payload. Once plaintext
 * or ciphertext processing has begun, a further AAD update (out == NULL) must
 * be rejected, and the rejection must be reported the same way across every
 * AEAD: ERR_LIB_PROV / PROV_R_UPDATE_CALL_OUT_OF_ORDER. The invariant is
 * checked in both the encrypt and decrypt directions.
 */
static int test_evp_aead_late_aad(int idx)
{
    const AEAD_DATA *info = &aead_list[idx];
    EVP_CIPHER_CTX *ctx_tag = NULL; /* SIV: encryption giving a valid tag */
    EVP_CIPHER_CTX *ctx_enc = NULL; /* late AAD after plaintext: must fail */
    EVP_CIPHER_CTX *ctx_dec = NULL; /* late AAD after ciphertext: must fail */
    EVP_CIPHER_CTX *ctx_c_enc = NULL; /* as ctx_enc, EVP_Cipher() interface */
    EVP_CIPHER_CTX *ctx_c_dec = NULL; /* as ctx_dec, EVP_Cipher() interface */

    unsigned char key[EVP_MAX_KEY_LENGTH] = { 0 };
    unsigned char iv[EVP_MAX_IV_LENGTH] = { 0 };
    unsigned char aad[] = "aad";
    unsigned char msg[] = "message";
    unsigned char ct[sizeof(msg)] = { 0 };
    unsigned char tag[16] = { 0 };
    unsigned char out[sizeof(msg) + EVP_MAX_BLOCK_LENGTH];
    const unsigned char *dec_in = msg;
    OSSL_PARAM params[2], *dec_params = NULL;

    int i = 0, len = 0, testresult = 0;

    if (info->mode == EVP_CIPH_CCM_MODE /* fails at first AAD */
        || info->mode == EVP_CIPH_OCB_MODE) /* accepts late AAD */
        return 1;

    for (i = 0; i < info->keylen && i < (int)sizeof(key); i++)
        key[i] = (unsigned char)(0xA0 + i);
    for (i = 0; i < info->ivlen && i < (int)sizeof(iv); i++)
        iv[i] = (unsigned char)(0xB0 + i);

    /*
     * SIV checks the tag when the ciphertext is decrypted, so its decrypt
     * cases need a valid ciphertext and tag: take them from an encryption
     * of the same data.
     */
    if (info->mode == EVP_CIPH_SIV_MODE) {
        params[0] = OSSL_PARAM_construct_octet_string(
            OSSL_CIPHER_PARAM_AEAD_TAG, tag, sizeof(tag));
        params[1] = OSSL_PARAM_construct_end();
        if (!TEST_ptr(ctx_tag = EVP_CIPHER_CTX_new())
            || !TEST_true(EVP_EncryptInit_ex2(ctx_tag, info->ciph, key, iv,
                NULL))
            || !TEST_true(EVP_EncryptUpdate(ctx_tag, NULL, &len, aad,
                sizeof(aad)))
            || !TEST_true(EVP_EncryptUpdate(ctx_tag, ct, &len, msg,
                sizeof(msg)))
            || !TEST_true(EVP_EncryptFinal_ex(ctx_tag, out, &len))
            || !TEST_true(EVP_CIPHER_CTX_get_params(ctx_tag, params))) {
            TEST_info("test_evp_aead_late_aad %s: SIV tag", info->name);
            goto err;
        }
        dec_params = params;
        dec_in = ct;
    }

    /* encrypt: aad, then plaintext, then a late aad update must be rejected */
    ERR_clear_error();
    if (!TEST_ptr(ctx_enc = EVP_CIPHER_CTX_new())
        || !TEST_true(EVP_EncryptInit_ex2(ctx_enc, info->ciph, key, iv, NULL))
        || !TEST_true(EVP_EncryptUpdate(ctx_enc, NULL, &len, aad, sizeof(aad)))
        || !TEST_true(EVP_EncryptUpdate(ctx_enc, out, &len, msg, sizeof(msg)))
        || !TEST_false(EVP_EncryptUpdate(ctx_enc, NULL, &len, aad, sizeof(aad)))
        || !TEST_err_r(ERR_LIB_PROV, PROV_R_UPDATE_CALL_OUT_OF_ORDER)) {
        TEST_info("test_evp_aead_late_aad %s: encrypt", info->name);
        goto err;
    }

    /*
     * decrypt: same sequence, late aad after ciphertext must be rejected.
     * Except for SIV, the ciphertext content is irrelevant; the tag is never
     * finalized here.
     */
    ERR_clear_error();
    if (!TEST_ptr(ctx_dec = EVP_CIPHER_CTX_new())
        || !TEST_true(EVP_DecryptInit_ex2(ctx_dec, info->ciph, key, iv,
            dec_params))
        || !TEST_true(EVP_DecryptUpdate(ctx_dec, NULL, &len, aad, sizeof(aad)))
        || !TEST_true(EVP_DecryptUpdate(ctx_dec, out, &len, dec_in,
            sizeof(msg)))
        || !TEST_false(EVP_DecryptUpdate(ctx_dec, NULL, &len, aad, sizeof(aad)))
        || !TEST_err_r(ERR_LIB_PROV, PROV_R_UPDATE_CALL_OUT_OF_ORDER)) {
        TEST_info("test_evp_aead_late_aad %s: decrypt", info->name);
        goto err;
    }

    /* encrypt, EVP_Cipher() interface: out == NULL is AAD, same as update */
    ERR_clear_error();
    if (!TEST_ptr(ctx_c_enc = EVP_CIPHER_CTX_new())
        || !TEST_true(EVP_EncryptInit_ex2(ctx_c_enc, info->ciph, key, iv, NULL))
        || !TEST_int_ge(EVP_Cipher(ctx_c_enc, NULL, aad, sizeof(aad)), 0)
        || !TEST_int_ge(EVP_Cipher(ctx_c_enc, out, msg, sizeof(msg)), 0)
        || !TEST_int_lt(EVP_Cipher(ctx_c_enc, NULL, aad, sizeof(aad)), 0)
        || !TEST_err_r(ERR_LIB_PROV, PROV_R_UPDATE_CALL_OUT_OF_ORDER)) {
        TEST_info("test_evp_aead_late_aad %s: encrypt (EVP_Cipher)", info->name);
        goto err;
    }

    /* decrypt, EVP_Cipher() interface */
    ERR_clear_error();
    if (!TEST_ptr(ctx_c_dec = EVP_CIPHER_CTX_new())
        || !TEST_true(EVP_DecryptInit_ex2(ctx_c_dec, info->ciph, key, iv,
            dec_params))
        || !TEST_int_ge(EVP_Cipher(ctx_c_dec, NULL, aad, sizeof(aad)), 0)
        || !TEST_int_ge(EVP_Cipher(ctx_c_dec, out, dec_in, sizeof(msg)), 0)
        || !TEST_int_lt(EVP_Cipher(ctx_c_dec, NULL, aad, sizeof(aad)), 0)
        || !TEST_err_r(ERR_LIB_PROV, PROV_R_UPDATE_CALL_OUT_OF_ORDER)) {
        TEST_info("test_evp_aead_late_aad %s: decrypt (EVP_Cipher)", info->name);
        goto err;
    }

    testresult = 1;
err:
    EVP_CIPHER_CTX_free(ctx_tag);
    EVP_CIPHER_CTX_free(ctx_enc);
    EVP_CIPHER_CTX_free(ctx_dec);
    EVP_CIPHER_CTX_free(ctx_c_enc);
    EVP_CIPHER_CTX_free(ctx_c_dec);
    return testresult;
}

/*
 * After Final, a further Update on the same context must be rejected, both
 * encrypting and decrypting.
 *
 * TODO: also check the error reason (PROV_R_CIPHER_OPERATION_FAILED, as GCM
 * and CCM report); SIV, GCM-SIV and ChaCha20-Poly1305 currently reject
 * without raising one.
 */
static int test_evp_aead_finished_ctx(int idx)
{
    const AEAD_DATA *info = &aead_list[idx];
    EVP_CIPHER_CTX *ctx_enc = NULL;
    EVP_CIPHER_CTX *ctx_dec = NULL;

    OSSL_PARAM tagparams[2];

    int taglen = info->taglen;
    unsigned char key[EVP_MAX_KEY_LENGTH] = { 0 };
    unsigned char iv[EVP_MAX_IV_LENGTH] = { 0 };
    unsigned char tag[EVPTEST_TAG_LEN_MAX] = { 0 };

    static const unsigned char msg[] = "finished context regression";
    unsigned char ct[sizeof(msg) + EVP_MAX_BLOCK_LENGTH] = { 0 };
    unsigned char pt[sizeof(msg) + EVP_MAX_BLOCK_LENGTH] = { 0 };

    int i = 0, len = 0, testresult = 0;

    for (i = 0; i < info->keylen; i++)
        key[i] = (unsigned char)(0xA0 + i);
    for (i = 0; i < info->ivlen; i++)
        iv[i] = (unsigned char)(0xB0 + i);

    /* encrypt: Init, (CCM len), Update, Final */
    if (!TEST_ptr(ctx_enc = EVP_CIPHER_CTX_new())
        || !TEST_true(EVP_EncryptInit_ex2(ctx_enc, info->ciph, key, iv, NULL))
        || (info->mode == EVP_CIPH_CCM_MODE
            && !TEST_true(EVP_EncryptUpdate(ctx_enc, NULL, &len, NULL,
                sizeof(msg))))
        || !TEST_true(EVP_EncryptUpdate(ctx_enc, ct, &len, msg, sizeof(msg)))
        || !TEST_true(EVP_EncryptFinal_ex(ctx_enc, ct + len, &len))) {
        TEST_info("%s: encrypt", info->name);
        goto err;
    }

    tagparams[0] = OSSL_PARAM_construct_octet_string(OSSL_CIPHER_PARAM_AEAD_TAG,
        tag, taglen);
    tagparams[1] = OSSL_PARAM_construct_end();
    if (!TEST_true(EVP_CIPHER_CTX_get_params(ctx_enc, tagparams))) {
        TEST_info("%s: encrypt get tag", info->name);
        goto err;
    }

    /* the finished encrypt context must reject another Update */
    if (!TEST_false(EVP_EncryptUpdate(ctx_enc, pt, &len, msg, sizeof(msg)))) {
        TEST_info("%s: encrypt Update after Final", info->name);
        goto err;
    }

    /* decrypt: Init, set tag, (CCM len), Update, Final, compare */
    if (!TEST_ptr(ctx_dec = EVP_CIPHER_CTX_new())
        || !TEST_true(EVP_DecryptInit_ex2(ctx_dec, info->ciph, key, iv, NULL))
        || !TEST_true(EVP_CIPHER_CTX_set_params(ctx_dec, tagparams))
        || (info->mode == EVP_CIPH_CCM_MODE
            && !TEST_true(EVP_DecryptUpdate(ctx_dec, NULL, &len, NULL,
                sizeof(msg))))
        || !TEST_true(EVP_DecryptUpdate(ctx_dec, pt, &len, ct, sizeof(msg)))
        || !TEST_true(EVP_DecryptFinal_ex(ctx_dec, pt + len, &len))
        || !TEST_mem_eq(pt, sizeof(msg), msg, sizeof(msg))) {
        TEST_info("%s: decrypt", info->name);
        goto err;
    }

    /* the finished decrypt context must reject another Update */
    if (!TEST_false(EVP_DecryptUpdate(ctx_dec, pt, &len, ct, sizeof(msg)))) {
        TEST_info("%s: decrypt Update after Final", info->name);
        goto err;
    }

    testresult = 1;
err:
    ERR_clear_error();
    EVP_CIPHER_CTX_free(ctx_enc);
    EVP_CIPHER_CTX_free(ctx_dec);
    return testresult;
}

/*-
 * Pairwise consistency of the two documented ways to read the tag from an
 * encrypt context after EVP_EncryptFinal_ex():
 * - EVP_CIPHER_CTX_ctrl(EVP_CTRL_AEAD_GET_TAG)
 * - EVP_CIPHER_CTX_get_params(OSSL_CIPHER_PARAM_AEAD_TAG)
 * Both are read-only per the manual, so on the same context each must succeed
 * and return the same bytes.
 */
static int test_evp_aead_get_tag_pairwise(int idx)
{
    const AEAD_DATA *info = &aead_list[idx];
    EVP_CIPHER_CTX *ctx = NULL;
    OSSL_PARAM get_tagparams[2];
    static const unsigned char aad[] = "get tag pairwise";
    static const unsigned char pt[] = "ctrl and params must agree";
    unsigned char key[EVP_MAX_KEY_LENGTH] = { 0 };
    unsigned char iv[EVP_MAX_IV_LENGTH] = { 0 };
    unsigned char ct[sizeof(pt) + EVP_MAX_BLOCK_LENGTH] = { 0 };
    unsigned char tag_ctrl[EVPTEST_TAG_LEN_MAX] = { 0 };
    unsigned char tag_params[EVPTEST_TAG_LEN_MAX] = { 0 };
    int taglen = info->taglen;
    int i = 0, outlen = 0, finlen = 0, testresult = 0;

    for (i = 0; i < info->keylen; i++)
        key[i] = (unsigned char)(0xA0 + i);
    for (i = 0; i < info->ivlen; i++)
        iv[i] = (unsigned char)(0xB0 + i);

    if (!TEST_ptr(ctx = EVP_CIPHER_CTX_new())
        || !TEST_true(EVP_EncryptInit_ex2(ctx, info->ciph, key, iv, NULL))
        /* ccm must be told the payload length before aad or payload */
        || (info->mode == EVP_CIPH_CCM_MODE
            && !TEST_true(EVP_EncryptUpdate(ctx, NULL, &outlen, NULL,
                (int)sizeof(pt) - 1)))
        || !TEST_true(EVP_EncryptUpdate(ctx, NULL, &outlen, aad,
            (int)sizeof(aad) - 1))
        || !TEST_true(EVP_EncryptUpdate(ctx, ct, &outlen, pt,
            (int)sizeof(pt) - 1))
        || !TEST_true(EVP_EncryptFinal_ex(ctx, ct + outlen, &finlen)))
        goto err;

    /* read via ctrl */
    if (!TEST_true(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, taglen,
            tag_ctrl))) {
        TEST_info("ctrl tag read failed: cipher=%s taglen=%d",
            info->name, taglen);
        goto err;
    }

    /* read via params, same context */
    get_tagparams[0] = OSSL_PARAM_construct_octet_string(
        OSSL_CIPHER_PARAM_AEAD_TAG, tag_params, taglen);
    get_tagparams[1] = OSSL_PARAM_construct_end();
    if (!TEST_true(EVP_CIPHER_CTX_get_params(ctx, get_tagparams))) {
        TEST_info("params tag read failed: cipher=%s taglen=%d",
            info->name, taglen);
        goto err;
    }

    if (!TEST_mem_eq(tag_ctrl, taglen, tag_params, taglen)) {
        TEST_info("ctrl and params tags differ: cipher=%s taglen=%d",
            info->name, taglen);
        goto err;
    }

    testresult = 1;
err:
    EVP_CIPHER_CTX_free(ctx);
    return testresult;
}

/*-
 * A tag must be set before decrypting; EVP_DecryptFinal_ex() must reject
 * finalization when no tag has been supplied. Applies to every AEAD in
 * aead_list except the modes skipped below.
 */
static int test_evp_final_no_tag(int idx)
{
    const AEAD_DATA *info = &aead_list[idx];
    EVP_CIPHER_CTX *ctx_enc = NULL;
    EVP_CIPHER_CTX *ctx_dec = NULL;
    OSSL_PARAM params[2];
    unsigned char tag[16];
    unsigned char data[5] = { 1, 1, 1, 1, 1 };
    unsigned char ctext[EVP_MAX_BLOCK_LENGTH] = { 0 };
    unsigned char plaintext[sizeof(data)] = { 0 };
    int ctext_len = 0, len = 0, testresult = 0;
    unsigned char key[EVP_MAX_KEY_LENGTH] = {
        0xc9, 0xee, 0xa3, 0x0c, 0x1c, 0x59, 0x0c, 0x8b, 0xd8, 0xbb, 0xa1, 0x1c,
        0xbc, 0x3a, 0x56, 0xe7, 0xb7, 0xe1, 0x9f, 0xfd, 0x3b, 0x4a, 0xa3, 0xd5,
        0xc4, 0xdc, 0x2e, 0x62, 0xe6, 0x75, 0x15, 0x5c
    };
    unsigned char iv[EVP_MAX_IV_LENGTH] = {
        0x03, 0x2d, 0x79, 0xef, 0xed, 0x2e, 0xad, 0x3e, 0x0b, 0xdc, 0x8f, 0x57,
        0x0d, 0x0e, 0x0f, 0x10
    };

    /*
     * CCM requires the tag and payload length to be declared up front. OCB
     * emits plaintext before the tag check. SIV and GCM-SIV verify in the
     * payload update rather than in final. Skipped until the interface
     * behavior for these modes is settled.
     */
    if (info->mode == EVP_CIPH_CCM_MODE
        || info->mode == EVP_CIPH_OCB_MODE
        || info->mode == EVP_CIPH_SIV_MODE
        || info->mode == EVP_CIPH_GCM_SIV_MODE)
        return 1;

    if (!TEST_int_le(info->keylen, (int)sizeof(key))
        || !TEST_int_le(info->ivlen, (int)sizeof(iv))
        || !TEST_int_le(info->taglen, (int)sizeof(tag))) {
        TEST_info("%s: keylen %d, ivlen %d or taglen %d exceeds the buffers",
            EVP_CIPHER_get0_name(info->ciph), info->keylen, info->ivlen,
            info->taglen);
        goto err;
    }

    params[0] = OSSL_PARAM_construct_octet_string(OSSL_CIPHER_PARAM_AEAD_TAG,
        tag, sizeof(tag));
    params[1] = OSSL_PARAM_construct_end();

    if (!TEST_ptr(ctx_enc = EVP_CIPHER_CTX_new())
        || !TEST_true(EVP_EncryptInit_ex2(ctx_enc, info->ciph, key, iv, NULL))
        || !TEST_true(EVP_EncryptUpdate(ctx_enc, ctext, &ctext_len, data,
            sizeof(data)))
        || !TEST_true(EVP_EncryptFinal_ex(ctx_enc, ctext + ctext_len, &len))
        || !TEST_true(EVP_CIPHER_CTX_get_params(ctx_enc, params))) {
        TEST_info("%s: encrypt or tag retrieval failed",
            EVP_CIPHER_get0_name(info->ciph));
        goto err;
    }
    ctext_len += len;

    /* No tag is set on the decrypt side, so finalization must fail. */
    if (!TEST_ptr(ctx_dec = EVP_CIPHER_CTX_new())
        || !TEST_true(EVP_DecryptInit_ex2(ctx_dec, info->ciph, key, iv, NULL))
        || !TEST_true(EVP_DecryptUpdate(ctx_dec, plaintext, &len, ctext,
            ctext_len))
        || !TEST_mem_eq(plaintext, sizeof(data), data, sizeof(data))
        || !TEST_false(EVP_DecryptFinal_ex(ctx_dec, plaintext + len, &len))) {
        TEST_info("%s: decrypt without tag did not behave as expected",
            EVP_CIPHER_get0_name(info->ciph));
        goto err;
    }

    testresult = 1;
err:
    EVP_CIPHER_CTX_free(ctx_enc);
    EVP_CIPHER_CTX_free(ctx_dec);
    return testresult;
}

/*
 * After a completed encrypt, a further Update on the same context must be
 * rejected, and the Final that follows must fail as well instead of reporting
 * the earlier success.
 *
 * How a cipher gets there differs: GCM, OCB and ASCON mark the context
 * finished, while SIV does its single crypto operation inside the payload
 * Update and lets any later failed operation overwrite the stored result.
 *
 * CCM, GCM-SIV and ChaCha20-Poly1305 are skipped: Final currently succeeds
 * after the rejected Update, and what it should do is not settled yet.
 */
static int test_evp_aead_enc_retval(int idx)
{
    const AEAD_DATA *info = &aead_list[idx];
    EVP_CIPHER_CTX *enc_ctx = NULL;
    OSSL_PARAM tagparams[2];

    unsigned char key[EVP_MAX_KEY_LENGTH] = { 0 };
    unsigned char iv[EVP_MAX_IV_LENGTH] = { 0 };
    unsigned char tag[EVPTEST_TAG_LEN_MAX] = { 0 };

    static const unsigned char in[] = "input";
    unsigned char ct[sizeof(in) + EVP_MAX_BLOCK_LENGTH] = { 0 };

    int i = 0, len = 0, ret = 0;

    if (info->mode == EVP_CIPH_CCM_MODE
        || info->mode == EVP_CIPH_GCM_SIV_MODE
        || EVP_CIPHER_is_a(info->ciph, "ChaCha20-Poly1305"))
        return 1;

    for (i = 0; i < info->keylen; i++)
        key[i] = (unsigned char)(0xA0 + i);
    for (i = 0; i < info->ivlen; i++)
        iv[i] = (unsigned char)(0xB0 + i);

    tagparams[0] = OSSL_PARAM_construct_octet_string(OSSL_CIPHER_PARAM_AEAD_TAG,
        tag, info->taglen);
    tagparams[1] = OSSL_PARAM_construct_end();

    if (!TEST_ptr(enc_ctx = EVP_CIPHER_CTX_new())
        || !TEST_true(EVP_EncryptInit_ex2(enc_ctx, info->ciph, key, iv, NULL))
        || !TEST_true(EVP_EncryptUpdate(enc_ctx, ct, &len, in, sizeof(in)))
        || !TEST_true(EVP_EncryptFinal_ex(enc_ctx, ct + len, &len))
        || !TEST_true(EVP_CIPHER_CTX_get_params(enc_ctx, tagparams))) {
        TEST_info("%s: encrypt", info->name);
        goto err;
    }

    /* Encryption is fine, provoke error by repeating it on the same context */
    if (!TEST_false(EVP_EncryptUpdate(enc_ctx, ct, &len, in, sizeof(in)))
        || !TEST_false(EVP_EncryptFinal_ex(enc_ctx, ct + len, &len))) {
        TEST_info("%s: encrypt Update, Final after Final", info->name);
        goto err;
    }

    ret = 1;
err:
    ERR_clear_error();
    EVP_CIPHER_CTX_free(enc_ctx);
    return ret;
}

/*
 * After a completed decrypt, a further Update on the same context must be
 * rejected, and the Final that follows must fail as well instead of reporting
 * the earlier success.
 *
 * How a cipher gets there differs: GCM, OCB and ASCON mark the context
 * finished, while SIV does its single crypto operation inside the payload
 * Update and lets any later failed operation overwrite the stored result.
 *
 * CCM, GCM-SIV and ChaCha20-Poly1305 are skipped, as in
 * test_evp_aead_enc_retval(): what Final should do after the rejected Update
 * is not settled for them yet.
 */
static int test_evp_aead_dec_retval(int idx)
{
    static const unsigned char in[] = "input";

    const AEAD_DATA *info = &aead_list[idx];
    EVP_CIPHER_CTX *enc_ctx = NULL;
    EVP_CIPHER_CTX *dec_ctx = NULL;
    OSSL_PARAM tagparams[2];

    unsigned char key[EVP_MAX_KEY_LENGTH] = { 0 };
    unsigned char iv[EVP_MAX_IV_LENGTH] = { 0 };
    unsigned char tag[EVPTEST_TAG_LEN_MAX] = { 0 };
    unsigned char ct[sizeof(in) + EVP_MAX_BLOCK_LENGTH] = { 0 };
    unsigned char out[sizeof(in) + EVP_MAX_BLOCK_LENGTH] = { 0 };

    int i = 0, len = 0, ret = 0;

    if (info->mode == EVP_CIPH_CCM_MODE
        || info->mode == EVP_CIPH_GCM_SIV_MODE
        || EVP_CIPHER_is_a(info->ciph, "ChaCha20-Poly1305"))
        return TEST_skip("Cipher %s skipped, Final after a rejected Update "
                         "is not settled for it",
            info->name);

    for (i = 0; i < info->keylen; i++)
        key[i] = (unsigned char)(0xA0 + i);
    for (i = 0; i < info->ivlen; i++)
        iv[i] = (unsigned char)(0xB0 + i);

    tagparams[0] = OSSL_PARAM_construct_octet_string(OSSL_CIPHER_PARAM_AEAD_TAG,
        tag, info->taglen);
    tagparams[1] = OSSL_PARAM_construct_end();

    /* encrypt, to get a valid ciphertext and tag */
    if (!TEST_ptr(enc_ctx = EVP_CIPHER_CTX_new())
        || !TEST_true(EVP_EncryptInit_ex2(enc_ctx, info->ciph, key, iv, NULL))
        || !TEST_true(EVP_EncryptUpdate(enc_ctx, ct, &len, in, sizeof(in)))
        || !TEST_true(EVP_EncryptFinal_ex(enc_ctx, ct + len, &len))
        || !TEST_true(EVP_CIPHER_CTX_get_params(enc_ctx, tagparams))) {
        TEST_info("%s: encrypt", info->name);
        goto err;
    }

    /* decrypt on a separate context */
    if (!TEST_ptr(dec_ctx = EVP_CIPHER_CTX_new())
        || !TEST_true(EVP_DecryptInit_ex2(dec_ctx, info->ciph, key, iv, NULL))
        || !TEST_true(EVP_CIPHER_CTX_set_params(dec_ctx, tagparams))
        || !TEST_true(EVP_DecryptUpdate(dec_ctx, out, &len, ct, sizeof(in)))
        || !TEST_true(EVP_DecryptFinal_ex(dec_ctx, out + len, &len))
        || !TEST_mem_eq(out, sizeof(in), in, sizeof(in))) {
        TEST_info("%s: decrypt", info->name);
        goto err;
    }

    /* Decryption is fine, provoke error by repeating it on the same context */
    if (!TEST_false(EVP_DecryptUpdate(dec_ctx, out, &len, ct, sizeof(in)))
        || !TEST_false(EVP_DecryptFinal_ex(dec_ctx, out + len, &len))) {
        TEST_info("%s: decrypt Update, Final after Final", info->name);
        goto err;
    }

    ret = 1;
err:
    ERR_clear_error();
    EVP_CIPHER_CTX_free(dec_ctx);
    EVP_CIPHER_CTX_free(enc_ctx);
    return ret;
}

/*
 * An update with no input and a nonzero length must fail, except for the
 * CCM message length, which is passed with no input and no output. This is
 * checked for both encryption and decryption.
 */
static int test_evp_aead_update_null_input(int idx)
{
    const AEAD_DATA *info = &aead_list[idx];
    EVP_CIPHER_CTX *ctx = NULL;
    unsigned char key[EVP_MAX_KEY_LENGTH] = { 0 };
    unsigned char iv[EVP_MAX_IV_LENGTH] = { 0 };
    unsigned char out[16] = { 0xAB }, untouched[16] = { 0xAB };
    int outl = 0, testresult = 0;

    /* encrypt: no input, no output -- valid only as the CCM message length */
    ERR_clear_error();
    if (!TEST_ptr(ctx = EVP_CIPHER_CTX_new())
        || !TEST_true(EVP_EncryptInit_ex2(ctx, info->ciph, key, iv, NULL)))
        goto err;
    if (info->mode == EVP_CIPH_CCM_MODE) {
        if (!TEST_true(EVP_EncryptUpdate(ctx, NULL, &outl, NULL, 16))) {
            TEST_info("encrypt CCM length rejected: idx=%d cipher=%s",
                idx, info->name);
            goto err;
        }
    } else if (!TEST_false(EVP_EncryptUpdate(ctx, NULL, &outl, NULL, 16))
        || !TEST_err_r(ERR_LIB_PROV, ERR_R_PASSED_NULL_PARAMETER)) {
        TEST_info("encrypt no input, no output: idx=%d cipher=%s",
            idx, info->name);
        goto err;
    }
    EVP_CIPHER_CTX_free(ctx);
    ctx = NULL;

    /* encrypt: no input with an output buffer -- always fails, writes nothing */
    ERR_clear_error();
    if (!TEST_ptr(ctx = EVP_CIPHER_CTX_new())
        || !TEST_true(EVP_EncryptInit_ex2(ctx, info->ciph, key, iv, NULL))
        || !TEST_false(EVP_EncryptUpdate(ctx, out, &outl, NULL, 16))
        || !TEST_err_r(ERR_LIB_PROV, ERR_R_PASSED_NULL_PARAMETER)
        || !TEST_int_eq(outl, 0)
        || !TEST_mem_eq(out, sizeof(out), untouched, sizeof(untouched))) {
        TEST_info("encrypt no input, with output: idx=%d cipher=%s",
            idx, info->name);
        goto err;
    }
    EVP_CIPHER_CTX_free(ctx);
    ctx = NULL;

    /* decrypt: no input, no output -- valid only as the CCM message length */
    ERR_clear_error();
    if (!TEST_ptr(ctx = EVP_CIPHER_CTX_new())
        || !TEST_true(EVP_DecryptInit_ex2(ctx, info->ciph, key, iv, NULL)))
        goto err;
    if (info->mode == EVP_CIPH_CCM_MODE) {
        if (!TEST_true(EVP_DecryptUpdate(ctx, NULL, &outl, NULL, 16))) {
            TEST_info("decrypt CCM length rejected: idx=%d cipher=%s",
                idx, info->name);
            goto err;
        }
    } else if (!TEST_false(EVP_DecryptUpdate(ctx, NULL, &outl, NULL, 16))
        || !TEST_err_r(ERR_LIB_PROV, ERR_R_PASSED_NULL_PARAMETER)) {
        TEST_info("decrypt no input, no output: idx=%d cipher=%s",
            idx, info->name);
        goto err;
    }
    EVP_CIPHER_CTX_free(ctx);
    ctx = NULL;

    /* decrypt: no input with an output buffer -- always fails, writes nothing */
    ERR_clear_error();
    if (!TEST_ptr(ctx = EVP_CIPHER_CTX_new())
        || !TEST_true(EVP_DecryptInit_ex2(ctx, info->ciph, key, iv, NULL))
        || !TEST_false(EVP_DecryptUpdate(ctx, out, &outl, NULL, 16))
        || !TEST_err_r(ERR_LIB_PROV, ERR_R_PASSED_NULL_PARAMETER)
        || !TEST_int_eq(outl, 0)
        || !TEST_mem_eq(out, sizeof(out), untouched, sizeof(untouched))) {
        TEST_info("decrypt no input, with output: idx=%d cipher=%s",
            idx, info->name);
        goto err;
    }

    testresult = 1;
err:
    ERR_clear_error();
    EVP_CIPHER_CTX_free(ctx);
    return testresult;
}

/*
 * Cross-driver round-trip test for AEAD one-shot vs streaming paths.
 *
 * The streaming path (EVP_CipherUpdate/Final, dispatched to
 * OSSL_FUNC_CIPHER_UPDATE/_FINAL) is treated as the oracle.  For each
 * AEAD configuration we encrypt and decrypt the same (key, iv, aad, pt),
 * driving the body in two combinations:
 *
 *   1.  body encrypt via EVP_Cipher() (one-shot, OSSL_FUNC_CIPHER_CIPHER),
 *       body decrypt via EVP_CipherUpdate (streaming).
 *   2.  body encrypt via EVP_CipherUpdate, body decrypt via EVP_Cipher().
 *
 * Both combinations must recover the plaintext and verify the tag.  AAD
 * is always fed via EVP_CipherUpdate(NULL, ...): OCB's one-shot is body
 * only and the asymmetric "AAD streaming, body one-shot" call shape is
 * the natural pattern a caller reaching for EVP_Cipher() for throughput
 * would write anyway.
 *
 * CVE-2026-45445 (AES-OCB EVP_Cipher() ignored IV) was a silent failure
 * in this matrix: the one-shot encrypt path produced ciphertext under
 * Offset_0 = 0 regardless of IV, which the streaming decrypt path then
 * could not verify.  Adding this cross-check catches the same class of
 * bug for any future AEAD whose one-shot dispatch diverges from its
 * streaming dispatch.
 */
typedef struct {
    const char *name; /* EVP_CIPHER fetch name */
    size_t keylen;
    size_t ivlen;
    size_t taglen;
    int is_ccm; /* needs length-up-front + tag-before-body dance */
} AEAD_ONESHOT_CFG;

static const AEAD_ONESHOT_CFG aead_oneshot_cfgs[] = {
    { "AES-128-GCM", 16, 12, 16, 0 },
    { "AES-256-GCM", 32, 12, 16, 0 },
    { "AES-128-CCM", 16, 12, 16, 1 },
    { "AES-256-CCM", 32, 12, 16, 1 },
    { "AES-128-OCB", 16, 12, 16, 0 },
    { "AES-256-OCB", 32, 12, 16, 0 },
    { "ChaCha20-Poly1305", 32, 12, 16, 0 }
};

/*
 * Drive an encrypt or decrypt operation.  AAD always via EVP_CipherUpdate.
 * Body via EVP_Cipher() when oneshot_body is non-zero, EVP_CipherUpdate
 * otherwise.  On encrypt, fills *out and the caller-provided tag buffer.
 * On decrypt, reads from in and verifies tag; returns 0 if verification
 * fails (the test asserts the expected outcome).
 */
static int aead_oneshot_op(const AEAD_ONESHOT_CFG *cfg, int enc,
    int oneshot_body, const unsigned char *key,
    const unsigned char *iv, const unsigned char *aad,
    size_t aad_len, const unsigned char *in, size_t in_len,
    unsigned char *out, unsigned char *tag, const char **why)
{
    EVP_CIPHER_CTX *ctx = NULL;
    EVP_CIPHER *cipher = NULL;
    int outl = 0, tmpl = 0;
    int ok = 0;
    int body_rv;

    *why = NULL;

    if (!TEST_ptr(cipher = EVP_CIPHER_fetch(NULL, cfg->name, NULL))) {
        *why = "CIPHER_FETCH";
        goto end;
    }
    if (!TEST_ptr(ctx = EVP_CIPHER_CTX_new())) {
        *why = "CTX_NEW";
        goto end;
    }
    if (!TEST_true(EVP_CipherInit_ex(ctx, cipher, NULL, NULL, NULL, enc))) {
        *why = "INIT_CIPHER";
        goto end;
    }
    if (!TEST_int_gt(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN,
                         (int)cfg->ivlen, NULL),
            0)) {
        *why = "SET_IVLEN";
        goto end;
    }
    if (cfg->is_ccm) {
        /* Placeholder taglen on encrypt, real tag on decrypt; both before key+iv. */
        if (!TEST_int_gt(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG,
                             (int)cfg->taglen, enc ? NULL : tag),
                0)) {
            *why = "CCM_SET_TAG";
            goto end;
        }
    }
    if (!TEST_true(EVP_CipherInit_ex(ctx, NULL, NULL, key, iv, enc))) {
        *why = "INIT_KEY_IV";
        goto end;
    }
    if (cfg->is_ccm) {
        if (!TEST_true(EVP_CipherUpdate(ctx, NULL, &outl, NULL, (int)in_len))) {
            *why = "CCM_LEN_DECL";
            goto end;
        }
    }
    if (aad_len > 0
        && !TEST_true(EVP_CipherUpdate(ctx, NULL, &outl, aad, (int)aad_len))) {
        *why = "AAD";
        goto end;
    }
    if (!enc && !cfg->is_ccm
        && !TEST_int_gt(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG,
                            (int)cfg->taglen, tag),
            0)) {
        *why = "SET_TAG";
        goto end;
    }

    if (oneshot_body) {
        body_rv = EVP_Cipher(ctx, out, in, (unsigned int)in_len);
        if (cfg->is_ccm && !enc) {
            /* CCM decrypt: 0 means tag verify failed, < 0 means error. */
            if (!TEST_int_gt(body_rv, 0)) {
                *why = "ONESHOT_DECRYPT";
                goto end;
            }
        } else {
            if (!TEST_int_ge(body_rv, 0)) {
                *why = "ONESHOT_BODY";
                goto end;
            }
        }
        outl = (int)in_len;
    } else {
        if (!TEST_true(EVP_CipherUpdate(ctx, out, &outl, in, (int)in_len))) {
            *why = enc ? "STREAM_BODY_ENC" : "STREAM_BODY_DEC";
            goto end;
        }
    }

    if (!cfg->is_ccm) {
        if (!TEST_true(EVP_CipherFinal_ex(ctx, out + outl, &tmpl))) {
            *why = enc ? "FINAL_ENC" : "FINAL_DEC";
            goto end;
        }
    }

    if (enc) {
        if (!TEST_int_gt(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG,
                             (int)cfg->taglen, tag),
                0)) {
            *why = "GET_TAG";
            goto end;
        }
    }
    ok = 1;
end:
    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_free(cipher);
    return ok;
}

/*
 * For each AEAD row we run two AAD modes, and within each AAD mode two
 * cross-driver round trips:
 *
 *   aad_mode 0:  no AAD.  Critical for catching the OCB-style bug: any
 *                EVP_CipherUpdate(NULL, aad, ...) call before the body
 *                would itself pass through the (correct) streaming
 *                handler and apply the buffered IV, masking the one-shot
 *                handler's failure to do so.  With aad_len == 0 we make
 *                EVP_Cipher() the very first cipher operation on the
 *                context, which is the shape the bug requires.
 *
 *   aad_mode 1:  with AAD via streaming.  Catches divergence between the
 *                drivers when AAD is in play.
 *
 *   leg 0:       encrypt-oneshot   + decrypt-streaming
 *   leg 1:       encrypt-streaming + decrypt-oneshot
 *
 * The test index encodes (cipher, aad_mode) so a failure points at both.
 */
static int test_aead_oneshot_roundtrip(int idx)
{
    static const unsigned char fixed_key[32] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
    };
    static const unsigned char fixed_iv[12] = {
        0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab
    };
    static const unsigned char fixed_aad[] = "extra:context";
    static const unsigned char fixed_pt[] = "THE QUICK BROWN FOX JUMPS OVER LAZY!!";
    const AEAD_ONESHOT_CFG *cfg = &aead_oneshot_cfgs[idx / 2];
    int with_aad = idx % 2;
    size_t aad_len = with_aad ? sizeof(fixed_aad) - 1 : 0;
    size_t pt_len = sizeof(fixed_pt) - 1;
    EVP_CIPHER *probe = NULL;
    unsigned char ct[64], pt[64];
    unsigned char tag_oneshot[16], tag_stream[16];
    const char *why = NULL;
    int leg, ok = 0;

    /*
     * Probe for the cipher: a build with no-ocb / no-chacha / etc. will
     * not have it, and we treat that as a pass (nothing to test here).
     */
    ERR_set_mark();
    probe = EVP_CIPHER_fetch(NULL, cfg->name, NULL);
    ERR_pop_to_mark();
    if (probe == NULL) {
        TEST_info("skipping, '%s' is not available", cfg->name);
        return 1;
    }
    EVP_CIPHER_free(probe);

    for (leg = 0; leg <= 1; leg++) {
        int enc_oneshot = (leg == 0);
        unsigned char *tag = enc_oneshot ? tag_oneshot : tag_stream;

        memset(ct, 0, sizeof(ct));
        memset(pt, 0, sizeof(pt));
        memset(tag, 0, cfg->taglen);

        if (!aead_oneshot_op(cfg, /*enc=*/1, /*oneshot_body=*/enc_oneshot,
                fixed_key, fixed_iv, fixed_aad, aad_len,
                fixed_pt, pt_len, ct, tag, &why)) {
            TEST_error("%s (%s): encrypt leg %d (%s body) failed at %s",
                cfg->name, with_aad ? "with AAD" : "no AAD",
                leg, enc_oneshot ? "oneshot" : "stream",
                why ? why : "?");
            goto end;
        }
        if (!aead_oneshot_op(cfg, /*enc=*/0, /*oneshot_body=*/!enc_oneshot,
                fixed_key, fixed_iv, fixed_aad, aad_len,
                ct, pt_len, pt, tag, &why)) {
            TEST_error("%s (%s): decrypt leg %d (%s body) failed at %s",
                cfg->name, with_aad ? "with AAD" : "no AAD",
                leg, enc_oneshot ? "stream" : "oneshot",
                why ? why : "?");
            goto end;
        }
        if (!TEST_mem_eq(pt, pt_len, fixed_pt, pt_len)) {
            TEST_error("%s (%s): leg %d: recovered plaintext differs",
                cfg->name, with_aad ? "with AAD" : "no AAD", leg);
            goto end;
        }
    }

    /*
     * Both legs share the same (key, iv, aad, pt) and must therefore
     * agree on the tag bit-for-bit, regardless of which driver computed
     * it.  This catches the OCB-style failure where the one-shot path
     * silently emits a different ciphertext/tag from the streaming path.
     */
    if (!TEST_mem_eq(tag_oneshot, cfg->taglen, tag_stream, cfg->taglen)) {
        TEST_error("%s (%s): oneshot-encrypt tag != streaming-encrypt tag",
            cfg->name, with_aad ? "with AAD" : "no AAD");
        goto end;
    }
    ok = 1;
end:
    return ok;
}

/*
 * Verify stale key is not being used after providing a new key in multiple steps.
 * This test performs a full round of encryption and then changes the
 * key and then the IV in a multi-step init.
 * This is compared to another context without reinitialization to check
 * if the new key is loaded correctly.
 */
static int test_evp_stale_key_reinit(int idx)
{
    const AEAD_DATA *info = &aead_list[idx];
    EVP_CIPHER_CTX *ctx_reinit = NULL; /* used to test multi step init KEY->IV */
    EVP_CIPHER_CTX *ctx_onestep = NULL; /* base test with single step init */

    OSSL_PARAM ivparams[2];
    OSSL_PARAM tagparams[2];
    OSSL_PARAM get_tagparams[2];

    int ivlen = info->ivlen;
    unsigned char key[EVP_MAX_KEY_LENGTH] = { 0 };
    unsigned char key2[EVP_MAX_KEY_LENGTH] = { 0 };
    unsigned char iv[EVP_MAX_IV_LENGTH] = { 0 };
    unsigned char iv2[EVP_MAX_IV_LENGTH] = { 0 };

    size_t pt_size = 0, j = 0;
    unsigned char pt[128] = { 0 };

    unsigned char ct[128] = { 0 };
    int ct_len = 0;
    int ct_fin_len = 0;

    unsigned char ct_reinit[128] = { 0 };
    int ct_reinit_len = 0;
    int ct_reinit_fin_len = 0;

    unsigned char ct_onestep[128] = { 0 };
    int ct_onestep_len = 0;
    int ct_onestep_fin_len = 0;

    int taglen = info->taglen;
    unsigned char tag[EVPTEST_TAG_LEN_MAX] = { 0 };
    unsigned char tag_reinit[EVPTEST_TAG_LEN_MAX] = { 0 };
    unsigned char tag_onestep[EVPTEST_TAG_LEN_MAX] = { 0 };

    int blocksz = 0, tmplen = 0, testresult = 0, i = 0;
    char *errmsg = NULL;

    ivparams[0] = OSSL_PARAM_construct_int(OSSL_CIPHER_PARAM_AEAD_IVLEN, &ivlen);
    ivparams[1] = OSSL_PARAM_construct_end();
    tagparams[0] = OSSL_PARAM_construct_int(OSSL_CIPHER_PARAM_AEAD_TAGLEN, &taglen);
    tagparams[1] = OSSL_PARAM_construct_end();

    blocksz = EVP_CIPHER_get_block_size(info->ciph);
    pt_size = (blocksz > 1) ? (size_t)blocksz * 2 : 31;

    for (i = 0; i < info->keylen && i < (int)sizeof(key); i++)
        key[i] = (unsigned char)(0xA0 + i);
    for (i = 0; i < info->keylen && i < (int)sizeof(key2); i++)
        key2[i] = (unsigned char)(0xF0 + i);

    for (i = 0; i < info->ivlen && i < (int)sizeof(iv); i++)
        iv[i] = (unsigned char)(0xB0 + i);
    for (i = 0; i < info->ivlen && i < (int)sizeof(iv2); i++)
        iv2[i] = (unsigned char)(0xDA + i);

    for (j = 0; j < pt_size; j++)
        pt[j] = (unsigned char)(0xA7);

    if (!TEST_ptr(ctx_reinit = EVP_CIPHER_CTX_new())) {
        errmsg = "CTX_REINIT_ALLOC";
        goto err;
    }

    if (!TEST_true(EVP_EncryptInit_ex(ctx_reinit, info->ciph,
            NULL, NULL, NULL))) {
        errmsg = "CTX_FIRST_INIT";
        goto err;
    }

    if (info->mode == EVP_CIPH_CCM_MODE) {
        if (!TEST_true(EVP_CIPHER_CTX_set_params(ctx_reinit, ivparams))) {
            errmsg = "CCM_SET_IVLEN";
            goto err;
        }
        if (!TEST_true(EVP_CIPHER_CTX_set_params(ctx_reinit, tagparams))) {
            errmsg = "CCM_SET_TAGLEN";
            goto err;
        }
    }

    /* Initialize first with key */
    if (!TEST_true(EVP_EncryptInit_ex(ctx_reinit, NULL, NULL, key, iv))) {
        errmsg = "FIRST_KEY_INIT";
        goto err;
    }

    if (info->mode == EVP_CIPH_CCM_MODE
        && !TEST_true(EVP_EncryptUpdate(ctx_reinit, NULL,
            &tmplen, NULL, (int)pt_size))) {
        errmsg = "CCM_DECLARE_PTLEN";
        goto err;
    }

    if (!TEST_true(EVP_EncryptUpdate(ctx_reinit, ct, &ct_len,
            pt, (int)pt_size))) {
        errmsg = "ENCRYPT_UPDATE";
        goto err;
    }

    if (!TEST_true(EVP_EncryptFinal_ex(ctx_reinit, ct + ct_len,
            &ct_fin_len))) {
        errmsg = "ENCRYPT_FINAL";
        goto err;
    }

    ct_len += ct_fin_len;

    get_tagparams[0] = OSSL_PARAM_construct_octet_string(OSSL_CIPHER_PARAM_AEAD_TAG, tag, taglen);
    get_tagparams[1] = OSSL_PARAM_construct_end();

    if (!TEST_true(EVP_CIPHER_CTX_get_params(ctx_reinit, get_tagparams))) {
        errmsg = "AEAD_GET_TAG";
        goto err;
    }

    /* use same context with a different key and iv in multiple steps */
    if (!TEST_true(EVP_EncryptInit_ex(ctx_reinit, NULL, NULL, key2, NULL))) {
        errmsg = "REINIT_KEY";
        goto err;
    }

    if (!TEST_true(EVP_EncryptInit_ex(ctx_reinit, NULL, NULL, NULL, iv2))) {
        errmsg = "REINIT_IV";
        goto err;
    }

    if (info->mode == EVP_CIPH_CCM_MODE
        && !TEST_true(EVP_EncryptUpdate(ctx_reinit, NULL,
            &tmplen, NULL, (int)pt_size))) {
        errmsg = "CCM_DECLARE_PTLEN";
        goto err;
    }

    if (!TEST_true(EVP_EncryptUpdate(ctx_reinit, ct_reinit,
            &ct_reinit_len, pt, (int)pt_size))) {
        errmsg = "ENCRYPT_UPDATE";
        goto err;
    }

    if (!TEST_true(EVP_EncryptFinal_ex(ctx_reinit,
            ct_reinit + ct_reinit_len, &ct_reinit_fin_len))) {
        errmsg = "ENCRYPT_FINAL";
        goto err;
    }

    ct_reinit_len += ct_reinit_fin_len;
    get_tagparams[0] = OSSL_PARAM_construct_octet_string(
        OSSL_CIPHER_PARAM_AEAD_TAG, tag_reinit, taglen);

    if (!TEST_true(EVP_CIPHER_CTX_get_params(ctx_reinit, get_tagparams))) {
        errmsg = "AEAD_GET_TAG";
        goto err;
    }

    /* Initialize in a single step */
    if (!TEST_ptr(ctx_onestep = EVP_CIPHER_CTX_new())) {
        errmsg = "CTX_ALLOC_BASE_CASE";
        goto err;
    }

    if (!TEST_true(EVP_EncryptInit_ex(ctx_onestep, info->ciph,
            NULL, NULL, NULL))) {
        errmsg = "BASE_CASE_INIT";
        goto err;
    }

    if (info->mode == EVP_CIPH_CCM_MODE) {
        if (!TEST_true(EVP_CIPHER_CTX_set_params(ctx_onestep, ivparams))) {
            errmsg = "CCM_SET_IVLEN";
            goto err;
        }
        if (!TEST_true(EVP_CIPHER_CTX_set_params(ctx_onestep, tagparams))) {
            errmsg = "CCM_SET_TAGLEN";
            goto err;
        }
    }

    if (!TEST_true(EVP_EncryptInit_ex(ctx_onestep, NULL, NULL, key2, iv2))) {
        errmsg = "SINGLE_STEP_INIT";
        goto err;
    }

    if (blocksz > 1)
        EVP_CIPHER_CTX_set_padding(ctx_onestep, 0);

    if (info->mode == EVP_CIPH_CCM_MODE
        && !TEST_true(EVP_EncryptUpdate(ctx_onestep, NULL,
            &tmplen, NULL, (int)pt_size))) {
        errmsg = "CCM_DECLARE_PTLEN";
        goto err;
    }

    if (!TEST_true(EVP_EncryptUpdate(ctx_onestep, ct_onestep,
            &ct_onestep_len, pt, (int)pt_size))) {
        errmsg = "ENCRYPT_UPDATE";
        goto err;
    }

    if (!TEST_true(EVP_EncryptFinal_ex(ctx_onestep,
            ct_onestep + ct_onestep_len, &ct_onestep_fin_len))) {
        errmsg = "ENCRYPT_FINAL_ONE_STEP";
        goto err;
    }

    ct_onestep_len += ct_onestep_fin_len;
    get_tagparams[0] = OSSL_PARAM_construct_octet_string(
        OSSL_CIPHER_PARAM_AEAD_TAG, tag_onestep, taglen);

    if (!TEST_true(EVP_CIPHER_CTX_get_params(ctx_onestep,
            get_tagparams))) {
        errmsg = "AEAD_GET_TAG";
        goto err;
    }

    /* Compare single-call vs key->iv */
    if (!TEST_int_eq(ct_reinit_len, ct_onestep_len)
        || !TEST_mem_eq(ct_reinit, ct_reinit_len,
            ct_onestep, ct_onestep_len)) {
        errmsg = "CT_MISMATCH_SINGLE_vs_REINIT";
        goto err;
    }

    if (!TEST_mem_eq(tag_onestep, taglen, tag_reinit, taglen)) {
        errmsg = "TAG_MISMATCH_SINGLE_vs_REINIT";
        goto err;
    }

    testresult = 1;

err:
    if (errmsg != NULL) {
        TEST_info("evp_stale_key_reinit_test %d, %s: %s",
            idx, errmsg, info->name);
    }

    EVP_CIPHER_CTX_free(ctx_onestep);
    EVP_CIPHER_CTX_free(ctx_reinit);
    return testresult;
}

static const unsigned char kGCMResetKey[] = {
    0xfe, 0xff, 0xe9, 0x92, 0x86, 0x65, 0x73, 0x1c, 0x6d, 0x6a, 0x8f, 0x94,
    0x67, 0x30, 0x83, 0x08, 0xfe, 0xff, 0xe9, 0x92, 0x86, 0x65, 0x73, 0x1c,
    0x6d, 0x6a, 0x8f, 0x94, 0x67, 0x30, 0x83, 0x08
};

static const unsigned char iGCMResetIV1[] = {
    0xca, 0xfe, 0xba, 0xbe, 0xfa, 0xce, 0xdb, 0xad
};

static const unsigned char iGCMResetIV2[] = {
    0xca, 0xfe, 0xba, 0xbe, 0xfa, 0xce, 0xdb, 0xad, 0xde, 0xca, 0xf8, 0x88
};

static const unsigned char gcmResetPlaintext[] = {
    0xd9, 0x31, 0x32, 0x25, 0xf8, 0x84, 0x06, 0xe5, 0xa5, 0x59, 0x09, 0xc5,
    0xaf, 0xf5, 0x26, 0x9a, 0x86, 0xa7, 0xa9, 0x53, 0x15, 0x34, 0xf7, 0xda,
    0x2e, 0x4c, 0x30, 0x3d, 0x8a, 0x31, 0x8a, 0x72, 0x1c, 0x3c, 0x0c, 0x95,
    0x95, 0x68, 0x09, 0x53, 0x2f, 0xcf, 0x0e, 0x24, 0x49, 0xa6, 0xb5, 0x25,
    0xb1, 0x6a, 0xed, 0xf5, 0xaa, 0x0d, 0xe6, 0x57, 0xba, 0x63, 0x7b, 0x39
};

static const unsigned char gcmResetCiphertext1[] = {
    0xc3, 0x76, 0x2d, 0xf1, 0xca, 0x78, 0x7d, 0x32, 0xae, 0x47, 0xc1, 0x3b,
    0xf1, 0x98, 0x44, 0xcb, 0xaf, 0x1a, 0xe1, 0x4d, 0x0b, 0x97, 0x6a, 0xfa,
    0xc5, 0x2f, 0xf7, 0xd7, 0x9b, 0xba, 0x9d, 0xe0, 0xfe, 0xb5, 0x82, 0xd3,
    0x39, 0x34, 0xa4, 0xf0, 0x95, 0x4c, 0xc2, 0x36, 0x3b, 0xc7, 0x3f, 0x78,
    0x62, 0xac, 0x43, 0x0e, 0x64, 0xab, 0xe4, 0x99, 0xf4, 0x7c, 0x9b, 0x1f
};

static const unsigned char gcmResetCiphertext2[] = {
    0x52, 0x2d, 0xc1, 0xf0, 0x99, 0x56, 0x7d, 0x07, 0xf4, 0x7f, 0x37, 0xa3,
    0x2a, 0x84, 0x42, 0x7d, 0x64, 0x3a, 0x8c, 0xdc, 0xbf, 0xe5, 0xc0, 0xc9,
    0x75, 0x98, 0xa2, 0xbd, 0x25, 0x55, 0xd1, 0xaa, 0x8c, 0xb0, 0x8e, 0x48,
    0x59, 0x0d, 0xbb, 0x3d, 0xa7, 0xb0, 0x8b, 0x10, 0x56, 0x82, 0x88, 0x38,
    0xc5, 0xf6, 0x1e, 0x63, 0x93, 0xba, 0x7a, 0x0a, 0xbc, 0xc9, 0xf6, 0x62
};

static const unsigned char gcmAAD[] = {
    0xfe, 0xed, 0xfa, 0xce, 0xde, 0xad, 0xbe, 0xef, 0xfe, 0xed, 0xfa, 0xce,
    0xde, 0xad, 0xbe, 0xef, 0xab, 0xad, 0xda, 0xd2
};

static const unsigned char gcmResetTag1[] = {
    0x3a, 0x33, 0x7d, 0xbf, 0x46, 0xa7, 0x92, 0xc4, 0x5e, 0x45, 0x49, 0x13,
    0xfe, 0x2e, 0xa8, 0xf2
};

static const unsigned char gcmResetTag2[] = {
    0x76, 0xfc, 0x6e, 0xce, 0x0f, 0x4e, 0x17, 0x68, 0xcd, 0xdf, 0x88, 0x53,
    0xbb, 0x2d, 0x55, 0x1b
};

typedef struct {
    const unsigned char *iv1;
    const unsigned char *iv2;
    const unsigned char *expected1;
    const unsigned char *expected2;
    const unsigned char *tag1;
    const unsigned char *tag2;
    size_t ivlen1;
    size_t ivlen2;
    size_t expectedlen1;
    size_t expectedlen2;
} TEST_GCM_IV_REINIT_st;

static const TEST_GCM_IV_REINIT_st gcm_reinit_tests[] = {
    { iGCMResetIV1, iGCMResetIV2, gcmResetCiphertext1, gcmResetCiphertext2,
        gcmResetTag1, gcmResetTag2, sizeof(iGCMResetIV1), sizeof(iGCMResetIV2),
        sizeof(gcmResetCiphertext1), sizeof(gcmResetCiphertext2) },
    { iGCMResetIV2, iGCMResetIV1, gcmResetCiphertext2, gcmResetCiphertext1,
        gcmResetTag2, gcmResetTag1, sizeof(iGCMResetIV2), sizeof(iGCMResetIV1),
        sizeof(gcmResetCiphertext2), sizeof(gcmResetCiphertext1) }
};

static int test_gcm_reinit(int idx)
{
    int outlen1, outlen2, outlen3;
    int testresult = 0;
    unsigned char outbuf[1024];
    unsigned char tag[16];
    const TEST_GCM_IV_REINIT_st *t = &gcm_reinit_tests[idx];
    EVP_CIPHER_CTX *ctx = NULL;
    EVP_CIPHER *type = NULL;
    size_t taglen = sizeof(tag);
    char *errmsg = NULL;

    if (!TEST_ptr(ctx = EVP_CIPHER_CTX_new())) {
        errmsg = "CTX_ALLOC";
        goto err;
    }
    if (!TEST_ptr(type = EVP_CIPHER_fetch(NULL, "aes-256-gcm", NULL))) {
        errmsg = "CIPHER_FETCH";
        goto err;
    }
    if (!TEST_true(EVP_CipherInit_ex(ctx, type, NULL, NULL, NULL, 1))) {
        errmsg = "ENC_INIT";
        goto err;
    }
    if (!TEST_int_gt(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN,
                         (int)t->ivlen1, NULL),
            0)) {
        errmsg = "SET_IVLEN1";
        goto err;
    }
    if (!TEST_true(EVP_CipherInit_ex(ctx, NULL, NULL, kGCMResetKey, t->iv1, 1))) {
        errmsg = "SET_IV1";
        goto err;
    }
    if (!TEST_true(EVP_CipherUpdate(ctx, NULL, &outlen3, gcmAAD, sizeof(gcmAAD)))) {
        errmsg = "AAD1";
        goto err;
    }
    EVP_CIPHER_CTX_set_padding(ctx, 0);
    if (!TEST_true(EVP_CipherUpdate(ctx, outbuf, &outlen1, gcmResetPlaintext,
            sizeof(gcmResetPlaintext)))) {
        errmsg = "CIPHER_UPDATE1";
        goto err;
    }
    if (!TEST_true(EVP_CipherFinal_ex(ctx, outbuf + outlen1, &outlen2))) {
        errmsg = "CIPHER_FINAL1";
        goto err;
    }
    if (!TEST_mem_eq(t->expected1, t->expectedlen1, outbuf, outlen1 + outlen2)) {
        errmsg = "WRONG_RESULT1";
        goto err;
    }
    if (!TEST_int_gt(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG,
                         (int)taglen, tag),
            0)) {
        errmsg = "GET_TAG1";
        goto err;
    }
    if (!TEST_mem_eq(t->tag1, taglen, tag, taglen)) {
        errmsg = "TAG_ERROR1";
        goto err;
    }
    /* Now reinit */
    if (!TEST_int_gt(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN,
                         (int)t->ivlen2, NULL),
            0)) {
        errmsg = "SET_IVLEN2";
        goto err;
    }
    if (!TEST_true(EVP_CipherInit_ex(ctx, NULL, NULL, NULL, t->iv2, -1))) {
        errmsg = "SET_IV2";
        goto err;
    }
    if (!TEST_true(EVP_CipherUpdate(ctx, NULL, &outlen3, gcmAAD, sizeof(gcmAAD)))) {
        errmsg = "AAD2";
        goto err;
    }
    if (!TEST_true(EVP_CipherUpdate(ctx, outbuf, &outlen1, gcmResetPlaintext,
            sizeof(gcmResetPlaintext)))) {
        errmsg = "CIPHER_UPDATE2";
        goto err;
    }
    if (!TEST_true(EVP_CipherFinal_ex(ctx, outbuf + outlen1, &outlen2))) {
        errmsg = "CIPHER_FINAL2";
        goto err;
    }
    if (!TEST_mem_eq(t->expected2, t->expectedlen2, outbuf, outlen1 + outlen2)) {
        errmsg = "WRONG_RESULT2";
        goto err;
    }
    if (!TEST_int_gt(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG,
                         (int)taglen, tag),
            0)) {
        errmsg = "GET_TAG2";
        goto err;
    }
    if (!TEST_mem_eq(t->tag2, taglen, tag, taglen)) {
        errmsg = "TAG_ERROR2";
        goto err;
    }
    testresult = 1;
err:
    if (errmsg != NULL)
        TEST_info("evp_init_test %d: %s", idx, errmsg);
    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_free(type);
    return testresult;
}

/*
 * a fresh context without a key should fail to do anything meaningful
 * with AAD, plaintext or ciphertext, and Final must not succeed either
 */
static int test_evp_aead_no_key(int idx)
{
    const AEAD_DATA *info = &aead_list[idx];
    EVP_CIPHER_CTX *ctx_enc = NULL;
    EVP_CIPHER_CTX *ctx_dec = NULL;

    static const unsigned char msg[] = "no key regression";
    static const unsigned char aad[] = "no key aad";
    unsigned char out[sizeof(msg) + EVP_MAX_BLOCK_LENGTH] = { 0 };

    int len = 0, testresult = 0;

    if (!TEST_ptr(ctx_enc = EVP_CIPHER_CTX_new())
        || !TEST_true(EVP_EncryptInit_ex2(ctx_enc, info->ciph, NULL, NULL, NULL))
        || (info->mode == EVP_CIPH_CCM_MODE
            && !TEST_false(EVP_EncryptUpdate(ctx_enc, NULL, &len, NULL, sizeof(msg))))
        || !TEST_false(EVP_EncryptUpdate(ctx_enc, NULL, &len, aad, sizeof(aad)))
        || !TEST_false(EVP_EncryptUpdate(ctx_enc, out, &len, msg, sizeof(msg)))
        || !TEST_false(EVP_EncryptFinal_ex(ctx_enc, out, &len))) {
        TEST_info("%s: encrypt without key", info->name);
        goto err;
    }

    if (!TEST_ptr(ctx_dec = EVP_CIPHER_CTX_new())
        || !TEST_true(EVP_DecryptInit_ex2(ctx_dec, info->ciph, NULL, NULL, NULL))
        || (info->mode == EVP_CIPH_CCM_MODE
            && !TEST_false(EVP_DecryptUpdate(ctx_dec, NULL, &len, NULL, sizeof(msg))))
        || !TEST_false(EVP_DecryptUpdate(ctx_dec, NULL, &len, aad, sizeof(aad)))
        || !TEST_false(EVP_DecryptUpdate(ctx_dec, out, &len, msg, sizeof(msg)))
        || !TEST_false(EVP_DecryptFinal_ex(ctx_dec, out, &len))) {
        TEST_info("%s: decrypt without key", info->name);
        goto err;
    }

    testresult = 1;
err:
    ERR_clear_error();
    EVP_CIPHER_CTX_free(ctx_enc);
    EVP_CIPHER_CTX_free(ctx_dec);
    return testresult;
}

static int aes_gcm_encrypt(const unsigned char *gcm_key, size_t gcm_key_s,
    const unsigned char *gcm_iv, size_t gcm_ivlen,
    const unsigned char *gcm_pt, size_t gcm_pt_s,
    const unsigned char *gcm_aad, size_t gcm_aad_s,
    const unsigned char *gcm_ct, size_t gcm_ct_s,
    const unsigned char *gcm_tag, size_t gcm_tag_s)
{
    int ret = 0;
    EVP_CIPHER_CTX *ctx;
    EVP_CIPHER *cipher = NULL;
    int outlen, tmplen;
    unsigned char outbuf[1024];
    unsigned char outtag[16];
    OSSL_PARAM params[4] = {
        OSSL_PARAM_END, OSSL_PARAM_END, OSSL_PARAM_END, OSSL_PARAM_END
    };

    if (!TEST_ptr(ctx = EVP_CIPHER_CTX_new())
        || !TEST_ptr(cipher = EVP_CIPHER_fetch(NULL, "AES-256-GCM", "")))
        goto err;

    params[0] = OSSL_PARAM_construct_size_t(OSSL_CIPHER_PARAM_AEAD_IVLEN,
        &gcm_ivlen);

    if (!TEST_true(EVP_EncryptInit_ex2(ctx, cipher, gcm_key, gcm_iv, params))
        || (gcm_aad != NULL
            && !TEST_true(EVP_EncryptUpdate(ctx, NULL, &outlen,
                gcm_aad, (int)gcm_aad_s)))
        || !TEST_true(EVP_EncryptUpdate(ctx, outbuf, &outlen,
            gcm_pt, (int)gcm_pt_s))
        || !TEST_true(EVP_EncryptFinal_ex(ctx, outbuf, &tmplen)))
        goto err;

    params[0] = OSSL_PARAM_construct_octet_string(OSSL_CIPHER_PARAM_AEAD_TAG,
        outtag, sizeof(outtag));

    if (!TEST_true(EVP_CIPHER_CTX_get_params(ctx, params))
        || !TEST_mem_eq(outbuf, outlen, gcm_ct, gcm_ct_s)
        || !TEST_mem_eq(outtag, gcm_tag_s, gcm_tag, gcm_tag_s))
        goto err;

    params[0] = OSSL_PARAM_construct_octet_string(OSSL_CIPHER_PARAM_IV,
        NULL, 0);
    params[1] = OSSL_PARAM_construct_octet_string(OSSL_CIPHER_PARAM_UPDATED_IV,
        NULL, 0);
    params[2] = OSSL_PARAM_construct_octet_string(OSSL_CIPHER_PARAM_AEAD_TAG,
        NULL, 0);
    params[3] = OSSL_PARAM_construct_end();
    if (!TEST_true(EVP_CIPHER_CTX_get_params(ctx, params))
        || !TEST_size_t_eq(params[0].return_size, gcm_ivlen)
        || !TEST_size_t_eq(params[1].return_size, gcm_ivlen)
        || !TEST_size_t_eq(params[2].return_size, sizeof(outtag)))
        goto err;

    ret = 1;
err:
    EVP_CIPHER_free(cipher);
    EVP_CIPHER_CTX_free(ctx);

    return ret;
}

static int aes_gcm_decrypt(const unsigned char *gcm_key, size_t gcm_key_s,
    const unsigned char *gcm_iv, size_t gcm_ivlen,
    const unsigned char *gcm_pt, size_t gcm_pt_s,
    const unsigned char *gcm_aad, size_t gcm_aad_s,
    const unsigned char *gcm_ct, size_t gcm_ct_s,
    const unsigned char *gcm_tag, size_t gcm_tag_s)
{
    int ret = 0;
    EVP_CIPHER_CTX *ctx;
    EVP_CIPHER *cipher = NULL;
    int outlen;
    unsigned char outbuf[1024];
    OSSL_PARAM params[2] = {
        OSSL_PARAM_END, OSSL_PARAM_END
    };

    if ((ctx = EVP_CIPHER_CTX_new()) == NULL)
        goto err;

    if ((cipher = EVP_CIPHER_fetch(NULL, "AES-256-GCM", "")) == NULL)
        goto err;

    params[0] = OSSL_PARAM_construct_size_t(OSSL_CIPHER_PARAM_AEAD_IVLEN,
        &gcm_ivlen);

    if (!TEST_true(EVP_DecryptInit_ex2(ctx, cipher, gcm_key, gcm_iv, params))
        || (gcm_aad != NULL
            && !TEST_true(EVP_DecryptUpdate(ctx, NULL, &outlen,
                gcm_aad, (int)gcm_aad_s)))
        || !TEST_true(EVP_DecryptUpdate(ctx, outbuf, &outlen,
            gcm_ct, (int)gcm_ct_s))
        || !TEST_mem_eq(outbuf, outlen, gcm_pt, gcm_pt_s))
        goto err;

    params[0] = OSSL_PARAM_construct_octet_string(OSSL_CIPHER_PARAM_AEAD_TAG,
        (void *)gcm_tag, gcm_tag_s);

    if (!TEST_true(EVP_CIPHER_CTX_set_params(ctx, params))
        || !TEST_true(EVP_DecryptFinal_ex(ctx, outbuf, &outlen)))
        goto err;

    ret = 1;
err:
    EVP_CIPHER_free(cipher);
    EVP_CIPHER_CTX_free(ctx);

    return ret;
}

/*
 * Re-initializing with a new key and no IV after an operation has started
 * must keep using the IV that was set before, as a fresh context with that
 * key and IV does.
 */

/* Encrypt one complete message in[0..inlen) into out. */
static int aead_reinit_msg(EVP_CIPHER_CTX *ctx, const AEAD_DATA *info,
    const unsigned char *in, int inlen, unsigned char *out, int *outlen)
{
    int len;

    if (info->mode == EVP_CIPH_CCM_MODE
        && !TEST_true(EVP_EncryptUpdate(ctx, NULL, &len, NULL, inlen)))
        return 0;
    return TEST_true(EVP_EncryptUpdate(ctx, out, outlen, in, inlen));
}

/* Finish the operation in ctx and compare the result with a reference. */
static int aead_reinit_check(EVP_CIPHER_CTX *ctx, const AEAD_DATA *info,
    unsigned char *ct, int len, const unsigned char *ct_ref, int ct_ref_len,
    const unsigned char *tag_ref)
{
    unsigned char tag[EVPTEST_TAG_LEN_MAX];
    int fin;

    return TEST_true(EVP_EncryptFinal_ex(ctx, ct + len, &fin))
        && TEST_int_gt(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG,
                           info->taglen, tag),
            0)
        && TEST_mem_eq(ct, len + fin, ct_ref, ct_ref_len)
        && TEST_mem_eq(tag, info->taglen, tag_ref, info->taglen);
}

/* Encrypt in[0..inlen) in a fresh context initialised with key and iv. */
static int aead_reinit_ref(const AEAD_DATA *info, const unsigned char *key,
    const unsigned char *iv, const unsigned char *in, int inlen,
    unsigned char *out, int *outlen, unsigned char *tag)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int len, fin, ok = 0;

    if (TEST_ptr(ctx)
        && TEST_true(EVP_EncryptInit_ex2(ctx, info->ciph, key, iv, NULL))
        && aead_reinit_msg(ctx, info, in, inlen, out, &len)
        && TEST_true(EVP_EncryptFinal_ex(ctx, out + len, &fin))
        && TEST_int_gt(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG,
                           info->taglen, tag),
            0)) {
        *outlen = len + fin;
        ok = 1;
    }
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

static int test_evp_aead_key_only_reinit(int idx)
{
    const AEAD_DATA *info = &aead_list[idx];
    EVP_CIPHER_CTX *ctx = NULL;
    unsigned char key[EVP_MAX_KEY_LENGTH], key2[EVP_MAX_KEY_LENGTH];
    unsigned char iv[EVP_MAX_IV_LENGTH];
    unsigned char pt[64], ct[96], ct_ref[96], tag_ref[EVPTEST_TAG_LEN_MAX];
    int len, len2, ref_len, i, testresult = 0;

    for (i = 0; i < (int)sizeof(key); i++) {
        key[i] = (unsigned char)(0xA0 + i);
        key2[i] = (unsigned char)(0xF0 + i);
    }
    for (i = 0; i < (int)sizeof(iv); i++)
        iv[i] = (unsigned char)(0xB0 + i);
    memset(pt, 0xA7, sizeof(pt));

    if (!TEST_ptr(ctx = EVP_CIPHER_CTX_new()))
        goto err;

    /*
     * A new key without an IV after the operation has started: the IV set
     * earlier still applies, as with a fresh context using key2 and the IV.
     * CCM instead forgets the IV once a message is encrypted, so the next
     * message must be refused until a new IV is given.
     */
    if (!TEST_true(EVP_EncryptInit_ex2(ctx, info->ciph, key, iv, NULL))
        || !aead_reinit_msg(ctx, info, pt, 32, ct, &len)
        || !TEST_true(EVP_EncryptInit_ex2(ctx, NULL, key2, NULL, NULL)))
        goto err;
    if (info->mode == EVP_CIPH_CCM_MODE) {
        if (!TEST_false(EVP_EncryptUpdate(ctx, NULL, &len, NULL, 32)))
            goto err;
        ERR_clear_error();
    } else if (!aead_reinit_ref(info, key2, iv, pt, 32, ct_ref, &ref_len,
                   tag_ref)
        || !aead_reinit_msg(ctx, info, pt, 32, ct, &len)
        || !aead_reinit_check(ctx, info, ct, len, ct_ref, ref_len, tag_ref)) {
        goto err;
    }

    /*
     * Split initialisation: the IV first, then the key in a later call with
     * no cipher, matches a single call with the key and the IV.
     */
    if (!aead_reinit_ref(info, key, iv, pt, 32, ct_ref, &ref_len, tag_ref)
        || !TEST_true(EVP_CIPHER_CTX_reset(ctx))
        || !TEST_true(EVP_EncryptInit_ex2(ctx, info->ciph, NULL, iv, NULL))
        || !TEST_true(EVP_EncryptInit_ex2(ctx, NULL, key, NULL, NULL))
        || !aead_reinit_msg(ctx, info, pt, 32, ct, &len)
        || !aead_reinit_check(ctx, info, ct, len, ct_ref, ref_len, tag_ref))
        goto err;

    /*
     * A re-init with no cipher, key or IV during an operation changes
     * nothing: the message continues and matches one uninterrupted
     * encryption (restarting from the IV under the same key would reuse it).
     * Not for CCM, SIV and GCM-SIV, which take the whole message in one
     * update.
     */
    if (info->mode != EVP_CIPH_CCM_MODE
        && info->mode != EVP_CIPH_SIV_MODE
        && info->mode != EVP_CIPH_GCM_SIV_MODE
        && (!aead_reinit_ref(info, key, iv, pt, 64, ct_ref, &ref_len,
                tag_ref)
            || !TEST_true(EVP_CIPHER_CTX_reset(ctx))
            || !TEST_true(EVP_EncryptInit_ex2(ctx, info->ciph, key, iv, NULL))
            || !TEST_true(EVP_EncryptUpdate(ctx, ct, &len, pt, 32))
            || !TEST_true(EVP_EncryptInit_ex2(ctx, NULL, NULL, NULL, NULL))
            || !TEST_true(EVP_EncryptUpdate(ctx, ct + len, &len2, pt + 32, 32))
            || !aead_reinit_check(ctx, info, ct, len + len2, ct_ref, ref_len,
                tag_ref)))
        goto err;

    testresult = 1;
err:
    if (!testresult)
        TEST_info("%s", info->name);
    EVP_CIPHER_CTX_free(ctx);
    return testresult;
}

/*
 * GCM key-only re-init with the IV generator (SET_IV_FIXED).  An IV handed
 * out by IV_GEN is not applied again: the next message needs the next
 * generated IV.  An IV set by SET_IV_INV or given explicitly is applied
 * again under the new key, as with a fresh context using that IV.
 */
static int test_evp_gcm_ivgen_key_only_reinit(int idx)
{
    const AEAD_DATA *info = &aead_list[idx];
    EVP_CIPHER_CTX *ctx = NULL;
    unsigned char key[EVP_MAX_KEY_LENGTH], key2[EVP_MAX_KEY_LENGTH];
    unsigned char fixed[4] = { 0x01, 0x02, 0x03, 0x04 };
    unsigned char iv[12], iv1[12], iv2[12];
    unsigned char pt[32], out[64], ct[64], ct_ref[64];
    unsigned char tag_ref[EVPTEST_TAG_LEN_MAX];
    int len, fin, ref_len, i, testresult = 0;

    if (info->mode != EVP_CIPH_GCM_MODE)
        return TEST_skip("%s is not GCM", info->name);

    for (i = 0; i < (int)sizeof(key); i++) {
        key[i] = (unsigned char)(0xA0 + i);
        key2[i] = (unsigned char)(0xF0 + i);
    }
    memcpy(iv, fixed, sizeof(fixed));
    for (i = (int)sizeof(fixed); i < (int)sizeof(iv); i++)
        iv[i] = (unsigned char)(0xB0 + i);
    memset(pt, 0xA7, sizeof(pt));

    if (!TEST_ptr(ctx = EVP_CIPHER_CTX_new()))
        goto err;

    /* IV_GEN, then a new key: the next message needs the next IV. */
    if (!TEST_true(EVP_EncryptInit_ex2(ctx, info->ciph, key, NULL, NULL))
        || !TEST_int_gt(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IV_FIXED,
                            (int)sizeof(fixed), fixed),
            0)
        || !TEST_int_gt(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_IV_GEN,
                            (int)sizeof(iv1), iv1),
            0)
        || !TEST_true(EVP_EncryptInit_ex2(ctx, NULL, key2, NULL, NULL))
        || !TEST_false(EVP_EncryptUpdate(ctx, ct, &len, pt, sizeof(pt))))
        goto err;
    ERR_clear_error();
    /* The invocation field is the last 8 bytes; expect it to step by one. */
    memcpy(iv, iv1, sizeof(iv));
    for (i = (int)sizeof(iv) - 1; i >= (int)sizeof(iv) - 8; i--)
        if (++iv[i] != 0)
            break;
    if (!TEST_int_gt(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_IV_GEN,
                         (int)sizeof(iv2), iv2),
            0)
        || !TEST_mem_eq(iv2, sizeof(iv2), iv, sizeof(iv))
        || !aead_reinit_ref(info, key2, iv2, pt, sizeof(pt), ct_ref, &ref_len,
            tag_ref)
        || !aead_reinit_msg(ctx, info, pt, sizeof(pt), ct, &len)
        || !aead_reinit_check(ctx, info, ct, len, ct_ref, ref_len, tag_ref))
        goto err;

    /* SET_IV_INV on decrypt, then a new key: the same IV is applied. */
    memcpy(iv, fixed, sizeof(fixed));
    for (i = (int)sizeof(fixed); i < (int)sizeof(iv); i++)
        iv[i] = (unsigned char)(0xB0 + i);
    if (!aead_reinit_ref(info, key2, iv, pt, sizeof(pt), ct_ref, &ref_len,
            tag_ref)
        || !TEST_true(EVP_CIPHER_CTX_reset(ctx))
        || !TEST_true(EVP_DecryptInit_ex2(ctx, info->ciph, key, NULL, NULL))
        || !TEST_int_gt(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IV_FIXED,
                            (int)sizeof(fixed), fixed),
            0)
        || !TEST_int_gt(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IV_INV,
                            (int)(sizeof(iv) - sizeof(fixed)),
                            iv + sizeof(fixed)),
            0)
        || !TEST_true(EVP_DecryptInit_ex2(ctx, NULL, key2, NULL, NULL))
        || !TEST_true(EVP_DecryptUpdate(ctx, out, &len, ct_ref, ref_len))
        || !TEST_int_gt(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG,
                            info->taglen, tag_ref),
            0)
        || !TEST_true(EVP_DecryptFinal_ex(ctx, out + len, &fin))
        || !TEST_mem_eq(out, len + fin, pt, sizeof(pt)))
        goto err;

    /* An explicit IV after SET_IV_FIXED is applied again too. */
    if (!TEST_true(EVP_CIPHER_CTX_reset(ctx))
        || !TEST_true(EVP_EncryptInit_ex2(ctx, info->ciph, key, NULL, NULL))
        || !TEST_int_gt(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IV_FIXED,
                            (int)sizeof(fixed), fixed),
            0)
        || !TEST_true(EVP_EncryptInit_ex2(ctx, NULL, NULL, iv, NULL))
        || !aead_reinit_msg(ctx, info, pt, sizeof(pt), ct, &len)
        || !TEST_true(EVP_EncryptInit_ex2(ctx, NULL, key2, NULL, NULL))
        || !aead_reinit_msg(ctx, info, pt, sizeof(pt), ct, &len)
        || !aead_reinit_check(ctx, info, ct, len, ct_ref, ref_len, tag_ref))
        goto err;

    testresult = 1;
err:
    if (!testresult)
        TEST_info("%s", info->name);
    EVP_CIPHER_CTX_free(ctx);
    return testresult;
}

static int test_aes_gcm_ivlen_change_cve_2023_5363(void)
{
    /* AES-GCM test data obtained from NIST public test vectors */
    static const unsigned char gcm_key[] = {
        0xd0, 0xc2, 0x67, 0xc1, 0x9f, 0x30, 0xd8, 0x0b, 0x89, 0x14, 0xbb, 0xbf,
        0xb7, 0x2f, 0x73, 0xb8, 0xd3, 0xcd, 0x5f, 0x6a, 0x78, 0x70, 0x15, 0x84,
        0x8a, 0x7b, 0x30, 0xe3, 0x8f, 0x16, 0xf1, 0x8b
    };
    static const unsigned char gcm_iv[] = {
        0xb6, 0xdc, 0xda, 0x95, 0xac, 0x99, 0x77, 0x76, 0x25, 0xae, 0x87, 0xf8,
        0xa3, 0xa9, 0xdd, 0x64, 0xd7, 0x9b, 0xbd, 0x5f, 0x4a, 0x0e, 0x54, 0xca,
        0x1a, 0x9f, 0xa2, 0xe3, 0xf4, 0x5f, 0x5f, 0xc2, 0xce, 0xa7, 0xb6, 0x14,
        0x12, 0x6f, 0xf0, 0xaf, 0xfd, 0x3e, 0x17, 0x35, 0x6e, 0xa0, 0x16, 0x09,
        0xdd, 0xa1, 0x3f, 0xd8, 0xdd, 0xf3, 0xdf, 0x4f, 0xcb, 0x18, 0x49, 0xb8,
        0xb3, 0x69, 0x2c, 0x5d, 0x4f, 0xad, 0x30, 0x91, 0x08, 0xbc, 0xbe, 0x24,
        0x01, 0x0f, 0xbe, 0x9c, 0xfb, 0x4f, 0x5d, 0x19, 0x7f, 0x4c, 0x53, 0xb0,
        0x95, 0x90, 0xac, 0x7b, 0x1f, 0x7b, 0xa0, 0x99, 0xe1, 0xf3, 0x48, 0x54,
        0xd0, 0xfc, 0xa9, 0xcc, 0x91, 0xf8, 0x1f, 0x9b, 0x6c, 0x9a, 0xe0, 0xdc,
        0x63, 0xea, 0x7d, 0x2a, 0x4a, 0x7d, 0xa5, 0xed, 0x68, 0x57, 0x27, 0x6b,
        0x68, 0xe0, 0xf2, 0xb8, 0x51, 0x50, 0x8d, 0x3d
    };
    static const unsigned char gcm_pt[] = {
        0xb8, 0xb6, 0x88, 0x36, 0x44, 0xe2, 0x34, 0xdf, 0x24, 0x32, 0x91, 0x07,
        0x4f, 0xe3, 0x6f, 0x81
    };
    static const unsigned char gcm_ct[] = {
        0xff, 0x4f, 0xb3, 0xf3, 0xf9, 0xa2, 0x51, 0xd4, 0x82, 0xc2, 0xbe, 0xf3,
        0xe2, 0xd0, 0xec, 0xed
    };
    static const unsigned char gcm_tag[] = {
        0xbd, 0x06, 0x38, 0x09, 0xf7, 0xe1, 0xc4, 0x72, 0x0e, 0xf2, 0xea, 0x63,
        0xdb, 0x99, 0x6c, 0x21
    };

    return aes_gcm_encrypt(gcm_key, sizeof(gcm_key), gcm_iv, sizeof(gcm_iv),
               gcm_pt, sizeof(gcm_pt), NULL, 0,
               gcm_ct, sizeof(gcm_ct), gcm_tag, sizeof(gcm_tag))
        && aes_gcm_decrypt(gcm_key, sizeof(gcm_key), gcm_iv, sizeof(gcm_iv),
            gcm_pt, sizeof(gcm_pt), NULL, 0,
            gcm_ct, sizeof(gcm_ct), gcm_tag, sizeof(gcm_tag));
}

static int test_evp_aead_tag_reject(int idx)
{
    const AEAD_DATA *info = &aead_list[idx];
    EVP_CIPHER_CTX *ctx_ct = NULL;
    EVP_CIPHER_CTX *ctx_aad = NULL;
    EVP_CIPHER_CTX *ctx_ct_aad = NULL;
    EVP_CIPHER_CTX *ctx_c_ct = NULL;
    unsigned char key[EVP_MAX_KEY_LENGTH];
    unsigned char iv[EVP_MAX_IV_LENGTH];
    unsigned char aad[] = "aad";
    unsigned char ct[] = "ciphertext";
    unsigned char out[sizeof(ct) + EVP_MAX_BLOCK_LENGTH];
    unsigned char tag[EVPTEST_TAG_LEN_MAX] = { 0xd0 };
    OSSL_PARAM params[2];
    int i, len = 0, testresult = 0;

    /* CCM and SIV verify the tag at Update, not at Final */
    if (info->mode == EVP_CIPH_CCM_MODE
        || info->mode == EVP_CIPH_SIV_MODE)
        return TEST_skip("Cipher %s skipped, Cipher is CCM or SIV mode",
            info->name);

    for (i = 0; i < info->keylen && i < (int)sizeof(key); i++)
        key[i] = (unsigned char)(0x11 + i);
    for (i = 0; i < info->ivlen && i < (int)sizeof(iv); i++)
        iv[i] = (unsigned char)(0x22 + i);
    params[0] = OSSL_PARAM_construct_octet_string(OSSL_CIPHER_PARAM_AEAD_TAG,
        tag, info->taglen);
    params[1] = OSSL_PARAM_construct_end();

    /* ciphertext only */
    ERR_clear_error();
    if (!TEST_ptr(ctx_ct = EVP_CIPHER_CTX_new())
        || !TEST_true(EVP_DecryptInit_ex2(ctx_ct, info->ciph, key, iv, params))
        || !TEST_true(EVP_DecryptUpdate(ctx_ct, out, &len, ct, sizeof(ct)))
        || !TEST_int_le(EVP_DecryptFinal_ex(ctx_ct, out + len, &len), 0)
        || !TEST_err_r(ERR_LIB_PROV, PROV_R_BAD_DECRYPT)) {
        TEST_info("test_evp_aead_tag_reject %s: ciphertext variant", info->name);
        goto err;
    }

    /* AAD only */
    ERR_clear_error();
    if (!TEST_ptr(ctx_aad = EVP_CIPHER_CTX_new())
        || !TEST_true(EVP_DecryptInit_ex2(ctx_aad, info->ciph, key, iv, params))
        || !TEST_true(EVP_DecryptUpdate(ctx_aad, NULL, &len, aad, sizeof(aad)))
        || !TEST_int_le(EVP_DecryptFinal_ex(ctx_aad, out, &len), 0)
        || !TEST_err_r(ERR_LIB_PROV, PROV_R_BAD_DECRYPT)) {
        TEST_info("test_evp_aead_tag_reject %s: AAD variant", info->name);
        goto err;
    }

    /* ciphertext + AAD */
    ERR_clear_error();
    if (!TEST_ptr(ctx_ct_aad = EVP_CIPHER_CTX_new())
        || !TEST_true(EVP_DecryptInit_ex2(ctx_ct_aad, info->ciph, key, iv, params))
        || !TEST_true(EVP_DecryptUpdate(ctx_ct_aad, NULL, &len, aad, sizeof(aad)))
        || !TEST_true(EVP_DecryptUpdate(ctx_ct_aad, out, &len, ct, sizeof(ct)))
        || !TEST_int_le(EVP_DecryptFinal_ex(ctx_ct_aad, out + len, &len), 0)
        || !TEST_err_r(ERR_LIB_PROV, PROV_R_BAD_DECRYPT)) {
        TEST_info("test_evp_aead_tag_reject %s: ciphertext + AAD variant", info->name);
        goto err;
    }

    /* ciphertext only, EVP_Cipher() interface */
    ERR_clear_error();
    if (!TEST_ptr(ctx_c_ct = EVP_CIPHER_CTX_new())
        || !TEST_true(EVP_DecryptInit_ex2(ctx_c_ct, info->ciph, key, iv, params))
        || !TEST_int_ge(EVP_Cipher(ctx_c_ct, out, ct, sizeof(ct)), 0)
        || !TEST_int_lt(EVP_Cipher(ctx_c_ct, out, NULL, 0), 0)
        || !TEST_err_r(ERR_LIB_PROV, PROV_R_BAD_DECRYPT)) {
        TEST_info("test_evp_aead_tag_reject %s: ciphertext variant (EVP_Cipher)",
            info->name);
        goto err;
    }

    testresult = 1;
err:
    EVP_CIPHER_CTX_free(ctx_ct);
    EVP_CIPHER_CTX_free(ctx_aad);
    EVP_CIPHER_CTX_free(ctx_ct_aad);
    EVP_CIPHER_CTX_free(ctx_c_ct);
    return testresult;
}

/*
 * Re-init with the same key must start a fresh operation, including the AAD
 * state. After a successful decrypt, re-init with a forged tag must fail, and
 * re-init with the correct tag must succeed again.
 */
static int test_evp_aead_reinit(int idx)
{
    const AEAD_DATA *info = &aead_list[idx];
    EVP_CIPHER_CTX *ctx_enc = NULL;
    EVP_CIPHER_CTX *ctx_dec = NULL;
    OSSL_PARAM tagparams[2];

    unsigned char key[EVP_MAX_KEY_LENGTH] = { 0 };
    unsigned char iv[EVP_MAX_IV_LENGTH] = { 0 };
    unsigned char tag[EVPTEST_TAG_LEN_MAX] = { 0 };

    static const unsigned char msg[] = "reinit short";
    static const unsigned char aad[] = "reinit aad";
    unsigned char ct[sizeof(msg) + EVP_MAX_BLOCK_LENGTH] = { 0 };
    unsigned char pt[sizeof(msg) + EVP_MAX_BLOCK_LENGTH] = { 0 };

    size_t i = 0;
    int len = 0, testresult = 0;

    for (i = 0; i < (size_t)info->keylen; i++)
        key[i] = (unsigned char)(0xA0 + i);
    for (i = 0; i < (size_t)info->ivlen; i++)
        iv[i] = (unsigned char)(0xB0 + i);

    tagparams[0] = OSSL_PARAM_construct_octet_string(OSSL_CIPHER_PARAM_AEAD_TAG,
        tag, info->taglen);
    tagparams[1] = OSSL_PARAM_construct_end();

    /* encrypt: Init, (CCM len), AAD, Update, Final, get tag */
    if (!TEST_ptr(ctx_enc = EVP_CIPHER_CTX_new())
        || !TEST_true(EVP_EncryptInit_ex2(ctx_enc, info->ciph, key, iv, NULL))
        || (info->mode == EVP_CIPH_CCM_MODE
            && !TEST_true(EVP_EncryptUpdate(ctx_enc, NULL, &len, NULL, sizeof(msg))))
        || !TEST_true(EVP_EncryptUpdate(ctx_enc, NULL, &len, aad, sizeof(aad)))
        || !TEST_true(EVP_EncryptUpdate(ctx_enc, ct, &len, msg, sizeof(msg)))
        || !TEST_true(EVP_EncryptFinal_ex(ctx_enc, ct + len, &len))
        || !TEST_true(EVP_CIPHER_CTX_get_params(ctx_enc, tagparams))) {
        TEST_info("%s: encrypt", info->name);
        goto err;
    }

    /* decrypt with the correct tag */
    if (!TEST_ptr(ctx_dec = EVP_CIPHER_CTX_new())
        || !TEST_true(EVP_DecryptInit_ex2(ctx_dec, info->ciph, key, iv, NULL))
        || !TEST_true(EVP_CIPHER_CTX_set_params(ctx_dec, tagparams))
        || (info->mode == EVP_CIPH_CCM_MODE
            && !TEST_true(EVP_DecryptUpdate(ctx_dec, NULL, &len, NULL, sizeof(msg))))
        || !TEST_true(EVP_DecryptUpdate(ctx_dec, NULL, &len, aad, sizeof(aad)))
        || !TEST_true(EVP_DecryptUpdate(ctx_dec, pt, &len, ct, sizeof(msg)))
        || !TEST_true(EVP_DecryptFinal_ex(ctx_dec, pt + len, &len))
        || !TEST_mem_eq(pt, sizeof(msg), msg, sizeof(msg))) {
        TEST_info("%s: decrypt", info->name);
        goto err;
    }

    /* re-init with the same key and a forged tag: must fail at Update or Final */
    tag[0] ^= 1;
    if (!TEST_true(EVP_DecryptInit_ex2(ctx_dec, NULL, NULL, iv, NULL))
        || !TEST_true(EVP_CIPHER_CTX_set_params(ctx_dec, tagparams))
        || (info->mode == EVP_CIPH_CCM_MODE
            && !TEST_true(EVP_DecryptUpdate(ctx_dec, NULL, &len, NULL, sizeof(msg))))
        || !TEST_true(EVP_DecryptUpdate(ctx_dec, NULL, &len, aad, sizeof(aad)))
        || !TEST_false(EVP_DecryptUpdate(ctx_dec, pt, &len, ct, sizeof(msg)) > 0
            && EVP_DecryptFinal_ex(ctx_dec, pt + len, &len) > 0)) {
        TEST_info("%s: forged tag after re-init", info->name);
        goto err;
    }

    /* re-init again with the correct tag: the failure must not carry over */
    tag[0] ^= 1;
    memset(pt, 0, sizeof(pt));
    if (!TEST_true(EVP_DecryptInit_ex2(ctx_dec, NULL, NULL, iv, NULL))
        || !TEST_true(EVP_CIPHER_CTX_set_params(ctx_dec, tagparams))
        || (info->mode == EVP_CIPH_CCM_MODE
            && !TEST_true(EVP_DecryptUpdate(ctx_dec, NULL, &len, NULL, sizeof(msg))))
        || !TEST_true(EVP_DecryptUpdate(ctx_dec, NULL, &len, aad, sizeof(aad)))
        || !TEST_true(EVP_DecryptUpdate(ctx_dec, pt, &len, ct, sizeof(msg)))
        || !TEST_true(EVP_DecryptFinal_ex(ctx_dec, pt + len, &len))
        || !TEST_mem_eq(pt, sizeof(msg), msg, sizeof(msg))) {
        TEST_info("%s: correct tag after re-init", info->name);
        goto err;
    }

    testresult = 1;
err:
    ERR_clear_error();
    EVP_CIPHER_CTX_free(ctx_enc);
    EVP_CIPHER_CTX_free(ctx_dec);
    return testresult;
}

#if !defined(OPENSSL_NO_MULTIBLOCK)
/*
 * TLS composite ciphers that accept the multiblock parameters. They are
 * not in aead_list: they only take TLS-formatted AAD through ctx params.
 * The -ETM variants have no multiblock support and are left out.
 */
static const char *const multiblock_ciphers[] = {
    "AES-128-CBC-HMAC-SHA1",
    "AES-256-CBC-HMAC-SHA1",
    "AES-128-CBC-HMAC-SHA256",
    "AES-256-CBC-HMAC-SHA256",
};

/* the cipher must refuse |params| when it is set on an encrypt context */
static int multiblock_params_rejected(int idx, const OSSL_PARAM *params)
{
    static const unsigned char key[32] = { 0 };
    static const unsigned char iv[16] = { 0 };
    const char *name = multiblock_ciphers[idx];
    EVP_CIPHER *cipher = NULL;
    EVP_CIPHER_CTX *ctx = NULL;
    int ret = 0;

    cipher = EVP_CIPHER_fetch(NULL, name, "provider=default");
    if (cipher == NULL) {
        /* only provided when the CPU has the stitched implementation */
        ERR_clear_error();
        return TEST_skip("%s is not available", name);
    }
    if (!TEST_ptr(ctx = EVP_CIPHER_CTX_new())
        || !TEST_true(EVP_EncryptInit_ex2(ctx, cipher, key, iv, NULL))
        || !TEST_false(EVP_CIPHER_CTX_set_params(ctx, params))) {
        TEST_info("%s: multiblock params were accepted", name);
        goto end;
    }

    ret = 1;
end:
    ERR_clear_error();
    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_free(cipher);
    return ret;
}

/* the multiblock AAD is one byte shorter than a TLS AAD, so it must be rejected */
static int test_aes_cbc_hmac_sha_short_multiblock_aad(int idx)
{
    unsigned char aad[EVP_AEAD_TLS1_AAD_LEN - 1] = { 0 };
    unsigned int interleave = 4;
    OSSL_PARAM params[] = {
        OSSL_PARAM_octet_string(OSSL_CIPHER_PARAM_TLS1_MULTIBLOCK_AAD, aad,
            sizeof(aad)),
        OSSL_PARAM_uint(OSSL_CIPHER_PARAM_TLS1_MULTIBLOCK_INTERLEAVE,
            &interleave),
        OSSL_PARAM_END
    };

    return multiblock_params_rejected(idx, params);
}

/*
 * The record length in the multiblock AAD is one byte over the TLS
 * plaintext limit, so the provider must reject it.
 */
static int test_aes_cbc_hmac_sha_large_multiblock_aad(int idx)
{
    static const unsigned int oversized_len = SSL3_RT_MAX_PLAIN_LENGTH + 1;
    unsigned char aad[EVP_AEAD_TLS1_AAD_LEN] = { 0 };
    unsigned int interleave = 4;
    OSSL_PARAM params[] = {
        OSSL_PARAM_octet_string(OSSL_CIPHER_PARAM_TLS1_MULTIBLOCK_AAD, aad,
            sizeof(aad)),
        OSSL_PARAM_uint(OSSL_CIPHER_PARAM_TLS1_MULTIBLOCK_INTERLEAVE,
            &interleave),
        OSSL_PARAM_END
    };

    aad[9] = (unsigned char)(TLS1_2_VERSION >> 8);
    aad[10] = (unsigned char)TLS1_2_VERSION;
    aad[11] = (unsigned char)(oversized_len >> 8);
    aad[12] = (unsigned char)oversized_len;

    return multiblock_params_rejected(idx, params);
}
#endif

/* Stitched TLS ciphers, AEAD flagged but using the generic stream update */
static const char *const stitched_ciphers[] = {
    "AES-128-CBC-HMAC-SHA1",
    "AES-256-CBC-HMAC-SHA1",
    "AES-128-CBC-HMAC-SHA256",
    "AES-256-CBC-HMAC-SHA256",
    "AES-128-CBC-HMAC-SHA1-ETM",
    "AES-192-CBC-HMAC-SHA1-ETM",
    "AES-256-CBC-HMAC-SHA1-ETM",
    "AES-128-CBC-HMAC-SHA256-ETM",
    "AES-192-CBC-HMAC-SHA256-ETM",
    "AES-256-CBC-HMAC-SHA256-ETM",
    "AES-128-CBC-HMAC-SHA512-ETM",
    "AES-192-CBC-HMAC-SHA512-ETM",
    "AES-256-CBC-HMAC-SHA512-ETM",
    "RC4-HMAC-MD5",
};

/* The stitched ciphers take no AAD, an update with a NULL output buffer must fail */
static int test_stitched_null_output(int idx)
{
    static const unsigned char key[EVP_MAX_KEY_LENGTH] = { 0 };
    static const unsigned char iv[EVP_MAX_IV_LENGTH] = { 0 };
    static const unsigned char in[32] = { 0 };
    const char *name = stitched_ciphers[idx];
    EVP_CIPHER *cipher = NULL;
    EVP_CIPHER_CTX *ctx = NULL;
    int enc, outl, ret = 0;

    cipher = EVP_CIPHER_fetch(NULL, name, NULL);
    if (cipher == NULL) {
        /* only provided when the CPU has the stitched implementation */
        ERR_clear_error();
        return TEST_skip("%s is not available", name);
    }
    if (!TEST_ptr(ctx = EVP_CIPHER_CTX_new()))
        goto end;
    for (enc = 0; enc <= 1; enc++) {
        if (!TEST_true(EVP_CipherInit_ex2(ctx, cipher, key, iv, enc, NULL))
            || !TEST_false(EVP_CipherUpdate(ctx, NULL, &outl, in, sizeof(in))))
            goto end;
    }

    ret = 1;
end:
    ERR_clear_error();
    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_free(cipher);
    return ret;
}

/*
 * The key, the nonce, the AAD and the plaintext of NIST SP 800-38C, Appendix
 * C, Example 2, with the key and the nonce extended for the ciphers and the
 * nonce lengths that need more bytes. The ciphertext and the tag of that
 * example are the ones of AES-128-CCM with a nonce of 8 and a tag of 6 bytes.
 */
static const unsigned char aead_pak_key[EVP_MAX_KEY_LENGTH] = {
    0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
    0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f,
    0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57,
    0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f,
    0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67,
    0x68, 0x69, 0x6a, 0x6b, 0x6c, 0x6d, 0x6e, 0x6f,
    0x70, 0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77,
    0x78, 0x79, 0x7a, 0x7b, 0x7c, 0x7d, 0x7e, 0x7f
};
static const unsigned char aead_pak_iv[EVP_MAX_IV_LENGTH] = {
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
    0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
};
static const unsigned char aead_pak_aad[16] = {
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f
};
static const unsigned char aead_pak_pt[16] = {
    0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
    0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f
};
static const unsigned char aead_pak_aes_ccm_ct[16] = {
    0xd2, 0xa1, 0xf0, 0xe0, 0x51, 0xea, 0x5f, 0x62,
    0x08, 0x1a, 0x77, 0x92, 0x07, 0x3d, 0x59, 0x3d
};
static const unsigned char aead_pak_aes_ccm_tag[6] = {
    0x1f, 0xc6, 0x4f, 0xbf, 0xac, 0xcd
};

/* A nonce and a tag length to set */
typedef struct {
    int ivlen;
    int taglen;
} AEAD_PAK_LENS;

/* The ciphers that take a tag length before the tag is retrieved or set */
static int aead_pak_has_taglen(const AEAD_DATA *info)
{
    return info->mode == EVP_CIPH_CCM_MODE
        || info->mode == EVP_CIPH_OCB_MODE
        || EVP_CIPHER_is_a(info->ciph, "ChaCha20-Poly1305");
}

/*
 * Two sets of lengths other than the default ones. A length that a cipher
 * does not let the caller choose is the default one in both sets.
 */
static void aead_pak_lens(const AEAD_DATA *info, AEAD_PAK_LENS lens[2])
{
    lens[0].ivlen = lens[1].ivlen = info->ivlen;
    lens[0].taglen = lens[1].taglen = info->taglen;

    switch (info->mode) {
    case EVP_CIPH_GCM_MODE:
        /* The tag length is the length of the tag retrieved or set */
        lens[0].ivlen = 16;
        lens[0].taglen = 12;
        lens[1].ivlen = 8;
        lens[1].taglen = 8;
        break;
    case EVP_CIPH_CCM_MODE:
        lens[0].ivlen = 8;
        lens[0].taglen = 6;
        lens[1].ivlen = 13;
        lens[1].taglen = 16;
        break;
    case EVP_CIPH_OCB_MODE:
        lens[0].ivlen = 15;
        lens[0].taglen = 8;
        lens[1].ivlen = 7;
        lens[1].taglen = 12;
        break;
    default:
        if (aead_pak_has_taglen(info)) {
            lens[0].taglen = 8;
            lens[1].taglen = 12;
        }
        break;
    }
}

/* Set the nonce length and, for the ciphers that have one, the tag length */
static int aead_pak_set_lens(EVP_CIPHER_CTX *ctx, const AEAD_DATA *info,
    const AEAD_PAK_LENS *lens)
{
    if (!TEST_int_gt(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN,
                         lens->ivlen, NULL),
            0))
        return 0;
    if (aead_pak_has_taglen(info)
        && !TEST_int_gt(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG,
                            lens->taglen, NULL),
            0))
        return 0;
    return 1;
}

/* Set the nonce, no cipher is given one if it does not use any */
static int aead_pak_set_iv(EVP_CIPHER_CTX *ctx, const AEAD_DATA *info,
    const unsigned char *iv)
{
    return TEST_true(EVP_CipherInit_ex2(ctx, NULL, NULL,
        info->ivlen > 0 ? iv : NULL, -1, NULL));
}

/*
 * Pass one message through a context that has its key and nonce set. Only
 * CCM has the message length passed separately, and it can only be given the
 * AAD if that is done.
 */
static int aead_pak_message(EVP_CIPHER_CTX *ctx, int pass_len, int pass_aad,
    const unsigned char *in, unsigned char *out)
{
    int len = sizeof(aead_pak_pt), outl = 0, tmpl = 0;

    if (pass_len && !TEST_true(EVP_CipherUpdate(ctx, NULL, &outl, NULL, len)))
        return 0;
    if (pass_aad
        && !TEST_true(EVP_CipherUpdate(ctx, NULL, &outl, aead_pak_aad,
            sizeof(aead_pak_aad))))
        return 0;
    return TEST_true(EVP_CipherUpdate(ctx, out, &outl, in, len))
        && TEST_true(EVP_CipherFinal_ex(ctx, out + outl, &tmpl))
        && TEST_int_eq(outl + tmpl, len);
}

/* Encrypt with the nonce and the tag lengths set before the key */
static int aead_pak_reference(const AEAD_DATA *info, const AEAD_PAK_LENS *lens,
    int pass_aad, unsigned char *ct, unsigned char *tag)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int ret;

    ret = TEST_ptr(ctx)
        && TEST_true(EVP_EncryptInit_ex2(ctx, info->ciph, NULL, NULL, NULL))
        && aead_pak_set_lens(ctx, info, lens)
        && TEST_true(EVP_EncryptInit_ex2(ctx, NULL, aead_pak_key,
            info->ivlen > 0 ? aead_pak_iv : NULL, NULL))
        && aead_pak_message(ctx, info->mode == EVP_CIPH_CCM_MODE, pass_aad,
            aead_pak_pt, ct)
        && TEST_int_gt(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG,
                           lens->taglen, tag),
            0);
    EVP_CIPHER_CTX_free(ctx);
    return ret;
}

/*
 * AAD split across several Update() calls must give the same ciphertext and
 * tag as the same AAD in one call. CCM takes the message length and the AAD
 * in one call each, so it must reject a split, or a second message length,
 * instead.
 */
static int test_evp_aead_chunked_aad(int idx)
{
    const AEAD_DATA *info = &aead_list[idx];
    EVP_CIPHER_CTX *ctx_ref = NULL;
    EVP_CIPHER_CTX *ctx = NULL;
    static const unsigned char pt[] = "AEAD chunked AAD regression payload";
    unsigned char aad[37];
    unsigned char key[EVP_MAX_KEY_LENGTH] = { 0 };
    unsigned char iv[EVP_MAX_IV_LENGTH] = { 0 };
    unsigned char ct_ref[sizeof(pt) + EVP_MAX_BLOCK_LENGTH] = { 0 };
    unsigned char ct[sizeof(pt) + EVP_MAX_BLOCK_LENGTH] = { 0 };
    unsigned char tag_ref[EVPTEST_TAG_LEN_MAX] = { 0 };
    unsigned char tag[EVPTEST_TAG_LEN_MAX] = { 0 };
    OSSL_PARAM params_ref[2];
    OSSL_PARAM params[2];
    const int ptlen = (int)sizeof(pt) - 1;
    const int aadlen = (int)sizeof(aad);
    int i, off, sz, stride, outlen = 0, len_ref = 0, len = 0, taglen;
    int testresult = 0;

    /* AES-SIV takes each AAD call as a separate input, by design */
    if (info->mode == EVP_CIPH_SIV_MODE)
        return TEST_skip("Cipher %s skipped, Cipher is SIV mode",
            info->name);
    for (i = 0; i < info->keylen && i < (int)sizeof(key); i++)
        key[i] = (unsigned char)(0xC0 + i);
    for (i = 0; i < info->ivlen && i < (int)sizeof(iv); i++)
        iv[i] = (unsigned char)(0xD0 + i);
    for (i = 0; i < aadlen; i++)
        aad[i] = (unsigned char)(0x30 + i);

    if (info->mode == EVP_CIPH_CCM_MODE) {
        /* a second AAD call must be rejected, not replace the first */
        ERR_clear_error();
        if (!TEST_ptr(ctx = EVP_CIPHER_CTX_new())
            || !TEST_true(EVP_EncryptInit_ex2(ctx, info->ciph, key, iv, NULL))
            || !TEST_true(EVP_EncryptUpdate(ctx, NULL, &outlen, NULL, ptlen))
            || !TEST_true(EVP_EncryptUpdate(ctx, NULL, &outlen, aad, 1))
            || !TEST_false(EVP_EncryptUpdate(ctx, NULL, &outlen, aad + 1,
                aadlen - 1))
            || !TEST_err_r(ERR_LIB_PROV, PROV_R_UPDATE_CALL_OUT_OF_ORDER)) {
            TEST_info("split AAD not rejected: idx=%d cipher=%s",
                idx, info->name);
            goto err;
        }

        /* a second message length between AAD calls must be rejected too */
        EVP_CIPHER_CTX_free(ctx);
        ERR_clear_error();
        if (!TEST_ptr(ctx = EVP_CIPHER_CTX_new())
            || !TEST_true(EVP_EncryptInit_ex2(ctx, info->ciph, key, iv, NULL))
            || !TEST_true(EVP_EncryptUpdate(ctx, NULL, &outlen, NULL, ptlen))
            || !TEST_true(EVP_EncryptUpdate(ctx, NULL, &outlen, aad, 1))
            || !TEST_false(EVP_EncryptUpdate(ctx, NULL, &outlen, NULL, ptlen))
            || !TEST_err_r(ERR_LIB_PROV, PROV_R_UPDATE_CALL_OUT_OF_ORDER)) {
            TEST_info("second message length not rejected: idx=%d cipher=%s",
                idx, info->name);
            goto err;
        }
        testresult = 1;
        goto err;
    }

    /* Reference: all AAD in one call. */
    if (!TEST_ptr(ctx_ref = EVP_CIPHER_CTX_new())
        || !TEST_true(EVP_EncryptInit_ex2(ctx_ref, info->ciph, key, iv, NULL))
        || !TEST_true(EVP_EncryptUpdate(ctx_ref, NULL, &outlen, aad, aadlen))
        || !TEST_true(EVP_EncryptUpdate(ctx_ref, ct_ref, &len_ref, pt, ptlen))
        || !TEST_true(EVP_EncryptFinal_ex(ctx_ref, ct_ref + len_ref, &outlen))) {
        TEST_info("reference encrypt failed: idx=%d cipher=%s", idx, info->name);
        goto err;
    }
    len_ref += outlen;

    taglen = EVP_CIPHER_CTX_get_tag_length(ctx_ref);
    if (taglen <= 0)
        taglen = info->taglen;
    params_ref[0] = OSSL_PARAM_construct_octet_string(OSSL_CIPHER_PARAM_AEAD_TAG,
        tag_ref, taglen);
    params_ref[1] = OSSL_PARAM_construct_end();
    params[0] = OSSL_PARAM_construct_octet_string(OSSL_CIPHER_PARAM_AEAD_TAG,
        tag, taglen);
    params[1] = OSSL_PARAM_construct_end();
    if (!TEST_int_le(taglen, EVPTEST_TAG_LEN_MAX)
        || !TEST_true(EVP_CIPHER_CTX_get_params(ctx_ref, params_ref))) {
        TEST_info("reference tag failed: idx=%d cipher=%s", idx, info->name);
        goto err;
    }

    /* The same AAD split into chunks of every size. */
    for (stride = 1; stride < aadlen; stride++) {
        EVP_CIPHER_CTX_free(ctx);
        len = 0;
        if (!TEST_ptr(ctx = EVP_CIPHER_CTX_new())
            || !TEST_true(EVP_EncryptInit_ex2(ctx, info->ciph, key, iv, NULL)))
            goto err;
        for (off = 0; off < aadlen; off += sz) {
            sz = aadlen - off < stride ? aadlen - off : stride;
            if (!TEST_true(EVP_EncryptUpdate(ctx, NULL, &outlen, aad + off,
                    sz))) {
                TEST_info("split AAD rejected: idx=%d cipher=%s stride=%d",
                    idx, info->name, stride);
                goto err;
            }
        }
        if (!TEST_true(EVP_EncryptUpdate(ctx, ct, &len, pt, ptlen))
            || !TEST_true(EVP_EncryptFinal_ex(ctx, ct + len, &outlen))
            || !TEST_true(EVP_CIPHER_CTX_get_params(ctx, params))
            || !TEST_mem_eq(ct, len + outlen, ct_ref, len_ref)
            || !TEST_mem_eq(tag, taglen, tag_ref, taglen)) {
            TEST_info("split AAD differs: idx=%d cipher=%s stride=%d",
                idx, info->name, stride);
        }
    }

    testresult = 1;
err:
    ERR_clear_error();
    EVP_CIPHER_CTX_free(ctx_ref);
    EVP_CIPHER_CTX_free(ctx);
    return testresult;
}

/*
 * The nonce and the tag lengths can be set after the key. They have to be
 * used for the messages that follow, without setting the key again, and the
 * result has to be the one of a context that had them set before the key.
 * A cipher with a fixed length is given that length. GCM has no tag length
 * to set, it is the length of the tag that is retrieved or set.
 */
static int test_evp_aead_params_after_key(int idx)
{
    const AEAD_DATA *info = &aead_list[idx];
    int pass_len = info->mode == EVP_CIPH_CCM_MODE;
    AEAD_PAK_LENS lens[2];
    unsigned char ref_ct[2][sizeof(aead_pak_pt)];
    unsigned char ref_tag[2][EVPTEST_TAG_LEN_MAX];
    unsigned char out[sizeof(aead_pak_pt)], tag[EVPTEST_TAG_LEN_MAX];
    unsigned char iv[sizeof(aead_pak_iv)];
    EVP_CIPHER_CTX *ctx = NULL;
    int i, testresult = 0;

    aead_pak_lens(info, lens);
    if (!TEST_int_le(info->keylen, (int)sizeof(aead_pak_key))
        || !aead_pak_reference(info, &lens[0], 1, ref_ct[0], ref_tag[0])
        || !aead_pak_reference(info, &lens[1], 1, ref_ct[1], ref_tag[1])) {
        TEST_info("%s: lengths set before the key", info->name);
        goto err;
    }
    if (EVP_CIPHER_is_a(info->ciph, "AES-128-CCM")
        && (!TEST_mem_eq(ref_ct[0], sizeof(ref_ct[0]),
                aead_pak_aes_ccm_ct, sizeof(aead_pak_aes_ccm_ct))
            || !TEST_mem_eq(ref_tag[0], lens[0].taglen,
                aead_pak_aes_ccm_tag, sizeof(aead_pak_aes_ccm_tag)))) {
        TEST_info("%s: known answer", info->name);
        goto err;
    }

    /* Both lengths are set after the key */
    if (!TEST_ptr(ctx = EVP_CIPHER_CTX_new())
        || !TEST_true(EVP_EncryptInit_ex2(ctx, info->ciph, aead_pak_key, NULL,
            NULL))
        || !aead_pak_set_lens(ctx, info, &lens[0])
        || !aead_pak_set_iv(ctx, info, aead_pak_iv)
        || !aead_pak_message(ctx, pass_len, 1, aead_pak_pt, out)
        || !TEST_int_gt(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG,
                            lens[0].taglen, tag),
            0)
        || !TEST_mem_eq(out, sizeof(out), ref_ct[0], sizeof(ref_ct[0]))
        || !TEST_mem_eq(tag, lens[0].taglen, ref_tag[0], lens[0].taglen)) {
        TEST_info("%s: encrypt, lengths set after the key", info->name);
        goto err;
    }

    /* All the bytes of the nonce are used, not just the default number */
    if (info->ivlen > 0) {
        memcpy(iv, aead_pak_iv, sizeof(iv));
        iv[lens[0].ivlen - 1] ^= 0x01;
        if (!aead_pak_set_iv(ctx, info, iv)
            || !aead_pak_message(ctx, pass_len, 1, aead_pak_pt, out)
            || !TEST_mem_ne(out, sizeof(out), ref_ct[0], sizeof(ref_ct[0]))) {
            TEST_info("%s: encrypt, last byte of the nonce", info->name);
            goto err;
        }
    }

    /* Both lengths are changed for the next message, the key is kept */
    if (!aead_pak_set_lens(ctx, info, &lens[1])
        || !aead_pak_set_iv(ctx, info, aead_pak_iv)
        || !aead_pak_message(ctx, pass_len, 1, aead_pak_pt, out)
        || !TEST_int_gt(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG,
                            lens[1].taglen, tag),
            0)
        || !TEST_mem_eq(out, sizeof(out), ref_ct[1], sizeof(ref_ct[1]))
        || !TEST_mem_eq(tag, lens[1].taglen, ref_tag[1], lens[1].taglen)) {
        TEST_info("%s: encrypt, lengths changed with the key kept",
            info->name);
        goto err;
    }

    /*
     * Decryption, with the lengths set after the key, and then changed for
     * the next message with the key kept.
     */
    if (!TEST_true(EVP_CIPHER_CTX_reset(ctx))
        || !TEST_true(EVP_DecryptInit_ex2(ctx, info->ciph, aead_pak_key, NULL,
            NULL)))
        goto err;
    for (i = 0; i < 2; i++) {
        if (!aead_pak_set_lens(ctx, info, &lens[i])
            || !aead_pak_set_iv(ctx, info, aead_pak_iv)
            || !TEST_int_gt(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG,
                                lens[i].taglen, ref_tag[i]),
                0)
            || !aead_pak_message(ctx, pass_len, 1, ref_ct[i], out)
            || !TEST_mem_eq(out, sizeof(out),
                aead_pak_pt, sizeof(aead_pak_pt))) {
            TEST_info("%s: decrypt, lengths %s", info->name,
                i == 0 ? "set after the key" : "changed with the key kept");
            goto err;
        }
    }

    testresult = 1;
err:
    EVP_CIPHER_CTX_free(ctx);
    return testresult;
}

/*
 * A nonce length that is changed after a message was started cannot be used
 * for that message, only for the next one. The ciphers with a nonce of a
 * fixed length have nothing to change.
 */
static int test_evp_aead_ivlen_in_message(int idx)
{
    const AEAD_DATA *info = &aead_list[idx];
    int pass_len = info->mode == EVP_CIPH_CCM_MODE;
    AEAD_PAK_LENS lens[2];
    unsigned char ref_ct[sizeof(aead_pak_pt)], ref_tag[EVPTEST_TAG_LEN_MAX];
    unsigned char out[sizeof(aead_pak_pt)], tag[EVPTEST_TAG_LEN_MAX];
    EVP_CIPHER_CTX *ctx = NULL;
    int enc, outl = 0, testresult = 0;

    aead_pak_lens(info, lens);
    if (lens[0].ivlen == info->ivlen)
        return 1;

    /* Only the nonce length is changed, the tag length is the default one */
    lens[0].taglen = info->taglen;
    if (!aead_pak_reference(info, &lens[0], 1, ref_ct, ref_tag)
        || !TEST_ptr(ctx = EVP_CIPHER_CTX_new())) {
        TEST_info("%s: nonce length set before the key", info->name);
        goto err;
    }

    for (enc = 1; enc >= 0; enc--) {
        /* The message is started with a nonce of the default length */
        if (!TEST_true(EVP_CIPHER_CTX_reset(ctx))
            || !TEST_true(EVP_CipherInit_ex2(ctx, info->ciph, aead_pak_key,
                aead_pak_iv, enc, NULL))
            || (pass_len
                && !TEST_true(EVP_CipherUpdate(ctx, NULL, &outl, NULL,
                    sizeof(aead_pak_pt))))
            || !TEST_true(EVP_CipherUpdate(ctx, NULL, &outl, aead_pak_aad,
                sizeof(aead_pak_aad)))
            || !TEST_int_gt(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN,
                                lens[0].ivlen, NULL),
                0)
            || !TEST_false(EVP_CipherUpdate(ctx, out, &outl, aead_pak_pt,
                sizeof(aead_pak_pt)))) {
            TEST_info("%s: %s, nonce length changed in a message", info->name,
                enc ? "encrypt" : "decrypt");
            goto err;
        }

        /* The next message has a nonce of the new length */
        if (!aead_pak_set_iv(ctx, info, aead_pak_iv)
            || (!enc
                && !TEST_int_gt(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG,
                                    info->taglen, ref_tag),
                    0))
            || !aead_pak_message(ctx, pass_len, 1,
                enc ? aead_pak_pt : ref_ct, out)
            || !TEST_mem_eq(out, sizeof(out),
                enc ? ref_ct : aead_pak_pt, sizeof(out))
            || (enc
                && (!TEST_int_gt(EVP_CIPHER_CTX_ctrl(ctx,
                                     EVP_CTRL_AEAD_GET_TAG, info->taglen, tag),
                        0)
                    || !TEST_mem_eq(tag, info->taglen,
                        ref_tag, info->taglen)))) {
            TEST_info("%s: %s, message after the nonce length was changed",
                info->name, enc ? "encrypt" : "decrypt");
            goto err;
        }
    }

    testresult = 1;
err:
    EVP_CIPHER_CTX_free(ctx);
    return testresult;
}

/*
 * CCM is the only mode that is told the length of a message before the
 * message itself. A nonce or a tag length that is changed after that cannot
 * be used for the message, only for the next one.
 */
static int test_evp_ccm_params_after_len(int idx)
{
    static const AEAD_PAK_LENS lens_12_12 = { 12, 12 };
    static const AEAD_PAK_LENS lens_12_16 = { 12, 16 };
    static const AEAD_PAK_LENS lens_13_16 = { 13, 16 };
    const AEAD_DATA *info = &aead_list[idx];
    unsigned char ref_ct[3][sizeof(aead_pak_pt)], ref_tag[3][16];
    unsigned char out[sizeof(aead_pak_pt)], tag[16];
    EVP_CIPHER_CTX *ctx = NULL;
    int outl = 0, testresult = 0;

    if (info->mode != EVP_CIPH_CCM_MODE)
        return 1;

    if (!aead_pak_reference(info, &lens_12_12, 0, ref_ct[0], ref_tag[0])
        || !aead_pak_reference(info, &lens_12_16, 0, ref_ct[1], ref_tag[1])
        || !aead_pak_reference(info, &lens_13_16, 1, ref_ct[2], ref_tag[2])) {
        TEST_info("%s: lengths set before the key", info->name);
        goto err;
    }

    /*
     * The nonce length is changed after the length of a message was passed.
     * That message cannot be continued, the next one uses the new nonce.
     */
    if (!TEST_ptr(ctx = EVP_CIPHER_CTX_new())
        || !TEST_true(EVP_EncryptInit_ex2(ctx, info->ciph, aead_pak_key,
            aead_pak_iv, NULL))
        || !TEST_true(EVP_EncryptUpdate(ctx, NULL, &outl, NULL,
            sizeof(aead_pak_pt)))
        || !TEST_int_gt(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, 12,
                            NULL),
            0)
        || !TEST_false(EVP_EncryptUpdate(ctx, out, &outl, aead_pak_pt,
            sizeof(aead_pak_pt)))
        || !aead_pak_set_iv(ctx, info, aead_pak_iv)
        || !aead_pak_message(ctx, 0, 0, aead_pak_pt, out)
        || !TEST_int_gt(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 12,
                            tag),
            0)
        || !TEST_mem_eq(out, sizeof(out), ref_ct[0], sizeof(ref_ct[0]))
        || !TEST_mem_eq(tag, 12, ref_tag[0], 12)) {
        TEST_info("%s: nonce length changed in a message", info->name);
        goto err;
    }

    /* A message that fails on a wrong length does not affect the next one */
    if (!aead_pak_set_iv(ctx, info, aead_pak_iv)
        || !TEST_true(EVP_EncryptUpdate(ctx, NULL, &outl, NULL,
            sizeof(aead_pak_pt)))
        || !TEST_false(EVP_EncryptUpdate(ctx, out, &outl, aead_pak_pt,
            sizeof(aead_pak_pt) - 1))
        || !aead_pak_set_iv(ctx, info, aead_pak_iv)
        || !aead_pak_message(ctx, 1, 0, aead_pak_pt, out)
        || !TEST_int_gt(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 12,
                            tag),
            0)
        || !TEST_mem_eq(out, sizeof(out), ref_ct[0], sizeof(ref_ct[0]))
        || !TEST_mem_eq(tag, 12, ref_tag[0], 12)) {
        TEST_info("%s: message of a wrong length", info->name);
        goto err;
    }

    /*
     * The tag length is changed after the length of a message was passed.
     * That message cannot be continued, the next one uses the new tag length.
     */
    if (!aead_pak_set_iv(ctx, info, aead_pak_iv)
        || !TEST_true(EVP_EncryptUpdate(ctx, NULL, &outl, NULL,
            sizeof(aead_pak_pt)))
        || !TEST_int_gt(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, 16,
                            NULL),
            0)
        || !TEST_false(EVP_EncryptUpdate(ctx, out, &outl, aead_pak_pt,
            sizeof(aead_pak_pt)))
        || !aead_pak_set_iv(ctx, info, aead_pak_iv)
        || !aead_pak_message(ctx, 1, 0, aead_pak_pt, out)
        || !TEST_int_gt(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16,
                            tag),
            0)
        || !TEST_mem_eq(out, sizeof(out), ref_ct[1], sizeof(ref_ct[1]))
        || !TEST_mem_eq(tag, 16, ref_tag[1], 16)) {
        TEST_info("%s: tag length changed in a message", info->name);
        goto err;
    }
    /*
     * CCM authenticates the tag length together with the message, so the tag
     * cannot be fetched at a length the message was not encrypted with.
     */
    if (!TEST_int_gt(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, 12,
                         NULL),
            0)
        || !TEST_int_le(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 12,
                            tag),
            0)) {
        TEST_info("%s: tag fetched at a length the message did not use",
            info->name);
        goto err;
    }

    /*
     * Decryption with the tag value set after the AAD. Its length is not the
     * default one, so it is set before the length of the message is passed.
     */
    if (!TEST_true(EVP_CIPHER_CTX_reset(ctx))
        || !TEST_true(EVP_DecryptInit_ex2(ctx, info->ciph, aead_pak_key, NULL,
            NULL))
        || !aead_pak_set_lens(ctx, info, &lens_13_16)
        || !aead_pak_set_iv(ctx, info, aead_pak_iv)
        || !TEST_true(EVP_DecryptUpdate(ctx, NULL, &outl, NULL,
            sizeof(aead_pak_pt)))
        || !TEST_true(EVP_DecryptUpdate(ctx, NULL, &outl, aead_pak_aad,
            sizeof(aead_pak_aad)))
        || !TEST_int_gt(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, 16,
                            ref_tag[2]),
            0)
        || !aead_pak_message(ctx, 0, 0, ref_ct[2], out)
        || !TEST_mem_eq(out, sizeof(out), aead_pak_pt, sizeof(aead_pak_pt))) {
        TEST_info("%s: tag value set after the AAD", info->name);
        goto err;
    }

    /* A tag value of another length at that point makes the message fail */
    if (!aead_pak_set_iv(ctx, info, aead_pak_iv)
        || !TEST_true(EVP_DecryptUpdate(ctx, NULL, &outl, NULL,
            sizeof(aead_pak_pt)))
        || !TEST_true(EVP_DecryptUpdate(ctx, NULL, &outl, aead_pak_aad,
            sizeof(aead_pak_aad)))
        || !TEST_int_gt(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, 6,
                            ref_tag[2]),
            0))
        goto err;
    ERR_clear_error();
    if (!TEST_false(EVP_DecryptUpdate(ctx, out, &outl, ref_ct[2],
            sizeof(aead_pak_pt)))
        || !TEST_err_r(ERR_LIB_PROV, PROV_R_INVALID_TAG_LENGTH)
        || !TEST_false(EVP_DecryptFinal_ex(ctx, out, &outl))) {
        TEST_info("%s: tag of another length set after the AAD", info->name);
        goto err;
    }

    testresult = 1;
err:
    EVP_CIPHER_CTX_free(ctx);
    return testresult;
}

int setup_tests(void)
{
    size_t i = 0;

    if (setup_aead_list() == 0)
        return 0;

    /* resolve aead_list before registering, tests run in arbitrary order */
    for (i = 0; i < OSSL_NELEM(aead_list); i++) {
        if (test_evp_aead_params((int)i) == 0)
            TEST_info("%s: unresolved, tests will fail", aead_list[i].name);
    }

    ADD_TEST(test_evp_aead_provided);
    ADD_ALL_TESTS(test_evp_aead_params, OSSL_NELEM(aead_list));
    ADD_ALL_TESTS(test_evp_oneshot_aead_zerolen, OSSL_NELEM(aead_list));
    ADD_ALL_TESTS(test_evp_oneshot_aead_aad, OSSL_NELEM(aead_list));
    ADD_ALL_TESTS(test_evp_aead_empty_payload, OSSL_NELEM(aead_list));
    ADD_ALL_TESTS(test_evp_aead_late_aad, OSSL_NELEM(aead_list));
    ADD_ALL_TESTS(test_evp_aead_finished_ctx, OSSL_NELEM(aead_list));
    ADD_ALL_TESTS(test_evp_aead_no_key, OSSL_NELEM(aead_list));
    ADD_ALL_TESTS(test_evp_aead_get_tag_pairwise, OSSL_NELEM(aead_list));
    ADD_ALL_TESTS(test_evp_aead_reinit, OSSL_NELEM(aead_list));
    ADD_ALL_TESTS(test_evp_final_no_tag, OSSL_NELEM(aead_list));
    ADD_ALL_TESTS(test_evp_aead_enc_retval, OSSL_NELEM(aead_list));
    ADD_ALL_TESTS(test_evp_aead_dec_retval, OSSL_NELEM(aead_list));
    ADD_ALL_TESTS(test_evp_aead_update_null_input, OSSL_NELEM(aead_list));
    ADD_ALL_TESTS(test_gcm_reinit, OSSL_NELEM(gcm_reinit_tests));
    ADD_ALL_TESTS(test_evp_stale_key_reinit, OSSL_NELEM(aead_list));
    ADD_ALL_TESTS(test_evp_aead_key_only_reinit, OSSL_NELEM(aead_list));
    ADD_ALL_TESTS(test_evp_gcm_ivgen_key_only_reinit, OSSL_NELEM(aead_list));
    ADD_TEST(test_aes_gcm_ivlen_change_cve_2023_5363);
    ADD_ALL_TESTS(test_evp_aead_tag_reject, OSSL_NELEM(aead_list));
    ADD_ALL_TESTS(test_aead_oneshot_roundtrip, 2 * OSSL_NELEM(aead_oneshot_cfgs));
#if !defined(OPENSSL_NO_MULTIBLOCK)
    ADD_ALL_TESTS(test_aes_cbc_hmac_sha_short_multiblock_aad,
        OSSL_NELEM(multiblock_ciphers));
    ADD_ALL_TESTS(test_aes_cbc_hmac_sha_large_multiblock_aad,
        OSSL_NELEM(multiblock_ciphers));
#endif
    ADD_ALL_TESTS(test_stitched_null_output, OSSL_NELEM(stitched_ciphers));
    ADD_ALL_TESTS(test_evp_aead_chunked_aad, OSSL_NELEM(aead_list));
    ADD_ALL_TESTS(test_evp_aead_params_after_key, OSSL_NELEM(aead_list));
    ADD_ALL_TESTS(test_evp_aead_ivlen_in_message, OSSL_NELEM(aead_list));
    ADD_ALL_TESTS(test_evp_ccm_params_after_len, OSSL_NELEM(aead_list));
    return 1;
}

void cleanup_tests(void)
{
    cleanup_aead_list();
}
