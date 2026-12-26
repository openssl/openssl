/*
 * Copyright 2024-2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/proverr.h>
#include "internal/nelem.h"
#include "testutil.h"
#include "ml_dsa.inc"
#include "crypto/evp.h"
#include "crypto/ml_dsa.h"

static int do_fips = 0;

typedef enum OPTION_choice {
    OPT_ERR = -1,
    OPT_EOF = 0,
    OPT_FIPS,
    OPT_CONFIG_FILE,
    OPT_TEST_ENUM
} OPTION_CHOICE;

static OSSL_LIB_CTX *lib_ctx = NULL;
static OSSL_PROVIDER *null_prov = NULL;
static OSSL_PROVIDER *lib_prov = NULL;

static EVP_PKEY *do_gen_key(const char *alg,
    const uint8_t *seed, size_t seed_len)
{
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *ctx = NULL;
    OSSL_PARAM params[3], *p = params;

    if (seed_len != 0)
        *p++ = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_ML_DSA_SEED,
            (char *)seed, seed_len);
    *p++ = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_PROPERTIES,
        "?fips=yes", 0);
    *p = OSSL_PARAM_construct_end();

    if (!TEST_ptr(ctx = EVP_PKEY_CTX_new_from_name(lib_ctx, alg, NULL))
        || !TEST_int_eq(EVP_PKEY_keygen_init(ctx), 1)
        || !TEST_int_eq(EVP_PKEY_CTX_set_params(ctx, params), 1)
        || !TEST_int_eq(EVP_PKEY_generate(ctx, &pkey), 1))
        pkey = NULL;

    EVP_PKEY_CTX_free(ctx);
    return pkey;
}

static int ml_dsa_create_keypair(EVP_PKEY **pkey, const char *name,
    const uint8_t *priv, size_t priv_len,
    const uint8_t *pub, size_t pub_len,
    int expected)
{
    int ret = 0, selection = 0;
    EVP_PKEY_CTX *ctx = NULL;
    OSSL_PARAM params[4], *p = params;

    if (priv != NULL) {
        *p++ = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PRIV_KEY,
            (uint8_t *)priv, priv_len);
        selection = OSSL_KEYMGMT_SELECT_PRIVATE_KEY;
    }
    if (pub != NULL) {
        *p++ = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY,
            (uint8_t *)pub, pub_len);
        selection |= OSSL_KEYMGMT_SELECT_PUBLIC_KEY;
    }
    *p++ = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_PROPERTIES, "?fips=yes", 0);
    *p = OSSL_PARAM_construct_end();

    if (!TEST_ptr(ctx = EVP_PKEY_CTX_new_from_name(lib_ctx, name, NULL))
        || !TEST_int_eq(EVP_PKEY_fromdata_init(ctx), 1)
        || !TEST_int_eq(EVP_PKEY_fromdata(ctx, pkey, selection,
                            params),
            expected))
        goto err;

    ret = 1;
err:
    EVP_PKEY_CTX_free(ctx);
    return ret;
}

static int ml_dsa_keygen_test(int tst_id)
{
    int ret = 0;
    const ML_DSA_KEYGEN_TEST_DATA *tst = &ml_dsa_keygen_testdata[tst_id];
    EVP_PKEY *pkey = NULL;
    uint8_t priv[5 * 1024], pub[3 * 1024], seed[ML_DSA_SEED_BYTES];
    size_t priv_len, pub_len, seed_len;
    int bits = 0, sec_bits = 0, sig_len = 0;

    if (!TEST_ptr(pkey = do_gen_key(tst->name, tst->seed, tst->seed_len))
        || !TEST_true(EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_ML_DSA_SEED,
            seed, sizeof(seed), &seed_len))
        || !TEST_true(EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PRIV_KEY,
            priv, sizeof(priv), &priv_len))
        || !TEST_true(EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PUB_KEY,
            pub, sizeof(pub), &pub_len))
        || !TEST_mem_eq(pub, pub_len, tst->pub, tst->pub_len)
        || !TEST_mem_eq(priv, priv_len, tst->priv, tst->priv_len)
        || !TEST_mem_eq(seed, seed_len, tst->seed, tst->seed_len)
        /* The following checks assume that algorithm is ML-DSA-65 */
        || !TEST_true(EVP_PKEY_get_int_param(pkey, OSSL_PKEY_PARAM_BITS, &bits))
        || !TEST_int_eq(bits, 1952 * 8)
        || !TEST_true(EVP_PKEY_get_int_param(pkey, OSSL_PKEY_PARAM_SECURITY_BITS,
            &sec_bits))
        || !TEST_int_eq(sec_bits, 192)
        || !TEST_true(EVP_PKEY_get_int_param(pkey, OSSL_PKEY_PARAM_MAX_SIZE,
            &sig_len))
        || !TEST_int_ge(sig_len, 3309))
        goto err;
    ret = 1;
err:
    EVP_PKEY_free(pkey);
    return ret;
}

static int ml_dsa_siggen_test(int tst_id)
{
    int ret = 0;
    const ML_DSA_SIG_GEN_TEST_DATA *td = &ml_dsa_siggen_testdata[tst_id];
    EVP_PKEY_CTX *sctx = NULL;
    EVP_PKEY *pkey = NULL;
    EVP_SIGNATURE *sig_alg = NULL;
    OSSL_PARAM params[4], *p = params;
    uint8_t *psig = NULL;
    size_t psig_len = 0, sig_len2 = 0;
    uint8_t digest[32];
    size_t digest_len = sizeof(digest);
    int encode = 0, deterministic = 1;

    *p++ = OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_DETERMINISTIC, &deterministic);
    *p++ = OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_MESSAGE_ENCODING, &encode);
    if (td->add_random != NULL)
        *p++ = OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_TEST_ENTROPY,
            (char *)td->add_random,
            td->add_random_len);
    *p = OSSL_PARAM_construct_end();

    /*
     * This just uses from data here, but keygen also works.
     * The keygen path is tested via ml_dsa_keygen_test
     */
    if (!TEST_true(ml_dsa_create_keypair(&pkey, td->alg, td->priv, td->priv_len,
            NULL, 0, 1))
        || !TEST_ptr(sctx = EVP_PKEY_CTX_new_from_pkey(lib_ctx, pkey, NULL))
        || !TEST_ptr(sig_alg = EVP_SIGNATURE_fetch(lib_ctx, td->alg, NULL))
        || !TEST_int_eq(EVP_PKEY_sign_message_init(sctx, sig_alg, params), 1)
        || !TEST_int_eq(EVP_PKEY_sign(sctx, NULL, &psig_len,
                            td->msg, td->msg_len),
            1)
        || !TEST_true(EVP_PKEY_get_size_t_param(pkey, OSSL_PKEY_PARAM_MAX_SIZE,
            &sig_len2))
        || !TEST_size_t_eq(sig_len2, psig_len)
        || !TEST_ptr(psig = OPENSSL_zalloc(psig_len))
        || !TEST_int_eq(EVP_PKEY_sign(sctx, psig, &psig_len,
                            td->msg, td->msg_len),
            1)
        || !TEST_int_eq(EVP_Q_digest(lib_ctx, "SHA256", NULL, psig, psig_len,
                            digest, &digest_len),
            1)
        || !TEST_mem_eq(digest, digest_len, td->sig_digest, td->sig_digest_len))
        goto err;
    ret = 1;
err:
    EVP_SIGNATURE_free(sig_alg);
    EVP_PKEY_free(pkey);
    EVP_PKEY_CTX_free(sctx);
    OPENSSL_free(psig);
    return ret;
}

static int ml_dsa_sigver_test(int tst_id)
{
    int ret = 0;
    const ML_DSA_SIG_VER_TEST_DATA *td = &ml_dsa_sigver_testdata[tst_id];
    EVP_PKEY_CTX *vctx = NULL;
    EVP_PKEY *pkey = NULL;
    EVP_SIGNATURE *sig_alg = NULL;
    OSSL_PARAM params[2], *p = params;
    int encode = 0;

    *p++ = OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_MESSAGE_ENCODING, &encode);
    *p = OSSL_PARAM_construct_end();

    if (!TEST_true(ml_dsa_create_keypair(&pkey, td->alg, NULL, 0,
            td->pub, td->pub_len, 1)))
        goto err;

    if (!TEST_ptr(vctx = EVP_PKEY_CTX_new_from_pkey(lib_ctx, pkey, NULL)))
        goto err;
    if (!TEST_ptr(sig_alg = EVP_SIGNATURE_fetch(lib_ctx, td->alg, NULL)))
        goto err;
    if (!TEST_int_eq(EVP_PKEY_verify_message_init(vctx, sig_alg, params), 1)
        || !TEST_int_eq(EVP_PKEY_verify(vctx, td->sig, td->sig_len,
                            td->msg, td->msg_len),
            td->expected))
        goto err;
    ret = 1;
err:
    EVP_SIGNATURE_free(sig_alg);
    EVP_PKEY_free(pkey);
    EVP_PKEY_CTX_free(vctx);
    return ret;
}

static int ml_dsa_siggen_upd_test(int tst_id)
{
    int ret = 0;
    const ML_DSA_SIG_GEN_TEST_DATA *td = &ml_dsa_siggen_testdata[tst_id];
    EVP_PKEY_CTX *sctx = NULL;
    EVP_PKEY *pkey = NULL;
    EVP_SIGNATURE *sig_alg = NULL;
    OSSL_PARAM params[4], *p = params;
    uint8_t *psig = NULL;
    size_t psig_len = 0, sig_len2 = 0;
    uint8_t digest[32];
    size_t digest_len = sizeof(digest);
    int encode = 0, deterministic = 1;

    *p++ = OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_DETERMINISTIC, &deterministic);
    *p++ = OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_MESSAGE_ENCODING, &encode);
    if (td->add_random != NULL)
        *p++ = OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_TEST_ENTROPY,
            (char *)td->add_random,
            td->add_random_len);
    *p = OSSL_PARAM_construct_end();

    /*
     * This just uses from data here, but keygen also works.
     * The keygen path is tested via ml_dsa_keygen_test
     */
    if (!TEST_true(ml_dsa_create_keypair(&pkey, td->alg, td->priv, td->priv_len,
            NULL, 0, 1))
        || !TEST_ptr(sctx = EVP_PKEY_CTX_new_from_pkey(lib_ctx, pkey, NULL))
        || !TEST_ptr(sig_alg = EVP_SIGNATURE_fetch(lib_ctx, td->alg, NULL))
        || !TEST_int_eq(EVP_PKEY_sign_message_init(sctx, sig_alg, params), 1)
        || !TEST_int_eq(EVP_PKEY_sign_message_update(sctx, td->msg, 1), 1)
        || !TEST_int_eq(EVP_PKEY_sign_message_update(sctx, td->msg + 1,
                            td->msg_len - 1),
            1)
        || !TEST_int_eq(EVP_PKEY_sign_message_final(sctx, NULL, &psig_len), 1)
        || !TEST_true(EVP_PKEY_get_size_t_param(pkey, OSSL_PKEY_PARAM_MAX_SIZE,
            &sig_len2))
        || !TEST_size_t_eq(sig_len2, psig_len)
        || !TEST_ptr(psig = OPENSSL_zalloc(psig_len))
        || !TEST_int_eq(EVP_PKEY_sign_message_final(sctx, psig, &psig_len), 1)
        || !TEST_int_eq(EVP_Q_digest(lib_ctx, "SHA256", NULL, psig, psig_len,
                            digest, &digest_len),
            1)
        || !TEST_mem_eq(digest, digest_len, td->sig_digest, td->sig_digest_len))
        goto err;
    ret = 1;
err:
    EVP_SIGNATURE_free(sig_alg);
    EVP_PKEY_free(pkey);
    EVP_PKEY_CTX_free(sctx);
    OPENSSL_free(psig);
    return ret;
}

static int ml_dsa_sigver_upd_test(int tst_id)
{
    int ret = 0;
    const ML_DSA_SIG_VER_TEST_DATA *td = &ml_dsa_sigver_testdata[tst_id];
    EVP_PKEY_CTX *vctx = NULL;
    EVP_PKEY *pkey = NULL;
    EVP_SIGNATURE *sig_alg = NULL;
    OSSL_PARAM params[2], *p = params;
    int encode = 0;

    *p++ = OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_MESSAGE_ENCODING, &encode);
    *p = OSSL_PARAM_construct_end();

    if (!TEST_true(ml_dsa_create_keypair(&pkey, td->alg, NULL, 0,
            td->pub, td->pub_len, 1)))
        goto err;

    if (!TEST_ptr(vctx = EVP_PKEY_CTX_new_from_pkey(lib_ctx, pkey, NULL)))
        goto err;
    if (!TEST_ptr(sig_alg = EVP_SIGNATURE_fetch(lib_ctx, td->alg, NULL)))
        goto err;
    if (!TEST_int_eq(EVP_PKEY_verify_message_init(vctx, sig_alg, params), 1)
        || !TEST_int_eq(EVP_PKEY_CTX_set_signature(vctx, td->sig,
                            td->sig_len),
            1)
        || !TEST_int_eq(EVP_PKEY_verify_message_update(vctx, td->msg,
                            td->msg_len),
            1)
        || !TEST_int_eq(EVP_PKEY_verify_message_final(vctx), td->expected))
        goto err;
    ret = 1;
err:
    EVP_SIGNATURE_free(sig_alg);
    EVP_PKEY_free(pkey);
    EVP_PKEY_CTX_free(vctx);
    return ret;
}

static int ml_dsa_key_dup_test(void)
{
    int ret = 0;
    const ML_DSA_KEYGEN_TEST_DATA *tst = &ml_dsa_keygen_testdata[0];
    EVP_PKEY *pkey = NULL, *pkey_copy = NULL;
    EVP_PKEY_CTX *ctx = NULL;

    if (!TEST_ptr(pkey = do_gen_key(tst->name, tst->seed, tst->seed_len))
        || !TEST_ptr(pkey_copy = EVP_PKEY_dup(pkey))
        || !TEST_int_eq(EVP_PKEY_eq(pkey, pkey_copy), 1)
        || !TEST_ptr(ctx = EVP_PKEY_CTX_new_from_pkey(lib_ctx, pkey_copy, NULL))
        || !TEST_int_eq(EVP_PKEY_check(ctx), 1))
        goto err;
    ret = 1;
err:
    EVP_PKEY_free(pkey);
    EVP_PKEY_free(pkey_copy);
    EVP_PKEY_CTX_free(ctx);
    return ret;
}

static int ml_dsa_key_internal_test(void)
{
    int ret = 0;
    ML_DSA_KEY *key = NULL, *key1 = NULL;

    /* check passing NULL is ok */
    ossl_ml_dsa_key_free(NULL);

    /* We should fail to fetch and fail here if the libctx is not set */
    if (!TEST_ptr_null(key = ossl_ml_dsa_key_new(NULL, NULL, EVP_PKEY_ML_DSA_44))
        /* fail if the algorithm is invalid */
        || !TEST_ptr_null(key = ossl_ml_dsa_key_new(lib_ctx, "", NID_undef))
        /* Dup should fail if the src is NULL */
        || !TEST_ptr_null(key1 = ossl_ml_dsa_key_dup(NULL, OSSL_KEYMGMT_SELECT_KEYPAIR))
        || !TEST_ptr(key = ossl_ml_dsa_key_new(lib_ctx, "?fips=yes",
                         EVP_PKEY_ML_DSA_44))
        || !TEST_ptr(key1 = ossl_ml_dsa_key_dup(key, OSSL_KEYMGMT_SELECT_KEYPAIR))
        || !TEST_true(ossl_ml_dsa_key_pub_alloc(key1))
        || !TEST_false(ossl_ml_dsa_key_pub_alloc(key1))
        || !TEST_true(ossl_ml_dsa_key_priv_alloc(key))
        || !TEST_false(ossl_ml_dsa_key_priv_alloc(key)))
        goto err;

    ret = 1;
err:
    ossl_ml_dsa_key_free(key1);
    ossl_ml_dsa_key_free(key);
    return ret;
}

static int ml_dsa_newdata_bad_propq_test(void)
{
    int ret = 0;
    EVP_KEYMGMT *keymgmt = NULL;
    void *keydata = NULL;
    OSSL_PARAM params[2];

    if (do_fips)
        return TEST_skip("FIPS not supported");

    params[0] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_PROPERTIES,
        "provider=fail", 0);
    params[1] = OSSL_PARAM_construct_end();

    if (!TEST_ptr(keymgmt = EVP_KEYMGMT_fetch(lib_ctx, "ML-DSA-44", NULL)))
        goto end;

    if (!TEST_ptr_null(keydata = evp_keymgmt_newdata(keymgmt, params)))
        goto end;

    ret = 1;
end:
    EVP_KEYMGMT_free(keymgmt);
    return ret;
}

static int from_data_invalid_public_test(void)
{
    int ret = 0;
    const ML_DSA_KEYGEN_TEST_DATA *tst = &ml_dsa_keygen_testdata[0];
    uint8_t *pub = NULL;
    EVP_PKEY *pkey = NULL;

    /* corrupt the public key */
    if (!TEST_ptr(pub = OPENSSL_memdup(tst->pub, tst->pub_len)))
        goto err;
    pub[0] ^= 1;

    if (!TEST_true(ml_dsa_create_keypair(&pkey, tst->name, tst->priv, tst->priv_len,
            tst->pub, tst->pub_len, 1))
        || !TEST_true(ml_dsa_create_keypair(&pkey, tst->name, tst->priv, tst->priv_len,
            pub, tst->pub_len, 0))
        || !TEST_true(ml_dsa_create_keypair(&pkey, tst->name, tst->priv, tst->priv_len,
            tst->pub, tst->pub_len - 1, 0))
        || !TEST_true(ml_dsa_create_keypair(&pkey, tst->name, tst->priv, tst->priv_len,
            tst->pub, tst->pub_len + 1, 0))
        || !TEST_true(ml_dsa_create_keypair(&pkey, tst->name, tst->priv, tst->priv_len - 1,
            tst->pub, tst->pub_len, 0))
        || !TEST_true(ml_dsa_create_keypair(&pkey, tst->name, tst->priv, tst->priv_len + 1,
            tst->pub, tst->pub_len, 0)))
        goto err;

    ret = 1;
err:
    OPENSSL_free(pub);
    EVP_PKEY_free(pkey);
    return ret;
}

static int from_data_bad_input_test(void)
{
    int ret = 0;
    EVP_PKEY_CTX *ctx = NULL;
    OSSL_PARAM params[2];
    EVP_PKEY *pkey = NULL;
    uint32_t i = 0;

    if (!TEST_ptr(ctx = EVP_PKEY_CTX_new_from_name(lib_ctx, "ML-DSA-44", NULL))
        || !TEST_int_eq(EVP_PKEY_fromdata_init(ctx), 1)
        || !TEST_ptr(EVP_PKEY_fromdata_settable(ctx, OSSL_KEYMGMT_SELECT_KEYPAIR))
        || !TEST_ptr_null(EVP_PKEY_fromdata_settable(ctx, 0)))
        goto err;

    params[0] = OSSL_PARAM_construct_uint32(OSSL_PKEY_PARAM_PRIV_KEY, &i);
    params[1] = OSSL_PARAM_construct_end();
    if (!TEST_int_ne(EVP_PKEY_fromdata(ctx, &pkey, OSSL_KEYMGMT_SELECT_PRIVATE_KEY,
                         params),
            1))
        goto err;
    params[0] = OSSL_PARAM_construct_uint32(OSSL_PKEY_PARAM_PUB_KEY, &i);
    params[1] = OSSL_PARAM_construct_end();
    if (!TEST_int_ne(EVP_PKEY_fromdata(ctx, &pkey, OSSL_KEYMGMT_SELECT_PUBLIC_KEY,
                         params),
            1))
        goto err;
    ret = 1;
err:
    EVP_PKEY_free(pkey);
    EVP_PKEY_CTX_free(ctx);
    return ret;
}

static int ml_dsa_keygen_drbg_test(void)
{
    int ret = 0;
    EVP_PKEY *pkey = NULL, *pkey2 = NULL, *pkey3 = NULL, *pkey_pub = NULL;
    size_t len = 0;
    uint8_t *priv = NULL, *pub = NULL;

    if (!TEST_ptr(pkey = do_gen_key("ML-DSA-44", NULL, 0))
        || !TEST_ptr(pkey2 = do_gen_key("ML-DSA-44", NULL, 0))
        || !TEST_ptr(pkey3 = do_gen_key("ML-DSA-65", NULL, 0))
        || !TEST_int_eq(EVP_PKEY_eq(pkey, pkey2), 0)
        || !TEST_int_eq(EVP_PKEY_eq(pkey, pkey3), -1)
        || !TEST_int_eq(EVP_PKEY_get_raw_private_key(pkey, NULL, &len), 1)
        || !TEST_size_t_gt(len, 0)
        || !TEST_ptr(priv = OPENSSL_malloc(len))
        || !TEST_int_eq(EVP_PKEY_get_raw_private_key(pkey, priv, &len), 1)
        || !TEST_int_eq(EVP_PKEY_get_raw_public_key(pkey, NULL, &len), 1)
        || !TEST_size_t_gt(len, 0)
        || !TEST_ptr(pub = OPENSSL_malloc(len))
        || !TEST_int_eq(EVP_PKEY_get_raw_public_key(pkey, pub, &len), 1)
        /* Load just the public part into a PKEY */
        || !TEST_true(ml_dsa_create_keypair(&pkey_pub, "ML-DSA-44", NULL, 0,
            pub, len, 1))
        /* test that the KEY's are equal */
        || !TEST_int_eq(EVP_PKEY_eq(pkey_pub, pkey), 1))
        goto err;
    ret = 1;
err:
    OPENSSL_free(pub);
    OPENSSL_free(priv);
    EVP_PKEY_free(pkey);
    EVP_PKEY_free(pkey2);
    EVP_PKEY_free(pkey3);
    EVP_PKEY_free(pkey_pub);
    return ret;
}

static uint8_t msg1[] = "Hello World";
static uint8_t ctx1[] = "Context Test";
/* This message size will not fit into the internal buffer - so an alloc occurs */
static uint8_t msg2[2048] = { 0 };
/* This ctx is larger than 255 and will fail */
static uint8_t ctx2[256] = { 0 };

static struct sig_params_st {
    uint8_t *msg;
    size_t msg_len;
    uint8_t *ctx;
    size_t ctx_len;
    int encoded;
    int expected;
} sig_params[] = {
    { msg1, sizeof(msg1), NULL, 0, 0, 1 },
    { msg1, sizeof(msg1), NULL, 0, 1, 1 },
    { msg1, sizeof(msg1), ctx1, sizeof(ctx1), 0, 1 },
    { msg1, sizeof(msg1), ctx1, sizeof(ctx1), 1, 1 },
    { msg1, sizeof(msg1), ctx2, sizeof(ctx2), 0, 0 },
    { msg1, sizeof(msg1), ctx2, sizeof(ctx2), 1, 0 },
    { msg2, sizeof(msg2), NULL, 0, 0, 1 },
    { msg2, sizeof(msg2), NULL, 0, 1, 1 },
    { msg2, sizeof(msg2), ctx1, sizeof(ctx1), 0, 1 },
    { msg2, sizeof(msg2), ctx1, sizeof(ctx1), 1, 1 },
    { msg2, sizeof(msg2), ctx2, sizeof(ctx2), 0, 0 },
    { msg2, sizeof(msg2), ctx2, sizeof(ctx2), 1, 0 },
};

static int do_ml_dsa_sign_verify(const char *alg, int tstid)
{
    int ret = 0;
    const struct sig_params_st *sp = &sig_params[tstid];
    EVP_PKEY_CTX *sctx = NULL, *vctx = NULL;
    EVP_PKEY *key = NULL;
    EVP_SIGNATURE *sig_alg = NULL;
    uint8_t *sig = NULL;
    size_t sig_len = 0;
    OSSL_PARAM params[3], *p = params;

    if (!TEST_ptr(key = do_gen_key(alg, NULL, 0)))
        goto err;

    *p++ = OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_MESSAGE_ENCODING,
        (int *)&sp->encoded);
    if (sp->ctx != NULL)
        *p++ = OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING,
            sp->ctx, sp->ctx_len);
    *p++ = OSSL_PARAM_construct_end();

    if (!TEST_ptr(sctx = EVP_PKEY_CTX_new_from_pkey(lib_ctx, key, NULL))
        || !TEST_ptr(sig_alg = EVP_SIGNATURE_fetch(lib_ctx, alg, NULL))
        || !TEST_int_eq(EVP_PKEY_sign_message_init(sctx, sig_alg, params), sp->expected))
        goto err;
    if (sp->expected == 0) {
        ret = 1; /* return true as we expected to fail */
        goto err;
    }
    if (!TEST_int_eq(EVP_PKEY_sign(sctx, NULL, &sig_len, sp->msg, sp->msg_len), 1)
        || !TEST_ptr(sig = OPENSSL_zalloc(sig_len)))
        goto err;
    sig_len--;
    if (!TEST_int_eq(EVP_PKEY_sign(sctx, sig, &sig_len, sp->msg, sp->msg_len), 0))
        goto err;
    sig_len++;
    if (!TEST_int_eq(EVP_PKEY_sign(sctx, sig, &sig_len, sp->msg, sp->msg_len), 1)
        || !TEST_ptr(vctx = EVP_PKEY_CTX_new_from_pkey(lib_ctx, key, NULL))
        || !TEST_int_eq(EVP_PKEY_verify_message_init(vctx, sig_alg, params), 1)
        || !TEST_int_eq(EVP_PKEY_verify(vctx, sig, sig_len, sp->msg, sp->msg_len), 1))
        goto err;
    ret = 1;
err:
    EVP_PKEY_free(key);
    EVP_SIGNATURE_free(sig_alg);
    OPENSSL_free(sig);
    EVP_PKEY_CTX_free(sctx);
    EVP_PKEY_CTX_free(vctx);
    return ret;
}
static int ml_dsa_44_sign_verify_test(int tstid)
{
    return do_ml_dsa_sign_verify("ML-DSA-44", tstid);
}
static int ml_dsa_65_sign_verify_test(int tstid)
{
    return do_ml_dsa_sign_verify("ML-DSA-65", tstid);
}
static int ml_dsa_87_sign_verify_test(int tstid)
{
    return do_ml_dsa_sign_verify("ML-DSA-87", tstid);
}

static int ml_dsa_digest_sign_verify_test(void)
{
    int ret = 0;
    const struct sig_params_st *sp = &sig_params[0];
    EVP_PKEY *key = NULL;
    uint8_t *sig = NULL;
    size_t sig_len = 0;
    OSSL_PARAM params[3], *p = params;
    const char *alg = "ML-DSA-44";
    EVP_MD_CTX *mctx = NULL;

    if (!TEST_ptr(key = do_gen_key(alg, NULL, 0)))
        goto err;

    *p++ = OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_MESSAGE_ENCODING,
        (int *)&sp->encoded);
    if (sp->ctx != NULL)
        *p++ = OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING,
            sp->ctx, sp->ctx_len);
    *p++ = OSSL_PARAM_construct_end();

    if (!TEST_ptr(mctx = EVP_MD_CTX_new())
        || !TEST_int_eq(EVP_DigestSignInit_ex(mctx, NULL, "SHA256",
                            lib_ctx, "?fips=true",
                            key, params),
            0)
        || !TEST_int_eq(EVP_DigestSignInit_ex(mctx, NULL, NULL, lib_ctx,
                            "?fips=true", key, params),
            1))
        goto err;
    if (sp->expected == 0) {
        ret = 1; /* return true as we expected to fail */
        goto err;
    }
    if (!TEST_int_eq(EVP_DigestSign(mctx, NULL, &sig_len, sp->msg, sp->msg_len), 1)
        || !TEST_ptr(sig = OPENSSL_zalloc(sig_len)))
        goto err;
    sig_len--;
    if (!TEST_int_eq(EVP_DigestSign(mctx, sig, &sig_len, sp->msg, sp->msg_len), 0))
        goto err;
    sig_len++;
    if (!TEST_int_eq(EVP_DigestSignInit_ex(mctx, NULL, NULL, lib_ctx, "?fips=true",
                         key, params),
            1)
        || !TEST_int_eq(EVP_DigestSign(mctx, sig, &sig_len,
                            sp->msg, sp->msg_len),
            1)
        || !TEST_int_eq(EVP_DigestVerifyInit_ex(mctx, NULL, "SHA256",
                            lib_ctx, "?fips=true",
                            key, params),
            0)
        || !TEST_int_eq(EVP_DigestVerifyInit_ex(mctx, NULL, NULL,
                            lib_ctx, "?fips=true",
                            key, params),
            1)
        || !TEST_int_eq(EVP_DigestVerify(mctx, sig, sig_len,
                            sp->msg, sp->msg_len),
            1))
        goto err;
    ret = 1;
err:
    EVP_PKEY_free(key);
    EVP_MD_CTX_free(mctx);
    OPENSSL_free(sig);
    return ret;
}

/*
 * Finalizing an ML-DSA-MU digest that has had no message data supplied.
 *
 * For pure ML-DSA (no "digest" parameter) the empty message is a valid input,
 * so mu is well defined and the final must succeed.
 *
 * For HASH-ML-DSA (a "digest" parameter is set) the input must be a prehashed
 * message whose size matches the digest, so a prehash of the empty message is
 * never itself empty and the final must fail.
 */
static const char *ml_dsa_mu_empty_message_digest[] = {
    NULL,
    "SHA-512",
};

static int ml_dsa_mu_empty_message_final_test(int tst)
{
    const char *digestname = ml_dsa_mu_empty_message_digest[tst / 2];
    int zero_length_update = tst % 2;
    int expected = (digestname == NULL);
    int ret = 0;
    EVP_PKEY *key = NULL;
    EVP_MD *md = NULL, *shake = NULL;
    EVP_MD_CTX *mdctx = NULL, *refctx = NULL;
    uint8_t pub[ML_DSA_44_PUB_LEN];
    uint8_t mu[ML_DSA_MU_BYTES], expected_mu[ML_DSA_MU_BYTES];
    uint8_t tr[64];
    static const uint8_t prefix[] = { 0, 0 };
    size_t publen = 0;
    OSSL_PARAM params[3], *p = params;

    if (!TEST_ptr(key = do_gen_key("ML-DSA-44", NULL, 0))
        || !TEST_true(EVP_PKEY_get_octet_string_param(key,
            OSSL_PKEY_PARAM_PUB_KEY, pub, sizeof(pub), &publen)))
        goto err;

    *p++ = OSSL_PARAM_construct_octet_string(OSSL_DIGEST_PARAM_MU_PUB_KEY,
        pub, publen);
    if (digestname != NULL)
        *p++ = OSSL_PARAM_construct_utf8_string(OSSL_DIGEST_PARAM_MU_DIGEST,
            (char *)digestname, 0);
    *p = OSSL_PARAM_construct_end();

    if (!TEST_ptr(md = EVP_MD_fetch(lib_ctx, "ML-DSA-MU", NULL))
        || !TEST_ptr(mdctx = EVP_MD_CTX_new())
        || !TEST_true(EVP_DigestInit_ex2(mdctx, md, params)))
        goto err;

    /* EVP returns early for a zero-length update without calling mu_update. */
    if (zero_length_update && !TEST_true(EVP_DigestUpdate(mdctx, NULL, 0)))
        goto err;

    if (!TEST_int_eq(EVP_DigestFinalXOF(mdctx, mu, sizeof(mu)), expected))
        goto err;

    if (expected) {
        /* Pure ML-DSA: mu = SHAKE256(SHAKE256(pub, 64) || 0 || 0, 64). */
        if (!TEST_ptr(shake = EVP_MD_fetch(lib_ctx, "SHAKE256", NULL))
            || !TEST_ptr(refctx = EVP_MD_CTX_new())
            || !TEST_true(EVP_DigestInit_ex2(refctx, shake, NULL))
            || !TEST_true(EVP_DigestUpdate(refctx, pub, publen))
            || !TEST_true(EVP_DigestFinalXOF(refctx, tr, sizeof(tr)))
            || !TEST_true(EVP_DigestInit_ex2(refctx, shake, NULL))
            || !TEST_true(EVP_DigestUpdate(refctx, tr, sizeof(tr)))
            || !TEST_true(EVP_DigestUpdate(refctx, prefix, sizeof(prefix)))
            || !TEST_true(EVP_DigestFinalXOF(refctx, expected_mu, sizeof(expected_mu)))
            || !TEST_mem_eq(mu, sizeof(mu), expected_mu, sizeof(expected_mu)))
            goto err;
    }

    ret = 1;
err:
    EVP_MD_CTX_free(refctx);
    EVP_MD_free(shake);
    EVP_MD_CTX_free(mdctx);
    EVP_MD_free(md);
    EVP_PKEY_free(key);
    return ret;
}

static int ml_dsa_priv_pub_bad_t0_test(void)
{
    int ret = 0;
    EVP_PKEY *key = NULL;
    ML_DSA_SIG_GEN_TEST_DATA *td = &ml_dsa_siggen_testdata[0];
    uint8_t *priv = OPENSSL_memdup(td->priv, td->priv_len);

    if (!TEST_ptr(priv))
        goto err;
    memcpy(priv, td->priv, td->priv_len);
    /*
     * t0 is at the end of the encoding so corrupt it.
     * This offset is the start of t0 (which is the last 416 * k bytes))
     */
    priv[td->priv_len - 6 * 416] ^= 1;
    if (!TEST_true(ml_dsa_create_keypair(&key, td->alg,
            priv, td->priv_len, NULL, 0, 0)))
        goto err;

    priv[td->priv_len - 6 * 416] ^= 1;
    if (!TEST_true(ml_dsa_create_keypair(&key, td->alg,
            priv, td->priv_len, NULL, 0, 1)))
        goto err;
    ret = 1;
err:
    OPENSSL_free(priv);
    EVP_PKEY_free(key);
    return ret;
}

/*
 * Test that the keymgmt import dispatch refuses to import into a key whose
 * public component is already set, i.e. the key is immutable once initialised.
 *
 * Four sub-cases are exercised:
 *   1. public-key-only → re-import public key  → must fail
 *   2. public-key-only → import keypair        → must fail
 *   3. full keypair    → re-import keypair      → must fail
 *   4. full keypair    → import public key only → must fail
 *
 * All failures must raise PROV_R_KEY_IMMUTABLE_ONCE_SET.
 */
static int ml_dsa_key_immutable_test(void)
{
    int ret = 0;
    EVP_KEYMGMT *keymgmt = NULL;
    void *keydata = NULL;
    const ML_DSA_KEYGEN_TEST_DATA *tst = &ml_dsa_keygen_testdata[0];
    OSSL_PARAM pub_params[2], keypair_params[3];

    pub_params[0] = OSSL_PARAM_construct_octet_string(
        OSSL_PKEY_PARAM_PUB_KEY, (void *)tst->pub, tst->pub_len);
    pub_params[1] = OSSL_PARAM_construct_end();

    keypair_params[0] = OSSL_PARAM_construct_octet_string(
        OSSL_PKEY_PARAM_PRIV_KEY, (void *)tst->priv, tst->priv_len);
    keypair_params[1] = OSSL_PARAM_construct_octet_string(
        OSSL_PKEY_PARAM_PUB_KEY, (void *)tst->pub, tst->pub_len);
    keypair_params[2] = OSSL_PARAM_construct_end();

    if (!TEST_ptr(keymgmt = EVP_KEYMGMT_fetch(lib_ctx, tst->name, NULL)))
        goto end;

    /* Sub-case 1 & 2: start from a public-key-only import */
    if (!TEST_ptr(keydata = evp_keymgmt_newdata(keymgmt, NULL)))
        goto end;

    if (!TEST_true(evp_keymgmt_import(keymgmt, keydata,
            OSSL_KEYMGMT_SELECT_PUBLIC_KEY,
            pub_params)))
        goto end;

    /* Re-import of the same public key must fail */
    if (!TEST_false(evp_keymgmt_import(keymgmt, keydata,
            OSSL_KEYMGMT_SELECT_PUBLIC_KEY,
            pub_params)))
        goto end;
    if (!TEST_int_eq(ERR_GET_REASON(ERR_peek_last_error()),
            PROV_R_KEY_IMMUTABLE_ONCE_SET))
        goto end;
    ERR_clear_error();

    /* Import of a full keypair into a public-key-only key must also fail */
    if (!TEST_false(evp_keymgmt_import(keymgmt, keydata,
            OSSL_KEYMGMT_SELECT_KEYPAIR,
            keypair_params)))
        goto end;
    if (!TEST_int_eq(ERR_GET_REASON(ERR_peek_last_error()),
            PROV_R_KEY_IMMUTABLE_ONCE_SET))
        goto end;
    ERR_clear_error();

    evp_keymgmt_freedata(keymgmt, keydata);
    keydata = NULL;

    /* Sub-case 3 & 4: start from a full keypair import */
    if (!TEST_ptr(keydata = evp_keymgmt_newdata(keymgmt, NULL)))
        goto end;

    if (!TEST_true(evp_keymgmt_import(keymgmt, keydata,
            OSSL_KEYMGMT_SELECT_KEYPAIR,
            keypair_params)))
        goto end;

    /* Re-import of the same keypair must fail */
    if (!TEST_false(evp_keymgmt_import(keymgmt, keydata,
            OSSL_KEYMGMT_SELECT_KEYPAIR,
            keypair_params)))
        goto end;
    if (!TEST_int_eq(ERR_GET_REASON(ERR_peek_last_error()),
            PROV_R_KEY_IMMUTABLE_ONCE_SET))
        goto end;
    ERR_clear_error();

    /* Import of a public-key-only into a full keypair must also fail */
    if (!TEST_false(evp_keymgmt_import(keymgmt, keydata,
            OSSL_KEYMGMT_SELECT_PUBLIC_KEY,
            pub_params)))
        goto end;
    if (!TEST_int_eq(ERR_GET_REASON(ERR_peek_last_error()),
            PROV_R_KEY_IMMUTABLE_ONCE_SET))
        goto end;
    ERR_clear_error();

    ret = 1;
end:
    if (keymgmt != NULL)
        evp_keymgmt_freedata(keymgmt, keydata);
    EVP_KEYMGMT_free(keymgmt);
    return ret;
}

/*
 * An over-long test-entropy value must be rejected without leaving its length
 * in the signature context: signing stays randomised, and freeing the context
 * does not cleanse past the end of the test-entropy buffer.
 */
static int ml_dsa_test_entropy_too_long_test(void)
{
    int ret = 0;
    const char *alg = "ML-DSA-44";
    static const uint8_t msg[] = "Hello";
    /* Longer than the provider context that holds the 32 byte buffer */
    uint8_t entropy[4096] = { 0 };
    uint8_t sig1[ML_DSA_44_SIG_LEN], sig2[ML_DSA_44_SIG_LEN];
    size_t sig1_len = sizeof(sig1), sig2_len = sizeof(sig2);
    EVP_PKEY *key = NULL;
    EVP_PKEY_CTX *sctx = NULL, *dupctx = NULL;
    EVP_SIGNATURE *sig_alg = NULL;
    OSSL_PARAM params[2];

    params[0] = OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_TEST_ENTROPY,
        entropy, sizeof(entropy));
    params[1] = OSSL_PARAM_construct_end();

    /* Rejected after init: the provider context stays in use */
    if (!TEST_ptr(key = do_gen_key(alg, NULL, 0))
        || !TEST_ptr(sctx = EVP_PKEY_CTX_new_from_pkey(lib_ctx, key, NULL))
        || !TEST_ptr(sig_alg = EVP_SIGNATURE_fetch(lib_ctx, alg, NULL))
        || !TEST_int_eq(EVP_PKEY_sign_message_init(sctx, sig_alg, NULL), 1)
        || !TEST_int_eq(EVP_PKEY_CTX_set_params(sctx, params), 0))
        goto err;
    ERR_clear_error();

    /* Signing is randomised: the context and its copy sign differently */
    if (!TEST_ptr(dupctx = EVP_PKEY_CTX_dup(sctx))
        || !TEST_int_eq(EVP_PKEY_sign(sctx, sig1, &sig1_len, msg, sizeof(msg)), 1)
        || !TEST_int_eq(EVP_PKEY_sign(dupctx, sig2, &sig2_len, msg, sizeof(msg)), 1)
        || !TEST_mem_ne(sig1, sig1_len, sig2, sig2_len))
        goto err;

    /* Rejected at init: the failing init frees the provider context itself */
    if (!TEST_int_eq(EVP_PKEY_sign_message_init(sctx, sig_alg, params), 0))
        goto err;
    ERR_clear_error();
    ret = 1;
err:
    EVP_SIGNATURE_free(sig_alg);
    EVP_PKEY_CTX_free(dupctx);
    EVP_PKEY_CTX_free(sctx);
    EVP_PKEY_free(key);
    return ret;
}

const OPTIONS *test_get_options(void)
{
    static const OPTIONS options[] = {
        OPT_TEST_OPTIONS_DEFAULT_USAGE,
        { "fips", OPT_FIPS, '-', "Test with FIPS provider" },
        { "config", OPT_CONFIG_FILE, '<',
            "The configuration file to use for the libctx" },
        { NULL }
    };
    return options;
}

int setup_tests(void)
{
    OPTION_CHOICE o;
    char *config_file = NULL;

    while ((o = opt_next()) != OPT_EOF) {
        switch (o) {
        case OPT_FIPS:
            do_fips = 1;
            break;
        case OPT_CONFIG_FILE:
            config_file = opt_arg();
            break;
        case OPT_TEST_CASES:
            break;
        default:
        case OPT_ERR:
            return 0;
        }
    }
    if (!test_get_libctx(&lib_ctx, &null_prov, config_file, &lib_prov, NULL))
        return 0;

    ADD_ALL_TESTS(ml_dsa_keygen_test, OSSL_NELEM(ml_dsa_keygen_testdata));
    ADD_ALL_TESTS(ml_dsa_siggen_test, OSSL_NELEM(ml_dsa_siggen_testdata));
    ADD_ALL_TESTS(ml_dsa_sigver_test, OSSL_NELEM(ml_dsa_sigver_testdata));
    if (fips_provider_version_ge(lib_ctx, 3, 6, 0)) {
        ADD_ALL_TESTS(ml_dsa_siggen_upd_test, OSSL_NELEM(ml_dsa_siggen_testdata));
        ADD_ALL_TESTS(ml_dsa_sigver_upd_test, OSSL_NELEM(ml_dsa_sigver_testdata));
    }
    ADD_TEST(ml_dsa_key_dup_test);
    ADD_TEST(ml_dsa_key_internal_test);
    ADD_TEST(ml_dsa_keygen_drbg_test);
    ADD_ALL_TESTS(ml_dsa_44_sign_verify_test, OSSL_NELEM(sig_params));
    ADD_ALL_TESTS(ml_dsa_65_sign_verify_test, OSSL_NELEM(sig_params));
    ADD_ALL_TESTS(ml_dsa_87_sign_verify_test, OSSL_NELEM(sig_params));
    ADD_TEST(from_data_invalid_public_test);
    ADD_TEST(from_data_bad_input_test);
    ADD_TEST(ml_dsa_digest_sign_verify_test);
    ADD_TEST(ml_dsa_priv_pub_bad_t0_test);
    ADD_TEST(ml_dsa_newdata_bad_propq_test);
    /*
     * mu_final() dereferenced an uninitialised digest context for an empty
     * message, so this test crashes against a FIPS provider that predates
     * the fix.  Only run it where the provider has it.
     */
    if (fips_provider_version_ge(lib_ctx, 4, 0, 4)) {
        ADD_ALL_TESTS(ml_dsa_mu_empty_message_final_test,
            2 * OSSL_NELEM(ml_dsa_mu_empty_message_digest));
    }

    /*
     * Tested only in the default configuration, with a non-default provider
     * configuration this test is expected to fail for some older providers.
     */
    if (config_file == NULL)
        ADD_TEST(ml_dsa_key_immutable_test);

    /*
     * FIPS providers before 4.2.0 overrun the signature context after
     * rejecting an over-long test-entropy value, which crashes this test.
     */
    if (fips_provider_version_ge(lib_ctx, 4, 2, 0))
        ADD_TEST(ml_dsa_test_entropy_too_long_test);
    return 1;
}

void cleanup_tests(void)
{
    OSSL_PROVIDER_unload(null_prov);
    OSSL_PROVIDER_unload(lib_prov);
    OSSL_LIB_CTX_free(lib_ctx);
}
