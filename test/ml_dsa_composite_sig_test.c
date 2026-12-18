/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/decoder.h>
#include <openssl/encoder.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/rand.h>
#include <openssl/x509.h>
#include "crypto/evp.h"
#include "prov/ml_dsa_composite.h"
#include "testutil.h"

typedef enum OPTION_choice {
    OPT_ERR = -1,
    OPT_EOF = 0,
    OPT_CONFIG_FILE,
    OPT_TEST_ENUM
} OPTION_CHOICE;

static OSSL_LIB_CTX *lib_ctx = NULL;
static OSSL_PROVIDER *null_prov = NULL;
static OSSL_PROVIDER *lib_prov = NULL;

/* =========================================================================
 * Key helpers
 * ========================================================================= */

/*
 * Generate a ml dsa composite keypair using DRBG (no fixed seed).
 */
static EVP_PKEY *do_gen_key(const char *alg)
{
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *ctx = NULL;

    if (!TEST_ptr(ctx = EVP_PKEY_CTX_new_from_name(lib_ctx, alg, NULL))
        || !TEST_int_eq(EVP_PKEY_keygen_init(ctx), 1)
        || !TEST_int_eq(EVP_PKEY_generate(ctx, &pkey), 1))
        pkey = NULL;

    EVP_PKEY_CTX_free(ctx);
    return pkey;
}

/* =========================================================================
 *  DRBG round-trip tests (keygen → sign → verify)
 * ========================================================================= */

/*
 * Sign |msg| with |key| using algorithm |alg|, verify the result.
 * Also checks the buffer-too-small path (sig_len - 1).
 */
static int do_sign_verify(EVP_PKEY *key, const char *alg,
    const uint8_t *msg, size_t msg_len)
{
    int ret = 0;
    EVP_PKEY_CTX *sctx = NULL, *vctx = NULL;
    EVP_SIGNATURE *sig_alg = NULL;
    uint8_t *sig = NULL;
    size_t sig_len = 0;

    if (!TEST_ptr(sctx = EVP_PKEY_CTX_new_from_pkey(lib_ctx, key, NULL))
        || !TEST_ptr(sig_alg = EVP_SIGNATURE_fetch(lib_ctx, alg, NULL))
        || !TEST_int_eq(EVP_PKEY_sign_message_init(sctx, sig_alg, NULL), 1)
        /* query required buffer size */
        || !TEST_int_eq(EVP_PKEY_sign(sctx, NULL, &sig_len, NULL, msg_len), 1)
        || !TEST_ptr(sig = OPENSSL_zalloc(sig_len)))
        goto err;

    /* Sign with one byte too few — must fail */
    sig_len--;
    if (!TEST_int_eq(EVP_PKEY_sign(sctx, sig, &sig_len, msg, msg_len), 0))
        goto err;
    sig_len++;

    /* Actual sign */
    if (!TEST_int_eq(EVP_PKEY_sign(sctx, sig, &sig_len, msg, msg_len), 1))
        goto err;

    /* Verify the signature we just produced */
    if (!TEST_ptr(vctx = EVP_PKEY_CTX_new_from_pkey(lib_ctx, key, NULL))
        || !TEST_int_eq(EVP_PKEY_verify_message_init(vctx, sig_alg, NULL), 1)
        || !TEST_int_eq(EVP_PKEY_verify(vctx, sig, sig_len, msg, msg_len), 1))
        goto err;

    ret = 1;
err:
    EVP_SIGNATURE_free(sig_alg);
    OPENSSL_free(sig);
    EVP_PKEY_CTX_free(sctx);
    EVP_PKEY_CTX_free(vctx);
    return ret;
}

/* Table of ml dsa composite algorithm names */
static const char *ml_dsa_composite_alg_names[] = {
    "ML-DSA-44-RSA2048-PSS-SHA256",
#ifndef OPENSSL_NO_EC
    "ML-DSA-44-ECDSA-P256-SHA256",
    "ML-DSA-65-ECDSA-P256-SHA512",
#ifndef OPENSSL_NO_ECX
    "ML-DSA-44-Ed25519-SHA512",
    "ML-DSA-65-Ed25519-SHA512",
#endif
    "ML-DSA-87-ECDSA-P384-SHA512",
#endif
    "ML-DSA-87-RSA4096-PSS-SHA512",
};
#define NUM_ML_DSA_COMPOSITE_ALGS (int)(sizeof(ml_dsa_composite_alg_names) / sizeof(ml_dsa_composite_alg_names[0]))

static uint8_t test_msg[] = "OpenSSL ml dsa composite signature test message";

/*
 * DRBG keygen + sign + verify for each of the algorithms in
 * ml_dsa_composite_alg_names.
 * Parameterised by tst_id (0..NUM_ML_DSA_COMPOSITE_ALGS - 1).
 */
static int ml_dsa_composite_drbg_sign_verify_test(int tst_id)
{
    int ret = 0;
    const char *alg = ml_dsa_composite_alg_names[tst_id];
    EVP_PKEY *key = NULL;

    if (!TEST_ptr(key = do_gen_key(alg)))
        goto err;

    if (!TEST_true(do_sign_verify(key, alg, test_msg, sizeof(test_msg) - 1)))
        goto err;

    ret = 1;
err:
    EVP_PKEY_free(key);
    return ret;
}

/*
 * Two DRBG-generated keys of the same algorithm must not be equal.
 * Two keys of different algorithms must return -1 (incompatible types).
 * Checks EVP_PKEY_eq() and EVP_PKEY_dup() round-trips.
 */
static int ml_dsa_composite_keygen_drbg_test(void)
{
    int ret = 0;
    EVP_PKEY *k1 = NULL, *k2 = NULL, *k3 = NULL, *k1_dup = NULL;

    if (!TEST_ptr(k1 = do_gen_key(ml_dsa_composite_alg_names[0]))
        || !TEST_ptr(k2 = do_gen_key(ml_dsa_composite_alg_names[0]))
        /* same algorithm, different keys */
        || !TEST_int_eq(EVP_PKEY_eq(k1, k2), 0)
        /* dup must produce an equal key */
        || !TEST_ptr(k1_dup = EVP_PKEY_dup(k1))
        || !TEST_int_eq(EVP_PKEY_eq(k1, k1_dup), 1))
        goto err;

    /* every build has at least two algorithms, whichever family is enabled */
    if (!TEST_ptr(k3 = do_gen_key(ml_dsa_composite_alg_names[1]))
        /* different algorithm must return -1 */
        || !TEST_int_eq(EVP_PKEY_eq(k1, k3), -1))
        goto err;

    ret = 1;
err:
    EVP_PKEY_free(k1);
    EVP_PKEY_free(k2);
    EVP_PKEY_free(k3);
    EVP_PKEY_free(k1_dup);
    return ret;
}

/* =========================================================================
 * Negative tests
 * ========================================================================= */

/*
 * A signature produced by one ml dsa composite algorithm must not verify under a
 * different ml dsa composite algorithm (cross-algorithm mismatch).  Uses the
 * first two algorithms available in this build, which may differ in ML-DSA level.
 */
static int ml_dsa_composite_cross_alg_mismatch_test(void)
{
    int ret = 0;
    EVP_PKEY *key_a = NULL, *key_b = NULL;
    EVP_PKEY_CTX *sctx = NULL, *vctx = NULL;
    EVP_SIGNATURE *sig_a = NULL, *sig_b = NULL;
    uint8_t *sig = NULL;
    size_t sig_len = 0;
    const char *alg_a = ml_dsa_composite_alg_names[0];
    const char *alg_b = ml_dsa_composite_alg_names[1];

    if (!TEST_ptr(key_a = do_gen_key(alg_a))
        || !TEST_ptr(key_b = do_gen_key(alg_b))
        || !TEST_ptr(sctx = EVP_PKEY_CTX_new_from_pkey(lib_ctx, key_a, NULL))
        || !TEST_ptr(sig_a = EVP_SIGNATURE_fetch(lib_ctx, alg_a, NULL))
        || !TEST_int_eq(EVP_PKEY_sign_message_init(sctx, sig_a, NULL), 1)
        || !TEST_int_eq(EVP_PKEY_sign(sctx, NULL, &sig_len,
                            test_msg, sizeof(test_msg) - 1),
            1)
        || !TEST_ptr(sig = OPENSSL_zalloc(sig_len))
        || !TEST_int_eq(EVP_PKEY_sign(sctx, sig, &sig_len,
                            test_msg, sizeof(test_msg) - 1),
            1))
        goto err;

    /*
     * Verify alg_a signature under alg_b key — must fail.
     * EVP_PKEY_verify returns 0 for "bad signature" (not -1).
     */
    if (!TEST_ptr(vctx = EVP_PKEY_CTX_new_from_pkey(lib_ctx, key_b, NULL))
        || !TEST_ptr(sig_b = EVP_SIGNATURE_fetch(lib_ctx, alg_b, NULL))
        || !TEST_int_eq(EVP_PKEY_verify_message_init(vctx, sig_b, NULL), 1)
        || !TEST_int_eq(EVP_PKEY_verify(vctx, sig, sig_len,
                            test_msg, sizeof(test_msg) - 1),
            0))
        goto err;

    ret = 1;
err:
    EVP_PKEY_free(key_a);
    EVP_PKEY_free(key_b);
    EVP_SIGNATURE_free(sig_a);
    EVP_SIGNATURE_free(sig_b);
    OPENSSL_free(sig);
    EVP_PKEY_CTX_free(sctx);
    EVP_PKEY_CTX_free(vctx);
    return ret;
}

/*
 * A tampered signature (single bit flip) must not verify.
 */
static int ml_dsa_composite_tampered_sig_test(int tst_id)
{
    int ret = 0;
    const char *alg = ml_dsa_composite_alg_names[tst_id];
    EVP_PKEY *key = NULL;
    EVP_PKEY_CTX *sctx = NULL, *vctx = NULL;
    EVP_SIGNATURE *sig_alg = NULL;
    uint8_t *sig = NULL;
    size_t sig_len = 0;

    if (!TEST_ptr(key = do_gen_key(alg))
        || !TEST_ptr(sctx = EVP_PKEY_CTX_new_from_pkey(lib_ctx, key, NULL))
        || !TEST_ptr(sig_alg = EVP_SIGNATURE_fetch(lib_ctx, alg, NULL))
        || !TEST_int_eq(EVP_PKEY_sign_message_init(sctx, sig_alg, NULL), 1)
        || !TEST_int_eq(EVP_PKEY_sign(sctx, NULL, &sig_len,
                            test_msg, sizeof(test_msg) - 1),
            1)
        || !TEST_ptr(sig = OPENSSL_zalloc(sig_len))
        || !TEST_int_eq(EVP_PKEY_sign(sctx, sig, &sig_len,
                            test_msg, sizeof(test_msg) - 1),
            1))
        goto err;

    /* Tamper: flip a bit near the middle of the signature */
    sig[sig_len / 2] ^= 0x01;

    if (!TEST_ptr(vctx = EVP_PKEY_CTX_new_from_pkey(lib_ctx, key, NULL))
        || !TEST_int_eq(EVP_PKEY_verify_message_init(vctx, sig_alg, NULL), 1)
        || !TEST_int_eq(EVP_PKEY_verify(vctx, sig, sig_len,
                            test_msg, sizeof(test_msg) - 1),
            0))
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

/*
 * Encode the classic (RSA or EC) component of a key to its raw "type-specific"
 * wire format (RSAPublicKey/RSAPrivateKey DER, or ECPrivateKey DER), i.e. the
 * same on-the-wire encoding the composite provider itself produces/expects.
 */
static int encode_classic_component(EVP_PKEY *pkey, int selection,
    unsigned char **out, size_t *out_len)
{
    OSSL_ENCODER_CTX *ectx;
    int ok;

    *out = NULL;
    *out_len = 0;
    ectx = OSSL_ENCODER_CTX_new_for_pkey(pkey, selection, "DER",
        "type-specific", NULL);
    if (ectx == NULL)
        return 0;
    ok = OSSL_ENCODER_to_data(ectx, out, out_len);
    OSSL_ENCODER_CTX_free(ectx);
    return ok;
}

/*
 * Importing an ML-DSA-87-RSA4096-PSS-SHA512 public key whose embedded RSA
 * component is not actually 4096 bits must be rejected: modulus-size
 * downgrade / algorithm-confusion must be caught by the keymgmt import path.
 */
static int ml_dsa_composite_rsa_size_downgrade_test(void)
{
    int ret = 0;
    const char *alg = "ML-DSA-87-RSA4096-PSS-SHA512";
    EVP_PKEY_CTX *kctx = NULL;
    EVP_PKEY *mldsa_key = NULL, *rsa_key = NULL, *bad_key = NULL;
    unsigned char *mldsa_pk = NULL, *rsa_pub = NULL, *blob = NULL;
    size_t mldsa_pk_len = 0, rsa_pub_len = 0, blob_len;
    unsigned int rsa_bits = 2048; /* wrong: this variant requires 4096 */
    OSSL_PARAM rsa_params[2], import_params[2];

    /* Real ML-DSA-87 public key bytes, to use as the (valid) PQ component */
    if (!TEST_ptr(kctx = EVP_PKEY_CTX_new_from_name(lib_ctx, "ML-DSA-87", NULL))
        || !TEST_int_eq(EVP_PKEY_keygen_init(kctx), 1)
        || !TEST_int_eq(EVP_PKEY_generate(kctx, &mldsa_key), 1)
        || !TEST_int_eq(EVP_PKEY_get_octet_string_param(mldsa_key,
                            OSSL_PKEY_PARAM_PUB_KEY, NULL, 0, &mldsa_pk_len),
            1)
        || !TEST_ptr(mldsa_pk = OPENSSL_malloc(mldsa_pk_len))
        || !TEST_int_eq(EVP_PKEY_get_octet_string_param(mldsa_key,
                            OSSL_PKEY_PARAM_PUB_KEY, mldsa_pk, mldsa_pk_len,
                            &mldsa_pk_len),
            1))
        goto err;
    EVP_PKEY_CTX_free(kctx);
    kctx = NULL;

    /* A real, but wrong-sized (2048-bit), RSA public key */
    rsa_params[0] = OSSL_PARAM_construct_uint(OSSL_PKEY_PARAM_RSA_BITS, &rsa_bits);
    rsa_params[1] = OSSL_PARAM_construct_end();
    if (!TEST_ptr(kctx = EVP_PKEY_CTX_new_from_name(lib_ctx, "RSA", NULL))
        || !TEST_int_eq(EVP_PKEY_keygen_init(kctx), 1)
        || !TEST_int_eq(EVP_PKEY_CTX_set_params(kctx, rsa_params), 1)
        || !TEST_int_eq(EVP_PKEY_generate(kctx, &rsa_key), 1)
        || !TEST_true(encode_classic_component(rsa_key,
            OSSL_KEYMGMT_SELECT_PUBLIC_KEY, &rsa_pub, &rsa_pub_len)))
        goto err;
    EVP_PKEY_CTX_free(kctx);
    kctx = NULL;

    /* mldsaPK(pk_len) || tradPK(raw) -- ml dsa composite public key wire format */
    blob_len = mldsa_pk_len + rsa_pub_len;
    if (!TEST_ptr(blob = OPENSSL_malloc(blob_len)))
        goto err;
    memcpy(blob, mldsa_pk, mldsa_pk_len);
    memcpy(blob + mldsa_pk_len, rsa_pub, rsa_pub_len);

    import_params[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY,
        blob, blob_len);
    import_params[1] = OSSL_PARAM_construct_end();

    if (!TEST_ptr(kctx = EVP_PKEY_CTX_new_from_name(lib_ctx, alg, NULL))
        || !TEST_int_eq(EVP_PKEY_fromdata_init(kctx), 1))
        goto err;

    /* Must be rejected: the embedded RSA key is 2048 bits, not 4096 */
    if (!TEST_int_eq(EVP_PKEY_fromdata(kctx, &bad_key,
                         OSSL_KEYMGMT_SELECT_PUBLIC_KEY, import_params),
            0)
        || !TEST_ptr_null(bad_key))
        goto err;

    ret = 1;
err:
    EVP_PKEY_CTX_free(kctx);
    EVP_PKEY_free(mldsa_key);
    EVP_PKEY_free(rsa_key);
    EVP_PKEY_free(bad_key);
    OPENSSL_free(mldsa_pk);
    OPENSSL_free(rsa_pub);
    OPENSSL_free(blob);
    return ret;
}

#ifndef OPENSSL_NO_EC
/*
 * Importing an ML-DSA-87-ECDSA-P384-SHA512 private key whose embedded EC
 * component is on a different curve (P-256, not P-384) must be rejected:
 * curve confusion / downgrade must be caught by the keymgmt import path.
 */
static int ml_dsa_composite_ec_curve_downgrade_test(void)
{
    int ret = 0;
    const char *alg = "ML-DSA-87-ECDSA-P384-SHA512";
    EVP_PKEY_CTX *kctx = NULL;
    EVP_PKEY *ec_key = NULL, *bad_key = NULL;
    unsigned char seed[32];
    unsigned char *ec_priv = NULL, *blob = NULL;
    size_t ec_priv_len = 0, blob_len;
    OSSL_PARAM import_params[2];

    if (!TEST_int_eq(RAND_bytes_ex(lib_ctx, seed, sizeof(seed), 0), 1))
        goto err;

    /* A real EC private key, but on the wrong curve (P-256, not P-384) */
    if (!TEST_ptr(kctx = EVP_PKEY_CTX_new_from_name(lib_ctx, "EC", NULL))
        || !TEST_int_eq(EVP_PKEY_keygen_init(kctx), 1)
        || !TEST_int_eq(EVP_PKEY_CTX_set_group_name(kctx, "P-256"), 1)
        || !TEST_int_eq(EVP_PKEY_generate(kctx, &ec_key), 1)
        || !TEST_true(encode_classic_component(ec_key,
            OSSL_KEYMGMT_SELECT_PRIVATE_KEY, &ec_priv, &ec_priv_len)))
        goto err;
    EVP_PKEY_CTX_free(kctx);
    kctx = NULL;

    /* mldsaSeed(32) || tradSK(raw) -- ml dsa composite private key wire format */
    blob_len = sizeof(seed) + ec_priv_len;
    if (!TEST_ptr(blob = OPENSSL_malloc(blob_len)))
        goto err;
    memcpy(blob, seed, sizeof(seed));
    memcpy(blob + sizeof(seed), ec_priv, ec_priv_len);

    import_params[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PRIV_KEY,
        blob, blob_len);
    import_params[1] = OSSL_PARAM_construct_end();

    if (!TEST_ptr(kctx = EVP_PKEY_CTX_new_from_name(lib_ctx, alg, NULL))
        || !TEST_int_eq(EVP_PKEY_fromdata_init(kctx), 1))
        goto err;

    /* Must be rejected: the embedded EC key is on P-256, not P-384 */
    if (!TEST_int_eq(EVP_PKEY_fromdata(kctx, &bad_key,
                         OSSL_KEYMGMT_SELECT_PRIVATE_KEY, import_params),
            0)
        || !TEST_ptr_null(bad_key))
        goto err;

    ret = 1;
err:
    EVP_PKEY_CTX_free(kctx);
    EVP_PKEY_free(ec_key);
    EVP_PKEY_free(bad_key);
    OPENSSL_free(ec_priv);
    OPENSSL_free(blob);
    return ret;
}

/* Raw import and seeded generation must validate the EC private encoding. */
static int ml_dsa_composite_ec_private_decode_test(int tst_id)
{
    static const struct {
        const char *alg;
        const char *curve;
    } cases[] = {
        { "ML-DSA-44-ECDSA-P256-SHA256", "P-256" },
        { "ML-DSA-65-ECDSA-P256-SHA512", "P-256" },
        { "ML-DSA-87-ECDSA-P384-SHA512", "P-384" }
    };
    EVP_PKEY_CTX *ctx = NULL;
    EVP_PKEY *ec_key = NULL, *imported = NULL, *generated = NULL;
    OSSL_PARAM params[2];
    unsigned char seed[32], *ec_priv = NULL, *blob = NULL;
    size_t ec_priv_len = 0, blob_len = 0;
    int variant, expected, ret = 0;

    if (!TEST_true(RAND_bytes_ex(lib_ctx, seed, sizeof(seed), 0))
        || !TEST_ptr(ctx = EVP_PKEY_CTX_new_from_name(lib_ctx, "EC", NULL))
        || !TEST_int_eq(EVP_PKEY_keygen_init(ctx), 1)
        || !TEST_int_eq(EVP_PKEY_CTX_set_group_name(ctx, cases[tst_id].curve), 1)
        || !TEST_int_eq(EVP_PKEY_generate(ctx, &ec_key), 1)
        || !TEST_true(EVP_PKEY_set_int_param(ec_key,
            OSSL_PKEY_PARAM_EC_INCLUDE_PUBLIC, 0))
        || !TEST_true(encode_classic_component(ec_key,
            OSSL_KEYMGMT_SELECT_PRIVATE_KEY, &ec_priv, &ec_priv_len))
        || !TEST_size_t_gt(ec_priv_len, 0)
        || !TEST_int_ne(ec_priv[ec_priv_len - 1], 0)
        || !TEST_ptr(blob = OPENSSL_malloc(sizeof(seed) + ec_priv_len + 1)))
        goto end;
    EVP_PKEY_CTX_free(ctx);
    ctx = NULL;

    for (variant = 0; variant < 3; variant++) {
        expected = variant == 0;
        blob_len = sizeof(seed) + ec_priv_len;
        memcpy(blob, seed, sizeof(seed));
        memcpy(blob + sizeof(seed), ec_priv, ec_priv_len);
        if (variant == 1) {
            /* The named-curve OID is the last field; make it unknown. */
            blob[blob_len - 1] = 0;
        } else if (variant == 2) {
            /* A type-specific private key must consume its entire slice. */
            blob[blob_len++] = 0;
        }

        params[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PRIV_KEY,
            blob, blob_len);
        params[1] = OSSL_PARAM_construct_end();
        if (!TEST_ptr(ctx = EVP_PKEY_CTX_new_from_name(lib_ctx,
                          cases[tst_id].alg, NULL))
            || !TEST_int_eq(EVP_PKEY_fromdata_init(ctx), 1)
            || !TEST_int_eq(EVP_PKEY_fromdata(ctx, &imported,
                                OSSL_KEYMGMT_SELECT_PRIVATE_KEY, params),
                expected))
            goto end;
        if (!expected && !TEST_ptr_null(imported))
            goto end;
        EVP_PKEY_CTX_free(ctx);
        ctx = NULL;
        ERR_clear_error();

        if (!TEST_ptr(ctx = EVP_PKEY_CTX_new_from_name(lib_ctx,
                          cases[tst_id].alg, NULL))
            || !TEST_int_eq(EVP_PKEY_keygen_init(ctx), 1)
            || !TEST_int_eq(EVP_PKEY_CTX_set_params(ctx, params), 1)
            || !TEST_int_eq(EVP_PKEY_generate(ctx, &generated), expected))
            goto end;
        if (expected) {
            if (!TEST_int_eq(EVP_PKEY_eq(imported, generated), 1))
                goto end;
        } else if (!TEST_ptr_null(generated)) {
            goto end;
        }
        EVP_PKEY_CTX_free(ctx);
        ctx = NULL;
        EVP_PKEY_free(imported);
        imported = NULL;
        EVP_PKEY_free(generated);
        generated = NULL;
        ERR_clear_error();
    }
    ret = 1;
end:
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(ec_key);
    EVP_PKEY_free(imported);
    EVP_PKEY_free(generated);
    OPENSSL_clear_free(ec_priv, ec_priv_len);
    OPENSSL_clear_free(blob, sizeof(seed) + ec_priv_len + 1);
    OPENSSL_cleanse(seed, sizeof(seed));
    return ret;
}

#endif /* OPENSSL_NO_EC */

/*
 * Importing an ML-DSA-44-RSA2048-PSS-SHA256 public key whose ML-DSA component
 * belongs to a different parameter set (ML-DSA-65 instead of ML-DSA-44) must
 * be rejected, even when the RSA component is valid for the algorithm.
 */
static int ml_dsa_composite_mldsa_level_downgrade_test(void)
{
    int ret = 0;
    const char *alg = "ML-DSA-44-RSA2048-PSS-SHA256";
    EVP_PKEY_CTX *kctx = NULL;
    EVP_PKEY *mldsa_key = NULL, *rsa_key = NULL, *bad_key = NULL;
    unsigned char *mldsa_pk = NULL, *rsa_pub = NULL, *blob = NULL;
    size_t mldsa_pk_len = 0, rsa_pub_len = 0, blob_len;
    unsigned int rsa_bits = 2048; /* correct for this variant */
    OSSL_PARAM rsa_params[2], import_params[2];

    /* Real ML-DSA-65 public key bytes: the wrong level for this variant */
    if (!TEST_ptr(kctx = EVP_PKEY_CTX_new_from_name(lib_ctx, "ML-DSA-65", NULL))
        || !TEST_int_eq(EVP_PKEY_keygen_init(kctx), 1)
        || !TEST_int_eq(EVP_PKEY_generate(kctx, &mldsa_key), 1)
        || !TEST_int_eq(EVP_PKEY_get_octet_string_param(mldsa_key,
                            OSSL_PKEY_PARAM_PUB_KEY, NULL, 0, &mldsa_pk_len),
            1)
        || !TEST_ptr(mldsa_pk = OPENSSL_malloc(mldsa_pk_len))
        || !TEST_int_eq(EVP_PKEY_get_octet_string_param(mldsa_key,
                            OSSL_PKEY_PARAM_PUB_KEY, mldsa_pk, mldsa_pk_len,
                            &mldsa_pk_len),
            1))
        goto err;
    EVP_PKEY_CTX_free(kctx);
    kctx = NULL;

    /* A real RSA public key of the size the composite requires */
    rsa_params[0] = OSSL_PARAM_construct_uint(OSSL_PKEY_PARAM_RSA_BITS, &rsa_bits);
    rsa_params[1] = OSSL_PARAM_construct_end();
    if (!TEST_ptr(kctx = EVP_PKEY_CTX_new_from_name(lib_ctx, "RSA", NULL))
        || !TEST_int_eq(EVP_PKEY_keygen_init(kctx), 1)
        || !TEST_int_eq(EVP_PKEY_CTX_set_params(kctx, rsa_params), 1)
        || !TEST_int_eq(EVP_PKEY_generate(kctx, &rsa_key), 1)
        || !TEST_true(encode_classic_component(rsa_key,
            OSSL_KEYMGMT_SELECT_PUBLIC_KEY, &rsa_pub, &rsa_pub_len)))
        goto err;
    EVP_PKEY_CTX_free(kctx);
    kctx = NULL;

    /* mldsaPK || tradPK, with an ML-DSA-65 mldsaPK */
    blob_len = mldsa_pk_len + rsa_pub_len;
    if (!TEST_ptr(blob = OPENSSL_malloc(blob_len)))
        goto err;
    memcpy(blob, mldsa_pk, mldsa_pk_len);
    memcpy(blob + mldsa_pk_len, rsa_pub, rsa_pub_len);

    import_params[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY,
        blob, blob_len);
    import_params[1] = OSSL_PARAM_construct_end();

    if (!TEST_ptr(kctx = EVP_PKEY_CTX_new_from_name(lib_ctx, alg, NULL))
        || !TEST_int_eq(EVP_PKEY_fromdata_init(kctx), 1))
        goto err;

    /* Must be rejected: the ML-DSA public key is ML-DSA-65, not ML-DSA-44 */
    if (!TEST_int_eq(EVP_PKEY_fromdata(kctx, &bad_key,
                         OSSL_KEYMGMT_SELECT_PUBLIC_KEY, import_params),
            0)
        || !TEST_ptr_null(bad_key))
        goto err;

    ret = 1;
err:
    EVP_PKEY_CTX_free(kctx);
    EVP_PKEY_free(mldsa_key);
    EVP_PKEY_free(rsa_key);
    EVP_PKEY_free(bad_key);
    OPENSSL_free(mldsa_pk);
    OPENSSL_free(rsa_pub);
    OPENSSL_free(blob);
    return ret;
}

/* Locate |needle| (|needle_len| bytes) within |hay| (|hay_len| bytes); -1 if absent. */
static long find_bytes(const unsigned char *hay, long hay_len,
    const unsigned char *needle, long needle_len)
{
    long i;

    for (i = 0; i + needle_len <= hay_len; i++) {
        if (memcmp(hay + i, needle, needle_len) == 0)
            return i;
    }
    return -1;
}

/*
 * A SubjectPublicKeyInfo whose BIT STRING has a non-zero "unused bits" byte
 * is invalid DER for key material.  The hand-rolled composite SPKI parser
 * (ml_dsa_composite_spki_bitstring_body()) must reject it rather than silently
 * accept it and shift the decoded key material by one byte.
 */
static int ml_dsa_composite_spki_bad_unused_bits_test(void)
{
    int ret = 0;
    const char *alg = ml_dsa_composite_alg_names[0];
    EVP_PKEY *key = NULL, *decoded = NULL;
    OSSL_ENCODER_CTX *ectx = NULL;
    OSSL_DECODER_CTX *dctx = NULL;
    unsigned char *der = NULL, *pub = NULL;
    const unsigned char *derp;
    size_t der_len = 0, pub_len = 0, len;
    long anchor;
#define ANCHOR_LEN 16

    if (!TEST_ptr(key = do_gen_key(alg))
        || !TEST_int_eq(EVP_PKEY_get_octet_string_param(key,
                            OSSL_PKEY_PARAM_PUB_KEY, NULL, 0, &pub_len),
            1)
        || !TEST_ptr(pub = OPENSSL_malloc(pub_len))
        || !TEST_int_eq(EVP_PKEY_get_octet_string_param(key,
                            OSSL_PKEY_PARAM_PUB_KEY, pub, pub_len, &pub_len),
            1))
        goto err;

    if (!TEST_ptr(ectx = OSSL_ENCODER_CTX_new_for_pkey(key,
                      OSSL_KEYMGMT_SELECT_PUBLIC_KEY,
                      "DER", "SubjectPublicKeyInfo", NULL))
        || !TEST_true(OSSL_ENCODER_to_data(ectx, &der, &der_len)))
        goto err;

    /* Locate the start of the ML-DSA public key within the encoded BIT STRING */
    anchor = find_bytes(der, (long)der_len, pub, ANCHOR_LEN);
    if (!TEST_int_ge(anchor, 1)
        || !TEST_uchar_eq(der[anchor - 1], 0)) /* unused-bits byte must be 0 */
        goto err;

    /* Sanity: the unmodified DER must decode successfully */
    derp = der;
    len = der_len;
    if (!TEST_ptr(dctx = OSSL_DECODER_CTX_new_for_pkey(&decoded, "DER",
                      "SubjectPublicKeyInfo", alg,
                      OSSL_KEYMGMT_SELECT_PUBLIC_KEY, lib_ctx, NULL))
        || !TEST_true(OSSL_DECODER_from_data(dctx, &derp, &len)))
        goto err;
    EVP_PKEY_free(decoded);
    decoded = NULL;
    OSSL_DECODER_CTX_free(dctx);
    dctx = NULL;

    /* Corrupt the unused-bits byte; decode must now fail */
    der[anchor - 1] = 0x01;
    derp = der;
    len = der_len;
    if (!TEST_ptr(dctx = OSSL_DECODER_CTX_new_for_pkey(&decoded, "DER",
                      "SubjectPublicKeyInfo", alg,
                      OSSL_KEYMGMT_SELECT_PUBLIC_KEY, lib_ctx, NULL))
        || !TEST_false(OSSL_DECODER_from_data(dctx, &derp, &len))
        || !TEST_ptr_null(decoded))
        goto err;

    ret = 1;
err:
    EVP_PKEY_free(key);
    EVP_PKEY_free(decoded);
    OSSL_ENCODER_CTX_free(ectx);
    OSSL_DECODER_CTX_free(dctx);
    OPENSSL_free(der);
    OPENSSL_free(pub);
    return ret;
#undef ANCHOR_LEN
}

/* =========================================================================
 * Streaming (sign/verify_message_update) tests
 * ========================================================================= */

/*
 * Feed the message in two chunks via the streaming API, then verify the
 * result both via the streaming API (EVP_PKEY_CTX_set_signature() +
 * verify_message_update()/_final()) and via the one-shot API, to confirm
 * both paths agree.
 */
static int ml_dsa_composite_streaming_sign_verify_test(int tst_id)
{
    int ret = 0;
    const char *alg = ml_dsa_composite_alg_names[tst_id];
    EVP_PKEY *key = NULL;
    EVP_PKEY_CTX *sctx = NULL, *vctx = NULL;
    EVP_SIGNATURE *sig_alg = NULL;
    uint8_t *sig = NULL;
    size_t sig_len = 0;
    size_t msg_len = sizeof(test_msg) - 1;
    size_t half = msg_len / 2;

    if (!TEST_ptr(key = do_gen_key(alg))
        || !TEST_ptr(sctx = EVP_PKEY_CTX_new_from_pkey(lib_ctx, key, NULL))
        || !TEST_ptr(sig_alg = EVP_SIGNATURE_fetch(lib_ctx, alg, NULL))
        || !TEST_int_eq(EVP_PKEY_sign_message_init(sctx, sig_alg, NULL), 1)
        || !TEST_int_eq(EVP_PKEY_sign_message_update(sctx, test_msg, half), 1)
        || !TEST_int_eq(EVP_PKEY_sign_message_update(sctx, test_msg + half,
                            msg_len - half),
            1)
        || !TEST_int_eq(EVP_PKEY_sign_message_final(sctx, NULL, &sig_len), 1)
        || !TEST_ptr(sig = OPENSSL_zalloc(sig_len))
        || !TEST_int_eq(EVP_PKEY_sign_message_final(sctx, sig, &sig_len), 1))
        goto err;

    /* Verify via the streaming API, fed in different-size chunks */
    if (!TEST_ptr(vctx = EVP_PKEY_CTX_new_from_pkey(lib_ctx, key, NULL))
        || !TEST_int_eq(EVP_PKEY_verify_message_init(vctx, sig_alg, NULL), 1)
        || !TEST_int_eq(EVP_PKEY_CTX_set_signature(vctx, sig, sig_len), 1)
        || !TEST_int_eq(EVP_PKEY_verify_message_update(vctx, test_msg, 1), 1)
        || !TEST_int_eq(EVP_PKEY_verify_message_update(vctx, test_msg + 1,
                            msg_len - 1),
            1)
        || !TEST_int_eq(EVP_PKEY_verify_message_final(vctx), 1))
        goto err;
    EVP_PKEY_CTX_free(vctx);
    vctx = NULL;

    /* The same signature must also verify via the one-shot API */
    if (!TEST_ptr(vctx = EVP_PKEY_CTX_new_from_pkey(lib_ctx, key, NULL))
        || !TEST_int_eq(EVP_PKEY_verify_message_init(vctx, sig_alg, NULL), 1)
        || !TEST_int_eq(EVP_PKEY_verify(vctx, sig, sig_len, test_msg, msg_len), 1))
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

/*
 * A tampered signature must not verify via the streaming API either.
 */
static int ml_dsa_composite_streaming_tampered_sig_test(int tst_id)
{
    int ret = 0;
    const char *alg = ml_dsa_composite_alg_names[tst_id];
    EVP_PKEY *key = NULL;
    EVP_PKEY_CTX *sctx = NULL, *vctx = NULL;
    EVP_SIGNATURE *sig_alg = NULL;
    uint8_t *sig = NULL;
    size_t sig_len = 0;

    if (!TEST_ptr(key = do_gen_key(alg))
        || !TEST_ptr(sctx = EVP_PKEY_CTX_new_from_pkey(lib_ctx, key, NULL))
        || !TEST_ptr(sig_alg = EVP_SIGNATURE_fetch(lib_ctx, alg, NULL))
        || !TEST_int_eq(EVP_PKEY_sign_message_init(sctx, sig_alg, NULL), 1)
        || !TEST_int_eq(EVP_PKEY_sign_message_update(sctx, test_msg,
                            sizeof(test_msg) - 1),
            1)
        || !TEST_int_eq(EVP_PKEY_sign_message_final(sctx, NULL, &sig_len), 1)
        || !TEST_ptr(sig = OPENSSL_zalloc(sig_len))
        || !TEST_int_eq(EVP_PKEY_sign_message_final(sctx, sig, &sig_len), 1))
        goto err;

    sig[sig_len / 2] ^= 0x01;

    if (!TEST_ptr(vctx = EVP_PKEY_CTX_new_from_pkey(lib_ctx, key, NULL))
        || !TEST_int_eq(EVP_PKEY_verify_message_init(vctx, sig_alg, NULL), 1)
        || !TEST_int_eq(EVP_PKEY_CTX_set_signature(vctx, sig, sig_len), 1)
        || !TEST_int_eq(EVP_PKEY_verify_message_update(vctx, test_msg,
                            sizeof(test_msg) - 1),
            1)
        || !TEST_int_eq(EVP_PKEY_verify_message_final(vctx), 0))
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

/* =========================================================================
 * Externally pre-computed PH(M) tests (OSSL_SIGNATURE_PARAM_ML_DSA_COMPOSITE_PREHASH)
 * ========================================================================= */

/*
 * A caller may compute PH(M) itself (e.g. on another machine) and hand it
 * to sign()/verify() in place of the raw message, by setting
 * OSSL_SIGNATURE_PARAM_ML_DSA_COMPOSITE_PREHASH.  PH(M) uses SHA-256 for the
 * RSA-2048 and ML-DSA-44/P-256 variants, and SHA-512 for the other variants.  This must produce
 * a signature
 * that verifies both via the same flag and via a normal, independently
 * computed PH(M); it must also be interchangeable with a signature made the
 * ordinary way (raw message, no flag).
 */
static int ml_dsa_composite_external_prehash_test(int tst_id)
{
    int ret = 0;
    const char *alg = ml_dsa_composite_alg_names[tst_id];
    const char *ph_md = strstr(alg, "SHA256") != NULL ? "SHA-256" : "SHA-512";
    EVP_PKEY *key = NULL;
    EVP_PKEY_CTX *sctx = NULL, *vctx = NULL;
    EVP_SIGNATURE *sig_alg = NULL;
    uint8_t *sig = NULL, *sig2 = NULL;
    size_t sig_len = 0, sig2_len = 0;
    uint8_t prehash[64];
    size_t prehash_len = sizeof(prehash);
    int have_prehash = 1;
    OSSL_PARAM params[2];

    params[0] = OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_ML_DSA_COMPOSITE_PREHASH,
        &have_prehash);
    params[1] = OSSL_PARAM_construct_end();

    if (!TEST_ptr(key = do_gen_key(alg))
        || !TEST_int_eq(EVP_Q_digest(lib_ctx, ph_md, NULL,
                            test_msg, sizeof(test_msg) - 1,
                            prehash, &prehash_len),
            1))
        goto err;

    /* Sign by feeding the pre-computed PH(M) directly, no raw message */
    if (!TEST_ptr(sctx = EVP_PKEY_CTX_new_from_pkey(lib_ctx, key, NULL))
        || !TEST_ptr(sig_alg = EVP_SIGNATURE_fetch(lib_ctx, alg, NULL))
        || !TEST_int_eq(EVP_PKEY_sign_message_init(sctx, sig_alg, params), 1)
        || !TEST_int_eq(EVP_PKEY_sign(sctx, NULL, &sig_len, prehash, prehash_len), 1)
        || !TEST_ptr(sig = OPENSSL_zalloc(sig_len))
        || !TEST_int_eq(EVP_PKEY_sign(sctx, sig, &sig_len, prehash, prehash_len), 1))
        goto err;

    /* Verify the same way, using only the pre-computed hash */
    if (!TEST_ptr(vctx = EVP_PKEY_CTX_new_from_pkey(lib_ctx, key, NULL))
        || !TEST_int_eq(EVP_PKEY_verify_message_init(vctx, sig_alg, params), 1)
        || !TEST_int_eq(EVP_PKEY_verify(vctx, sig, sig_len, prehash, prehash_len), 1))
        goto err;
    EVP_PKEY_CTX_free(vctx);
    vctx = NULL;

    /*
     * A signature made the ordinary way (raw message, no flag) must also
     * verify against the independently computed PH(M), confirming both
     * code paths build the same M'.
     */
    EVP_PKEY_CTX_free(sctx);
    if (!TEST_ptr(sctx = EVP_PKEY_CTX_new_from_pkey(lib_ctx, key, NULL))
        || !TEST_int_eq(EVP_PKEY_sign_message_init(sctx, sig_alg, NULL), 1)
        || !TEST_int_eq(EVP_PKEY_sign(sctx, NULL, &sig2_len,
                            test_msg, sizeof(test_msg) - 1),
            1)
        || !TEST_ptr(sig2 = OPENSSL_zalloc(sig2_len))
        || !TEST_int_eq(EVP_PKEY_sign(sctx, sig2, &sig2_len,
                            test_msg, sizeof(test_msg) - 1),
            1))
        goto err;

    if (!TEST_ptr(vctx = EVP_PKEY_CTX_new_from_pkey(lib_ctx, key, NULL))
        || !TEST_int_eq(EVP_PKEY_verify_message_init(vctx, sig_alg, params), 1)
        || !TEST_int_eq(EVP_PKEY_verify(vctx, sig2, sig2_len, prehash, prehash_len), 1))
        goto err;

    ret = 1;
err:
    EVP_PKEY_free(key);
    EVP_SIGNATURE_free(sig_alg);
    OPENSSL_free(sig);
    OPENSSL_free(sig2);
    EVP_PKEY_CTX_free(sctx);
    EVP_PKEY_CTX_free(vctx);
    return ret;
}

/* =========================================================================
 * Test registration
 * ========================================================================= */

const OPTIONS *test_get_options(void)
{
    static const OPTIONS options[] = {
        OPT_TEST_OPTIONS_DEFAULT_USAGE,
        { "config", OPT_CONFIG_FILE, '<',
            "The configuration file to use for the libctx" },
        { NULL }
    };
    return options;
}

/* RFC 10073 permits contexts up to 255 bytes, including binary strings. */
static int ml_dsa_composite_context_test(int tst_id)
{
    const char *alg = ml_dsa_composite_alg_names[tst_id];
    EVP_PKEY *key = NULL;
    EVP_PKEY_CTX *sctx = NULL, *vctx = NULL;
    EVP_SIGNATURE *sig_alg = NULL;
    unsigned char context[256], *sig = NULL;
    size_t siglen = 0;
    OSSL_PARAM params[2];
    int ret = 0;

    memset(context, 0xa5, sizeof(context));
    context[0] = 0;
    params[0] = OSSL_PARAM_construct_octet_string(
        OSSL_SIGNATURE_PARAM_CONTEXT_STRING, context, 255);
    params[1] = OSSL_PARAM_construct_end();
    if (!TEST_ptr(key = do_gen_key(alg))
        || !TEST_ptr(sig_alg = EVP_SIGNATURE_fetch(lib_ctx, alg, NULL))
        || !TEST_ptr(sctx = EVP_PKEY_CTX_new_from_pkey(lib_ctx, key, NULL))
        || !TEST_ptr(vctx = EVP_PKEY_CTX_new_from_pkey(lib_ctx, key, NULL))
        || !TEST_int_eq(EVP_PKEY_sign_message_init(sctx, sig_alg, params), 1)
        || !TEST_int_eq(EVP_PKEY_sign(sctx, NULL, &siglen,
                            test_msg, sizeof(test_msg) - 1),
            1)
        || !TEST_ptr(sig = OPENSSL_malloc(siglen))
        || !TEST_int_eq(EVP_PKEY_sign(sctx, sig, &siglen,
                            test_msg, sizeof(test_msg) - 1),
            1)
        || !TEST_int_eq(EVP_PKEY_verify_message_init(vctx, sig_alg, params), 1)
        || !TEST_int_eq(EVP_PKEY_verify(vctx, sig, siglen,
                            test_msg, sizeof(test_msg) - 1),
            1))
        goto end;

    context[254] ^= 1;
    if (!TEST_int_eq(EVP_PKEY_verify_message_init(vctx, sig_alg, params), 1)
        || !TEST_int_eq(EVP_PKEY_verify(vctx, sig, siglen,
                            test_msg, sizeof(test_msg) - 1),
            0))
        goto end;

    params[0].data_size = sizeof(context);
    if (!TEST_int_eq(EVP_PKEY_sign_message_init(sctx, sig_alg, params), 0)
        || !TEST_int_eq(EVP_PKEY_verify_message_init(vctx, sig_alg, params), 0))
        goto end;
    ret = 1;
end:
    EVP_PKEY_free(key);
    EVP_SIGNATURE_free(sig_alg);
    EVP_PKEY_CTX_free(sctx);
    EVP_PKEY_CTX_free(vctx);
    OPENSSL_free(sig);
    return ret;
}

#ifndef OPENSSL_NO_ECX
/* Both RFC 8032 components are exactly 32 bytes, without an ASN.1 wrapper. */
static int ml_dsa_composite_ed25519_key_length_test(int tst_id)
{
    static const char *algs[] = {
        "ML-DSA-44-Ed25519-SHA512", "ML-DSA-65-Ed25519-SHA512"
    };
    EVP_PKEY *key = NULL, *decoded = NULL;
    unsigned char *pub = NULL, priv[65];
    size_t publen = 0, privlen = sizeof(priv);
    int delta, ret = 0;

    if (!TEST_ptr(key = do_gen_key(algs[tst_id]))
        || !TEST_true(EVP_PKEY_get_raw_public_key(key, NULL, &publen))
        || !TEST_ptr(pub = OPENSSL_malloc(publen + 1))
        || !TEST_true(EVP_PKEY_get_raw_public_key(key, pub, &publen))
        || !TEST_true(EVP_PKEY_get_raw_private_key(key, priv, &privlen)))
        goto end;
    pub[publen] = 0;
    priv[64] = 0;
    if (!TEST_size_t_eq(privlen, 64))
        goto end;
    for (delta = -1; delta <= 1; delta += 2) {
        decoded = EVP_PKEY_new_raw_public_key_ex(lib_ctx, algs[tst_id], NULL,
            pub, publen + delta);
        if (!TEST_ptr_null(decoded))
            goto end;
        decoded = EVP_PKEY_new_raw_private_key_ex(lib_ctx, algs[tst_id], NULL,
            priv, privlen + delta);
        if (!TEST_ptr_null(decoded))
            goto end;
    }
    ret = 1;
end:
    EVP_PKEY_free(decoded);
    EVP_PKEY_free(key);
    OPENSSL_free(pub);
    OPENSSL_cleanse(priv, sizeof(priv));
    return ret;
}
#endif

/* NULL/0 is a valid representation of an empty message. */
static int ml_dsa_composite_empty_message_test(int tst_id)
{
    const char *alg = ml_dsa_composite_alg_names[tst_id];
    EVP_PKEY *key = do_gen_key(alg);
    int ret = key != NULL && do_sign_verify(key, alg, NULL, 0);

    EVP_PKEY_free(key);
    return ret;
}

/* Reinitializing without a key must retain the previous signing key. */
static int ml_dsa_composite_digest_reinit_test(int tst_id)
{
    EVP_PKEY *key = NULL;
    EVP_MD_CTX *sctx = NULL, *vctx = NULL;
    unsigned char *sig = NULL;
    size_t siglen, sigsize;
    int i, ret = 0;

    if (!TEST_ptr(key = do_gen_key(ml_dsa_composite_alg_names[tst_id]))
        || !TEST_ptr(sctx = EVP_MD_CTX_new())
        || !TEST_ptr(vctx = EVP_MD_CTX_new())
        || !TEST_ptr(sig = OPENSSL_malloc(sigsize = EVP_PKEY_get_size(key))))
        goto end;
    for (i = 0; i < 2; i++) {
        siglen = sigsize;
        if (!TEST_true(EVP_DigestSignInit_ex(sctx, NULL, NULL, lib_ctx, NULL,
                i == 0 ? key : NULL, NULL))
            || !TEST_true(EVP_DigestSign(sctx, sig, &siglen, test_msg, i + 1))
            || !TEST_true(EVP_DigestVerifyInit_ex(vctx, NULL, NULL, lib_ctx, NULL,
                i == 0 ? key : NULL, NULL))
            || !TEST_int_eq(EVP_DigestVerify(vctx, sig, siglen, test_msg, i + 1), 1))
            goto end;
    }
    ret = 1;
end:
    OPENSSL_free(sig);
    EVP_MD_CTX_free(sctx);
    EVP_MD_CTX_free(vctx);
    EVP_PKEY_free(key);
    return ret;
}

/* A supplied PH(M) is only supported by the one-shot operations. */
static int ml_dsa_composite_prehash_stream_test(int tst_id)
{
    const char *alg = ml_dsa_composite_alg_names[tst_id];
    EVP_PKEY *key = NULL;
    EVP_SIGNATURE *sigalg = NULL;
    EVP_PKEY_CTX *sctx = NULL, *vctx = NULL;
    unsigned char sig[8192] = { 0 };
    size_t siglen = sizeof(sig);
    int ph = 1, ret = 0;
    OSSL_PARAM params[2];

    params[0] = OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_ML_DSA_COMPOSITE_PREHASH, &ph);
    params[1] = OSSL_PARAM_construct_end();
    if (!TEST_ptr(key = do_gen_key(alg))
        || !TEST_ptr(sigalg = EVP_SIGNATURE_fetch(lib_ctx, alg, NULL))
        || !TEST_ptr(sctx = EVP_PKEY_CTX_new_from_pkey(lib_ctx, key, NULL))
        || !TEST_ptr(vctx = EVP_PKEY_CTX_new_from_pkey(lib_ctx, key, NULL))
        || !TEST_true(EVP_PKEY_sign_message_init(sctx, sigalg, params))
        || !TEST_int_eq(EVP_PKEY_sign_message_update(sctx, test_msg, 32), 0)
        || !TEST_int_eq(EVP_PKEY_sign_message_final(sctx, sig, &siglen), 0)
        || !TEST_true(EVP_PKEY_verify_message_init(vctx, sigalg, params))
        || !TEST_true(EVP_PKEY_CTX_set_signature(vctx, sig, sizeof(sig)))
        || !TEST_int_eq(EVP_PKEY_verify_message_update(vctx, test_msg, 32), 0)
        || !TEST_int_eq(EVP_PKEY_verify_message_final(vctx), 0))
        goto end;
    /* Also reject switching the mode after streaming has started. */
    if (!TEST_true(EVP_PKEY_sign_message_init(sctx, sigalg, NULL))
        || !TEST_true(EVP_PKEY_sign_message_update(sctx, test_msg, 32))
        || !TEST_true(EVP_PKEY_CTX_set_params(sctx, params))
        || !TEST_int_eq(EVP_PKEY_sign_message_final(sctx, sig, &siglen), 0))
        goto end;
    ret = 1;
end:
    EVP_PKEY_free(key);
    EVP_SIGNATURE_free(sigalg);
    EVP_PKEY_CTX_free(sctx);
    EVP_PKEY_CTX_free(vctx);
    return ret;
}

/* Reduced provider copies must omit the private part of BOTH components. */
static int ml_dsa_composite_dup_selection_test(int tst_id)
{
    static const int selections[] = {
        OSSL_KEYMGMT_SELECT_ALL_PARAMETERS, OSSL_KEYMGMT_SELECT_PUBLIC_KEY,
        OSSL_KEYMGMT_SELECT_KEYPAIR
    };
    EVP_PKEY *key = NULL;
    ML_DSA_COMPOSITE_KEY *copy = NULL;
    size_t i;
    int ret = 0;

    if (!TEST_ptr(key = do_gen_key(ml_dsa_composite_alg_names[tst_id])))
        goto end;
    for (i = 0; i < OSSL_NELEM(selections); i++) {
        if (!TEST_ptr(copy = evp_keymgmt_dup(key->keymgmt, key->keydata, selections[i])))
            goto end;
        if ((selections[i] & OSSL_KEYMGMT_SELECT_KEYPAIR) == 0) {
            if (!TEST_ptr_null(copy->classic_key))
                goto end;
            evp_keymgmt_freedata(key->keymgmt, copy);
            copy = NULL;
            continue;
        }
        if (!TEST_ptr(copy->classic_key)
            || !TEST_int_eq(evp_keymgmt_has(copy->classic_key->keymgmt,
                                copy->classic_key->keydata, OSSL_KEYMGMT_SELECT_PRIVATE_KEY),
                (selections[i] & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0))
            goto end;
        evp_keymgmt_freedata(key->keymgmt, copy);
        copy = NULL;
    }
    ret = 1;
end:
    if (key != NULL)
        evp_keymgmt_freedata(key->keymgmt, copy);
    EVP_PKEY_free(key);
    return ret;
}

#ifndef OPENSSL_NO_EC
/* The classic component must be checked for public-only selections too. */
static int ml_dsa_composite_public_check_test(void)
{
    EVP_PKEY *key = NULL, *ec = NULL;
    EVP_PKEY_CTX *ctx = NULL, *check = NULL;
    ML_DSA_COMPOSITE_KEY *data;
    unsigned char infinity = 0, zero[32] = { 0 };
    char group[] = "P-256";
    OSSL_PARAM params[3];
    int ret = 0;

    params[0] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, group, 0);
    params[1] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, &infinity, 1);
    params[2] = OSSL_PARAM_construct_end();
    if (!TEST_ptr(key = do_gen_key("ML-DSA-44-ECDSA-P256-SHA256"))
        || !TEST_ptr(ctx = EVP_PKEY_CTX_new_from_name(lib_ctx, "EC", NULL))
        || !TEST_true(EVP_PKEY_fromdata_init(ctx))
        || !TEST_true(EVP_PKEY_fromdata(ctx, &ec, EVP_PKEY_PUBLIC_KEY, params)))
        goto end;
    data = key->keydata;
    EVP_PKEY_free(data->classic_key);
    data->classic_key = ec;
    ec = NULL;
    if (!TEST_ptr(check = EVP_PKEY_CTX_new_from_pkey(lib_ctx, key, NULL))
        || !TEST_int_eq(EVP_PKEY_public_check(check), 0)
        || !TEST_int_eq(EVP_PKEY_public_check_quick(check), 0))
        goto end;
    params[1] = OSSL_PARAM_construct_BN(OSSL_PKEY_PARAM_PRIV_KEY, zero, sizeof(zero));
    if (!TEST_true(EVP_PKEY_fromdata(ctx, &ec, EVP_PKEY_KEYPAIR, params)))
        goto end;
    EVP_PKEY_free(data->classic_key);
    data->classic_key = ec;
    ec = NULL;
    if (!TEST_int_eq(EVP_PKEY_private_check(check), 0))
        goto end;
    ret = 1;
end:
    EVP_PKEY_free(ec);
    EVP_PKEY_free(key);
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_CTX_free(check);
    return ret;
}
#endif

/* Explicit properties must override conflicting library defaults internally. */
static int ml_dsa_composite_properties_test(int tst_id)
{
    const char *alg = ml_dsa_composite_alg_names[tst_id];
    EVP_PKEY *key = NULL;
    EVP_PKEY_CTX *sctx = NULL, *vctx = NULL;
    EVP_SIGNATURE *sigalg = NULL;
    unsigned char *sig = NULL, *pub = NULL;
    size_t siglen = 0, publen = 0;
    EVP_PKEY_CTX *ictx = NULL;
    EVP_PKEY *imported = NULL;
    char propq[] = "provider=missing";
    OSSL_PARAM params[3];
    int ret = 0;

    if (!TEST_ptr(key = do_gen_key(alg))
        || !TEST_true(EVP_set_default_properties(lib_ctx, "provider=missing"))
        || !TEST_ptr(sctx = EVP_PKEY_CTX_new_from_pkey(lib_ctx, key, "provider=default"))
        || !TEST_ptr(vctx = EVP_PKEY_CTX_new_from_pkey(lib_ctx, key, "provider=default"))
        || !TEST_ptr(sigalg = EVP_SIGNATURE_fetch(lib_ctx, alg, "provider=default"))
        || !TEST_true(EVP_PKEY_sign_message_init(sctx, sigalg, NULL))
        || !TEST_true(EVP_PKEY_verify_message_init(vctx, sigalg, NULL))
        || !TEST_true(EVP_set_default_properties(lib_ctx, NULL))
        || !TEST_true(EVP_PKEY_sign(sctx, NULL, &siglen, test_msg, sizeof(test_msg)))
        || !TEST_ptr(sig = OPENSSL_malloc(siglen))
        || !TEST_true(EVP_PKEY_sign(sctx, sig, &siglen, test_msg, sizeof(test_msg)))
        || !TEST_true(EVP_PKEY_verify_message_init(vctx, sigalg, NULL))
        || !TEST_int_eq(EVP_PKEY_verify(vctx, sig, siglen, test_msg, sizeof(test_msg)), 1))
        goto end;
    if (!TEST_true(EVP_PKEY_get_raw_public_key(key, NULL, &publen))
        || !TEST_ptr(pub = OPENSSL_malloc(publen))
        || !TEST_true(EVP_PKEY_get_raw_public_key(key, pub, &publen))
        || !TEST_ptr(ictx = EVP_PKEY_CTX_new_from_name(lib_ctx, alg, NULL))
        || !TEST_true(EVP_PKEY_fromdata_init(ictx)))
        goto end;
    params[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, pub, publen);
    params[1] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_PROPERTIES, propq, 0);
    params[2] = OSSL_PARAM_construct_end();
    if (!TEST_int_eq(EVP_PKEY_fromdata(ictx, &imported, EVP_PKEY_PUBLIC_KEY, params), 0)
        || !TEST_ptr_null(imported))
        goto end;
    params[1] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_PROPERTIES,
        "provider=default", 0);
    if (!TEST_true(EVP_PKEY_fromdata(ictx, &imported, EVP_PKEY_PUBLIC_KEY, params))
        || !TEST_int_eq(EVP_PKEY_eq(key, imported), 1))
        goto end;
    ret = 1;
end:
    EVP_PKEY_free(imported);
    EVP_PKEY_CTX_free(ictx);
    OPENSSL_free(pub);
    EVP_set_default_properties(lib_ctx, NULL);
    EVP_SIGNATURE_free(sigalg);
    EVP_PKEY_CTX_free(sctx);
    EVP_PKEY_CTX_free(vctx);
    EVP_PKEY_free(key);
    OPENSSL_free(sig);
    return ret;
}

/* Exercise the same malformed component through raw import and DER decoding. */
static int composite_decode_blob(const char *alg, int priv,
    unsigned char *blob, size_t len, int expected)
{
    EVP_PKEY *decoded = NULL;
    X509_PUBKEY *spki = NULL;
    PKCS8_PRIV_KEY_INFO *p8 = NULL;
    ASN1_OBJECT *oid = NULL;
    OSSL_DECODER_CTX *ctx = NULL;
    unsigned char *data = NULL, *der = NULL;
    const unsigned char *ptr;
    size_t derlen;
    int n = 0, ret = 0;

    decoded = priv ? EVP_PKEY_new_raw_private_key_ex(lib_ctx, alg, NULL, blob, len)
                   : EVP_PKEY_new_raw_public_key_ex(lib_ctx, alg, NULL, blob, len);
    if (!TEST_int_eq(decoded != NULL, expected))
        goto end;
    EVP_PKEY_free(decoded);
    decoded = NULL;
    ERR_clear_error();
    if (!TEST_ptr(data = OPENSSL_memdup(blob, len))
        || !TEST_ptr(oid = OBJ_txt2obj(alg, 0)))
        goto end;
    if (priv) {
        if (!TEST_ptr(p8 = PKCS8_PRIV_KEY_INFO_new())
            || !TEST_true(PKCS8_pkey_set0(p8, oid, 0, V_ASN1_UNDEF, NULL, data, len)))
            goto end;
        oid = NULL;
        data = NULL;
        n = i2d_PKCS8_PRIV_KEY_INFO(p8, &der);
    } else {
        if (!TEST_ptr(spki = X509_PUBKEY_new())
            || !TEST_true(X509_PUBKEY_set0_param(spki, oid, V_ASN1_UNDEF, NULL, data, len)))
            goto end;
        oid = NULL;
        data = NULL;
        n = i2d_X509_PUBKEY(spki, &der);
    }
    if (!TEST_int_gt(n, 0))
        goto end;
    derlen = n;
    ptr = der;
    if (!TEST_ptr(ctx = OSSL_DECODER_CTX_new_for_pkey(&decoded, "DER", NULL, alg,
                      priv ? EVP_PKEY_KEYPAIR : EVP_PKEY_PUBLIC_KEY, lib_ctx, NULL))
        || !TEST_int_eq(OSSL_DECODER_from_data(ctx, &ptr, &derlen), expected))
        goto end;
    ret = 1;
end:
    ASN1_OBJECT_free(oid);
    OPENSSL_clear_free(data, len);
    OPENSSL_clear_free(der, n > 0 ? (size_t)n : 0);
    X509_PUBKEY_free(spki);
    PKCS8_PRIV_KEY_INFO_free(p8);
    EVP_PKEY_free(decoded);
    OSSL_DECODER_CTX_free(ctx);
    ERR_clear_error();
    return ret;
}

static int ml_dsa_composite_noncanonical_test(int tst_id)
{
    const char *alg = ml_dsa_composite_alg_names[tst_id];
    EVP_PKEY *key = NULL;
    unsigned char *blob = NULL;
    size_t len, cap = 0, pq_len, coord;
    int priv, ret = 0;

    if (strstr(alg, "Ed25519") != NULL)
        return 1; /* These components have fixed-length raw encodings. */
    if (!TEST_ptr(key = do_gen_key(alg)))
        goto end;
    for (priv = 0; priv < 2; priv++) {
        len = 0;
        if (!TEST_true(priv ? EVP_PKEY_get_raw_private_key(key, NULL, &len)
                            : EVP_PKEY_get_raw_public_key(key, NULL, &len)))
            goto end;
        cap = len + 1;
        if (!TEST_ptr(blob = OPENSSL_malloc(cap))
            || !TEST_true(priv ? EVP_PKEY_get_raw_private_key(key, blob, &len)
                               : EVP_PKEY_get_raw_public_key(key, blob, &len))
            || !composite_decode_blob(alg, priv, blob, len, 1))
            goto end;
        blob[len] = 0;
        if (!composite_decode_blob(alg, priv, blob, len + 1, 0))
            goto end;
        if (!priv && strstr(alg, "ECDSA") != NULL) {
            pq_len = strstr(alg, "44-") != NULL ? 1312
                : strstr(alg, "65-") != NULL    ? 1952
                                                : 2592;
            coord = (len - pq_len - 1) / 2;
            blob[pq_len] = 6 | (blob[len - 1] & 1);
            if (!composite_decode_blob(alg, 0, blob, len, 0))
                goto end;
            blob[pq_len] = 2 | (blob[len - 1] & 1);
            if (!composite_decode_blob(alg, 0, blob, pq_len + 1 + coord, 0))
                goto end;
        }
        OPENSSL_clear_free(blob, cap);
        blob = NULL;
    }
    ret = 1;
end:
    EVP_PKEY_free(key);
    OPENSSL_clear_free(blob, cap);
    return ret;
}

int setup_tests(void)
{
    OPTION_CHOICE o;
    char *config_file = NULL;

    while ((o = opt_next()) != OPT_EOF) {
        switch (o) {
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

    ADD_ALL_TESTS(ml_dsa_composite_empty_message_test, NUM_ML_DSA_COMPOSITE_ALGS);
    ADD_ALL_TESTS(ml_dsa_composite_digest_reinit_test, NUM_ML_DSA_COMPOSITE_ALGS);
    ADD_ALL_TESTS(ml_dsa_composite_prehash_stream_test, NUM_ML_DSA_COMPOSITE_ALGS);
    ADD_ALL_TESTS(ml_dsa_composite_dup_selection_test, NUM_ML_DSA_COMPOSITE_ALGS);
    ADD_ALL_TESTS(ml_dsa_composite_properties_test, NUM_ML_DSA_COMPOSITE_ALGS);
    ADD_ALL_TESTS(ml_dsa_composite_noncanonical_test, NUM_ML_DSA_COMPOSITE_ALGS);
#ifndef OPENSSL_NO_EC
    ADD_TEST(ml_dsa_composite_public_check_test);
#endif

    /* DRBG round-trips for all algorithms */
    ADD_ALL_TESTS(ml_dsa_composite_drbg_sign_verify_test, NUM_ML_DSA_COMPOSITE_ALGS);
    ADD_TEST(ml_dsa_composite_keygen_drbg_test);

    /* Negative tests */
    ADD_TEST(ml_dsa_composite_cross_alg_mismatch_test);
    ADD_ALL_TESTS(ml_dsa_composite_tampered_sig_test, NUM_ML_DSA_COMPOSITE_ALGS);
    ADD_TEST(ml_dsa_composite_rsa_size_downgrade_test);
#ifndef OPENSSL_NO_EC
    ADD_TEST(ml_dsa_composite_ec_curve_downgrade_test);
    ADD_ALL_TESTS(ml_dsa_composite_ec_private_decode_test, 3);
#endif
    ADD_TEST(ml_dsa_composite_mldsa_level_downgrade_test);
    ADD_TEST(ml_dsa_composite_spki_bad_unused_bits_test);

    /* Streaming (sign/verify_message_update) tests */
    ADD_ALL_TESTS(ml_dsa_composite_streaming_sign_verify_test, NUM_ML_DSA_COMPOSITE_ALGS);
    ADD_ALL_TESTS(ml_dsa_composite_streaming_tampered_sig_test, NUM_ML_DSA_COMPOSITE_ALGS);

    ADD_ALL_TESTS(ml_dsa_composite_context_test, NUM_ML_DSA_COMPOSITE_ALGS);
#ifndef OPENSSL_NO_ECX
    ADD_ALL_TESTS(ml_dsa_composite_ed25519_key_length_test, 2);
#endif

    /* Externally pre-computed PH(M) tests */
    ADD_ALL_TESTS(ml_dsa_composite_external_prehash_test, NUM_ML_DSA_COMPOSITE_ALGS);

    return 1;
}

void cleanup_tests(void)
{
    OSSL_PROVIDER_unload(null_prov);
    OSSL_PROVIDER_unload(lib_prov);
    OSSL_LIB_CTX_free(lib_ctx);
}
