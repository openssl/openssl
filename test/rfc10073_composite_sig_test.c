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
        || !TEST_int_eq(EVP_PKEY_sign(sctx, NULL, &sig_len, msg, msg_len), 1)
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
static const char *rfc10073_composite_alg_names[] = {
    "ML-DSA-44-RSA2048-PSS-SHA256",
    "ML-DSA-65-ECDSA-P384-SHA512",
    "ML-DSA-87-ECDSA-P384-SHA512",
    "ML-DSA-87-RSA4096-PSS-SHA512",
    "ML-DSA-87-ECDSA-P521-SHA512",
};
#define NUM_RFC10073_COMPOSITE_ALGS (int)(sizeof(rfc10073_composite_alg_names) / sizeof(rfc10073_composite_alg_names[0]))

static uint8_t test_msg[] = "OpenSSL ml dsa composite signature test message";

/*
 * DRBG keygen + sign + verify for each of the algorithms in
 * rfc10073_composite_alg_names.
 * Parameterised by tst_id (0..NUM_RFC10073_COMPOSITE_ALGS - 1).
 */
static int rfc10073_composite_drbg_sign_verify_test(int tst_id)
{
    int ret = 0;
    const char *alg = rfc10073_composite_alg_names[tst_id];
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
static int rfc10073_composite_keygen_drbg_test(void)
{
    int ret = 0;
    EVP_PKEY *k1 = NULL, *k2 = NULL, *k3 = NULL, *k1_dup = NULL;

    if (!TEST_ptr(k1 = do_gen_key(rfc10073_composite_alg_names[0]))
        || !TEST_ptr(k2 = do_gen_key(rfc10073_composite_alg_names[0]))
        /* same algorithm, different keys */
        || !TEST_int_eq(EVP_PKEY_eq(k1, k2), 0)
        /* dup must produce an equal key */
        || !TEST_ptr(k1_dup = EVP_PKEY_dup(k1))
        || !TEST_int_eq(EVP_PKEY_eq(k1, k1_dup), 1))
        goto err;

    /* every build has at least two algorithms, whichever family is enabled */
    if (!TEST_ptr(k3 = do_gen_key(rfc10073_composite_alg_names[1]))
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
static int rfc10073_composite_cross_alg_mismatch_test(void)
{
    int ret = 0;
    EVP_PKEY *key_a = NULL, *key_b = NULL;
    EVP_PKEY_CTX *sctx = NULL, *vctx = NULL;
    EVP_SIGNATURE *sig_a = NULL, *sig_b = NULL;
    uint8_t *sig = NULL;
    size_t sig_len = 0;
    const char *alg_a = rfc10073_composite_alg_names[0];
    const char *alg_b = rfc10073_composite_alg_names[1];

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
static int rfc10073_composite_tampered_sig_test(int tst_id)
{
    int ret = 0;
    const char *alg = rfc10073_composite_alg_names[tst_id];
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
static int rfc10073_composite_rsa_size_downgrade_test(void)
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

/*
 * Importing an ML-DSA-87-ECDSA-P384-SHA512 private key whose embedded EC
 * component is on a different curve (P-256, not P-384) must be rejected:
 * curve confusion / downgrade must be caught by the keymgmt import path.
 */
static int rfc10073_composite_ec_curve_downgrade_test(void)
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

/*
 * Importing an ML-DSA-44-RSA2048-PSS-SHA256 public key built from an
 * ML-DSA-65 public key plus a valid RSA-2048 key must be rejected.
 *
 * This is a malformed classical component test, not a check on the ML-DSA
 * level. The raw ML-DSA public key encoding has no level marker and accepts any
 * bytes of the right length, so the first ML-DSA-44-sized part of the
 * ML-DSA-65 key is accepted. The 640 leftover ML-DSA-65 bytes followed by the
 * RSA key then reach the RSA decoder, which must reject them.
 */
static int rfc10073_composite_oversized_mldsa_component_test(void)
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

    /*
     * Must be rejected, because the bytes after the ML-DSA-44 sized part are
     * not a valid RSA public key. The RSA decoder is the only decoder used on
     * this path, so its "unsupported" error shows the classical component was
     * the reason.
     */
    ERR_clear_error();
    if (!TEST_int_eq(EVP_PKEY_fromdata(kctx, &bad_key,
                         OSSL_KEYMGMT_SELECT_PUBLIC_KEY, import_params),
            0)
        || !TEST_ptr_null(bad_key)
        || !TEST_int_eq(ERR_GET_LIB(ERR_peek_last_error()), ERR_LIB_OSSL_DECODER)
        || !TEST_int_eq(ERR_GET_REASON(ERR_peek_last_error()), ERR_R_UNSUPPORTED))
        goto err;
    ERR_clear_error();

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
 * (rfc10073_composite_spki_bitstring_body()) must reject it rather than silently
 * accept it and shift the decoded key material by one byte.
 */
static int rfc10073_composite_spki_bad_unused_bits_test(void)
{
    int ret = 0;
    const char *alg = rfc10073_composite_alg_names[0];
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
 * Strict DER tests for the SPKI and PKCS#8 decoders
 * ========================================================================= */

/* Parse the header of the DER element at |p|; handles the DER length forms. */
static int der_hdr(const unsigned char *p, size_t avail, size_t *hlen, size_t *clen)
{
    if (avail < 2)
        return 0;
    if (p[1] < 0x80) {
        *hlen = 2;
        *clen = p[1];
    } else if (p[1] == 0x81 && avail >= 3) {
        *hlen = 3;
        *clen = p[2];
    } else if (p[1] == 0x82 && avail >= 4) {
        *hlen = 4;
        *clen = ((size_t)p[2] << 8) | p[3];
    } else {
        return 0;
    }
    return *hlen + *clen <= avail;
}

/* Write a definite length, using one more length octet than DER allows if |wide| */
static size_t der_len_enc(unsigned char *out, size_t n, int wide)
{
    if (n < 0x80)
        return wide ? (out[0] = 0x81, out[1] = (unsigned char)n, 2)
                    : (out[0] = (unsigned char)n, 1);
    if (n < 0x100)
        return wide ? (out[0] = 0x82, out[1] = 0, out[2] = (unsigned char)n, 3)
                    : (out[0] = 0x81, out[1] = (unsigned char)n, 2);
    return wide ? (out[0] = 0x83, out[1] = 0, out[2] = (unsigned char)(n >> 8),
                      out[3] = (unsigned char)n, 4)
                : (out[0] = 0x82, out[1] = (unsigned char)(n >> 8),
                      out[2] = (unsigned char)n, 3);
}

enum ber_kind {
    BER_INDEFINITE, /* outer SEQUENCE with an indefinite length */
    BER_OUTER_WIDE, /* outer length with a redundant leading zero octet */
    BER_LAST_WIDE, /* same, on the last element (the key material) */
    BER_ALGID_WIDE /* same, on the AlgorithmIdentifier SEQUENCE */
};

/*
 * Rewrite the DER SEQUENCE |der| into a non-DER encoding of the same content.
 * Returns a new buffer, or NULL on failure.
 */
static unsigned char *make_ber(const unsigned char *der, size_t der_len,
    enum ber_kind kind, size_t *out_len)
{
    size_t ho, co, off = 0, h = 0, c = 0, last = 0, last_h = 0, last_c = 0, n;
    unsigned char *out, *content;

    if (!der_hdr(der, der_len, &ho, &co)
        || (out = OPENSSL_malloc(der_len + 16)) == NULL)
        return NULL;
    content = (unsigned char *)der + ho;
    out[0] = der[0];

    switch (kind) {
    case BER_INDEFINITE:
        out[1] = 0x80;
        memcpy(out + 2, content, co);
        out[2 + co] = out[3 + co] = 0;
        *out_len = co + 4;
        return out;
    case BER_OUTER_WIDE:
        n = der_len_enc(out + 1, co, 1);
        memcpy(out + 1 + n, content, co);
        *out_len = 1 + n + co;
        return out;
    case BER_LAST_WIDE:
    case BER_ALGID_WIDE:
        /* find the element to widen: the last one, or the first SEQUENCE */
        for (;;) {
            if (off >= co || !der_hdr(content + off, co - off, &h, &c)) {
                if (kind == BER_LAST_WIDE && off == co)
                    break;
                OPENSSL_free(out);
                return NULL;
            }
            last = off;
            last_h = h;
            last_c = c;
            off += h + c;
            if (kind == BER_ALGID_WIDE && content[last] == 0x30)
                break;
        }
        /* content before the element, the widened element, then what follows */
        {
            size_t tail = co - (last + last_h + last_c), m;
            unsigned char *tmp = OPENSSL_malloc(last + 1 + 4 + last_c + tail);

            if (tmp == NULL) {
                OPENSSL_free(out);
                return NULL;
            }
            memcpy(tmp, content, last);
            tmp[last] = content[last];
            m = der_len_enc(tmp + last + 1, last_c, 1);
            memcpy(tmp + last + 1 + m, content + last + last_h, last_c);
            memcpy(tmp + last + 1 + m + last_c, content + last + last_h + last_c,
                tail);
            n = last + 1 + m + last_c + tail;
            m = der_len_enc(out + 1, n, 0);
            memcpy(out + 1 + m, tmp, n);
            *out_len = 1 + m + n;
            OPENSSL_free(tmp);
        }
        return out;
    }
    OPENSSL_free(out);
    return NULL;
}

/* Returns 1 if |der| decodes to a key, 0 if rejected, -1 on setup failure. */
static int decode_composite_der(const char *alg, const char *structure,
    int selection, const unsigned char *der, size_t der_len)
{
    EVP_PKEY *pkey = NULL;
    OSSL_DECODER_CTX *dctx;
    const unsigned char *p = der;
    size_t len = der_len;
    int ok;

    dctx = OSSL_DECODER_CTX_new_for_pkey(&pkey, "DER", structure, alg,
        selection, lib_ctx, NULL);
    if (dctx == NULL)
        return -1;
    ok = OSSL_DECODER_from_data(dctx, &p, &len) && pkey != NULL;
    EVP_PKEY_free(pkey);
    OSSL_DECODER_CTX_free(dctx);
    ERR_clear_error();
    return ok;
}

/*
 * The composite SPKI and PKCS#8 decoders must accept only DER. Take a valid
 * encoding, check it decodes, then check that BER style rewrites of the same
 * content (indefinite length, non-minimal lengths) do not.
 *
 * Data after the structure is not tested here: the generic DER reader in front
 * of every provider decoder reads one ASN.1 element and drops what follows, so
 * the provider never sees it.
 */
static int rfc10073_composite_strict_der_test(int tst_id)
{
    static const struct {
        const char *structure;
        int selection;
    } forms[] = {
        { "SubjectPublicKeyInfo", OSSL_KEYMGMT_SELECT_PUBLIC_KEY },
        { "PrivateKeyInfo", OSSL_KEYMGMT_SELECT_KEYPAIR },
    };
    static const enum ber_kind kinds[] = {
        BER_INDEFINITE, BER_OUTER_WIDE, BER_LAST_WIDE, BER_ALGID_WIDE
    };
    static const char *kind_names[] = {
        "indefinite length", "non-minimal outer length",
        "non-minimal key length", "non-minimal algorithm identifier length"
    };
    int ret = 0;
    size_t f, k;
    const char *alg = rfc10073_composite_alg_names[tst_id];
    EVP_PKEY *key = NULL;

    if (!TEST_ptr(key = do_gen_key(alg)))
        goto err;

    for (f = 0; f < OSSL_NELEM(forms); f++) {
        OSSL_ENCODER_CTX *ectx = NULL;
        unsigned char *der = NULL;
        size_t der_len = 0;
        int good;

        if (!TEST_ptr(ectx = OSSL_ENCODER_CTX_new_for_pkey(key,
                          forms[f].selection, "DER", forms[f].structure, NULL))
            || !TEST_true(OSSL_ENCODER_to_data(ectx, &der, &der_len))) {
            OSSL_ENCODER_CTX_free(ectx);
            goto err;
        }
        OSSL_ENCODER_CTX_free(ectx);

        good = decode_composite_der(alg, forms[f].structure,
            forms[f].selection, der, der_len);
        if (!TEST_int_eq(good, 1)) {
            OPENSSL_clear_free(der, der_len);
            goto err;
        }

        for (k = 0; k < OSSL_NELEM(kinds); k++) {
            size_t bad_len = 0;
            unsigned char *bad = make_ber(der, der_len, kinds[k], &bad_len);
            int res;

            if (!TEST_ptr(bad)) {
                OPENSSL_clear_free(der, der_len);
                goto err;
            }
            res = decode_composite_der(alg, forms[f].structure,
                forms[f].selection, bad, bad_len);
            OPENSSL_clear_free(bad, bad_len);
            if (!TEST_int_eq(res, 0)) {
                TEST_info("%s %s accepted: %s", alg, forms[f].structure,
                    kind_names[k]);
                OPENSSL_clear_free(der, der_len);
                goto err;
            }
        }
        OPENSSL_clear_free(der, der_len);
    }

    ret = 1;
err:
    EVP_PKEY_free(key);
    return ret;
}

/* =========================================================================
 * Classic component with the wrong parameters, through the SPKI/PKCS#8 decoders
 * ========================================================================= */

static const struct wrong_classic_case {
    const char *alg;
    int priv; /* 1 for PrivateKeyInfo, 0 for SubjectPublicKeyInfo */
    size_t mldsa_len; /* length in bytes of the ML-DSA part of the key material */
    const char *classic; /* "RSA" or "EC" */
    unsigned int good_bits, bad_bits; /* RSA modulus sizes */
    const char *good_curve, *bad_curve; /* EC group names */
} wrong_classic_cases[] = {
    { "ML-DSA-44-RSA2048-PSS-SHA256", 0, 1312, "RSA", 2048, 1024, NULL, NULL },
    { "ML-DSA-87-ECDSA-P384-SHA512", 0, 2592, "EC", 0, 0, "P-384", "P-256" },
    { "ML-DSA-44-RSA2048-PSS-SHA256", 1, 32, "RSA", 2048, 1024, NULL, NULL },
    { "ML-DSA-87-ECDSA-P384-SHA512", 1, 32, "EC", 0, 0, "P-384", "P-256" },
};

/*
 * The composite format only accepts an ECPrivateKey without the optional
 * public key, which the stock encoder includes. Return |der| without it.
 */
static unsigned char *drop_ec_public_key(const unsigned char *der,
    size_t der_len, size_t *out_len)
{
    size_t ho, co, off = 0, h, c, n = 0, hdr_n;
    const unsigned char *content;
    unsigned char hdr[4], *out;

    if (!der_hdr(der, der_len, &ho, &co))
        return NULL;
    content = der + ho;
    if ((out = OPENSSL_malloc(der_len + 4)) == NULL)
        return NULL;
    /* Keep the elements in a scratch area behind the header space */
    while (off < co) {
        if (!der_hdr(content + off, co - off, &h, &c)) {
            OPENSSL_free(out);
            return NULL;
        }
        if (content[off] != 0xA1) { /* [1] publicKey */
            memcpy(out + 4 + n, content + off, h + c);
            n += h + c;
        }
        off += h + c;
    }
    hdr[0] = der[0];
    hdr_n = der_len_enc(hdr + 1, n, 0) + 1;
    memmove(out + hdr_n, out + 4, n);
    memcpy(out, hdr, hdr_n);
    *out_len = hdr_n + n;
    return out;
}

/*
 * Replace the key material of a DER SubjectPublicKeyInfo (|bitstring| = 1) or
 * PrivateKeyInfo (|bitstring| = 0), which must be its last element, by |km|.
 */
static unsigned char *replace_key_material(const unsigned char *der,
    size_t der_len, const unsigned char *km, size_t km_len, int bitstring,
    size_t *out_len)
{
    size_t ho, co, off = 0, h, c, last = 0, elem_len, body_len, n;
    const unsigned char *content;
    unsigned char elen[4], olen[4], *out, *p;
    size_t elen_n, olen_n;

    if (!der_hdr(der, der_len, &ho, &co))
        return NULL;
    content = der + ho;
    while (off < co) {
        if (!der_hdr(content + off, co - off, &h, &c))
            return NULL;
        last = off;
        off += h + c;
    }
    if (content[last] != (bitstring ? 0x03 : 0x04))
        return NULL;

    elem_len = km_len + (bitstring ? 1 : 0);
    elen_n = der_len_enc(elen, elem_len, 0);
    body_len = last + 1 + elen_n + elem_len;
    olen_n = der_len_enc(olen, body_len, 0);
    n = 1 + olen_n + body_len;
    if ((out = OPENSSL_malloc(n)) == NULL)
        return NULL;

    p = out;
    *p++ = der[0];
    memcpy(p, olen, olen_n);
    p += olen_n;
    memcpy(p, content, last);
    p += last;
    *p++ = content[last];
    memcpy(p, elen, elen_n);
    p += elen_n;
    if (bitstring)
        *p++ = 0; /* no unused bits */
    memcpy(p, km, km_len);
    *out_len = n;
    return out;
}

/* Generate a classic key with the good or the bad parameters and encode it raw */
static int make_classic_part(const struct wrong_classic_case *tc, int good,
    unsigned char **out, size_t *out_len)
{
    int ret = 0, rsa = strcmp(tc->classic, "RSA") == 0;
    unsigned int bits = good ? tc->good_bits : tc->bad_bits;
    EVP_PKEY_CTX *kctx = NULL;
    EVP_PKEY *pkey = NULL;
    OSSL_PARAM params[2];

    params[0] = OSSL_PARAM_construct_uint(OSSL_PKEY_PARAM_RSA_BITS, &bits);
    params[1] = OSSL_PARAM_construct_end();
    if (!TEST_ptr(kctx = EVP_PKEY_CTX_new_from_name(lib_ctx, tc->classic, NULL))
        || !TEST_int_eq(EVP_PKEY_keygen_init(kctx), 1)
        || !TEST_int_eq(rsa ? EVP_PKEY_CTX_set_params(kctx, params)
                            : EVP_PKEY_CTX_set_group_name(kctx,
                                  good ? tc->good_curve : tc->bad_curve),
            1)
        || !TEST_int_eq(EVP_PKEY_generate(kctx, &pkey), 1))
        goto err;

    if (!rsa && !tc->priv) {
        /* The raw public key of an EC key is the uncompressed point */
        if (!TEST_int_eq(EVP_PKEY_get_octet_string_param(pkey,
                             OSSL_PKEY_PARAM_PUB_KEY, NULL, 0, out_len),
                1)
            || !TEST_ptr(*out = OPENSSL_malloc(*out_len))
            || !TEST_int_eq(EVP_PKEY_get_octet_string_param(pkey,
                                OSSL_PKEY_PARAM_PUB_KEY, *out, *out_len, out_len),
                1))
            goto err;
    } else if (!TEST_true(encode_classic_component(pkey,
                   tc->priv ? OSSL_KEYMGMT_SELECT_PRIVATE_KEY
                            : OSSL_KEYMGMT_SELECT_PUBLIC_KEY,
                   out, out_len))) {
        goto err;
    }
    if (!rsa && tc->priv) {
        size_t stripped_len = 0;
        unsigned char *stripped = drop_ec_public_key(*out, *out_len, &stripped_len);

        OPENSSL_clear_free(*out, *out_len);
        *out = stripped;
        *out_len = stripped_len;
        if (!TEST_ptr(stripped))
            goto err;
    }
    ret = 1;
err:
    EVP_PKEY_CTX_free(kctx);
    EVP_PKEY_free(pkey);
    return ret;
}

/*
 * A composite SPKI or PKCS#8 whose classic component is a valid key of the
 * wrong size or on the wrong curve must be rejected by the decoder.
 *
 * Each case first rebuilds the DER with a classic key that has the right
 * parameters, which must decode: that way the wrong parameters are the only
 * difference. The decoder framework hides the provider's error reason, so the
 * control is what shows the rejection is caused by the parameters.
 */
static int rfc10073_composite_wrong_classic_params_test(int tst_id)
{
    const struct wrong_classic_case *tc = &wrong_classic_cases[tst_id];
    const char *structure = tc->priv ? "PrivateKeyInfo" : "SubjectPublicKeyInfo";
    int selection = tc->priv ? OSSL_KEYMGMT_SELECT_KEYPAIR
                             : OSSL_KEYMGMT_SELECT_PUBLIC_KEY;
    const char *km_param = tc->priv ? OSSL_PKEY_PARAM_PRIV_KEY
                                    : OSSL_PKEY_PARAM_PUB_KEY;
    int ret = 0, good;
    EVP_PKEY *key = NULL;
    OSSL_ENCODER_CTX *ectx = NULL;
    unsigned char *der = NULL, *km = NULL, *classic = NULL;
    unsigned char *blob = NULL, *new_der = NULL;
    size_t der_len = 0, km_len = 0, classic_len = 0, blob_len = 0, new_len = 0;

    if (!TEST_ptr(key = do_gen_key(tc->alg))
        || !TEST_ptr(ectx = OSSL_ENCODER_CTX_new_for_pkey(key, selection, "DER",
                         structure, NULL))
        || !TEST_true(OSSL_ENCODER_to_data(ectx, &der, &der_len))
        || !TEST_int_eq(EVP_PKEY_get_octet_string_param(key, km_param, NULL, 0,
                            &km_len),
            1)
        || !TEST_ptr(km = OPENSSL_malloc(km_len))
        || !TEST_int_eq(EVP_PKEY_get_octet_string_param(key, km_param, km,
                            km_len, &km_len),
            1)
        || !TEST_size_t_lt(tc->mldsa_len, km_len))
        goto err;

    for (good = 1; good >= 0; good--) {
        OPENSSL_clear_free(classic, classic_len);
        classic = NULL;
        OPENSSL_clear_free(blob, blob_len);
        blob = NULL;
        OPENSSL_clear_free(new_der, new_len);
        new_der = NULL;

        if (!make_classic_part(tc, good, &classic, &classic_len))
            goto err;
        blob_len = tc->mldsa_len + classic_len;
        if (!TEST_ptr(blob = OPENSSL_malloc(blob_len)))
            goto err;
        memcpy(blob, km, tc->mldsa_len);
        memcpy(blob + tc->mldsa_len, classic, classic_len);
        if (!TEST_ptr(new_der = replace_key_material(der, der_len, blob,
                          blob_len, !tc->priv, &new_len)))
            goto err;

        if (good) {
            if (!TEST_int_eq(decode_composite_der(tc->alg, structure, selection,
                                 new_der, new_len),
                    1))
                goto err;
        } else if (!TEST_int_eq(decode_composite_der(tc->alg, structure,
                                    selection, new_der, new_len),
                       0)) {
            goto err;
        }
    }
    ret = 1;
err:
    EVP_PKEY_free(key);
    OSSL_ENCODER_CTX_free(ectx);
    OPENSSL_clear_free(der, der_len);
    OPENSSL_clear_free(km, km_len);
    OPENSSL_clear_free(classic, classic_len);
    OPENSSL_clear_free(blob, blob_len);
    OPENSSL_clear_free(new_der, new_len);
    return ret;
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
static int rfc10073_composite_streaming_sign_verify_test(int tst_id)
{
    int ret = 0;
    const char *alg = rfc10073_composite_alg_names[tst_id];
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
static int rfc10073_composite_streaming_tampered_sig_test(int tst_id)
{
    int ret = 0;
    const char *alg = rfc10073_composite_alg_names[tst_id];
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
 * Externally pre-computed PH(M) tests (OSSL_SIGNATURE_PARAM_RFC10073_COMPOSITE_PREHASH)
 * ========================================================================= */

/*
 * A caller may compute PH(M) itself (e.g. on another machine) and hand it
 * to sign()/verify() in place of the raw message, by setting
 * OSSL_SIGNATURE_PARAM_RFC10073_COMPOSITE_PREHASH.  PH(M) uses SHA-256 for the
 * ML-DSA-44 variants and SHA-512 for the ML-DSA-65 and ML-DSA-87 variants.  This must produce
 * a signature
 * that verifies both via the same flag and via a normal, independently
 * computed PH(M); it must also be interchangeable with a signature made the
 * ordinary way (raw message, no flag).
 */
static int rfc10073_composite_external_prehash_test(int tst_id)
{
    int ret = 0;
    const char *alg = rfc10073_composite_alg_names[tst_id];
    const char *ph_md = strncmp(alg, "ML-DSA-44", 9) == 0 ? "SHA-256" : "SHA-512";
    EVP_PKEY *key = NULL;
    EVP_PKEY_CTX *sctx = NULL, *vctx = NULL;
    EVP_SIGNATURE *sig_alg = NULL;
    uint8_t *sig = NULL, *sig2 = NULL;
    size_t sig_len = 0, sig2_len = 0;
    uint8_t prehash[64];
    size_t prehash_len = sizeof(prehash);
    int have_prehash = 1;
    OSSL_PARAM params[2];

    params[0] = OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_RFC10073_COMPOSITE_PREHASH,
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

/*
 * The prehash parameter only applies to the one-shot API. The streaming calls
 * must reject it, both when data is fed via update() and when final() is
 * called without any update(), instead of signing or verifying PH(PH(M)).
 */
static int rfc10073_composite_streaming_prehash_rejected_test(int tst_id)
{
    int ret = 0;
    const char *alg = rfc10073_composite_alg_names[tst_id];
    EVP_PKEY *key = NULL;
    EVP_PKEY_CTX *sctx = NULL, *vctx = NULL;
    EVP_SIGNATURE *sig_alg = NULL;
    uint8_t *sig = NULL;
    size_t sig_len = 0;
    int have_prehash = 1;
    OSSL_PARAM params[2];

    params[0] = OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_RFC10073_COMPOSITE_PREHASH,
        &have_prehash);
    params[1] = OSSL_PARAM_construct_end();

    /* A valid signature, made without the flag, to verify against */
    if (!TEST_ptr(key = do_gen_key(alg))
        || !TEST_ptr(sig_alg = EVP_SIGNATURE_fetch(lib_ctx, alg, NULL))
        || !TEST_ptr(sctx = EVP_PKEY_CTX_new_from_pkey(lib_ctx, key, NULL))
        || !TEST_int_eq(EVP_PKEY_sign_message_init(sctx, sig_alg, NULL), 1)
        || !TEST_int_eq(EVP_PKEY_sign_message_update(sctx, test_msg,
                            sizeof(test_msg) - 1),
            1)
        || !TEST_int_eq(EVP_PKEY_sign_message_final(sctx, NULL, &sig_len), 1)
        || !TEST_ptr(sig = OPENSSL_zalloc(sig_len))
        || !TEST_int_eq(EVP_PKEY_sign_message_final(sctx, sig, &sig_len), 1))
        goto err;
    EVP_PKEY_CTX_free(sctx);
    sctx = NULL;

    /* Sign: update() is rejected */
    if (!TEST_ptr(sctx = EVP_PKEY_CTX_new_from_pkey(lib_ctx, key, NULL))
        || !TEST_int_eq(EVP_PKEY_sign_message_init(sctx, sig_alg, params), 1)
        || !TEST_int_le(EVP_PKEY_sign_message_update(sctx, test_msg,
                            sizeof(test_msg) - 1),
            0))
        goto err;
    EVP_PKEY_CTX_free(sctx);

    /* Sign: final() without update() is rejected, a size query is not */
    if (!TEST_ptr(sctx = EVP_PKEY_CTX_new_from_pkey(lib_ctx, key, NULL))
        || !TEST_int_eq(EVP_PKEY_sign_message_init(sctx, sig_alg, params), 1)
        || !TEST_int_eq(EVP_PKEY_sign_message_final(sctx, NULL, &sig_len), 1)
        || !TEST_int_le(EVP_PKEY_sign_message_final(sctx, sig, &sig_len), 0))
        goto err;

    /* Verify: update() is rejected */
    if (!TEST_ptr(vctx = EVP_PKEY_CTX_new_from_pkey(lib_ctx, key, NULL))
        || !TEST_int_eq(EVP_PKEY_verify_message_init(vctx, sig_alg, params), 1)
        || !TEST_int_eq(EVP_PKEY_CTX_set_signature(vctx, sig, sig_len), 1)
        || !TEST_int_le(EVP_PKEY_verify_message_update(vctx, test_msg,
                            sizeof(test_msg) - 1),
            0))
        goto err;
    EVP_PKEY_CTX_free(vctx);

    /* Verify: final() without update() is rejected */
    if (!TEST_ptr(vctx = EVP_PKEY_CTX_new_from_pkey(lib_ctx, key, NULL))
        || !TEST_int_eq(EVP_PKEY_verify_message_init(vctx, sig_alg, params), 1)
        || !TEST_int_eq(EVP_PKEY_CTX_set_signature(vctx, sig, sig_len), 1)
        || !TEST_int_le(EVP_PKEY_verify_message_final(vctx), 0))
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
 * The caller's property query must be carried to the inner fetches and to the
 * classic key decoding, not dropped. A query that no provider satisfies must
 * make an import fail. Sign and verify with a satisfiable query must still
 * work, and the key must keep working after duplication and export.
 *
 * Every algorithm in the default provider is registered as "provider=default",
 * so an unsatisfiable query can't be used for sign/verify: the EVP layer
 * rejects it before the provider's inner fetches run.
 */
static int rfc10073_composite_propq_test(int tst_id)
{
    static const char *bad_propq = "provider=nonexistent";
    static const char *good_propq = "provider=default";
    int ret = 0;
    const char *alg = rfc10073_composite_alg_names[tst_id];
    EVP_PKEY *key = NULL, *imported = NULL, *dup = NULL;
    EVP_PKEY_CTX *sctx = NULL, *vctx = NULL, *kctx = NULL, *dctx = NULL;
    EVP_SIGNATURE *sig_alg = NULL;
    uint8_t *sig = NULL, *pub = NULL, *pub2 = NULL;
    size_t sig_len = 0, pub_len = 0, pub2_len = 0;
    OSSL_PARAM params[3];

    if (!TEST_ptr(key = do_gen_key(alg))
        || !TEST_ptr(sig_alg = EVP_SIGNATURE_fetch(lib_ctx, alg, NULL)))
        goto err;

    /* Sign and verify with an explicit, satisfiable query */
    if (!TEST_ptr(sctx = EVP_PKEY_CTX_new_from_pkey(lib_ctx, key, good_propq))
        || !TEST_int_eq(EVP_PKEY_sign_message_init(sctx, sig_alg, NULL), 1)
        || !TEST_int_eq(EVP_PKEY_sign(sctx, NULL, &sig_len,
                            test_msg, sizeof(test_msg) - 1),
            1)
        || !TEST_ptr(sig = OPENSSL_zalloc(sig_len))
        || !TEST_int_eq(EVP_PKEY_sign(sctx, sig, &sig_len,
                            test_msg, sizeof(test_msg) - 1),
            1))
        goto err;

    /* Duplicating the context keeps the query usable */
    if (!TEST_ptr(dctx = EVP_PKEY_CTX_dup(sctx)))
        goto err;

    if (!TEST_ptr(vctx = EVP_PKEY_CTX_new_from_pkey(lib_ctx, key, good_propq))
        || !TEST_int_eq(EVP_PKEY_verify_message_init(vctx, sig_alg, NULL), 1)
        || !TEST_int_eq(EVP_PKEY_verify(vctx, sig, sig_len,
                            test_msg, sizeof(test_msg) - 1),
            1)
        || !TEST_int_eq(EVP_PKEY_verify_message_init(vctx, sig_alg, NULL), 1)
        || !TEST_int_eq(EVP_PKEY_CTX_set_signature(vctx, sig, sig_len), 1)
        || !TEST_int_eq(EVP_PKEY_verify_message_update(vctx, test_msg,
                            sizeof(test_msg) - 1),
            1)
        || !TEST_int_eq(EVP_PKEY_verify_message_final(vctx), 1))
        goto err;

    /* Import: the "properties" parameter is applied */
    if (!TEST_true(EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_PUB_KEY,
            NULL, 0, &pub_len))
        || !TEST_ptr(pub = OPENSSL_malloc(pub_len))
        || !TEST_true(EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_PUB_KEY,
            pub, pub_len, &pub_len)))
        goto err;

    params[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY,
        pub, pub_len);
    params[1] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_PROPERTIES,
        (char *)bad_propq, 0);
    params[2] = OSSL_PARAM_construct_end();
    if (!TEST_ptr(kctx = EVP_PKEY_CTX_new_from_name(lib_ctx, alg, NULL))
        || !TEST_int_eq(EVP_PKEY_fromdata_init(kctx), 1)
        || !TEST_int_le(EVP_PKEY_fromdata(kctx, &imported, EVP_PKEY_PUBLIC_KEY,
                            params),
            0))
        goto err;

    /* A satisfiable query imports, and the key still dups and exports */
    params[1] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_PROPERTIES,
        (char *)good_propq, 0);
    if (!TEST_int_eq(EVP_PKEY_fromdata(kctx, &imported, EVP_PKEY_PUBLIC_KEY,
                         params),
            1)
        || !TEST_ptr(dup = EVP_PKEY_dup(imported))
        || !TEST_true(EVP_PKEY_get_octet_string_param(dup, OSSL_PKEY_PARAM_PUB_KEY,
            NULL, 0, &pub2_len))
        || !TEST_size_t_eq(pub2_len, pub_len)
        || !TEST_ptr(pub2 = OPENSSL_malloc(pub2_len))
        || !TEST_true(EVP_PKEY_get_octet_string_param(dup, OSSL_PKEY_PARAM_PUB_KEY,
            pub2, pub2_len, &pub2_len))
        || !TEST_mem_eq(pub, pub_len, pub2, pub2_len))
        goto err;

    ret = 1;
err:
    EVP_PKEY_free(key);
    EVP_PKEY_free(imported);
    EVP_PKEY_free(dup);
    EVP_SIGNATURE_free(sig_alg);
    OPENSSL_free(sig);
    OPENSSL_free(pub);
    OPENSSL_free(pub2);
    EVP_PKEY_CTX_free(sctx);
    EVP_PKEY_CTX_free(dctx);
    EVP_PKEY_CTX_free(vctx);
    EVP_PKEY_CTX_free(kctx);
    return ret;
}

/*
 * A composite private key must load in a library context that is not the
 * default one. The ECDSA variants encode no public key in the classical
 * private key, so decoding has to derive it using the given library context,
 * not the default one (which has no providers in this test).
 */
static int rfc10073_composite_pkcs8_libctx_test(int tst_id)
{
    int ret = 0;
    const char *alg = rfc10073_composite_alg_names[tst_id];
    EVP_PKEY *key = NULL, *decoded = NULL;
    OSSL_ENCODER_CTX *ectx = NULL;
    OSSL_DECODER_CTX *dctx = NULL;
    unsigned char *der = NULL;
    const unsigned char *p;
    size_t der_len = 0;

    if (!TEST_ptr(key = do_gen_key(alg))
        || !TEST_ptr(ectx = OSSL_ENCODER_CTX_new_for_pkey(key, EVP_PKEY_KEYPAIR,
                         "DER", "PrivateKeyInfo", NULL))
        || !TEST_int_eq(OSSL_ENCODER_to_data(ectx, &der, &der_len), 1))
        goto err;

    p = der;
    if (!TEST_ptr(dctx = OSSL_DECODER_CTX_new_for_pkey(&decoded, "DER", NULL, alg,
                      EVP_PKEY_KEYPAIR, lib_ctx, NULL))
        || !TEST_int_eq(OSSL_DECODER_from_data(dctx, &p, &der_len), 1)
        || !TEST_ptr(decoded)
        || !TEST_int_eq(EVP_PKEY_eq(key, decoded), 1))
        goto err;

    ret = 1;
err:
    EVP_PKEY_free(key);
    EVP_PKEY_free(decoded);
    OSSL_ENCODER_CTX_free(ectx);
    OSSL_DECODER_CTX_free(dctx);
    OPENSSL_clear_free(der, der_len);
    return ret;
}

/*
 * EVP_DigestSignInit(3) and EVP_DigestVerifyInit(3) can be called again on an
 * initialised context with a NULL key to reset it, keeping the key. Use the
 * context for a second message after such a re-initialisation.
 */
static int rfc10073_composite_digest_reinit_test(int tst_id)
{
    int ret = 0;
    const char *alg = rfc10073_composite_alg_names[tst_id];
    EVP_PKEY *key = NULL;
    EVP_MD_CTX *sctx = NULL, *vctx = NULL;
    uint8_t *sig1 = NULL, *sig2 = NULL;
    size_t sig1_len = 0, sig2_len = 0;
    size_t msg_len = sizeof(test_msg) - 1;
    uint8_t other_msg[] = "a second message";

    if (!TEST_ptr(key = do_gen_key(alg))
        || !TEST_ptr(sctx = EVP_MD_CTX_new())
        || !TEST_ptr(vctx = EVP_MD_CTX_new()))
        goto err;

    /* Sign the first message, re-initialise with a NULL key, sign another */
    if (!TEST_int_eq(EVP_DigestSignInit_ex(sctx, NULL, NULL, lib_ctx, NULL,
                         key, NULL),
            1)
        || !TEST_int_eq(EVP_DigestSign(sctx, NULL, &sig1_len, test_msg, msg_len), 1)
        || !TEST_ptr(sig1 = OPENSSL_zalloc(sig1_len))
        || !TEST_int_eq(EVP_DigestSign(sctx, sig1, &sig1_len, test_msg, msg_len), 1)
        || !TEST_int_eq(EVP_DigestSignInit_ex(sctx, NULL, NULL, lib_ctx, NULL,
                            NULL, NULL),
            1)
        || !TEST_int_eq(EVP_DigestSign(sctx, NULL, &sig2_len,
                            other_msg, sizeof(other_msg)),
            1)
        || !TEST_ptr(sig2 = OPENSSL_zalloc(sig2_len))
        || !TEST_int_eq(EVP_DigestSign(sctx, sig2, &sig2_len,
                            other_msg, sizeof(other_msg)),
            1))
        goto err;

    /* Verify both, re-initialising the verify context with a NULL key */
    if (!TEST_int_eq(EVP_DigestVerifyInit_ex(vctx, NULL, NULL, lib_ctx, NULL,
                         key, NULL),
            1)
        || !TEST_int_eq(EVP_DigestVerify(vctx, sig1, sig1_len, test_msg, msg_len), 1)
        || !TEST_int_eq(EVP_DigestVerifyInit_ex(vctx, NULL, NULL, lib_ctx, NULL,
                            NULL, NULL),
            1)
        || !TEST_int_eq(EVP_DigestVerify(vctx, sig2, sig2_len,
                            other_msg, sizeof(other_msg)),
            1)
        /* and the second signature is not valid for the first message */
        || !TEST_int_eq(EVP_DigestVerifyInit_ex(vctx, NULL, NULL, lib_ctx, NULL,
                            NULL, NULL),
            1)
        || !TEST_int_ne(EVP_DigestVerify(vctx, sig2, sig2_len, test_msg, msg_len), 1))
        goto err;

    ret = 1;
err:
    EVP_PKEY_free(key);
    EVP_MD_CTX_free(sctx);
    EVP_MD_CTX_free(vctx);
    OPENSSL_free(sig1);
    OPENSSL_free(sig2);
    return ret;
}

/*
 * Apps and CMS ask the key for its default digest. Composite keys take no
 * explicit digest, so the key must report an empty mandatory digest (which
 * EVP turns into "UNDEF"), and the one-shot digest sign/verify API must work
 * with the NULL digest that results.
 */
static int rfc10073_composite_mandatory_digest_test(int tst_id)
{
    int ret = 0;
    const char *alg = rfc10073_composite_alg_names[tst_id];
    EVP_PKEY *key = NULL;
    EVP_MD_CTX *sctx = NULL, *vctx = NULL;
    char mdname[32] = "";
    uint8_t *sig = NULL;
    size_t sig_len = 0, msg_len = sizeof(test_msg) - 1;

    if (!TEST_ptr(key = do_gen_key(alg))
        || !TEST_int_eq(EVP_PKEY_get_default_digest_name(key, mdname,
                            sizeof(mdname)),
            2)
        || !TEST_str_eq(mdname, "UNDEF"))
        goto err;

    if (!TEST_ptr(sctx = EVP_MD_CTX_new())
        || !TEST_ptr(vctx = EVP_MD_CTX_new())
        || !TEST_int_eq(EVP_DigestSignInit_ex(sctx, NULL, NULL, lib_ctx, NULL,
                            key, NULL),
            1)
        || !TEST_int_eq(EVP_DigestSign(sctx, NULL, &sig_len, test_msg, msg_len), 1)
        || !TEST_ptr(sig = OPENSSL_zalloc(sig_len))
        || !TEST_int_eq(EVP_DigestSign(sctx, sig, &sig_len, test_msg, msg_len), 1)
        || !TEST_int_eq(EVP_DigestVerifyInit_ex(vctx, NULL, NULL, lib_ctx, NULL,
                            key, NULL),
            1)
        || !TEST_int_eq(EVP_DigestVerify(vctx, sig, sig_len, test_msg, msg_len), 1))
        goto err;

    ret = 1;
err:
    EVP_PKEY_free(key);
    EVP_MD_CTX_free(sctx);
    EVP_MD_CTX_free(vctx);
    OPENSSL_free(sig);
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

    /* DRBG round-trips for all algorithms */
    ADD_ALL_TESTS(rfc10073_composite_drbg_sign_verify_test, NUM_RFC10073_COMPOSITE_ALGS);
    ADD_TEST(rfc10073_composite_keygen_drbg_test);

    /* Negative tests */
    ADD_TEST(rfc10073_composite_cross_alg_mismatch_test);
    ADD_ALL_TESTS(rfc10073_composite_tampered_sig_test, NUM_RFC10073_COMPOSITE_ALGS);
    ADD_TEST(rfc10073_composite_rsa_size_downgrade_test);
    ADD_TEST(rfc10073_composite_ec_curve_downgrade_test);
    ADD_TEST(rfc10073_composite_oversized_mldsa_component_test);
    ADD_TEST(rfc10073_composite_spki_bad_unused_bits_test);
    ADD_ALL_TESTS(rfc10073_composite_strict_der_test, NUM_RFC10073_COMPOSITE_ALGS);
    ADD_ALL_TESTS(rfc10073_composite_wrong_classic_params_test,
        OSSL_NELEM(wrong_classic_cases));

    /* Streaming (sign/verify_message_update) tests */
    ADD_ALL_TESTS(rfc10073_composite_streaming_sign_verify_test, NUM_RFC10073_COMPOSITE_ALGS);
    ADD_ALL_TESTS(rfc10073_composite_streaming_tampered_sig_test, NUM_RFC10073_COMPOSITE_ALGS);

    /* Externally pre-computed PH(M) tests */
    ADD_ALL_TESTS(rfc10073_composite_external_prehash_test, NUM_RFC10073_COMPOSITE_ALGS);
    ADD_ALL_TESTS(rfc10073_composite_streaming_prehash_rejected_test,
        NUM_RFC10073_COMPOSITE_ALGS);

    /* Property query propagation */
    ADD_ALL_TESTS(rfc10073_composite_propq_test, NUM_RFC10073_COMPOSITE_ALGS);

    /* Decoding in a non-default library context */
    ADD_ALL_TESTS(rfc10073_composite_pkcs8_libctx_test, NUM_RFC10073_COMPOSITE_ALGS);

    /* Re-initialising a digest sign/verify context with a NULL key */
    ADD_ALL_TESTS(rfc10073_composite_digest_reinit_test, NUM_RFC10073_COMPOSITE_ALGS);

    /* Empty mandatory digest, as reported to apps and CMS */
    ADD_ALL_TESTS(rfc10073_composite_mandatory_digest_test, NUM_RFC10073_COMPOSITE_ALGS);

    return 1;
}

void cleanup_tests(void)
{
    OSSL_PROVIDER_unload(null_prov);
    OSSL_PROVIDER_unload(lib_prov);
    OSSL_LIB_CTX_free(lib_ctx);
}
