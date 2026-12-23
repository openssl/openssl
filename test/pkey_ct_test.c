/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

/*
 * End-to-end constant-time tests for private-key operations, run through the
 * EVP API on provider keys.  Covered so far: DH, DHX, ECDH, ECDSA, and SM2
 * signing, encryption and decryption.
 *
 * Two kinds of secret are marked with CONSTTIME_SECRET: the limbs of the
 * private key, after it has been loaded, and every byte the private DRBG
 * returns, so that nonces are secret from the moment they are drawn.  The
 * public DRBG is left alone.  SM2 encryption also marks the message.  When built with enable-ct-validation, any
 * branch or memory index derived from either makes Valgrind's memcheck exit
 * non-zero.  Outside a CT build the macros are no-ops and this is an
 * ordinary functional test.
 *
 * The length of the private key (its BIGNUM's top) is treated as public: it
 * is not marked.  For a key of the size of the group order it reveals
 * nothing in all but a negligible fraction of keys.
 *
 * The EC tests run each case twice: with the key as generated, and with
 * its private key set again with EC_KEY_set_private_key(), as
 * EVP_PKEY_fromdata() sets it.  That allocates it two limbs wider than
 * the group order, with the extra limbs zero.
 */

/* Low level APIs are deprecated for public use, but still ok for internal use */
#include "internal/deprecated.h"

#include <string.h>
#include <openssl/core_names.h>
#include <openssl/dh.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/provider.h>
#include <openssl/rand.h>
#include "crypto/bn.h"
#include "crypto/evp.h"
#include "internal/constant_time.h"
#include "internal/nelem.h"
#include "testutil.h"

static OSSL_LIB_CTX *libctx = NULL;
static OSSL_PROVIDER *fake_rand = NULL;
static int taint_rng = 0;

/* Real random bytes from the default library context, secret on request */
static int private_rng(unsigned char *out, size_t outlen,
    ossl_unused const char *name, ossl_unused EVP_RAND_CTX *ctx)
{
    if (RAND_priv_bytes_ex(NULL, out, outlen, 0) <= 0)
        return 0;
    if (taint_rng) {
        CONSTTIME_SECRET(out, outlen);
    }
    return 1;
}

static int public_rng(unsigned char *out, size_t outlen,
    ossl_unused const char *name, ossl_unused EVP_RAND_CTX *ctx)
{
    return RAND_bytes_ex(NULL, out, outlen, 0) > 0;
}

#if !defined(OPENSSL_NO_DH) || !defined(OPENSSL_NO_EC)
static void bn_secret(const BIGNUM *bn, int on)
{
    if (on) {
        CONSTTIME_SECRET(bn_get_words(bn), bn_get_dmax(bn) * sizeof(BN_ULONG));
    } else {
        CONSTTIME_DECLASSIFY(bn_get_words(bn),
            bn_get_dmax(bn) * sizeof(BN_ULONG));
    }
}

/* The private key held by the provider, not a legacy copy of it */
static const BIGNUM *priv_bn(const EVP_PKEY *pkey)
{
    switch (EVP_PKEY_get_base_id(pkey)) {
#ifndef OPENSSL_NO_DH
    case EVP_PKEY_DH:
    case EVP_PKEY_DHX:
        return DH_get0_priv_key(pkey->keydata);
#endif
#ifndef OPENSSL_NO_EC
    case EVP_PKEY_EC:
#ifndef OPENSSL_NO_SM2
    case EVP_PKEY_SM2:
#endif
        return EC_KEY_get0_private_key(pkey->keydata);
#endif
    }
    return NULL;
}

static void secrets_on(const EVP_PKEY *pkey)
{
    bn_secret(priv_bn(pkey), 1);
    taint_rng = 1;
}

static void secrets_off(const EVP_PKEY *pkey)
{
    taint_rng = 0;
    bn_secret(priv_bn(pkey), 0);
}

static EVP_PKEY *keygen(const char *alg, const OSSL_PARAM *gparams)
{
    EVP_PKEY_CTX *gctx = NULL;
    EVP_PKEY *pkey = NULL;

    if (!TEST_ptr(gctx = EVP_PKEY_CTX_new_from_name(libctx, alg, NULL))
        || !TEST_int_gt(EVP_PKEY_keygen_init(gctx), 0)
        || !TEST_int_gt(EVP_PKEY_CTX_set_params(gctx, gparams), 0)
        || !TEST_int_gt(EVP_PKEY_keygen(gctx, &pkey), 0)
        || !TEST_ptr(priv_bn(pkey))) {
        EVP_PKEY_free(pkey);
        pkey = NULL;
    }
    EVP_PKEY_CTX_free(gctx);
    return pkey;
}

#ifndef OPENSSL_NO_EC
/*
 * Set the private key of |pkey| again with EC_KEY_set_private_key(), as
 * EVP_PKEY_fromdata() does.  That allocates it two limbs wider than the
 * group order, so that BIGNUM arithmetic on it never has to reallocate.
 */
static int import_private_key(EVP_PKEY *pkey)
{
    EC_KEY *ec = pkey->keydata;
    int dmax = bn_get_dmax(EC_KEY_get0_private_key(ec));
    BIGNUM *priv = BN_dup(EC_KEY_get0_private_key(ec));
    int ret = TEST_ptr(priv)
        && TEST_true(EC_KEY_set_private_key(ec, priv))
        && TEST_int_gt(bn_get_dmax(EC_KEY_get0_private_key(ec)), dmax);

    BN_free(priv);
    return ret;
}
#endif

/*
 * Derive with |pkey| secret against |peer|, and compare with the publicly
 * computed derivation in the other direction.  |params|, if not NULL, are
 * set on both.
 */
static int derive_check(EVP_PKEY *pkey, EVP_PKEY *peer,
    const OSSL_PARAM *params)
{
    EVP_PKEY_CTX *ctx = NULL, *pctx = NULL;
    unsigned char out[512], expect[512];
    size_t outlen = sizeof(out), expectlen = sizeof(expect);
    int ok, ret = 0;

    if (!TEST_ptr(ctx = EVP_PKEY_CTX_new_from_pkey(libctx, pkey, NULL))
        || !TEST_int_gt(EVP_PKEY_derive_init(ctx), 0)
        || !TEST_int_gt(EVP_PKEY_derive_set_peer(ctx, peer), 0)
        || (params != NULL
            && !TEST_int_gt(EVP_PKEY_CTX_set_params(ctx, params), 0))
        || !TEST_ptr(pctx = EVP_PKEY_CTX_new_from_pkey(libctx, peer, NULL))
        || !TEST_int_gt(EVP_PKEY_derive_init(pctx), 0)
        || !TEST_int_gt(EVP_PKEY_derive_set_peer(pctx, pkey), 0)
        || (params != NULL
            && !TEST_int_gt(EVP_PKEY_CTX_set_params(pctx, params), 0))
        || !TEST_int_gt(EVP_PKEY_derive(pctx, expect, &expectlen), 0))
        goto err;

    secrets_on(pkey);
    ok = EVP_PKEY_derive(ctx, out, &outlen);
    secrets_off(pkey);
    CONSTTIME_DECLASSIFY(&outlen, sizeof(outlen));
    CONSTTIME_DECLASSIFY(out, outlen);

    if (!TEST_int_gt(ok, 0)
        || !TEST_mem_eq(out, outlen, expect, expectlen))
        goto err;

    ret = 1;
err:
    EVP_PKEY_CTX_free(pctx);
    EVP_PKEY_CTX_free(ctx);
    return ret;
}

#ifndef OPENSSL_NO_DH
static const struct {
    const char *alg, *group;
    int kdf;
} dh_tests[] = {
    { "DH", "ffdhe2048", 0 },
    { "DH", "modp_2048", 0 },
    { "DHX", "dh_2048_224", 0 },
    { "DHX", "dh_2048_224", 1 },
};

static int test_dh(int idx)
{
    OSSL_PARAM gparams[2], params[6], *p = params;
    unsigned int pad = 1;
    size_t outlen = 32;
    EVP_PKEY *pkey = NULL, *peer = NULL;
    int ret = 0;

    gparams[0] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME,
        (char *)dh_tests[idx].group, 0);
    gparams[1] = OSSL_PARAM_construct_end();

    /* Unpadded output strips leading zero bytes, so it is not constant time */
    *p++ = OSSL_PARAM_construct_uint(OSSL_EXCHANGE_PARAM_PAD, &pad);
    if (dh_tests[idx].kdf) {
        *p++ = OSSL_PARAM_construct_utf8_string(OSSL_EXCHANGE_PARAM_KDF_TYPE,
            OSSL_KDF_NAME_X942KDF_ASN1, 0);
        *p++ = OSSL_PARAM_construct_utf8_string(OSSL_EXCHANGE_PARAM_KDF_DIGEST,
            "SHA256", 0);
        *p++ = OSSL_PARAM_construct_size_t(OSSL_EXCHANGE_PARAM_KDF_OUTLEN,
            &outlen);
        *p++ = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_CEK_ALG,
            "id-aes256-wrap", 0);
    }
    *p = OSSL_PARAM_construct_end();

    if (!TEST_ptr(pkey = keygen(dh_tests[idx].alg, gparams))
        || !TEST_ptr(peer = keygen(dh_tests[idx].alg, gparams))
        || !TEST_true(derive_check(pkey, peer, params)))
        TEST_info("%s %s%s", dh_tests[idx].alg, dh_tests[idx].group,
            dh_tests[idx].kdf ? " with X9.42 KDF" : "");
    else
        ret = 1;
    EVP_PKEY_free(pkey);
    EVP_PKEY_free(peer);
    return ret;
}
#endif

#ifndef OPENSSL_NO_EC
/*
 * The NIST curves and SM2 have their own implementations on some targets.
 * The rest use the generic ladder: P-192 with plain coordinates when built
 * without assembly, the others in Montgomery form.  brainpoolP512r1 is
 * there for its full-width 512-bit modulus.
 */
static const struct {
    const char *curve;
    int cofactor_mode;
} ecdh_tests[] = {
    { "P-192", 0 },
    { "P-224", 0 },
    { "P-256", 0 },
    { "P-384", 0 },
    { "P-521", 0 },
    { "secp256k1", 0 },
    { "brainpoolP256r1", 0 },
    { "brainpoolP512r1", 0 },
#ifndef OPENSSL_NO_SM2
    { "SM2", 0 },
#endif
    { "secp128r2", 1 },
};

static int test_ecdh(int idx)
{
    OSSL_PARAM gparams[2];
    int imported = idx % 2;
    int cofactor_mode;
    EVP_PKEY *pkey = NULL, *peer = NULL;
    int ret = 0;

    idx /= 2;
    cofactor_mode = ecdh_tests[idx].cofactor_mode;
    gparams[0] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME,
        (char *)ecdh_tests[idx].curve, 0);
    gparams[1] = OSSL_PARAM_construct_end();

    /* Cofactor mode only has an effect on a curve whose cofactor is not 1 */
    if (!TEST_ptr(pkey = keygen("EC", gparams))
        || !TEST_ptr(peer = keygen("EC", gparams))
        || (imported && !import_private_key(pkey))
        || !TEST_true(EVP_PKEY_set_int_param(pkey,
            OSSL_PKEY_PARAM_USE_COFACTOR_ECDH, cofactor_mode))
        || !TEST_true(EVP_PKEY_set_int_param(peer,
            OSSL_PKEY_PARAM_USE_COFACTOR_ECDH, cofactor_mode))
        || !TEST_true(derive_check(pkey, peer, NULL)))
        TEST_info("ECDH %s%s with %s key", ecdh_tests[idx].curve,
            cofactor_mode ? " in cofactor mode" : "",
            imported ? "an imported" : "a generated");
    else
        ret = 1;
    EVP_PKEY_free(pkey);
    EVP_PKEY_free(peer);
    return ret;
}

/*
 * The curves of the ECDH test, apart from SM2, whose signature scheme is
 * separate, and the cofactor-mode case.  Each is signed with a random nonce
 * and with an RFC 6979 deterministic one, with a generated and an imported
 * key.
 */
static const char *ecdsa_curves[] = {
    "P-192",
    "P-224",
    "P-256",
    "P-384",
    "P-521",
    "secp256k1",
    "brainpoolP256r1",
    "brainpoolP512r1",
};

static int test_ecdsa(int idx)
{
    const char *curve = ecdsa_curves[idx / 4];
    unsigned int nonce_type = idx % 2;
    int imported = (idx / 2) % 2;
    static const unsigned char dgst[32] = {
        0x5e, 0x88, 0x48, 0x98, 0xda, 0x28, 0x04, 0x71,
        0x51, 0xd0, 0xe5, 0x6f, 0x8d, 0xc6, 0x29, 0x27,
        0x73, 0x60, 0x3d, 0x0d, 0x6a, 0xab, 0xbd, 0xd6,
        0x2a, 0x11, 0xef, 0x72, 0x1d, 0x15, 0x42, 0xd8
    };
    OSSL_PARAM gparams[2], params[2];
    unsigned char sig[256];
    size_t siglen = sizeof(sig);
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *ctx = NULL, *vctx = NULL;
    int ok, ret = 0;

    gparams[0] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME,
        (char *)curve, 0);
    gparams[1] = OSSL_PARAM_construct_end();
    params[0] = OSSL_PARAM_construct_uint(OSSL_SIGNATURE_PARAM_NONCE_TYPE,
        &nonce_type);
    params[1] = OSSL_PARAM_construct_end();

    if (!TEST_ptr(pkey = keygen("EC", gparams))
        || (imported && !import_private_key(pkey))
        || !TEST_ptr(ctx = EVP_PKEY_CTX_new_from_pkey(libctx, pkey, NULL))
        || !TEST_int_gt(EVP_PKEY_sign_init(ctx), 0)
        || !TEST_int_gt(EVP_PKEY_CTX_set_signature_md(ctx, EVP_sha256()), 0)
        || !TEST_int_gt(EVP_PKEY_CTX_set_params(ctx, params), 0))
        goto err;

    secrets_on(pkey);
    ok = EVP_PKEY_sign(ctx, sig, &siglen, dgst, sizeof(dgst));
    secrets_off(pkey);
    CONSTTIME_DECLASSIFY(&ok, sizeof(ok));
    CONSTTIME_DECLASSIFY(&siglen, sizeof(siglen));
    CONSTTIME_DECLASSIFY(sig, siglen);

    if (!TEST_int_gt(ok, 0)
        || !TEST_ptr(vctx = EVP_PKEY_CTX_new_from_pkey(libctx, pkey, NULL))
        || !TEST_int_gt(EVP_PKEY_verify_init(vctx), 0)
        || !TEST_int_gt(EVP_PKEY_CTX_set_signature_md(vctx, EVP_sha256()), 0)
        || !TEST_int_gt(EVP_PKEY_verify(vctx, sig, siglen, dgst, sizeof(dgst)),
            0))
        goto err;
    ret = 1;
err:
    if (!ret)
        TEST_info("ECDSA %s with %s nonce and %s key", curve,
            nonce_type ? "a deterministic" : "a random",
            imported ? "an imported" : "a generated");
    EVP_PKEY_CTX_free(vctx);
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    return ret;
}

#ifndef OPENSSL_NO_SM2
static const unsigned char sm2_dgst[32] = {
    0x66, 0xc7, 0xf0, 0xf4, 0x62, 0xee, 0xed, 0xd9,
    0xd1, 0xf2, 0xd4, 0x6b, 0xdc, 0x10, 0xe4, 0xe2,
    0x41, 0x67, 0xc4, 0x87, 0x5c, 0xf2, 0xf7, 0xa2,
    0x29, 0x7d, 0xa0, 0x2b, 0x8f, 0x4b, 0xa8, 0xe0
};

static EVP_PKEY *sm2_keygen(int imported)
{
    OSSL_PARAM gparams[2];
    EVP_PKEY *pkey;

    gparams[0] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME,
        "SM2", 0);
    gparams[1] = OSSL_PARAM_construct_end();
    if ((pkey = keygen("SM2", gparams)) != NULL
        && imported && !import_private_key(pkey)) {
        EVP_PKEY_free(pkey);
        pkey = NULL;
    }
    return pkey;
}

/*
 * SM2 signing has a random nonce only.  |idx| is 1 for an imported key.  Sign
 * several times: some of the nonce's handling depends on the value drawn,
 * such as whether r + k carries past the order's width.
 */
#define SM2_SIGNATURES 8

static int test_sm2_sign(int idx)
{
    unsigned char sig[256];
    size_t siglen;
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *ctx = NULL, *vctx = NULL;
    int i, ok, ret = 0;

    if (!TEST_ptr(pkey = sm2_keygen(idx))
        || !TEST_ptr(ctx = EVP_PKEY_CTX_new_from_pkey(libctx, pkey, NULL))
        || !TEST_int_gt(EVP_PKEY_sign_init(ctx), 0)
        || !TEST_ptr(vctx = EVP_PKEY_CTX_new_from_pkey(libctx, pkey, NULL))
        || !TEST_int_gt(EVP_PKEY_verify_init(vctx), 0))
        goto err;

    for (i = 0; i < SM2_SIGNATURES; i++) {
        siglen = sizeof(sig);
        secrets_on(pkey);
        ok = EVP_PKEY_sign(ctx, sig, &siglen, sm2_dgst, sizeof(sm2_dgst));
        secrets_off(pkey);
        CONSTTIME_DECLASSIFY(&ok, sizeof(ok));
        CONSTTIME_DECLASSIFY(&siglen, sizeof(siglen));
        CONSTTIME_DECLASSIFY(sig, siglen);

        if (!TEST_int_gt(ok, 0)
            || !TEST_int_gt(EVP_PKEY_verify(vctx, sig, siglen, sm2_dgst,
                                sizeof(sm2_dgst)),
                0))
            goto err;
    }
    ret = 1;
err:
    if (!ret)
        TEST_info("SM2 signing with %s key", idx ? "an imported" : "a generated");
    EVP_PKEY_CTX_free(vctx);
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    return ret;
}

/*
 * Encrypt and decrypt a message with SM2.  In encryption the secrets are the
 * nonce and the message, in decryption the private key; the other direction
 * runs publicly and checks the result.  idx % 2 is 1 to decrypt in secret,
 * idx / 2 for an imported key.
 */
static int test_sm2_crypt(int idx)
{
    int secret_decrypt = idx % 2;
    int imported = idx / 2;
    unsigned char ct[256], msg[sizeof(sm2_dgst)], pt[sizeof(sm2_dgst)];
    size_t ctlen = sizeof(ct), ptlen = sizeof(pt);
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *ectx = NULL, *dctx = NULL;
    int ok, ret = 0;

    if (!TEST_ptr(pkey = sm2_keygen(imported))
        || !TEST_ptr(ectx = EVP_PKEY_CTX_new_from_pkey(libctx, pkey, NULL))
        || !TEST_int_gt(EVP_PKEY_encrypt_init(ectx), 0)
        || !TEST_ptr(dctx = EVP_PKEY_CTX_new_from_pkey(libctx, pkey, NULL))
        || !TEST_int_gt(EVP_PKEY_decrypt_init(dctx), 0))
        goto err;

    memcpy(msg, sm2_dgst, sizeof(msg));
    if (!secret_decrypt) {
        secrets_on(pkey);
        CONSTTIME_SECRET(msg, sizeof(msg));
    }
    ok = EVP_PKEY_encrypt(ectx, ct, &ctlen, msg, sizeof(msg));
    if (!secret_decrypt) {
        CONSTTIME_DECLASSIFY(msg, sizeof(msg));
        secrets_off(pkey);
    }
    CONSTTIME_DECLASSIFY(&ok, sizeof(ok));
    CONSTTIME_DECLASSIFY(&ctlen, sizeof(ctlen));
    CONSTTIME_DECLASSIFY(ct, ctlen);
    if (!TEST_int_gt(ok, 0))
        goto err;

    if (secret_decrypt)
        secrets_on(pkey);
    ok = EVP_PKEY_decrypt(dctx, pt, &ptlen, ct, ctlen);
    if (secret_decrypt)
        secrets_off(pkey);
    CONSTTIME_DECLASSIFY(&ok, sizeof(ok));
    CONSTTIME_DECLASSIFY(&ptlen, sizeof(ptlen));
    CONSTTIME_DECLASSIFY(pt, ptlen);
    if (!TEST_int_gt(ok, 0)
        || !TEST_mem_eq(pt, ptlen, sm2_dgst, sizeof(sm2_dgst)))
        goto err;
    ret = 1;
err:
    if (!ret)
        TEST_info("SM2 %s with %s key",
            secret_decrypt ? "decryption" : "encryption",
            imported ? "an imported" : "a generated");
    EVP_PKEY_CTX_free(dctx);
    EVP_PKEY_CTX_free(ectx);
    EVP_PKEY_free(pkey);
    return ret;
}
#endif
#endif
#endif

int setup_tests(void)
{
    if (!TEST_ptr(libctx = OSSL_LIB_CTX_new())
        || !TEST_ptr(fake_rand = fake_rand_start(libctx)))
        return 0;
    fake_rand_set_callback(RAND_get0_private(libctx), private_rng);
    fake_rand_set_callback(RAND_get0_public(libctx), public_rng);

#ifndef OPENSSL_NO_DH
    ADD_ALL_TESTS(test_dh, (int)OSSL_NELEM(dh_tests));
#endif
#ifndef OPENSSL_NO_EC
    ADD_ALL_TESTS(test_ecdh, 2 * (int)OSSL_NELEM(ecdh_tests));
    ADD_ALL_TESTS(test_ecdsa, 4 * (int)OSSL_NELEM(ecdsa_curves));
#ifndef OPENSSL_NO_SM2
    ADD_ALL_TESTS(test_sm2_sign, 2);
    ADD_ALL_TESTS(test_sm2_crypt, 4);
#endif
#endif
    return 1;
}

void cleanup_tests(void)
{
    fake_rand_finish(fake_rand);
    OSSL_LIB_CTX_free(libctx);
}
