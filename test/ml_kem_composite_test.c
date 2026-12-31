/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include <string.h>
#include <openssl/core_names.h>
#include <openssl/decoder.h>
#include <openssl/encoder.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/provider.h>
#include "crypto/evp.h"
#include "internal/nelem.h"
#include "testutil.h"

typedef enum OPTION_choice {
    OPT_ERR = -1,
    OPT_EOF = 0,
    OPT_CONFIG_FILE,
    OPT_TEST_ENUM
} OPTION_CHOICE;

#define ML_KEM_768_PK_LEN 1184
#define ML_KEM_768_CT_LEN 1088
#define ML_KEM_SEED_LEN 64
#define SS_LEN 32

static OSSL_LIB_CTX *lib_ctx = NULL;
static OSSL_PROVIDER *null_prov = NULL;
static OSSL_PROVIDER *lib_prov = NULL;
static int is_fips = 0;

static const char *ml_kem_composite_alg_names[] = {
    "ML-KEM-768-RSA2048-SHA3-256",
    "ML-KEM-768-RSA3072-SHA3-256",
    "ML-KEM-768-RSA4096-SHA3-256",
#if !defined(OPENSSL_NO_ECX)
    "ML-KEM-768-X25519-SHA3-256",
#endif /* !defined(OPENSSL_NO_ECX) */
    "ML-KEM-768-ECDH-P256-SHA3-256",
    "ML-KEM-768-ECDH-P384-SHA3-256",
    "ML-KEM-768-ECDH-brainpoolP256r1-SHA3-256",
    "ML-KEM-1024-RSA3072-SHA3-256",
    "ML-KEM-1024-ECDH-P384-SHA3-256",
    "ML-KEM-1024-ECDH-brainpoolP384r1-SHA3-256",
#if !defined(OPENSSL_NO_ECX)
    "ML-KEM-1024-X448-SHA3-256",
#endif /* !defined(OPENSSL_NO_ECX) */
    "ML-KEM-1024-ECDH-P521-SHA3-256",
};

#define NUM_ML_KEM_COMPOSITE_ALGS OSSL_NELEM(ml_kem_composite_alg_names)

/* The brainpool variants are not in the FIPS provider */
static int alg_unavailable(const char *alg)
{
    return is_fips && strstr(alg, "brainpool") != NULL;
}

static EVP_PKEY *do_gen_key(const char *alg)
{
    EVP_PKEY *pkey = NULL;

    if (!TEST_ptr(pkey = EVP_PKEY_Q_keygen(lib_ctx, NULL, alg)))
        TEST_info("algorithm %s", alg);
    return pkey;
}

static EVP_PKEY *do_fromdata(const char *alg, const char *pname,
    unsigned char *buf, size_t len)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(lib_ctx, alg, NULL);
    EVP_PKEY *pkey = NULL;
    OSSL_PARAM params[2];
    int selection = strcmp(pname, OSSL_PKEY_PARAM_PRIV_KEY) == 0
        ? EVP_PKEY_KEYPAIR
        : EVP_PKEY_PUBLIC_KEY;

    params[0] = OSSL_PARAM_construct_octet_string(pname, buf, len);
    params[1] = OSSL_PARAM_construct_end();
    if (!TEST_ptr(ctx)
        || !TEST_int_eq(EVP_PKEY_fromdata_init(ctx), 1)
        || EVP_PKEY_fromdata(ctx, &pkey, selection, params) <= 0)
        pkey = NULL;
    EVP_PKEY_CTX_free(ctx);
    return pkey;
}

static unsigned char *get_raw(const EVP_PKEY *pkey, const char *pname, size_t *len)
{
    unsigned char *buf = NULL;

    if (!TEST_true(EVP_PKEY_get_octet_string_param(pkey, pname, NULL, 0, len))
        || !TEST_ptr(buf = OPENSSL_malloc(*len + 1))
        || !TEST_true(EVP_PKEY_get_octet_string_param(pkey, pname, buf, *len, len))) {
        OPENSSL_free(buf);
        return NULL;
    }
    return buf;
}

static unsigned char *do_encap(EVP_PKEY *pkey, size_t *ct_len, unsigned char *ss)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(lib_ctx, pkey, NULL);
    unsigned char *ct = NULL;
    size_t ss_len = 0, small;

    if (!TEST_ptr(ctx)
        || !TEST_int_eq(EVP_PKEY_encapsulate_init(ctx, NULL), 1)
        || !TEST_int_eq(EVP_PKEY_encapsulate(ctx, NULL, ct_len, NULL, &ss_len), 1)
        || !TEST_size_t_eq(ss_len, SS_LEN)
        || !TEST_int_eq(EVP_PKEY_get_size(pkey), (int)*ct_len)
        || !TEST_ptr(ct = OPENSSL_malloc(*ct_len)))
        goto err;

    /* Both output buffers must be large enough */
    small = *ct_len - 1;
    if (!TEST_int_le(EVP_PKEY_encapsulate(ctx, ct, &small, ss, &ss_len), 0))
        goto err;
    small = SS_LEN - 1;
    if (!TEST_int_le(EVP_PKEY_encapsulate(ctx, ct, ct_len, ss, &small), 0)
        || !TEST_int_eq(EVP_PKEY_encapsulate(ctx, ct, ct_len, ss, &ss_len), 1))
        goto err;
    EVP_PKEY_CTX_free(ctx);
    return ct;
err:
    OPENSSL_free(ct);
    EVP_PKEY_CTX_free(ctx);
    return NULL;
}

static int do_decap(EVP_PKEY *pkey, const unsigned char *ct, size_t ct_len,
    unsigned char *ss)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(lib_ctx, pkey, NULL);
    size_t ss_len = SS_LEN;
    int ret = ctx != NULL
        && EVP_PKEY_decapsulate_init(ctx, NULL) > 0
        && EVP_PKEY_decapsulate(ctx, ss, &ss_len, ct, ct_len) > 0
        && ss_len == SS_LEN;

    EVP_PKEY_CTX_free(ctx);
    return ret;
}

/* Encapsulate to |pub| and check that |priv| recovers the shared secret */
static int do_encap_decap(EVP_PKEY *pub, EVP_PKEY *priv)
{
    unsigned char ss1[SS_LEN], ss2[SS_LEN], *ct;
    size_t ct_len = 0;
    int ret;

    ret = TEST_ptr(ct = do_encap(pub, &ct_len, ss1))
        && TEST_true(do_decap(priv, ct, ct_len, ss2))
        && TEST_mem_eq(ss1, sizeof(ss1), ss2, sizeof(ss2));
    OPENSSL_free(ct);
    return ret;
}

static int ml_kem_composite_encap_decap_test(int tst_id)
{
    const char *alg = ml_kem_composite_alg_names[tst_id];
    EVP_PKEY *key1 = NULL, *key2 = NULL, *dup = NULL;
    EVP_PKEY_CTX *ctx = NULL;
    int ret = 0;

    if (alg_unavailable(alg))
        return TEST_skip("%s is not available", alg);

    if (!TEST_ptr(key1 = do_gen_key(alg))
        || !TEST_ptr(key2 = do_gen_key(alg))
        || !TEST_int_eq(EVP_PKEY_eq(key1, key2), 0)
        || !TEST_ptr(dup = EVP_PKEY_dup(key1))
        || !TEST_int_eq(EVP_PKEY_eq(key1, dup), 1)
        || !TEST_ptr(ctx = EVP_PKEY_CTX_new_from_pkey(lib_ctx, key1, NULL))
        || !TEST_int_eq(EVP_PKEY_check(ctx), 1)
        || !TEST_int_gt(EVP_PKEY_get_bits(key1), 0)
        || !TEST_int_ge(EVP_PKEY_get_security_bits(key1), 112)
        || !do_encap_decap(key1, key1)
        || !do_encap_decap(key1, dup))
        goto end;
    ret = 1;
end:
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(key1);
    EVP_PKEY_free(key2);
    EVP_PKEY_free(dup);
    return ret;
}

/* A modified ciphertext must fail or give another shared secret */
static int ml_kem_composite_tampered_ct_test(int tst_id)
{
    const char *alg = ml_kem_composite_alg_names[tst_id];
    EVP_PKEY *key = NULL;
    unsigned char ss1[SS_LEN], ss2[SS_LEN], *ct = NULL;
    size_t i, ct_len = 0, offs[3];
    int ret = 0;

    if (alg_unavailable(alg))
        return TEST_skip("%s is not available", alg);

    if (!TEST_ptr(key = do_gen_key(alg))
        || !TEST_ptr(ct = do_encap(key, &ct_len, ss1)))
        goto end;

    offs[0] = 0; /* ML-KEM ciphertext */
    offs[1] = strstr(alg, "ML-KEM-768") != NULL ? ML_KEM_768_CT_LEN : 1568;
    offs[2] = ct_len - 2; /* within the traditional ciphertext */
    for (i = 0; i < OSSL_NELEM(offs); i++) {
        ct[offs[i]] ^= 1;
        if (do_decap(key, ct, ct_len, ss2)
            && !TEST_mem_ne(ss1, sizeof(ss1), ss2, sizeof(ss2)))
            goto end;
        ct[offs[i]] ^= 1;
    }
    if (!TEST_false(do_decap(key, ct, ct_len - 1, ss2))
        || !TEST_true(do_decap(key, ct, ct_len, ss2))
        || !TEST_mem_eq(ss1, sizeof(ss1), ss2, sizeof(ss2)))
        goto end;
    ret = 1;
end:
    OPENSSL_free(ct);
    EVP_PKEY_free(key);
    return ret;
}

/* Keys survive export and import, and only in their exact encoding */
static int ml_kem_composite_fromdata_test(int tst_id)
{
    const char *alg = ml_kem_composite_alg_names[tst_id];
    EVP_PKEY *key = NULL, *pub = NULL, *priv = NULL, *bad = NULL;
    unsigned char *pubenc = NULL, *privenc = NULL;
    size_t pub_len = 0, priv_len = 0;
    int ret = 0;

    if (alg_unavailable(alg))
        return TEST_skip("%s is not available", alg);

    if (!TEST_ptr(key = do_gen_key(alg))
        || !TEST_ptr(pubenc = get_raw(key, OSSL_PKEY_PARAM_PUB_KEY, &pub_len))
        || !TEST_ptr(privenc = get_raw(key, OSSL_PKEY_PARAM_PRIV_KEY, &priv_len))
        || !TEST_ptr(pub = do_fromdata(alg, OSSL_PKEY_PARAM_PUB_KEY, pubenc, pub_len))
        || !TEST_ptr(priv = do_fromdata(alg, OSSL_PKEY_PARAM_PRIV_KEY, privenc, priv_len))
        || !TEST_int_eq(EVP_PKEY_eq(pub, priv), 1)
        || !do_encap_decap(pub, priv))
        goto end;

    /* A public key cannot decapsulate */
    if (!TEST_false(do_decap(pub, pubenc, pub_len, pubenc)))
        goto end;

    pubenc[pub_len] = 0;
    privenc[priv_len] = 0;
    if (!TEST_ptr_null(bad = do_fromdata(alg, OSSL_PKEY_PARAM_PUB_KEY, pubenc, pub_len + 1))
        || !TEST_ptr_null(bad = do_fromdata(alg, OSSL_PKEY_PARAM_PUB_KEY, pubenc, pub_len - 1))
        || !TEST_ptr_null(bad = do_fromdata(alg, OSSL_PKEY_PARAM_PRIV_KEY, privenc, priv_len + 1))
        || !TEST_ptr_null(bad = do_fromdata(alg, OSSL_PKEY_PARAM_PRIV_KEY, privenc, priv_len - 1))
        || !TEST_ptr_null(bad = do_fromdata(alg, OSSL_PKEY_PARAM_PRIV_KEY, privenc, ML_KEM_SEED_LEN)))
        goto end;
    ret = 1;
end:
    OPENSSL_free(pubenc);
    OPENSSL_clear_free(privenc, priv_len);
    EVP_PKEY_free(key);
    EVP_PKEY_free(pub);
    EVP_PKEY_free(priv);
    EVP_PKEY_free(bad);
    return ret;
}

/* A classic component of the wrong size, curve or type must be rejected */
static const struct {
    const char *alg;
    const char *other;
} wrong_classic_cases[] = {
    { "ML-KEM-768-RSA2048-SHA3-256", "ML-KEM-768-RSA3072-SHA3-256" },
    { "ML-KEM-768-RSA4096-SHA3-256", "ML-KEM-768-RSA2048-SHA3-256" },
    { "ML-KEM-768-ECDH-P256-SHA3-256", "ML-KEM-768-ECDH-P384-SHA3-256" },
    { "ML-KEM-768-ECDH-P256-SHA3-256", "ML-KEM-768-ECDH-brainpoolP256r1-SHA3-256" },
    { "ML-KEM-1024-ECDH-P384-SHA3-256", "ML-KEM-1024-ECDH-brainpoolP384r1-SHA3-256" },
    { "ML-KEM-1024-ECDH-P521-SHA3-256", "ML-KEM-1024-RSA3072-SHA3-256" }
};

static int ml_kem_composite_wrong_classic_test(int tst_id)
{
    const char *alg = wrong_classic_cases[tst_id].alg;
    const char *other = wrong_classic_cases[tst_id].other;
    EVP_PKEY *key = NULL, *bad = NULL;
    unsigned char *pubenc = NULL, *privenc = NULL;
    size_t pub_len = 0, priv_len = 0;
    int ret = 0;

    if (alg_unavailable(other))
        return TEST_skip("%s is not available", other);

    if (TEST_ptr(key = do_gen_key(other))
        && TEST_ptr(pubenc = get_raw(key, OSSL_PKEY_PARAM_PUB_KEY, &pub_len))
        && TEST_ptr(privenc = get_raw(key, OSSL_PKEY_PARAM_PRIV_KEY, &priv_len))
        && TEST_ptr_null(bad = do_fromdata(alg, OSSL_PKEY_PARAM_PUB_KEY, pubenc, pub_len))
        && TEST_ptr_null(bad = do_fromdata(alg, OSSL_PKEY_PARAM_PRIV_KEY, privenc, priv_len)))
        ret = 1;
    OPENSSL_free(pubenc);
    OPENSSL_clear_free(privenc, priv_len);
    EVP_PKEY_free(key);
    EVP_PKEY_free(bad);
    return ret;
}

/* Only uncompressed points and ECPrivateKeys with a valid scalar are accepted */
static int ml_kem_composite_ec_encoding_test(void)
{
    const char *alg = "ML-KEM-768-ECDH-P256-SHA3-256";
    /* [1] { BIT STRING } holding an uncompressed P-256 point */
    static const unsigned char pub_hdr[] = { 0xa1, 0x44, 0x03, 0x42, 0x00 };
    EVP_PKEY *key = NULL, *bad = NULL;
    unsigned char *pubenc = NULL, *privenc = NULL, *point, *scalar;
    unsigned char buf[256];
    size_t pub_len = 0, priv_len = 0, len;
    int ret = 0;

    if (!TEST_ptr(key = do_gen_key(alg))
        || !TEST_ptr(pubenc = get_raw(key, OSSL_PKEY_PARAM_PUB_KEY, &pub_len))
        || !TEST_ptr(privenc = get_raw(key, OSSL_PKEY_PARAM_PRIV_KEY, &priv_len)))
        goto end;
    point = pubenc + ML_KEM_768_PK_LEN;

    /* ECPrivateKey with the optional publicKey field */
    len = priv_len;
    memcpy(buf, privenc, len);
    memcpy(buf + len, pub_hdr, sizeof(pub_hdr));
    len += sizeof(pub_hdr);
    memcpy(buf + len, point, 65);
    len += 65;
    buf[ML_KEM_SEED_LEN + 1] += sizeof(pub_hdr) + 65;
    if (!TEST_ptr_null(bad = do_fromdata(alg, OSSL_PKEY_PARAM_PRIV_KEY, buf, len)))
        goto end;

    /* Hybrid and compressed forms of the point */
    point[0] = 0x06 | (point[64] & 1);
    if (!TEST_ptr_null(bad = do_fromdata(alg, OSSL_PKEY_PARAM_PUB_KEY, pubenc, pub_len)))
        goto end;
    point[0] = 0x02 | (point[64] & 1);
    if (!TEST_ptr_null(bad = do_fromdata(alg, OSSL_PKEY_PARAM_PUB_KEY, pubenc, pub_len - 32)))
        goto end;
    /* Point that is not on the curve */
    point[0] = 0x04;
    point[64] ^= 1;
    if (!TEST_ptr_null(bad = do_fromdata(alg, OSSL_PKEY_PARAM_PUB_KEY, pubenc, pub_len)))
        goto end;

    /* Scalars outside [1, n-1] */
    scalar = privenc + ML_KEM_SEED_LEN + 7;
    memset(scalar, 0, 32);
    if (!TEST_ptr_null(bad = do_fromdata(alg, OSSL_PKEY_PARAM_PRIV_KEY, privenc, priv_len)))
        goto end;
    memset(scalar, 0xff, 32);
    if (!TEST_ptr_null(bad = do_fromdata(alg, OSSL_PKEY_PARAM_PRIV_KEY, privenc, priv_len)))
        goto end;
    ret = 1;
end:
    OPENSSL_free(pubenc);
    OPENSSL_clear_free(privenc, priv_len);
    EVP_PKEY_free(key);
    EVP_PKEY_free(bad);
    return ret;
}

/* Only version 0 (two-prime) RSAPrivateKeys are accepted */
static int ml_kem_composite_rsa_version_test(void)
{
    const char *alg = "ML-KEM-768-RSA2048-SHA3-256";
    EVP_PKEY *key = NULL, *bad = NULL;
    unsigned char *privenc = NULL;
    size_t priv_len = 0;
    int ret = 0;

    if (!TEST_ptr(key = do_gen_key(alg))
        || !TEST_ptr(privenc = get_raw(key, OSSL_PKEY_PARAM_PRIV_KEY, &priv_len)))
        goto end;
    /* SEQUENCE header of 4 bytes, then INTEGER 0 */
    if (!TEST_uchar_eq(privenc[ML_KEM_SEED_LEN + 6], 0))
        goto end;
    privenc[ML_KEM_SEED_LEN + 6] = 1;
    ret = TEST_ptr_null(bad = do_fromdata(alg, OSSL_PKEY_PARAM_PRIV_KEY, privenc, priv_len));
end:
    OPENSSL_clear_free(privenc, priv_len);
    EVP_PKEY_free(key);
    EVP_PKEY_free(bad);
    return ret;
}

/* PKCS#8 and SubjectPublicKeyInfo in a non-default library context */
static int ml_kem_composite_libctx_codec_test(int tst_id)
{
    const char *alg = ml_kem_composite_alg_names[tst_id];
    static const struct {
        const char *structure;
        int selection;
    } forms[] = {
        { "PrivateKeyInfo", EVP_PKEY_KEYPAIR },
        { "SubjectPublicKeyInfo", EVP_PKEY_PUBLIC_KEY }
    };
    EVP_PKEY *key = NULL, *dec[2] = { NULL, NULL };
    OSSL_ENCODER_CTX *ectx = NULL;
    OSSL_DECODER_CTX *dctx = NULL;
    unsigned char *der = NULL;
    const unsigned char *p;
    size_t i, der_len;
    int ret = 0;

    if (alg_unavailable(alg))
        return TEST_skip("%s is not available", alg);

    if (!TEST_ptr(key = do_gen_key(alg)))
        goto end;
    for (i = 0; i < OSSL_NELEM(forms); i++) {
        der = NULL;
        der_len = 0;
        if (!TEST_ptr(ectx = OSSL_ENCODER_CTX_new_for_pkey(key, forms[i].selection,
                          "DER", forms[i].structure, NULL))
            || !TEST_true(OSSL_ENCODER_to_data(ectx, &der, &der_len)))
            goto end;
        p = der;
        if (!TEST_ptr(dctx = OSSL_DECODER_CTX_new_for_pkey(&dec[i], "DER",
                          forms[i].structure, alg, forms[i].selection, lib_ctx, NULL))
            || !TEST_true(OSSL_DECODER_from_data(dctx, &p, &der_len))
            || !TEST_int_eq(EVP_PKEY_eq(key, dec[i]), 1))
            goto end;
        OSSL_ENCODER_CTX_free(ectx);
        OSSL_DECODER_CTX_free(dctx);
        OPENSSL_free(der);
        ectx = NULL;
        dctx = NULL;
        der = NULL;
    }
    ret = do_encap_decap(dec[1], dec[0]);
end:
    OSSL_ENCODER_CTX_free(ectx);
    OSSL_DECODER_CTX_free(dctx);
    OPENSSL_free(der);
    EVP_PKEY_free(key);
    EVP_PKEY_free(dec[0]);
    EVP_PKEY_free(dec[1]);
    return ret;
}

/* Codecs must work when the default properties only allow FIPS algorithms */
static int ml_kem_composite_fips_default_codec_test(int tst_id)
{
    int ret;

    if (!is_fips)
        return TEST_skip("FIPS only");
    if (!TEST_true(EVP_default_properties_enable_fips(lib_ctx, 1)))
        return 0;
    ret = ml_kem_composite_libctx_codec_test(tst_id);
    if (!TEST_true(EVP_default_properties_enable_fips(lib_ctx, 0)))
        ret = 0;
    return ret;
}

static int export_cb(const OSSL_PARAM params[], void *arg)
{
    OSSL_PARAM **out = arg;

    return (*out = OSSL_PARAM_dup(params)) != NULL;
}

/* A public key is exported even if the private key is also selected */
static int ml_kem_composite_export_public_test(int tst_id)
{
    const char *alg = ml_kem_composite_alg_names[tst_id];
    EVP_PKEY *key = NULL, *pub = NULL;
    OSSL_PARAM *params = NULL;
    unsigned char *pubenc = NULL;
    const OSSL_PARAM *p;
    size_t pub_len = 0;
    int ret = 0;

    if (alg_unavailable(alg))
        return TEST_skip("%s is not available", alg);

    if (!TEST_ptr(key = do_gen_key(alg))
        || !TEST_ptr(pubenc = get_raw(key, OSSL_PKEY_PARAM_PUB_KEY, &pub_len))
        || !TEST_ptr(pub = do_fromdata(alg, OSSL_PKEY_PARAM_PUB_KEY, pubenc, pub_len))
        || !TEST_true(EVP_PKEY_export(pub, EVP_PKEY_KEYPAIR, export_cb, &params))
        || !TEST_ptr_null(OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_PRIV_KEY))
        || !TEST_ptr(p = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_PUB_KEY))
        || !TEST_mem_eq(p->data, p->data_size, pubenc, pub_len))
        goto end;
    ret = 1;
end:
    OSSL_PARAM_free(params);
    OPENSSL_free(pubenc);
    EVP_PKEY_free(key);
    EVP_PKEY_free(pub);
    return ret;
}

/* A copy of the public key alone holds no private key */
static int ml_kem_composite_dup_public_test(int tst_id)
{
    const char *alg = ml_kem_composite_alg_names[tst_id];
    EVP_PKEY *key = NULL;
    void *pub = NULL;
    int ret = 0;

    if (alg_unavailable(alg))
        return TEST_skip("%s is not available", alg);

    if (!TEST_ptr(key = do_gen_key(alg))
        || !TEST_ptr(pub = evp_keymgmt_dup(key->keymgmt, key->keydata,
                         OSSL_KEYMGMT_SELECT_PUBLIC_KEY))
        || !TEST_true(evp_keymgmt_has(key->keymgmt, pub,
            OSSL_KEYMGMT_SELECT_PUBLIC_KEY))
        || !TEST_false(evp_keymgmt_has(key->keymgmt, pub,
            OSSL_KEYMGMT_SELECT_PRIVATE_KEY))
        || !TEST_true(evp_keymgmt_match(key->keymgmt, key->keydata, pub,
            OSSL_KEYMGMT_SELECT_PUBLIC_KEY)))
        goto end;
    ret = 1;
end:
    if (pub != NULL)
        evp_keymgmt_freedata(key->keymgmt, pub);
    EVP_PKEY_free(key);
    return ret;
}

/* If both keys are imported, the public key must match the private key */
static int ml_kem_composite_keypair_import_test(int tst_id)
{
    const char *alg = ml_kem_composite_alg_names[tst_id];
    EVP_PKEY *key = NULL, *pkey = NULL;
    EVP_PKEY_CTX *ctx = NULL;
    unsigned char *pubenc = NULL, *privenc = NULL;
    size_t pub_len = 0, priv_len = 0;
    OSSL_PARAM params[3];
    int ret = 0;

    if (alg_unavailable(alg))
        return TEST_skip("%s is not available", alg);

    if (!TEST_ptr(key = do_gen_key(alg))
        || !TEST_ptr(pubenc = get_raw(key, OSSL_PKEY_PARAM_PUB_KEY, &pub_len))
        || !TEST_ptr(privenc = get_raw(key, OSSL_PKEY_PARAM_PRIV_KEY, &priv_len))
        || !TEST_ptr(ctx = EVP_PKEY_CTX_new_from_name(lib_ctx, alg, NULL))
        || !TEST_int_eq(EVP_PKEY_fromdata_init(ctx), 1))
        goto end;
    params[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PRIV_KEY,
        privenc, priv_len);
    params[1] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY,
        pubenc, pub_len);
    params[2] = OSSL_PARAM_construct_end();
    if (!TEST_int_eq(EVP_PKEY_fromdata(ctx, &pkey, EVP_PKEY_KEYPAIR, params), 1)
        || !TEST_int_eq(EVP_PKEY_eq(key, pkey), 1))
        goto end;
    EVP_PKEY_free(pkey);
    pkey = NULL;

    params[1].data_size = pub_len - 1;
    if (!TEST_int_le(EVP_PKEY_fromdata(ctx, &pkey, EVP_PKEY_KEYPAIR, params), 0))
        goto end;
    params[1].data_size = pub_len;
    pubenc[0] ^= 1;
    if (!TEST_int_le(EVP_PKEY_fromdata(ctx, &pkey, EVP_PKEY_KEYPAIR, params), 0))
        goto end;
    pubenc[0] ^= 1;
    pubenc[pub_len - 1] ^= 1;
    if (!TEST_int_le(EVP_PKEY_fromdata(ctx, &pkey, EVP_PKEY_KEYPAIR, params), 0))
        goto end;
    ret = 1;
end:
    OPENSSL_free(pubenc);
    OPENSSL_clear_free(privenc, priv_len);
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(key);
    EVP_PKEY_free(pkey);
    return ret;
}

/* Parameter generation gives a key without key material */
static int ml_kem_composite_paramgen_test(int tst_id)
{
    const char *alg = ml_kem_composite_alg_names[tst_id];
    EVP_PKEY_CTX *ctx = NULL;
    EVP_PKEY *pkey = NULL;
    size_t len = 0;
    int ret = 0;

    if (alg_unavailable(alg))
        return TEST_skip("%s is not available", alg);

    if (!TEST_ptr(ctx = EVP_PKEY_CTX_new_from_name(lib_ctx, alg, NULL))
        || !TEST_int_eq(EVP_PKEY_paramgen_init(ctx), 1)
        || !TEST_int_eq(EVP_PKEY_paramgen(ctx, &pkey), 1)
        || !TEST_false(EVP_PKEY_get_octet_string_param(pkey,
            OSSL_PKEY_PARAM_PUB_KEY, NULL, 0, &len))
        || !TEST_false(EVP_PKEY_get_octet_string_param(pkey,
            OSSL_PKEY_PARAM_PRIV_KEY, NULL, 0, &len)))
        goto end;
    ret = 1;
end:
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    return ret;
}

/* Every variant in the FIPS provider is fips=yes and reports it is approved */
static int ml_kem_composite_fips_indicator_test(int tst_id)
{
    const char *alg = ml_kem_composite_alg_names[tst_id];
    EVP_PKEY_CTX *gctx = NULL, *ctx = NULL;
    EVP_PKEY *pkey = NULL;
    EVP_KEM *kem = NULL;
    OSSL_PARAM params[2];
    int approved = 0, ret = 0;

    if (!is_fips)
        return TEST_skip("FIPS only");
    if (alg_unavailable(alg))
        return TEST_skip("%s is not available", alg);

    params[0] = OSSL_PARAM_construct_int(OSSL_ALG_PARAM_FIPS_APPROVED_INDICATOR,
        &approved);
    params[1] = OSSL_PARAM_construct_end();
    if (!TEST_ptr(kem = EVP_KEM_fetch(lib_ctx, alg, "fips=yes"))
        || !TEST_ptr(gctx = EVP_PKEY_CTX_new_from_name(lib_ctx, alg, "fips=yes"))
        || !TEST_int_eq(EVP_PKEY_keygen_init(gctx), 1)
        || !TEST_int_eq(EVP_PKEY_generate(gctx, &pkey), 1)
        || !TEST_int_eq(EVP_PKEY_CTX_get_params(gctx, params), 1)
        || !TEST_int_eq(approved, 1))
        goto end;

    approved = 0;
    if (!TEST_ptr(ctx = EVP_PKEY_CTX_new_from_pkey(lib_ctx, pkey, "fips=yes"))
        || !TEST_int_eq(EVP_PKEY_encapsulate_init(ctx, NULL), 1)
        || !TEST_int_eq(EVP_PKEY_CTX_get_params(ctx, params), 1)
        || !TEST_int_eq(approved, 1))
        goto end;
    ret = 1;
end:
    EVP_KEM_free(kem);
    EVP_PKEY_CTX_free(gctx);
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    return ret;
}

/* The "properties" parameter applies to fetches outside the FIPS module */
static int ml_kem_composite_propq_test(int tst_id)
{
    const char *alg = ml_kem_composite_alg_names[tst_id];
    EVP_PKEY_CTX *ctx = NULL;
    EVP_PKEY *pkey = NULL;
    OSSL_PARAM params[2];
    int ret = 0;

    if (is_fips)
        return TEST_skip("the FIPS module only fetches from itself");

    params[0] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_PROPERTIES,
        "provider=nonexistent", 0);
    params[1] = OSSL_PARAM_construct_end();
    if (!TEST_ptr(ctx = EVP_PKEY_CTX_new_from_name(lib_ctx, alg, NULL))
        || !TEST_int_eq(EVP_PKEY_keygen_init(ctx), 1)
        || !TEST_int_eq(EVP_PKEY_CTX_set_params(ctx, params), 1)
        || !TEST_int_le(EVP_PKEY_keygen(ctx, &pkey), 0))
        goto end;
    ret = 1;
end:
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    return ret;
}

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
    is_fips = OSSL_PROVIDER_available(lib_ctx, "fips");

    ADD_ALL_TESTS(ml_kem_composite_encap_decap_test, NUM_ML_KEM_COMPOSITE_ALGS);
    ADD_ALL_TESTS(ml_kem_composite_tampered_ct_test, NUM_ML_KEM_COMPOSITE_ALGS);
    ADD_ALL_TESTS(ml_kem_composite_fromdata_test, NUM_ML_KEM_COMPOSITE_ALGS);
    ADD_ALL_TESTS(ml_kem_composite_wrong_classic_test, OSSL_NELEM(wrong_classic_cases));
    ADD_TEST(ml_kem_composite_ec_encoding_test);
    ADD_TEST(ml_kem_composite_rsa_version_test);
    ADD_ALL_TESTS(ml_kem_composite_libctx_codec_test, NUM_ML_KEM_COMPOSITE_ALGS);
    ADD_ALL_TESTS(ml_kem_composite_fips_default_codec_test, NUM_ML_KEM_COMPOSITE_ALGS);
    ADD_ALL_TESTS(ml_kem_composite_export_public_test, NUM_ML_KEM_COMPOSITE_ALGS);
    ADD_ALL_TESTS(ml_kem_composite_dup_public_test, NUM_ML_KEM_COMPOSITE_ALGS);
    ADD_ALL_TESTS(ml_kem_composite_keypair_import_test, NUM_ML_KEM_COMPOSITE_ALGS);
    ADD_ALL_TESTS(ml_kem_composite_paramgen_test, NUM_ML_KEM_COMPOSITE_ALGS);
    ADD_ALL_TESTS(ml_kem_composite_fips_indicator_test, NUM_ML_KEM_COMPOSITE_ALGS);
    ADD_ALL_TESTS(ml_kem_composite_propq_test, NUM_ML_KEM_COMPOSITE_ALGS);
    return 1;
}

void cleanup_tests(void)
{
    OSSL_PROVIDER_unload(null_prov);
    OSSL_PROVIDER_unload(lib_prov);
    OSSL_LIB_CTX_free(lib_ctx);
}
