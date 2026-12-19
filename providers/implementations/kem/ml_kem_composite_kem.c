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
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/params.h>
#include <openssl/proverr.h>
#include <openssl/rand.h>
#include "prov/implementations.h"
#include "prov/ml_kem_composite.h"
#include "prov/ml_kem_composite_codecs.h"
#include "prov/provider_ctx.h"
#include "prov/providercommon.h"
#include "providers/implementations/kem/ml_kem_composite_kem.inc"

/* The combiner hash, whose output is the composite shared secret */
#define ML_KEM_COMPOSITE_KDF "SHA3-256"
#define ML_KEM_COMPOSITE_SS_LEN 32

/* Largest traditional shared secret: a P-521 x-coordinate */
#define ML_KEM_COMPOSITE_MAX_CLASSIC_SS_LEN 66

/* Largest RSA modulus in bytes */
#define ML_KEM_COMPOSITE_MAX_RSA_LEN 512

static OSSL_FUNC_kem_newctx_fn ml_kem_composite_newctx;
static OSSL_FUNC_kem_freectx_fn ml_kem_composite_freectx;
static OSSL_FUNC_kem_dupctx_fn ml_kem_composite_dupctx;
static OSSL_FUNC_kem_encapsulate_init_fn ml_kem_composite_encapsulate_init;
static OSSL_FUNC_kem_encapsulate_fn ml_kem_composite_encapsulate;
static OSSL_FUNC_kem_decapsulate_init_fn ml_kem_composite_decapsulate_init;
static OSSL_FUNC_kem_decapsulate_fn ml_kem_composite_decapsulate;
#if defined(FIPS_MODULE)
static OSSL_FUNC_kem_get_ctx_params_fn ml_kem_composite_get_ctx_params;
static OSSL_FUNC_kem_gettable_ctx_params_fn ml_kem_composite_gettable_ctx_params;
#endif /* defined(FIPS_MODULE) */

/**
 * @struct PROV_ML_KEM_COMPOSITE_CTX
 * @brief KEM operation context. The key is owned by the caller.
 */
typedef struct {
    const ML_KEM_COMPOSITE_KEY *key; /**< The key to operate with */
} PROV_ML_KEM_COMPOSITE_CTX;

static void *ml_kem_composite_newctx(ossl_unused void *provctx)
{
    if (!ossl_prov_is_running())
        return NULL;
    return OPENSSL_zalloc(sizeof(PROV_ML_KEM_COMPOSITE_CTX));
}

static void ml_kem_composite_freectx(void *vctx)
{
    OPENSSL_free(vctx);
}

static void *ml_kem_composite_dupctx(void *vctx)
{
    if (!ossl_prov_is_running())
        return NULL;
    return OPENSSL_memdup(vctx, sizeof(PROV_ML_KEM_COMPOSITE_CTX));
}

static int ml_kem_composite_encapsulate_init(void *vctx, void *vkey,
    ossl_unused const OSSL_PARAM params[])
{
    PROV_ML_KEM_COMPOSITE_CTX *ctx = vctx;
    ML_KEM_COMPOSITE_KEY *key = vkey;

    if (!ossl_prov_is_running())
        return 0;
    if (key == NULL || key->ml_kem_key == NULL || key->classic_key == NULL) {
        ERR_raise(ERR_LIB_PROV, PROV_R_MISSING_KEY);
        return 0;
    }
    ctx->key = key;
    return 1;
}

static int ml_kem_composite_decapsulate_init(void *vctx, void *vkey,
    const OSSL_PARAM params[])
{
    ML_KEM_COMPOSITE_KEY *key = vkey;

    if (key == NULL || !key->has_priv) {
        ERR_raise(ERR_LIB_PROV, PROV_R_MISSING_KEY);
        return 0;
    }
    return ml_kem_composite_encapsulate_init(vctx, vkey, params);
}

#if defined(FIPS_MODULE)
static const OSSL_PARAM *ml_kem_composite_gettable_ctx_params(ossl_unused void *vctx,
    ossl_unused void *provctx)
{
    return ml_kem_composite_get_ctx_params_list;
}

static int ml_kem_composite_get_ctx_params(void *vctx, OSSL_PARAM params[])
{
    PROV_ML_KEM_COMPOSITE_CTX *ctx = vctx;
    struct ml_kem_composite_get_ctx_params_st p;

    if (ctx == NULL || !ml_kem_composite_get_ctx_params_decoder(params, &p))
        return 0;

    if (p.ind != NULL
        && (ctx->key == NULL
            || !OSSL_PARAM_set_int(p.ind,
                strcmp(ctx->key->variant->classic_alg, SN_X448) != 0)))
        return 0;
    return 1;
}
#endif /* defined(FIPS_MODULE) */

/**
 * @brief Compute the composite shared secret:
 * SHA3-256(mlkemSS || tradSS || tradCT || tradPK || Label).
 * @param key the composite key supplying tradPK, the variant, library context
 * and property query
 * @param ml_kem_ss the ML-KEM shared secret, ML_KEM_SHARED_SECRET_BYTES bytes
 * @param classic_ss the traditional shared secret
 * @param classic_ct the traditional ciphertext
 * @param ss output buffer of ML_KEM_COMPOSITE_SS_LEN bytes
 * @returns 1 on success, 0 on failure
 */
static int ml_kem_composite_combine(const ML_KEM_COMPOSITE_KEY *key,
    const unsigned char *ml_kem_ss, const unsigned char *classic_ss,
    const unsigned char *classic_ct, unsigned char *ss)
{
    const ML_KEM_COMPOSITE_VARIANT *variant = key->variant;
    unsigned char *classic_pk = NULL;
    size_t classic_pk_len = 0;
    EVP_MD *md = NULL;
    EVP_MD_CTX *md_ctx = NULL;
    int ret;

    ret = ossl_ml_kem_composite_classic_pub_encode(variant, key->classic_key,
              &classic_pk, &classic_pk_len)
        && (md = EVP_MD_fetch(key->libctx, ML_KEM_COMPOSITE_KDF, key->propq)) != NULL
        && (md_ctx = EVP_MD_CTX_new()) != NULL
        && EVP_DigestInit_ex2(md_ctx, md, NULL)
        && EVP_DigestUpdate(md_ctx, ml_kem_ss, ML_KEM_SHARED_SECRET_BYTES)
        && EVP_DigestUpdate(md_ctx, classic_ss, variant->classic_ss_len)
        && EVP_DigestUpdate(md_ctx, classic_ct, variant->classic_ct_len)
        && EVP_DigestUpdate(md_ctx, classic_pk, classic_pk_len)
        && EVP_DigestUpdate(md_ctx, variant->label, strlen(variant->label))
        && EVP_DigestFinal_ex(md_ctx, ss, NULL);

    EVP_MD_CTX_free(md_ctx);
    EVP_MD_free(md);
    OPENSSL_free(classic_pk);
    return ret;
}

/**
 * @brief Fill in the RSA-OAEP parameters: SHA-256, MGF1 with SHA-256 and an
 * empty label.
 * @param params array of at least 4 entries
 */
static void rsa_oaep_params(OSSL_PARAM params[])
{
    params[0] = OSSL_PARAM_construct_utf8_string(OSSL_ASYM_CIPHER_PARAM_PAD_MODE,
        OSSL_PKEY_RSA_PAD_MODE_OAEP, 0);
    params[1] = OSSL_PARAM_construct_utf8_string(OSSL_ASYM_CIPHER_PARAM_OAEP_DIGEST,
        "SHA2-256", 0);
    params[2] = OSSL_PARAM_construct_utf8_string(OSSL_ASYM_CIPHER_PARAM_MGF1_DIGEST,
        "SHA2-256", 0);
    params[3] = OSSL_PARAM_construct_end();
}

/**
 * @brief Derive the ECDH, X25519 or X448 shared secret.
 * @param key the composite key supplying the variant, library context and
 * property query
 * @param priv the private key
 * @param peer the public key of the peer
 * @param ss output buffer of variant->classic_ss_len bytes
 * @returns 1 on success, 0 on failure
 */
static int ecdh_derive(const ML_KEM_COMPOSITE_KEY *key, EVP_PKEY *priv,
    EVP_PKEY *peer, unsigned char *ss)
{
    EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_from_pkey(key->libctx, priv, key->propq);
    size_t ss_len = key->variant->classic_ss_len;
    int ret;

    ret = pctx != NULL
        && EVP_PKEY_derive_init(pctx) > 0
        && EVP_PKEY_derive_set_peer(pctx, peer) > 0
        && EVP_PKEY_derive(pctx, ss, &ss_len) > 0
        && ss_len == key->variant->classic_ss_len;
    EVP_PKEY_CTX_free(pctx);
    return ret;
}

/**
 * @brief Encapsulate with the traditional component.
 * @param key the composite key
 * @param ct output buffer of variant->classic_ct_len bytes
 * @param ss output buffer of variant->classic_ss_len bytes
 * @returns 1 on success, 0 on failure
 */
static int classic_encapsulate(const ML_KEM_COMPOSITE_KEY *key,
    unsigned char *ct, unsigned char *ss)
{
    const ML_KEM_COMPOSITE_VARIANT *variant = key->variant;
    EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_from_pkey(key->libctx,
        key->classic_key, key->propq);
    EVP_PKEY *eph = NULL;
    unsigned char *eph_pub = NULL;
    size_t ct_len = variant->classic_ct_len;
    OSSL_PARAM params[4];
    int ret = 0;

    if (pctx == NULL)
        return 0;

    if (variant->classic_type == ML_KEM_COMPOSITE_CLASSIC_RSA_OAEP) {
        rsa_oaep_params(params);
        ret = RAND_priv_bytes_ex(key->libctx, ss, variant->classic_ss_len, 0) > 0
            && EVP_PKEY_encrypt_init_ex(pctx, params) > 0
            && EVP_PKEY_encrypt(pctx, ct, &ct_len, ss, variant->classic_ss_len) > 0
            && ct_len == variant->classic_ct_len;
    } else if (EVP_PKEY_keygen_init(pctx) > 0
        && EVP_PKEY_keygen(pctx, &eph) > 0
        && ossl_ml_kem_composite_classic_pub_encode(variant, eph, &eph_pub, &ct_len)) {
        memcpy(ct, eph_pub, ct_len);
        ret = ecdh_derive(key, eph, key->classic_key, ss);
    }
    OPENSSL_free(eph_pub);
    EVP_PKEY_free(eph);
    EVP_PKEY_CTX_free(pctx);
    return ret;
}

/**
 * @brief Decapsulate with the traditional component.
 * @param key the composite key
 * @param ct the traditional ciphertext, variant->classic_ct_len bytes
 * @param ss output buffer of variant->classic_ss_len bytes
 * @returns 1 on success, 0 on failure
 */
static int classic_decapsulate(const ML_KEM_COMPOSITE_KEY *key,
    const unsigned char *ct, unsigned char *ss)
{
    const ML_KEM_COMPOSITE_VARIANT *variant = key->variant;
    EVP_PKEY_CTX *pctx;
    EVP_PKEY *peer;
    unsigned char buf[ML_KEM_COMPOSITE_MAX_RSA_LEN];
    size_t len = sizeof(buf);
    OSSL_PARAM params[4];
    int ret;

    if (variant->classic_type != ML_KEM_COMPOSITE_CLASSIC_RSA_OAEP) {
        peer = ossl_ml_kem_composite_classic_pub_decode(key, ct,
            variant->classic_ct_len);
        ret = peer != NULL && ecdh_derive(key, key->classic_key, peer, ss);
        EVP_PKEY_free(peer);
        return ret;
    }

    rsa_oaep_params(params);
    pctx = EVP_PKEY_CTX_new_from_pkey(key->libctx, key->classic_key, key->propq);
    ret = pctx != NULL
        && EVP_PKEY_decrypt_init_ex(pctx, params) > 0
        && EVP_PKEY_decrypt(pctx, buf, &len, ct, variant->classic_ct_len) > 0
        && len == variant->classic_ss_len;
    if (ret)
        memcpy(ss, buf, variant->classic_ss_len);
    OPENSSL_cleanse(buf, sizeof(buf));
    EVP_PKEY_CTX_free(pctx);
    return ret;
}

static int ml_kem_composite_encapsulate(void *vctx, unsigned char *ct, size_t *ct_len,
    unsigned char *ss, size_t *ss_len)
{
    PROV_ML_KEM_COMPOSITE_CTX *ctx = vctx;
    const ML_KEM_COMPOSITE_KEY *key = ctx->key;
    unsigned char ml_kem_ss[ML_KEM_SHARED_SECRET_BYTES];
    unsigned char classic_ss[ML_KEM_COMPOSITE_MAX_CLASSIC_SS_LEN];
    size_t ml_kem_ct_len, total, ml_kem_ss_len = sizeof(ml_kem_ss);
    EVP_PKEY_CTX *pctx = NULL;
    int ret = 0;

    if (!ossl_prov_is_running())
        return 0;
    if (key == NULL) {
        ERR_raise(ERR_LIB_PROV, PROV_R_MISSING_KEY);
        return 0;
    }
    ml_kem_ct_len = key->ml_kem_info->ctext_bytes;
    total = ml_kem_ct_len + key->variant->classic_ct_len;

    if (ct == NULL) {
        if (ct_len == NULL && ss_len == NULL)
            return 0;
        if (ct_len != NULL)
            *ct_len = total;
        if (ss_len != NULL)
            *ss_len = ML_KEM_COMPOSITE_SS_LEN;
        return 1;
    }
    if (ss == NULL) {
        ERR_raise(ERR_LIB_PROV, PROV_R_NULL_OUTPUT_BUFFER);
        return 0;
    }
    if (ct_len == NULL || ss_len == NULL) {
        ERR_raise(ERR_LIB_PROV, PROV_R_NULL_LENGTH_POINTER);
        return 0;
    }
    if (*ct_len < total || *ss_len < ML_KEM_COMPOSITE_SS_LEN) {
        ERR_raise(ERR_LIB_PROV, PROV_R_OUTPUT_BUFFER_TOO_SMALL);
        return 0;
    }

    pctx = EVP_PKEY_CTX_new_from_pkey(key->libctx, key->ml_kem_key, key->propq);
    if (pctx == NULL
        || EVP_PKEY_encapsulate_init(pctx, NULL) <= 0
        || EVP_PKEY_encapsulate(pctx, ct, &ml_kem_ct_len, ml_kem_ss, &ml_kem_ss_len) <= 0
        || !classic_encapsulate(key, ct + ml_kem_ct_len, classic_ss)
        || !ml_kem_composite_combine(key, ml_kem_ss, classic_ss, ct + ml_kem_ct_len, ss))
        goto end;
    *ct_len = total;
    *ss_len = ML_KEM_COMPOSITE_SS_LEN;
    ret = 1;
end:
    OPENSSL_cleanse(ml_kem_ss, sizeof(ml_kem_ss));
    OPENSSL_cleanse(classic_ss, sizeof(classic_ss));
    EVP_PKEY_CTX_free(pctx);
    return ret;
}

static int ml_kem_composite_decapsulate(void *vctx, unsigned char *ss, size_t *ss_len,
    const unsigned char *ct, size_t ct_len)
{
    PROV_ML_KEM_COMPOSITE_CTX *ctx = vctx;
    const ML_KEM_COMPOSITE_KEY *key = ctx->key;
    unsigned char ml_kem_ss[ML_KEM_SHARED_SECRET_BYTES];
    unsigned char classic_ss[ML_KEM_COMPOSITE_MAX_CLASSIC_SS_LEN];
    size_t ml_kem_ct_len, ml_kem_ss_len = sizeof(ml_kem_ss);
    EVP_PKEY_CTX *pctx = NULL;
    int ret = 0;

    if (!ossl_prov_is_running())
        return 0;
    if (key == NULL) {
        ERR_raise(ERR_LIB_PROV, PROV_R_MISSING_KEY);
        return 0;
    }

    if (ss == NULL) {
        if (ss_len == NULL)
            return 0;
        *ss_len = ML_KEM_COMPOSITE_SS_LEN;
        return 1;
    }
    if (ss_len != NULL && *ss_len < ML_KEM_COMPOSITE_SS_LEN) {
        ERR_raise(ERR_LIB_PROV, PROV_R_OUTPUT_BUFFER_TOO_SMALL);
        return 0;
    }
    ml_kem_ct_len = key->ml_kem_info->ctext_bytes;
    if (ct_len != ml_kem_ct_len + key->variant->classic_ct_len) {
        ERR_raise(ERR_LIB_PROV, PROV_R_WRONG_CIPHERTEXT_SIZE);
        return 0;
    }

    pctx = EVP_PKEY_CTX_new_from_pkey(key->libctx, key->ml_kem_key, key->propq);
    if (pctx == NULL
        || EVP_PKEY_decapsulate_init(pctx, NULL) <= 0
        || EVP_PKEY_decapsulate(pctx, ml_kem_ss, &ml_kem_ss_len, ct, ml_kem_ct_len) <= 0
        || !classic_decapsulate(key, ct + ml_kem_ct_len, classic_ss)
        || !ml_kem_composite_combine(key, ml_kem_ss, classic_ss, ct + ml_kem_ct_len, ss))
        goto end;
    if (ss_len != NULL)
        *ss_len = ML_KEM_COMPOSITE_SS_LEN;
    ret = 1;
end:
    OPENSSL_cleanse(ml_kem_ss, sizeof(ml_kem_ss));
    OPENSSL_cleanse(classic_ss, sizeof(classic_ss));
    EVP_PKEY_CTX_free(pctx);
    return ret;
}

const OSSL_DISPATCH ossl_ml_kem_composite_asym_kem_functions[] = {
    { OSSL_FUNC_KEM_NEWCTX, (OSSL_FUNC)ml_kem_composite_newctx },
    { OSSL_FUNC_KEM_FREECTX, (OSSL_FUNC)ml_kem_composite_freectx },
    { OSSL_FUNC_KEM_DUPCTX, (OSSL_FUNC)ml_kem_composite_dupctx },
    { OSSL_FUNC_KEM_ENCAPSULATE_INIT, (OSSL_FUNC)ml_kem_composite_encapsulate_init },
    { OSSL_FUNC_KEM_ENCAPSULATE, (OSSL_FUNC)ml_kem_composite_encapsulate },
    { OSSL_FUNC_KEM_DECAPSULATE_INIT, (OSSL_FUNC)ml_kem_composite_decapsulate_init },
    { OSSL_FUNC_KEM_DECAPSULATE, (OSSL_FUNC)ml_kem_composite_decapsulate },
#if defined(FIPS_MODULE)
    { OSSL_FUNC_KEM_GET_CTX_PARAMS, (OSSL_FUNC)ml_kem_composite_get_ctx_params },
    { OSSL_FUNC_KEM_GETTABLE_CTX_PARAMS,
        (OSSL_FUNC)ml_kem_composite_gettable_ctx_params },
#endif /* defined(FIPS_MODULE) */
    OSSL_DISPATCH_END
};
