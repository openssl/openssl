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
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/param_build.h>
#include <openssl/proverr.h>
#include <openssl/decoder.h>
#include <openssl/encoder.h>
#include <openssl/x509.h>
#include "crypto/evp.h"
#include "crypto/ml_dsa.h"
#include "internal/param_build_set.h"
#include "prov/implementations.h"
#include "prov/providercommon.h"
#include "prov/provider_ctx.h"
#include "prov/ml_dsa.h"
#include "prov/rfc10073_composite.h"
#include "prov/rfc10073_composite_codecs.h"
#include "providers/implementations/keymgmt/rfc10073_composite_kmgmt.inc"

/**
 * @struct rfc10073_composite_gen_ctx_st
 * @brief Per-algorithm generation context.
 * Allocated in rfc10073_composite_gen_init_for(), freed in
 * rfc10073_composite_gen_cleanup(). It remembers the variant to generate, so
 * the generation functions that follow are shared by all variants.
 */
typedef struct rfc10073_composite_gen_ctx_st {
    const RFC10073_COMPOSITE_VARIANT *variant; /**< The variant to generate */
    PROV_CTX *provctx; /**< Full provider context (not just libctx) */
    char *propq; /**< Property query for algorithm fetches, NULL if unset */
    uint8_t *priv_seed; /**< Optional: mldsaSeed||tradSK for deterministic gen, NULL if unset */
    size_t priv_seed_len; /**< Length in bytes of priv_seed, 0 if unset */
} RFC10073_COMPOSITE_GEN_CTX;

/* Forward declarations of all static keymgmt functions */
static OSSL_FUNC_keymgmt_free_fn rfc10073_composite_free_key;
static OSSL_FUNC_keymgmt_has_fn rfc10073_composite_has;
static OSSL_FUNC_keymgmt_match_fn rfc10073_composite_match;
static OSSL_FUNC_keymgmt_dup_fn rfc10073_composite_dup_key;
static OSSL_FUNC_keymgmt_validate_fn rfc10073_composite_validate;
static OSSL_FUNC_keymgmt_import_fn rfc10073_composite_import;
static OSSL_FUNC_keymgmt_export_fn rfc10073_composite_export;
static OSSL_FUNC_keymgmt_import_types_fn rfc10073_composite_import_types;
static OSSL_FUNC_keymgmt_export_types_fn rfc10073_composite_export_types;
static OSSL_FUNC_keymgmt_gettable_params_fn rfc10073_composite_gettable_params;
static OSSL_FUNC_keymgmt_get_params_fn rfc10073_composite_get_params;
static OSSL_FUNC_keymgmt_load_fn rfc10073_composite_load;
static OSSL_FUNC_keymgmt_gen_fn rfc10073_composite_gen;
static OSSL_FUNC_keymgmt_gen_cleanup_fn rfc10073_composite_gen_cleanup;
static OSSL_FUNC_keymgmt_gen_set_params_fn rfc10073_composite_gen_set_params;
static OSSL_FUNC_keymgmt_gen_settable_params_fn rfc10073_composite_gen_settable_params;

/* =========================================================================
 * Key management helpers
 * ========================================================================= */

/**
 * @brief Allocate a composite key with an empty ML-DSA component.
 * The classic component is left NULL for the caller to fill in.
 * @param libctx library context for the ML-DSA key
 * @param propq property query string for algorithm fetches, may be NULL
 * @param variant the composite variant of the key
 * @returns a newly allocated key, or NULL on failure
 */
static RFC10073_COMPOSITE_KEY *composite_key_new(OSSL_LIB_CTX *libctx,
    const char *propq,
    const RFC10073_COMPOSITE_VARIANT *variant)
{
    RFC10073_COMPOSITE_KEY *key;

    if (variant == NULL || (key = OPENSSL_zalloc(sizeof(*key))) == NULL)
        return NULL;
    key->variant = variant;
    if (propq != NULL) {
        key->propq = OPENSSL_strdup(propq);
        if (key->propq == NULL) {
            OPENSSL_free(key);
            return NULL;
        }
    }
    key->ml_dsa_key = ossl_ml_dsa_key_new(libctx, propq, variant->ml_dsa_evp_type);
    if (key->ml_dsa_key == NULL) {
        OPENSSL_free(key->propq);
        OPENSSL_free(key);
        return NULL;
    }
    return key;
}

void ossl_rfc10073_composite_key_free(RFC10073_COMPOSITE_KEY *key)
{
    if (key == NULL)
        return;
    ossl_ml_dsa_key_free(key->ml_dsa_key);
    EVP_PKEY_free(key->classic_key);
    OPENSSL_free(key->propq);
    OPENSSL_free(key);
}

/**
 * @brief Check that a composite key holds the selected material.
 * True only if the ML-DSA half satisfies selection AND the classic half is present.
 * @param key the composite key
 * @param selection OSSL_KEYMGMT_SELECT_* bits, applied to the ML-DSA half
 * @returns 1 if the selected material is present, 0 otherwise
 */
static int composite_key_has(const RFC10073_COMPOSITE_KEY *key, int selection)
{
    if (!ossl_ml_dsa_key_has(key->ml_dsa_key, selection))
        return 0;
    if (key->classic_key == NULL)
        return 0;
    return 1;
}

/**
 * @brief Check that both components of a composite key exist.
 * @param key the composite key
 * @returns 1 if the ML-DSA component has its parameters and the classic
 * component is present, 0 otherwise
 */
static int composite_key_has_components(const RFC10073_COMPOSITE_KEY *key)
{
    return key->ml_dsa_key != NULL
        && ossl_ml_dsa_key_params(key->ml_dsa_key) != NULL
        && key->classic_key != NULL;
}

/**
 * @brief Get the size of a composite key in bits.
 * The ML-DSA public key size in bits plus the classical key's size in bits, as
 * reported by EVP_PKEY_get_bits(). This is not the encoded size of the key.
 * @param key the composite key
 * @param bits receives the size in bits
 * @returns 1 on success, 0 if a component is missing or the classic component
 * reports no positive size
 */
static int composite_key_get_bits(const RFC10073_COMPOSITE_KEY *key, int *bits)
{
    int classic_bits;

    if (!composite_key_has_components(key))
        return 0;
    classic_bits = EVP_PKEY_get_bits(key->classic_key);
    if (classic_bits <= 0)
        return 0;
    *bits = (int)(8 * ossl_ml_dsa_key_get_pub_len(key->ml_dsa_key)) + classic_bits;
    return 1;
}

/**
 * @brief Get the security strength of a composite key.
 * Security bits of the composite = minimum of ML-DSA collision strength and
 * the classic component's security bits.
 * @param key the composite key
 * @param bits receives the security bits
 * @returns 1 on success, 0 if a component is missing or the classic component
 * reports no positive strength
 */
static int composite_key_get_security_bits(const RFC10073_COMPOSITE_KEY *key,
    int *bits)
{
    int ml_dsa_sec;
    int classic_sec;

    if (!composite_key_has_components(key))
        return 0;
    ml_dsa_sec = (int)ossl_ml_dsa_key_get_collision_strength_bits(key->ml_dsa_key);
    classic_sec = EVP_PKEY_get_security_bits(key->classic_key);
    if (classic_sec <= 0)
        return 0;
    *bits = ml_dsa_sec < classic_sec ? ml_dsa_sec : classic_sec;
    return 1;
}

/**
 * @brief Get the maximum composite signature size.
 * ML-DSA fixed sig_len plus the classic component's maximum signature size.
 * @param key the composite key
 * @param size receives the maximum size in bytes
 * @returns 1 on success, 0 if a component is missing or the classic component
 * reports no positive size
 */
static int composite_key_get_max_size(const RFC10073_COMPOSITE_KEY *key,
    int *size)
{
    int classic_sig;

    if (!composite_key_has_components(key))
        return 0;
    classic_sig = EVP_PKEY_get_size(key->classic_key);
    if (classic_sig <= 0)
        return 0;
    *size = (int)ossl_ml_dsa_key_get_sig_len(key->ml_dsa_key) + classic_sig;
    return 1;
}

RFC10073_COMPOSITE_KEY *ossl_prov_rfc10073_composite_new(PROV_CTX *ctx, const char *propq,
    const RFC10073_COMPOSITE_VARIANT *variant)
{
    if (!ossl_prov_is_running())
        return NULL;

    return composite_key_new(PROV_LIBCTX_OF(ctx), propq, variant);
}

/**
 * @brief OSSL_FUNC_keymgmt_free: free a composite key.
 * @param keydata the RFC10073_COMPOSITE_KEY to free, may be NULL
 */
static void rfc10073_composite_free_key(void *keydata)
{
    ossl_rfc10073_composite_key_free((RFC10073_COMPOSITE_KEY *)keydata);
}

/**
 * @brief OSSL_FUNC_keymgmt_has: check which key material is present.
 * @param keydata the RFC10073_COMPOSITE_KEY, may be NULL
 * @param selection OSSL_KEYMGMT_SELECT_* bits to check
 * @returns 1 if the selected material is present or the selection does not
 * include a key pair, 0 if it is missing, keydata is NULL or the provider is
 * not running
 */
static int rfc10073_composite_has(const void *keydata, int selection)
{
    const RFC10073_COMPOSITE_KEY *key = keydata;

    if (!ossl_prov_is_running() || key == NULL)
        return 0;
    if ((selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == 0)
        return 1; /* the selection is not missing */

    return composite_key_has(key, selection);
}

/**
 * @brief Create a key generation context for a variant. The per-variant
 * OSSL_FUNC_keymgmt_gen_init functions call this.
 * @param provctx the provider context
 * @param selection OSSL_KEYMGMT_SELECT_* bits; unused
 * @param params optional OSSL_PARAMs applied as by
 * rfc10073_composite_gen_set_params()
 * @param variant the variant to generate
 * @returns a newly allocated RFC10073_COMPOSITE_GEN_CTX, or NULL on failure or
 * when the provider is not running
 */
static void *rfc10073_composite_gen_init_for(void *provctx, int selection,
    const OSSL_PARAM params[], const RFC10073_COMPOSITE_VARIANT *variant)
{
    RFC10073_COMPOSITE_GEN_CTX *gctx = NULL;

    if (!ossl_prov_is_running() || variant == NULL)
        return NULL;

    if ((gctx = OPENSSL_zalloc(sizeof(*gctx))) != NULL) {
        gctx->variant = variant;
        gctx->provctx = provctx;
        if (!rfc10073_composite_gen_set_params(gctx, params)) {
            rfc10073_composite_gen_cleanup(gctx);
            gctx = NULL;
        }
    }

    return gctx;
}

/**
 * @brief OSSL_FUNC_keymgmt_gen_cleanup: free a key generation context.
 * The stored private seed is securely cleared.
 * @param genctx the RFC10073_COMPOSITE_GEN_CTX to free, may be NULL
 */
static void rfc10073_composite_gen_cleanup(void *genctx)
{
    RFC10073_COMPOSITE_GEN_CTX *gctx = genctx;

    if (gctx == NULL)
        return;

    OPENSSL_secure_clear_free(gctx->priv_seed, gctx->priv_seed_len);
    OPENSSL_free(gctx->propq);
    OPENSSL_free(gctx);
}

/**
 * @brief OSSL_FUNC_keymgmt_gen_settable_params: list the settable generation parameters.
 * @param genctx the generation context; unused
 * @param provctx the provider context; unused
 * @returns the OSSL_PARAM descriptor array: OSSL_PKEY_PARAM_PRIV_KEY and
 * OSSL_PKEY_PARAM_PROPERTIES
 */
static const OSSL_PARAM *rfc10073_composite_gen_settable_params(void *genctx,
    void *provctx)
{
    return rfc10073_composite_gen_set_params_list;
}

/**
 * @brief OSSL_FUNC_keymgmt_gen_set_params: set key generation parameters.
 * OSSL_PKEY_PARAM_PRIV_KEY supplies mldsaSeed||tradSK for deterministic
 * generation; OSSL_PKEY_PARAM_PROPERTIES supplies the property query.
 * @param genctx the RFC10073_COMPOSITE_GEN_CTX to update
 * @param params the parameters to set, absent entries leave the context unchanged
 * @returns 1 on success, 0 if genctx is NULL, params cannot be decoded or a
 * value cannot be read or stored
 */
static int rfc10073_composite_gen_set_params(void *genctx, const OSSL_PARAM params[])
{
    RFC10073_COMPOSITE_GEN_CTX *gctx = genctx;
    struct rfc10073_composite_gen_set_params_st p;

    if (gctx == NULL || !rfc10073_composite_gen_set_params_decoder(params, &p))
        return 0;

    if (p.privkey != NULL) {
        const void *seed_ptr;
        size_t seed_len;

        if (!OSSL_PARAM_get_octet_string_ptr(p.privkey, &seed_ptr, &seed_len))
            return 0;
        OPENSSL_secure_clear_free(gctx->priv_seed, gctx->priv_seed_len);
        gctx->priv_seed = OPENSSL_secure_malloc(seed_len);
        if (gctx->priv_seed == NULL)
            return 0;
        memcpy(gctx->priv_seed, seed_ptr, seed_len);
        gctx->priv_seed_len = seed_len;
    }

    if (p.propq != NULL) {
        OPENSSL_free(gctx->propq);
        gctx->propq = NULL;
        if (!OSSL_PARAM_get_utf8_string(p.propq, &gctx->propq, 0))
            return 0;
    }
    return 1;
}

/**
 * @brief Generate a composite key; backs OSSL_FUNC_keymgmt_gen.
 * The variant comes from the generation context. If the context holds a seed
 * (mldsaSeed(32) || tradSK), the ML-DSA key is expanded from the seed and the
 * classic key is imported from tradSK; otherwise both components are freshly
 * generated.
 * @param genctx the RFC10073_COMPOSITE_GEN_CTX
 * @param osslcb unused
 * @param cbarg unused
 * @returns a newly allocated key, or NULL on failure or when the provider is
 * not running
 */
static void *rfc10073_composite_gen(void *genctx, OSSL_CALLBACK *osslcb, void *cbarg)
{
    RFC10073_COMPOSITE_GEN_CTX *gctx = genctx;
    const RFC10073_COMPOSITE_VARIANT *variant;
    RFC10073_COMPOSITE_KEY *key = NULL;
    EVP_PKEY_CTX *ctx = NULL;

    if (!ossl_prov_is_running())
        return NULL;

    variant = gctx->variant;
    key = ossl_prov_rfc10073_composite_new(gctx->provctx, gctx->propq, variant);
    if (key == NULL)
        return NULL;

    if (gctx->priv_seed_len != 0) {
        /*
         * Deterministic keygen: caller supplied mldsaSeed(32) || tradSK.
         * Expand the ML-DSA seed and import the classic private key directly.
         */
        if (gctx->priv_seed_len <= ML_DSA_SEED_BYTES) {
            ERR_raise(ERR_LIB_PROV, PROV_R_INVALID_SEED_LENGTH);
            goto err;
        }
        if (!ossl_ml_dsa_set_prekey(key->ml_dsa_key, 0, 0,
                gctx->priv_seed, ML_DSA_SEED_BYTES, NULL, 0))
            goto err;
        if (!ossl_ml_dsa_generate_key(key->ml_dsa_key)) {
            ERR_raise(ERR_LIB_PROV, PROV_R_FAILED_TO_GENERATE_KEY);
            goto err;
        }
        key->classic_key = ossl_rfc10073_composite_classic_decode(
            PROV_LIBCTX_OF(gctx->provctx), gctx->propq, variant, 1,
            gctx->priv_seed + ML_DSA_SEED_BYTES,
            gctx->priv_seed_len - ML_DSA_SEED_BYTES);
        if (key->classic_key == NULL)
            goto err;
    } else if (!ossl_ml_dsa_generate_key(key->ml_dsa_key)) {
        ERR_raise(ERR_LIB_PROV, PROV_R_FAILED_TO_GENERATE_KEY);
        goto err;
    } else if (variant->classic_type == RFC10073_COMPOSITE_CLASSIC_RSA_PSS) {
        unsigned int rsa_bits = (unsigned int)variant->classic_bits;
        OSSL_PARAM rsa_params[2];

        rsa_params[0] = OSSL_PARAM_construct_uint(OSSL_PKEY_PARAM_RSA_BITS,
            &rsa_bits);
        rsa_params[1] = OSSL_PARAM_construct_end();
        ctx = EVP_PKEY_CTX_new_from_name(PROV_LIBCTX_OF(gctx->provctx),
            "RSA", gctx->propq);
        if (ctx == NULL)
            goto err;
        if (EVP_PKEY_keygen_init(ctx) <= 0)
            goto err;
        if (EVP_PKEY_CTX_set_params(ctx, rsa_params) <= 0)
            goto err;
        if (EVP_PKEY_keygen(ctx, &key->classic_key) <= 0)
            goto err;
    } else if (variant->classic_type == RFC10073_COMPOSITE_CLASSIC_ECDSA) {
        ctx = EVP_PKEY_CTX_new_from_name(PROV_LIBCTX_OF(gctx->provctx),
            "EC", gctx->propq);
        if (ctx == NULL)
            goto err;
        if (EVP_PKEY_keygen_init(ctx) <= 0)
            goto err;
        if (EVP_PKEY_CTX_set_group_name(ctx, variant->ec_curve) <= 0)
            goto err;
        if (EVP_PKEY_keygen(ctx, &key->classic_key) <= 0)
            goto err;
    } else {
        ERR_raise_data(ERR_LIB_PROV, PROV_R_NOT_SUPPORTED,
            "unsupported classic algorithm in %s", variant->name);
        goto err;
    }

    EVP_PKEY_CTX_free(ctx);
    return key;
err:
    EVP_PKEY_CTX_free(ctx);
    ossl_rfc10073_composite_key_free(key);
    return NULL;
}

/**
 * @brief OSSL_FUNC_keymgmt_gettable_params: list the gettable key parameters.
 * @param provctx the provider context; unused
 * @returns the OSSL_PARAM descriptor array: OSSL_PKEY_PARAM_BITS,
 * OSSL_PKEY_PARAM_SECURITY_BITS, OSSL_PKEY_PARAM_MAX_SIZE,
 * OSSL_PKEY_PARAM_MANDATORY_DIGEST, OSSL_PKEY_PARAM_PUB_KEY and
 * OSSL_PKEY_PARAM_PRIV_KEY
 */
static const OSSL_PARAM *rfc10073_composite_gettable_params(void *provctx)
{
    return rfc10073_composite_get_params_list;
}

/**
 * @brief OSSL_FUNC_keymgmt_get_params: get key parameters.
 * OSSL_PKEY_PARAM_BITS is the ML-DSA public key size plus the classical key's
 * size, in bits.
 * OSSL_PKEY_PARAM_MANDATORY_DIGEST is the empty string: the signature takes no
 * explicit digest.
 * OSSL_PKEY_PARAM_PRIV_KEY is mldsaSeed(32) || tradSK and
 * OSSL_PKEY_PARAM_PUB_KEY is mldsaPK || tradPK, per RFC 10073.
 * @param keydata the RFC10073_COMPOSITE_KEY
 * @param params the parameters to fill in, absent entries are skipped
 * @returns 1 on success, 0 if keydata is NULL, params cannot be decoded, a
 * value cannot be set, or the requested key material is unavailable (no
 * ML-DSA seed for the private key, a missing component or one with no positive
 * bits, security bits or size, or classic encoding failure)
 */
static int rfc10073_composite_get_params(void *keydata, OSSL_PARAM params[])
{
    RFC10073_COMPOSITE_KEY *key = keydata;
    struct rfc10073_composite_get_params_st p;

    if (key == NULL || !rfc10073_composite_get_params_decoder(params, &p))
        return 0;

    if (p.bits != NULL) {
        int bits;

        if (!composite_key_get_bits(key, &bits)
            || !OSSL_PARAM_set_int(p.bits, bits))
            return 0;
    }

    if (p.secbits != NULL) {
        int secbits;

        if (!composite_key_get_security_bits(key, &secbits)
            || !OSSL_PARAM_set_int(p.secbits, secbits))
            return 0;
    }

    if (p.maxsize != NULL) {
        int maxsize;

        if (!composite_key_get_max_size(key, &maxsize)
            || !OSSL_PARAM_set_int(p.maxsize, maxsize))
            return 0;
    }

    /*
     * The signature takes no explicit digest; an empty mandatory digest lets
     * apps and CMS drop theirs and use the one-shot digest sign/verify API.
     */
    if (p.dgstp != NULL && !OSSL_PARAM_set_utf8_string(p.dgstp, ""))
        return 0;

    if (p.privkey != NULL) {
        /* Build mldsaSeed(32) || tradSK from the composite key */
        const uint8_t *ml_dsa_seed = ossl_ml_dsa_key_get_seed(key->ml_dsa_key);
        unsigned char *classic_priv = NULL;
        size_t classic_priv_len = 0;
        unsigned char *priv_buf = NULL;
        size_t priv_len;
        int ok = 0;

        if (ml_dsa_seed == NULL || key->classic_key == NULL)
            return 0;
        if (!ossl_rfc10073_composite_classic_encode(key->classic_key, key->propq, 1,
                &classic_priv, &classic_priv_len))
            return 0;
        priv_len = ML_DSA_SEED_BYTES + classic_priv_len;
        priv_buf = OPENSSL_secure_malloc(priv_len);
        if (priv_buf != NULL) {
            memcpy(priv_buf, ml_dsa_seed, ML_DSA_SEED_BYTES);
            memcpy(priv_buf + ML_DSA_SEED_BYTES, classic_priv, classic_priv_len);
            ok = OSSL_PARAM_set_octet_string(p.privkey, priv_buf, priv_len);
            OPENSSL_secure_clear_free(priv_buf, priv_len);
        }
        OPENSSL_clear_free(classic_priv, classic_priv_len);
        if (!ok)
            return 0;
    }

    if (p.pubkey != NULL) {
        /* Build mldsaPK || tradPK from the composite key */
        const ML_DSA_PARAMS *kp = ossl_ml_dsa_key_params(key->ml_dsa_key);
        const uint8_t *ml_dsa_pub = ossl_ml_dsa_key_get_pub(key->ml_dsa_key);
        unsigned char *classic_pub = NULL;
        size_t classic_pub_len = 0;
        unsigned char *pub_buf = NULL;
        size_t pub_len;
        int ok = 0;

        if (ml_dsa_pub == NULL || key->classic_key == NULL)
            return 0;
        if (!ossl_rfc10073_composite_classic_encode(key->classic_key, key->propq, 0,
                &classic_pub, &classic_pub_len))
            return 0;
        pub_len = kp->pk_len + classic_pub_len;
        pub_buf = OPENSSL_malloc(pub_len);
        if (pub_buf != NULL) {
            memcpy(pub_buf, ml_dsa_pub, kp->pk_len);
            memcpy(pub_buf + kp->pk_len, classic_pub, classic_pub_len);
            ok = OSSL_PARAM_set_octet_string(p.pubkey, pub_buf, pub_len);
            OPENSSL_free(pub_buf);
        }
        OPENSSL_free(classic_pub);
        if (!ok)
            return 0;
    }

    return 1;
}

/**
 * @brief OSSL_FUNC_keymgmt_validate: validate the key material.
 * Validates the key material itself (pairwise pub/priv consistency for
 * both sub-keys).
 * @param keydata the RFC10073_COMPOSITE_KEY
 * @param selection OSSL_KEYMGMT_SELECT_* bits; the pairwise checks run only
 * when the full key pair is selected
 * @param check_type check type passed through to the classic key's validation
 * @returns 1 if valid, 0 if the selected material is missing or a check fails
 */
static int rfc10073_composite_validate(const void *keydata, int selection,
    int check_type)
{
    const RFC10073_COMPOSITE_KEY *key = keydata;

    if (!rfc10073_composite_has(keydata, selection))
        return 0;

    if ((selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == OSSL_KEYMGMT_SELECT_KEYPAIR) {
        if (!ossl_ml_dsa_key_pairwise_check(key->ml_dsa_key))
            return 0;

        if (key->classic_key == NULL || !evp_pkey_is_provided(key->classic_key))
            return 0;
        return evp_keymgmt_validate(key->classic_key->keymgmt,
            key->classic_key->keydata,
            selection, check_type);
    }
    return 1;
}

/**
 * @brief OSSL_FUNC_keymgmt_import_types: list the importable parameters.
 * @param selection OSSL_KEYMGMT_SELECT_* bits
 * @returns the OSSL_PARAM descriptor array if the selection includes a key
 * pair, NULL otherwise
 */
static const OSSL_PARAM *rfc10073_composite_import_types(int selection)
{
    if ((selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == 0)
        return NULL;
    return rfc10073_composite_import_params_list;
}

/**
 * @brief OSSL_FUNC_keymgmt_export_types: list the exportable parameters.
 * @param selection OSSL_KEYMGMT_SELECT_* bits
 * @returns the OSSL_PARAM descriptor array if the selection includes a key
 * pair, NULL otherwise
 */
static const OSSL_PARAM *rfc10073_composite_export_types(int selection)
{
    if ((selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == 0)
        return NULL;
    return rfc10073_composite_export_params_list;
}

/**
 * @brief Reconstruct a RFC10073_COMPOSITE_KEY from raw bytes in params[].
 * Uses the wire format defined in RFC 10073:
 *
 *   Public key:  mldsaPK(fixed size) || tradPK(raw)
 *   Private key: mldsaSeed(32 bytes) || tradSK(raw)
 *
 * If a private key is selected but params holds only a public key, the public
 * key is imported.
 * @param keydata the RFC10073_COMPOSITE_KEY to populate; its variant is
 * already set and its ML-DSA component must be allocated
 * @param selection OSSL_KEYMGMT_SELECT_* bits; must include a key pair
 * @param params holds OSSL_PKEY_PARAM_PRIV_KEY or OSSL_PKEY_PARAM_PUB_KEY as an
 * octet string
 * @returns 1 on success, 0 on failure (provider not running, keydata NULL,
 * selection without a key pair, missing or too short key blob, or ML-DSA or
 * classic decode failure)
 */
static int rfc10073_composite_import(void *keydata, int selection,
    const OSSL_PARAM params[])
{
    RFC10073_COMPOSITE_KEY *key = keydata;
    const ML_DSA_PARAMS *kp;
    const uint8_t *buf;
    size_t buf_len, ml_dsa_len;
    OSSL_LIB_CTX *libctx;
    const char *pname;
    const OSSL_PARAM *p;
    int include_priv;

    if (!ossl_prov_is_running() || key == NULL)
        return 0;

    if ((selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == 0)
        return 0;

    include_priv = ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0);
    kp = ossl_ml_dsa_key_params(key->ml_dsa_key);
    libctx = ossl_ml_dsa_key_get0_libctx(key->ml_dsa_key);

    /*
     * The caller's property query applies to every fetch from here on, for
     * both components. It is kept in the key for later encodings.
     */
    p = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_PROPERTIES);
    if (p != NULL) {
        char *propq = NULL;

        if (p->data_type != OSSL_PARAM_UTF8_STRING
            || !OSSL_PARAM_get_utf8_string(p, &propq, 0))
            return 0;
        OPENSSL_free(key->propq);
        key->propq = propq;
        if (!ossl_ml_dsa_key_fetch_digests(key->ml_dsa_key, key->propq))
            return 0;
    }

    /* 1. Extract the combined octet string (ml_dsa_bytes || classic_bytes).
     *
     * EVP_PKEY_new_raw_public_key_ex() calls EVP_PKEY_fromdata() with
     * EVP_PKEY_KEYPAIR as the selection but only provides PUB_KEY in params.
     * Fall back to PUB_KEY when the caller asked for private but only supplied
     * a public-key blob.
     */
    pname = include_priv ? OSSL_PKEY_PARAM_PRIV_KEY : OSSL_PKEY_PARAM_PUB_KEY;
    p = OSSL_PARAM_locate_const(params, pname);
    if (p == NULL && include_priv) {
        /* No private key in params — try loading as public key only */
        include_priv = 0;
        pname = OSSL_PKEY_PARAM_PUB_KEY;
        p = OSSL_PARAM_locate_const(params, pname);
    }
    if (p == NULL
        || !OSSL_PARAM_get_octet_string_ptr(p, (const void **)&buf, &buf_len))
        return 0;

    /*
     * 2. Split at the ML-DSA boundary per RFC 10073:
     *    - Private key: first ML_DSA_SEED_BYTES (32) bytes are the seed,
     *      NOT the expanded key (sk_len is 4032/3936/etc.).
     *    - Public key: first kp->pk_len bytes (1312/1952/2592).
     */
    ml_dsa_len = include_priv ? ML_DSA_SEED_BYTES : kp->pk_len;
    if (buf_len <= ml_dsa_len)
        return 0;

    if (include_priv) {
        /*
         * Load the 32-byte seed and expand it into the full key pair.
         * ossl_ml_dsa_set_prekey stores the seed; ossl_ml_dsa_generate_key
         * derives rho, K, A, s1, s2, t0, t1 from it.
         */
        if (!ossl_ml_dsa_set_prekey(key->ml_dsa_key, 0, 0,
                buf, ML_DSA_SEED_BYTES, NULL, 0))
            return 0;
        if (!ossl_ml_dsa_generate_key(key->ml_dsa_key)) {
            ERR_raise(ERR_LIB_PROV, PROV_R_FAILED_TO_GENERATE_KEY);
            return 0;
        }
    } else {
        if (!ossl_ml_dsa_pk_decode(key->ml_dsa_key, buf, ml_dsa_len))
            return 0;
    }

    /* 3. Decode the classic portion from its raw wire format */
    key->classic_key = ossl_rfc10073_composite_classic_decode(libctx, key->propq,
        key->variant, include_priv,
        buf + ml_dsa_len,
        buf_len - ml_dsa_len);
    return key->classic_key != NULL;
}

/**
 * @brief OSSL_FUNC_keymgmt_export: serialize both sub-keys into an OSSL_PARAM array.
 * Wire format per RFC 10073:
 *   Public key:  mldsaPK(pk_len bytes) || tradPK(raw)
 *   Private key: mldsaSeed(32 bytes)   || tradSK(raw)
 * The private key is exported as OSSL_PKEY_PARAM_PRIV_KEY and the public key
 * as OSSL_PKEY_PARAM_PUB_KEY, in a single param_cb call.
 * @param keydata the RFC10073_COMPOSITE_KEY
 * @param selection OSSL_KEYMGMT_SELECT_* bits; must include a key pair
 * @param param_cb callback receiving the OSSL_PARAM array
 * @param cbarg opaque argument passed to param_cb
 * @returns the result of param_cb (1 on success), or 0 if the provider is not
 * running, keydata is NULL, the selected material is missing, the ML-DSA seed
 * is unavailable for a private key, or encoding or allocation fails
 */
static int rfc10073_composite_export(void *keydata, int selection,
    OSSL_CALLBACK *param_cb, void *cbarg)
{
    RFC10073_COMPOSITE_KEY *key = keydata;
    const ML_DSA_PARAMS *kp;
    const uint8_t *ml_dsa_bytes;
    unsigned char *priv_buf = NULL, *pub_buf = NULL;
    unsigned char *classic_priv = NULL, *classic_pub = NULL;
    size_t classic_priv_len = 0, classic_pub_len = 0;
    size_t priv_len = 0, pub_len = 0;
    OSSL_PARAM params[3];
    int include_priv, pnum = 0, ret = 0;

    if (!ossl_prov_is_running() || key == NULL)
        return 0;
    if ((selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == 0)
        return 0;
    if (!rfc10073_composite_has(keydata, selection))
        return 0;

    kp = ossl_ml_dsa_key_params(key->ml_dsa_key);
    include_priv = ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0);

    /* ---- Private key: mldsaSeed(32) || tradSK(raw) ---- */
    if (include_priv) {
        ml_dsa_bytes = ossl_ml_dsa_key_get_seed(key->ml_dsa_key);
        if (ml_dsa_bytes == NULL)
            goto done; /* seed required; key was not loaded from seed */
        if (!ossl_rfc10073_composite_classic_encode(key->classic_key, key->propq, 1,
                &classic_priv, &classic_priv_len))
            goto done;
        priv_len = ML_DSA_SEED_BYTES + classic_priv_len;
        priv_buf = OPENSSL_secure_malloc(priv_len);
        if (priv_buf == NULL)
            goto done;
        memcpy(priv_buf, ml_dsa_bytes, ML_DSA_SEED_BYTES);
        memcpy(priv_buf + ML_DSA_SEED_BYTES, classic_priv, classic_priv_len);
        params[pnum++] = OSSL_PARAM_construct_octet_string(
            OSSL_PKEY_PARAM_PRIV_KEY, priv_buf, priv_len);
    }

    /* ---- Public key: mldsaPK(pk_len) || tradPK(raw) ---- */
    if ((selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) != 0) {
        ml_dsa_bytes = ossl_ml_dsa_key_get_pub(key->ml_dsa_key);
        if (ml_dsa_bytes == NULL)
            goto done;
        if (!ossl_rfc10073_composite_classic_encode(key->classic_key, key->propq, 0,
                &classic_pub, &classic_pub_len))
            goto done;
        pub_len = kp->pk_len + classic_pub_len;
        pub_buf = OPENSSL_malloc(pub_len);
        if (pub_buf == NULL)
            goto done;
        memcpy(pub_buf, ml_dsa_bytes, kp->pk_len);
        memcpy(pub_buf + kp->pk_len, classic_pub, classic_pub_len);
        params[pnum++] = OSSL_PARAM_construct_octet_string(
            OSSL_PKEY_PARAM_PUB_KEY, pub_buf, pub_len);
    }

    if (pnum == 0)
        goto done;
    params[pnum] = OSSL_PARAM_construct_end();
    ret = param_cb(params, cbarg);

done:
    if (priv_buf != NULL)
        OPENSSL_secure_clear_free(priv_buf, priv_len);
    if (classic_priv != NULL)
        OPENSSL_clear_free(classic_priv, classic_priv_len);
    OPENSSL_free(pub_buf);
    OPENSSL_free(classic_pub);
    return ret;
}

/**
 * @brief OSSL_FUNC_keymgmt_dup: duplicate a composite key.
 * @param keydata_from the RFC10073_COMPOSITE_KEY to copy
 * @param selection OSSL_KEYMGMT_SELECT_* bits, applied to the ML-DSA component;
 * the classic component is always duplicated in full
 * @returns a newly allocated key, or NULL on failure or when the provider is
 * not running
 */
static void *rfc10073_composite_dup_key(const void *keydata_from, int selection)
{
    const RFC10073_COMPOSITE_KEY *src = keydata_from;
    RFC10073_COMPOSITE_KEY *key;

    if (!ossl_prov_is_running() || src == NULL)
        return NULL;

    key = OPENSSL_zalloc(sizeof(*key));
    if (key == NULL)
        return NULL;
    key->variant = src->variant;

    key->ml_dsa_key = ossl_ml_dsa_key_dup(src->ml_dsa_key, selection);
    if (key->ml_dsa_key == NULL)
        goto err;

    key->classic_key = EVP_PKEY_dup(src->classic_key);
    if (key->classic_key == NULL)
        goto err;

    if (src->propq != NULL) {
        key->propq = OPENSSL_strdup(src->propq);
        if (key->propq == NULL)
            goto err;
    }

    return key;
err:
    ossl_rfc10073_composite_key_free(key);
    return NULL;
}

/**
 * @brief OSSL_FUNC_keymgmt_match: compare two composite keys.
 * @param keydata1 the first RFC10073_COMPOSITE_KEY
 * @param keydata2 the second RFC10073_COMPOSITE_KEY
 * @param selection OSSL_KEYMGMT_SELECT_* bits, applied to the ML-DSA components;
 * the classic components are always compared with EVP_PKEY_eq()
 * @returns 1 if both components match, 0 if they differ, either key is NULL or
 * the provider is not running
 */
static int rfc10073_composite_match(const void *keydata1, const void *keydata2,
    int selection)
{
    const RFC10073_COMPOSITE_KEY *key1 = keydata1;
    const RFC10073_COMPOSITE_KEY *key2 = keydata2;

    if (!ossl_prov_is_running())
        return 0;
    if (key1 == NULL || key2 == NULL)
        return 0;
    if (!ossl_ml_dsa_key_equal(key1->ml_dsa_key, key2->ml_dsa_key, selection))
        return 0;
    if (!EVP_PKEY_eq(key1->classic_key, key2->classic_key))
        return 0;
    return 1;
}

/**
 * @brief OSSL_FUNC_keymgmt_load: take ownership of a key from an object reference.
 * The reference holds the address of the key; it is cleared on success so the
 * key has a single owner.  An ML-DSA seed without public key is expanded into
 * the full key pair.
 * @param reference pointer to the RFC10073_COMPOSITE_KEY address
 * @param reference_sz size of the reference, must be sizeof(RFC10073_COMPOSITE_KEY *)
 * @returns the key, or NULL if the arguments are invalid, the classic component
 * is not a provider-side key or the ML-DSA expansion fails; the key is freed
 * in the last two cases
 */
static void *rfc10073_composite_load(const void *reference, size_t reference_sz)
{
    RFC10073_COMPOSITE_KEY *key = NULL;
    const uint8_t *seed;

    if (!ossl_prov_is_running() || reference == NULL
        || reference_sz != sizeof(key))
        return NULL;

    /* The contents of the reference is the address to our object */
    key = *(RFC10073_COMPOSITE_KEY **)reference;
    /* We grabbed, so we detach it */
    *(RFC10073_COMPOSITE_KEY **)reference = NULL;

    if (key == NULL)
        return NULL;

    /*
     * Classic half must be a fully-loaded, provider-side key.
     * Unlike ML-DSA there is no "prekey" mechanism for EVP_PKEY —
     * the classic component must already be complete in the reference.
     */
    if (key->classic_key == NULL || !evp_pkey_is_provided(key->classic_key))
        goto err;

    /* All done if the ML-DSA public key is already present. */
    if (ossl_ml_dsa_key_get_pub(key->ml_dsa_key) != NULL)
        return key;

    /*
     * Handle ML-DSA prekey: composite wire format stores only the 32-byte
     * seed (never the expanded sk), so the only valid prekey state here is
     * seed-present.  Expand it to derive the full key pair.
     */
    seed = ossl_ml_dsa_key_get_seed(key->ml_dsa_key);
    if (seed != NULL) {
        if (ossl_ml_dsa_generate_key(key->ml_dsa_key))
            return key;
    } else {
        /* No pub and no seed: public-key-only reference, return as-is. */
        return key;
    }

err:
    ossl_rfc10073_composite_key_free(key);
    return NULL;
}

/**
 * @brief OSSL_FUNC_keymgmt_new_ex: allocate an empty key, using the caller's
 * property query from OSSL_PKEY_PARAM_PROPERTIES if one is given.
 * @param provctx the provider context
 * @param params parameters that may hold OSSL_PKEY_PARAM_PROPERTIES, may be NULL
 * @param variant the composite variant of the key
 * @returns the new key, or NULL on failure or a non-string "properties"
 */
static void *rfc10073_composite_new_key_ex_for(void *provctx,
    const OSSL_PARAM params[], const RFC10073_COMPOSITE_VARIANT *variant)
{
    struct rfc10073_composite_new_key_ex_params_st p;
    const char *propq = NULL;

    if (!rfc10073_composite_new_key_ex_params_decoder(params, &p))
        return NULL;
    if (p.propq != NULL) {
        if (p.propq->data_type != OSSL_PARAM_UTF8_STRING)
            return NULL;
        propq = p.propq->data;
    }
    return ossl_prov_rfc10073_composite_new(provctx, propq, variant);
}

/*
 * The per-variant keymgmt functions: new, new_ex and gen_init cannot tell
 * which variant they serve, so each variant has its own, which only gets the
 * variant from the table in rfc10073_composite_codecs.c and calls the shared
 * function above. Every other callback in the dispatch tables is shared by all
 * variants. A new variant needs a set of these and a dispatch table.
 */

/* ML-DSA-44-RSA2048-PSS-SHA256 */

static void *rfc10073_composite_mldsa44_rsa2048_pss_sha256_new_key(void *provctx)
{
    return ossl_prov_rfc10073_composite_new(provctx, NULL,
        &ossl_rfc10073_composite_variant_mldsa44_rsa2048_pss_sha256);
}

static void *rfc10073_composite_mldsa44_rsa2048_pss_sha256_new_key_ex(void *provctx,
    const OSSL_PARAM params[])
{
    return rfc10073_composite_new_key_ex_for(provctx, params,
        &ossl_rfc10073_composite_variant_mldsa44_rsa2048_pss_sha256);
}

static void *rfc10073_composite_mldsa44_rsa2048_pss_sha256_gen_init(void *provctx,
    int selection, const OSSL_PARAM params[])
{
    return rfc10073_composite_gen_init_for(provctx, selection, params,
        &ossl_rfc10073_composite_variant_mldsa44_rsa2048_pss_sha256);
}

const OSSL_DISPATCH ossl_mldsa44_rsa2048_pss_sha256_keymgmt_functions[] = {
    { OSSL_FUNC_KEYMGMT_NEW, (void (*)(void))rfc10073_composite_mldsa44_rsa2048_pss_sha256_new_key },
    { OSSL_FUNC_KEYMGMT_NEW_EX, (void (*)(void))rfc10073_composite_mldsa44_rsa2048_pss_sha256_new_key_ex },
    { OSSL_FUNC_KEYMGMT_FREE, (void (*)(void))rfc10073_composite_free_key },
    { OSSL_FUNC_KEYMGMT_HAS, (void (*)(void))rfc10073_composite_has },
    { OSSL_FUNC_KEYMGMT_MATCH, (void (*)(void))rfc10073_composite_match },
    { OSSL_FUNC_KEYMGMT_IMPORT, (void (*)(void))rfc10073_composite_import },
    { OSSL_FUNC_KEYMGMT_IMPORT_TYPES, (void (*)(void))rfc10073_composite_import_types },
    { OSSL_FUNC_KEYMGMT_EXPORT, (void (*)(void))rfc10073_composite_export },
    { OSSL_FUNC_KEYMGMT_EXPORT_TYPES, (void (*)(void))rfc10073_composite_export_types },
    { OSSL_FUNC_KEYMGMT_LOAD, (void (*)(void))rfc10073_composite_load },
    { OSSL_FUNC_KEYMGMT_GET_PARAMS, (void (*)(void))rfc10073_composite_get_params },
    { OSSL_FUNC_KEYMGMT_GETTABLE_PARAMS, (void (*)(void))rfc10073_composite_gettable_params },
    { OSSL_FUNC_KEYMGMT_VALIDATE, (void (*)(void))rfc10073_composite_validate },
    { OSSL_FUNC_KEYMGMT_GEN_INIT, (void (*)(void))rfc10073_composite_mldsa44_rsa2048_pss_sha256_gen_init },
    { OSSL_FUNC_KEYMGMT_GEN, (void (*)(void))rfc10073_composite_gen },
    { OSSL_FUNC_KEYMGMT_GEN_CLEANUP, (void (*)(void))rfc10073_composite_gen_cleanup },
    { OSSL_FUNC_KEYMGMT_GEN_SET_PARAMS, (void (*)(void))rfc10073_composite_gen_set_params },
    { OSSL_FUNC_KEYMGMT_GEN_SETTABLE_PARAMS, (void (*)(void))rfc10073_composite_gen_settable_params },
    { OSSL_FUNC_KEYMGMT_DUP, (void (*)(void))rfc10073_composite_dup_key },
    OSSL_DISPATCH_END
};

/* ML-DSA-65-ECDSA-P384-SHA512 */

static void *rfc10073_composite_mldsa65_ecdsa_p384_sha512_new_key(void *provctx)
{
    return ossl_prov_rfc10073_composite_new(provctx, NULL,
        &ossl_rfc10073_composite_variant_mldsa65_ecdsa_p384_sha512);
}

static void *rfc10073_composite_mldsa65_ecdsa_p384_sha512_new_key_ex(void *provctx,
    const OSSL_PARAM params[])
{
    return rfc10073_composite_new_key_ex_for(provctx, params,
        &ossl_rfc10073_composite_variant_mldsa65_ecdsa_p384_sha512);
}

static void *rfc10073_composite_mldsa65_ecdsa_p384_sha512_gen_init(void *provctx,
    int selection, const OSSL_PARAM params[])
{
    return rfc10073_composite_gen_init_for(provctx, selection, params,
        &ossl_rfc10073_composite_variant_mldsa65_ecdsa_p384_sha512);
}

const OSSL_DISPATCH ossl_mldsa65_ecdsa_p384_sha512_keymgmt_functions[] = {
    { OSSL_FUNC_KEYMGMT_NEW, (void (*)(void))rfc10073_composite_mldsa65_ecdsa_p384_sha512_new_key },
    { OSSL_FUNC_KEYMGMT_NEW_EX, (void (*)(void))rfc10073_composite_mldsa65_ecdsa_p384_sha512_new_key_ex },
    { OSSL_FUNC_KEYMGMT_FREE, (void (*)(void))rfc10073_composite_free_key },
    { OSSL_FUNC_KEYMGMT_HAS, (void (*)(void))rfc10073_composite_has },
    { OSSL_FUNC_KEYMGMT_MATCH, (void (*)(void))rfc10073_composite_match },
    { OSSL_FUNC_KEYMGMT_IMPORT, (void (*)(void))rfc10073_composite_import },
    { OSSL_FUNC_KEYMGMT_IMPORT_TYPES, (void (*)(void))rfc10073_composite_import_types },
    { OSSL_FUNC_KEYMGMT_EXPORT, (void (*)(void))rfc10073_composite_export },
    { OSSL_FUNC_KEYMGMT_EXPORT_TYPES, (void (*)(void))rfc10073_composite_export_types },
    { OSSL_FUNC_KEYMGMT_LOAD, (void (*)(void))rfc10073_composite_load },
    { OSSL_FUNC_KEYMGMT_GET_PARAMS, (void (*)(void))rfc10073_composite_get_params },
    { OSSL_FUNC_KEYMGMT_GETTABLE_PARAMS, (void (*)(void))rfc10073_composite_gettable_params },
    { OSSL_FUNC_KEYMGMT_VALIDATE, (void (*)(void))rfc10073_composite_validate },
    { OSSL_FUNC_KEYMGMT_GEN_INIT, (void (*)(void))rfc10073_composite_mldsa65_ecdsa_p384_sha512_gen_init },
    { OSSL_FUNC_KEYMGMT_GEN, (void (*)(void))rfc10073_composite_gen },
    { OSSL_FUNC_KEYMGMT_GEN_CLEANUP, (void (*)(void))rfc10073_composite_gen_cleanup },
    { OSSL_FUNC_KEYMGMT_GEN_SET_PARAMS, (void (*)(void))rfc10073_composite_gen_set_params },
    { OSSL_FUNC_KEYMGMT_GEN_SETTABLE_PARAMS, (void (*)(void))rfc10073_composite_gen_settable_params },
    { OSSL_FUNC_KEYMGMT_DUP, (void (*)(void))rfc10073_composite_dup_key },
    OSSL_DISPATCH_END
};

/* ML-DSA-87-ECDSA-P384-SHA512 */

static void *rfc10073_composite_mldsa87_ecdsa_p384_sha512_new_key(void *provctx)
{
    return ossl_prov_rfc10073_composite_new(provctx, NULL,
        &ossl_rfc10073_composite_variant_mldsa87_ecdsa_p384_sha512);
}

static void *rfc10073_composite_mldsa87_ecdsa_p384_sha512_new_key_ex(void *provctx,
    const OSSL_PARAM params[])
{
    return rfc10073_composite_new_key_ex_for(provctx, params,
        &ossl_rfc10073_composite_variant_mldsa87_ecdsa_p384_sha512);
}

static void *rfc10073_composite_mldsa87_ecdsa_p384_sha512_gen_init(void *provctx,
    int selection, const OSSL_PARAM params[])
{
    return rfc10073_composite_gen_init_for(provctx, selection, params,
        &ossl_rfc10073_composite_variant_mldsa87_ecdsa_p384_sha512);
}

const OSSL_DISPATCH ossl_mldsa87_ecdsa_p384_sha512_keymgmt_functions[] = {
    { OSSL_FUNC_KEYMGMT_NEW, (void (*)(void))rfc10073_composite_mldsa87_ecdsa_p384_sha512_new_key },
    { OSSL_FUNC_KEYMGMT_NEW_EX, (void (*)(void))rfc10073_composite_mldsa87_ecdsa_p384_sha512_new_key_ex },
    { OSSL_FUNC_KEYMGMT_FREE, (void (*)(void))rfc10073_composite_free_key },
    { OSSL_FUNC_KEYMGMT_HAS, (void (*)(void))rfc10073_composite_has },
    { OSSL_FUNC_KEYMGMT_MATCH, (void (*)(void))rfc10073_composite_match },
    { OSSL_FUNC_KEYMGMT_IMPORT, (void (*)(void))rfc10073_composite_import },
    { OSSL_FUNC_KEYMGMT_IMPORT_TYPES, (void (*)(void))rfc10073_composite_import_types },
    { OSSL_FUNC_KEYMGMT_EXPORT, (void (*)(void))rfc10073_composite_export },
    { OSSL_FUNC_KEYMGMT_EXPORT_TYPES, (void (*)(void))rfc10073_composite_export_types },
    { OSSL_FUNC_KEYMGMT_LOAD, (void (*)(void))rfc10073_composite_load },
    { OSSL_FUNC_KEYMGMT_GET_PARAMS, (void (*)(void))rfc10073_composite_get_params },
    { OSSL_FUNC_KEYMGMT_GETTABLE_PARAMS, (void (*)(void))rfc10073_composite_gettable_params },
    { OSSL_FUNC_KEYMGMT_VALIDATE, (void (*)(void))rfc10073_composite_validate },
    { OSSL_FUNC_KEYMGMT_GEN_INIT, (void (*)(void))rfc10073_composite_mldsa87_ecdsa_p384_sha512_gen_init },
    { OSSL_FUNC_KEYMGMT_GEN, (void (*)(void))rfc10073_composite_gen },
    { OSSL_FUNC_KEYMGMT_GEN_CLEANUP, (void (*)(void))rfc10073_composite_gen_cleanup },
    { OSSL_FUNC_KEYMGMT_GEN_SET_PARAMS, (void (*)(void))rfc10073_composite_gen_set_params },
    { OSSL_FUNC_KEYMGMT_GEN_SETTABLE_PARAMS, (void (*)(void))rfc10073_composite_gen_settable_params },
    { OSSL_FUNC_KEYMGMT_DUP, (void (*)(void))rfc10073_composite_dup_key },
    OSSL_DISPATCH_END
};

/* ML-DSA-87-RSA4096-PSS-SHA512 */

static void *rfc10073_composite_mldsa87_rsa4096_pss_sha512_new_key(void *provctx)
{
    return ossl_prov_rfc10073_composite_new(provctx, NULL,
        &ossl_rfc10073_composite_variant_mldsa87_rsa4096_pss_sha512);
}

static void *rfc10073_composite_mldsa87_rsa4096_pss_sha512_new_key_ex(void *provctx,
    const OSSL_PARAM params[])
{
    return rfc10073_composite_new_key_ex_for(provctx, params,
        &ossl_rfc10073_composite_variant_mldsa87_rsa4096_pss_sha512);
}

static void *rfc10073_composite_mldsa87_rsa4096_pss_sha512_gen_init(void *provctx,
    int selection, const OSSL_PARAM params[])
{
    return rfc10073_composite_gen_init_for(provctx, selection, params,
        &ossl_rfc10073_composite_variant_mldsa87_rsa4096_pss_sha512);
}

const OSSL_DISPATCH ossl_mldsa87_rsa4096_pss_sha512_keymgmt_functions[] = {
    { OSSL_FUNC_KEYMGMT_NEW, (void (*)(void))rfc10073_composite_mldsa87_rsa4096_pss_sha512_new_key },
    { OSSL_FUNC_KEYMGMT_NEW_EX, (void (*)(void))rfc10073_composite_mldsa87_rsa4096_pss_sha512_new_key_ex },
    { OSSL_FUNC_KEYMGMT_FREE, (void (*)(void))rfc10073_composite_free_key },
    { OSSL_FUNC_KEYMGMT_HAS, (void (*)(void))rfc10073_composite_has },
    { OSSL_FUNC_KEYMGMT_MATCH, (void (*)(void))rfc10073_composite_match },
    { OSSL_FUNC_KEYMGMT_IMPORT, (void (*)(void))rfc10073_composite_import },
    { OSSL_FUNC_KEYMGMT_IMPORT_TYPES, (void (*)(void))rfc10073_composite_import_types },
    { OSSL_FUNC_KEYMGMT_EXPORT, (void (*)(void))rfc10073_composite_export },
    { OSSL_FUNC_KEYMGMT_EXPORT_TYPES, (void (*)(void))rfc10073_composite_export_types },
    { OSSL_FUNC_KEYMGMT_LOAD, (void (*)(void))rfc10073_composite_load },
    { OSSL_FUNC_KEYMGMT_GET_PARAMS, (void (*)(void))rfc10073_composite_get_params },
    { OSSL_FUNC_KEYMGMT_GETTABLE_PARAMS, (void (*)(void))rfc10073_composite_gettable_params },
    { OSSL_FUNC_KEYMGMT_VALIDATE, (void (*)(void))rfc10073_composite_validate },
    { OSSL_FUNC_KEYMGMT_GEN_INIT, (void (*)(void))rfc10073_composite_mldsa87_rsa4096_pss_sha512_gen_init },
    { OSSL_FUNC_KEYMGMT_GEN, (void (*)(void))rfc10073_composite_gen },
    { OSSL_FUNC_KEYMGMT_GEN_CLEANUP, (void (*)(void))rfc10073_composite_gen_cleanup },
    { OSSL_FUNC_KEYMGMT_GEN_SET_PARAMS, (void (*)(void))rfc10073_composite_gen_set_params },
    { OSSL_FUNC_KEYMGMT_GEN_SETTABLE_PARAMS, (void (*)(void))rfc10073_composite_gen_settable_params },
    { OSSL_FUNC_KEYMGMT_DUP, (void (*)(void))rfc10073_composite_dup_key },
    OSSL_DISPATCH_END
};

/* ML-DSA-87-ECDSA-P521-SHA512 */

static void *rfc10073_composite_mldsa87_ecdsa_p521_sha512_new_key(void *provctx)
{
    return ossl_prov_rfc10073_composite_new(provctx, NULL,
        &ossl_rfc10073_composite_variant_mldsa87_ecdsa_p521_sha512);
}

static void *rfc10073_composite_mldsa87_ecdsa_p521_sha512_new_key_ex(void *provctx,
    const OSSL_PARAM params[])
{
    return rfc10073_composite_new_key_ex_for(provctx, params,
        &ossl_rfc10073_composite_variant_mldsa87_ecdsa_p521_sha512);
}

static void *rfc10073_composite_mldsa87_ecdsa_p521_sha512_gen_init(void *provctx,
    int selection, const OSSL_PARAM params[])
{
    return rfc10073_composite_gen_init_for(provctx, selection, params,
        &ossl_rfc10073_composite_variant_mldsa87_ecdsa_p521_sha512);
}

const OSSL_DISPATCH ossl_mldsa87_ecdsa_p521_sha512_keymgmt_functions[] = {
    { OSSL_FUNC_KEYMGMT_NEW, (void (*)(void))rfc10073_composite_mldsa87_ecdsa_p521_sha512_new_key },
    { OSSL_FUNC_KEYMGMT_NEW_EX, (void (*)(void))rfc10073_composite_mldsa87_ecdsa_p521_sha512_new_key_ex },
    { OSSL_FUNC_KEYMGMT_FREE, (void (*)(void))rfc10073_composite_free_key },
    { OSSL_FUNC_KEYMGMT_HAS, (void (*)(void))rfc10073_composite_has },
    { OSSL_FUNC_KEYMGMT_MATCH, (void (*)(void))rfc10073_composite_match },
    { OSSL_FUNC_KEYMGMT_IMPORT, (void (*)(void))rfc10073_composite_import },
    { OSSL_FUNC_KEYMGMT_IMPORT_TYPES, (void (*)(void))rfc10073_composite_import_types },
    { OSSL_FUNC_KEYMGMT_EXPORT, (void (*)(void))rfc10073_composite_export },
    { OSSL_FUNC_KEYMGMT_EXPORT_TYPES, (void (*)(void))rfc10073_composite_export_types },
    { OSSL_FUNC_KEYMGMT_LOAD, (void (*)(void))rfc10073_composite_load },
    { OSSL_FUNC_KEYMGMT_GET_PARAMS, (void (*)(void))rfc10073_composite_get_params },
    { OSSL_FUNC_KEYMGMT_GETTABLE_PARAMS, (void (*)(void))rfc10073_composite_gettable_params },
    { OSSL_FUNC_KEYMGMT_VALIDATE, (void (*)(void))rfc10073_composite_validate },
    { OSSL_FUNC_KEYMGMT_GEN_INIT, (void (*)(void))rfc10073_composite_mldsa87_ecdsa_p521_sha512_gen_init },
    { OSSL_FUNC_KEYMGMT_GEN, (void (*)(void))rfc10073_composite_gen },
    { OSSL_FUNC_KEYMGMT_GEN_CLEANUP, (void (*)(void))rfc10073_composite_gen_cleanup },
    { OSSL_FUNC_KEYMGMT_GEN_SET_PARAMS, (void (*)(void))rfc10073_composite_gen_set_params },
    { OSSL_FUNC_KEYMGMT_GEN_SETTABLE_PARAMS, (void (*)(void))rfc10073_composite_gen_settable_params },
    { OSSL_FUNC_KEYMGMT_DUP, (void (*)(void))rfc10073_composite_dup_key },
    OSSL_DISPATCH_END
};
