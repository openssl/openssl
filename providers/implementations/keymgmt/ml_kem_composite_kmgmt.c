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
#include "crypto/evp.h"
#include "prov/implementations.h"
#include "prov/ml_kem_composite.h"
#include "prov/ml_kem_composite_codecs.h"
#include "prov/provider_ctx.h"
#include "prov/providercommon.h"
#include "prov/securitycheck.h"
#include "providers/implementations/keymgmt/keymgmtcommon.inc"
#include "providers/implementations/keymgmt/ml_kem_composite_kmgmt.inc"

/**
 * @struct ml_kem_composite_gen_ctx_st
 * @brief Key generation context.
 */
typedef struct ml_kem_composite_gen_ctx_st {
    const ML_KEM_COMPOSITE_VARIANT *variant; /**< The variant to generate */
    OSSL_LIB_CTX *libctx; /**< Library context for algorithm fetches */
    char *propq; /**< Property query for algorithm fetches, NULL if unset */
    int selection; /**< OSSL_KEYMGMT_SELECT_* bits of what to generate */
    uint8_t *priv_seed; /**< Optional: mlkemSeed||tradSK for deterministic gen, NULL if unset */
    size_t priv_seed_len; /**< Length in bytes of priv_seed, 0 if unset */
} ML_KEM_COMPOSITE_GEN_CTX;

/* Forward declarations of all shared keymgmt functions */
static OSSL_FUNC_keymgmt_free_fn ml_kem_composite_free_key;
static OSSL_FUNC_keymgmt_has_fn ml_kem_composite_has;
static OSSL_FUNC_keymgmt_match_fn ml_kem_composite_match;
static OSSL_FUNC_keymgmt_dup_fn ml_kem_composite_dup_key;
static OSSL_FUNC_keymgmt_validate_fn ml_kem_composite_validate;
static OSSL_FUNC_keymgmt_import_fn ml_kem_composite_import;
static OSSL_FUNC_keymgmt_export_fn ml_kem_composite_export;
static OSSL_FUNC_keymgmt_import_types_fn ml_kem_composite_imexport_types;
static OSSL_FUNC_keymgmt_gettable_params_fn ml_kem_composite_gettable_params;
static OSSL_FUNC_keymgmt_get_params_fn ml_kem_composite_get_params;
static OSSL_FUNC_keymgmt_load_fn ml_kem_composite_load;
static OSSL_FUNC_keymgmt_gen_fn ml_kem_composite_gen;
static OSSL_FUNC_keymgmt_gen_cleanup_fn ml_kem_composite_gen_cleanup;
static OSSL_FUNC_keymgmt_gen_set_params_fn ml_kem_composite_gen_set_params;
static OSSL_FUNC_keymgmt_gen_settable_params_fn ml_kem_composite_gen_settable_params;
#if defined(FIPS_MODULE)
static OSSL_FUNC_keymgmt_gen_get_params_fn ml_kem_composite_gen_get_params;
#endif /* defined(FIPS_MODULE) */

ML_KEM_COMPOSITE_KEY *ossl_ml_kem_composite_key_new(OSSL_LIB_CTX *libctx,
    const char *propq, const ML_KEM_COMPOSITE_VARIANT *variant)
{
    ML_KEM_COMPOSITE_KEY *key;

    if (!ossl_prov_is_running()
        || variant == NULL
        || (key = OPENSSL_zalloc(sizeof(*key))) == NULL)
        return NULL;

    key->variant = variant;
    key->ml_kem_info = ossl_ml_kem_get_vinfo(variant->ml_kem_evp_type);
    key->libctx = libctx;
    if (key->ml_kem_info == NULL
        || (propq != NULL && (key->propq = OPENSSL_strdup(propq)) == NULL)) {
        OPENSSL_free(key);
        return NULL;
    }
    return key;
}

void ossl_ml_kem_composite_key_free(ML_KEM_COMPOSITE_KEY *key)
{
    if (key == NULL)
        return;
    EVP_PKEY_free(key->ml_kem_key);
    EVP_PKEY_free(key->classic_key);
    OPENSSL_free(key->propq);
    OPENSSL_free(key);
}

/**
 * @brief Check that both components of a composite key exist.
 * @param key the composite key
 * @returns 1 if both components are present, 0 otherwise
 */
static int composite_key_has_components(const ML_KEM_COMPOSITE_KEY *key)
{
    return key->ml_kem_key != NULL && key->classic_key != NULL;
}

static void ml_kem_composite_free_key(void *keydata)
{
    ossl_ml_kem_composite_key_free(keydata);
}

static int ml_kem_composite_has(const void *keydata, int selection)
{
    const ML_KEM_COMPOSITE_KEY *key = keydata;

    if (!ossl_prov_is_running() || key == NULL)
        return 0;
    if ((selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == 0)
        return 1; /* the selection is not missing */
    if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0 && !key->has_priv)
        return 0;
    return composite_key_has_components(key);
}

static int ml_kem_composite_match(const void *keydata1, const void *keydata2,
    int selection)
{
    const ML_KEM_COMPOSITE_KEY *key1 = keydata1;
    const ML_KEM_COMPOSITE_KEY *key2 = keydata2;

    if (!ossl_prov_is_running() || key1 == NULL || key2 == NULL)
        return 0;
    if (key1->variant != key2->variant)
        return 0;
    if ((selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == 0)
        return 1;
    if (!composite_key_has_components(key1) || !composite_key_has_components(key2))
        return 0;
    return EVP_PKEY_eq(key1->ml_kem_key, key2->ml_kem_key) == 1
        && EVP_PKEY_eq(key1->classic_key, key2->classic_key) == 1;
}

static void *ml_kem_composite_dup_key(const void *keydata_from, int selection)
{
    const ML_KEM_COMPOSITE_KEY *src = keydata_from;
    ML_KEM_COMPOSITE_KEY *key;

    if (src == NULL
        || (key = ossl_ml_kem_composite_key_new(src->libctx, src->propq,
                src->variant))
            == NULL)
        return NULL;

    if ((selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == 0
        || !composite_key_has_components(src))
        return key;

    if ((selection & OSSL_KEYMGMT_SELECT_KEYPAIR) != OSSL_KEYMGMT_SELECT_KEYPAIR) {
        ERR_raise(ERR_LIB_PROV, PROV_R_UNSUPPORTED_SELECTION);
        goto err;
    }
    if ((key->ml_kem_key = EVP_PKEY_dup(src->ml_kem_key)) == NULL
        || (key->classic_key = EVP_PKEY_dup(src->classic_key)) == NULL)
        goto err;
    key->has_priv = src->has_priv;
    return key;
err:
    ossl_ml_kem_composite_key_free(key);
    return NULL;
}

static int ml_kem_composite_validate(const void *keydata, int selection,
    int check_type)
{
    const ML_KEM_COMPOSITE_KEY *key = keydata;

    if (!ml_kem_composite_has(keydata, selection))
        return 0;
    if ((selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == 0)
        return 1;

    return evp_keymgmt_validate(key->ml_kem_key->keymgmt,
               key->ml_kem_key->keydata, selection, check_type)
        && evp_keymgmt_validate(key->classic_key->keymgmt,
            key->classic_key->keydata, selection, check_type);
}

static const OSSL_PARAM *ml_kem_composite_imexport_types(int selection)
{
    if ((selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == 0)
        return NULL;
    return ml_kem_composite_import_export_list;
}

/**
 * @brief Check that an imported public key is the one of the private key.
 * @param key the composite key, holding the private key
 * @param param the octet string parameter holding the public key
 * @returns 1 if the public keys are the same, 0 otherwise
 */
static int composite_key_check_pub(const ML_KEM_COMPOSITE_KEY *key,
    const OSSL_PARAM *param)
{
    const void *buf;
    unsigned char *pub = NULL;
    size_t buf_len;
    int pub_len, ret;

    if (!OSSL_PARAM_get_octet_string_ptr(param, &buf, &buf_len)
        || (pub_len = ossl_ml_kem_composite_i2d_pubkey(key, &pub)) <= 0)
        return 0;
    ret = buf_len == (size_t)pub_len && memcmp(buf, pub, buf_len) == 0;
    if (!ret)
        ERR_raise(ERR_LIB_PROV, PROV_R_INVALID_KEY);
    OPENSSL_free(pub);
    return ret;
}

/**
 * @brief OSSL_FUNC_keymgmt_import: load a key from its wire format.
 *
 *   Public key:  mlkemPK || tradPK
 *   Private key: mlkemSeed(64 bytes) || tradSK
 *
 * If a private key is selected but params holds only a public key, the public
 * key is imported. If params holds both, they must belong together.
 * @param keydata the empty ML_KEM_COMPOSITE_KEY to load
 * @param selection OSSL_KEYMGMT_SELECT_* bits; must include a key pair
 * @param params holds OSSL_PKEY_PARAM_PRIV_KEY or OSSL_PKEY_PARAM_PUB_KEY
 * @returns 1 on success, 0 on failure
 */
static int ml_kem_composite_import(void *keydata, int selection,
    const OSSL_PARAM params[])
{
    ML_KEM_COMPOSITE_KEY *key = keydata;
    struct ml_kem_composite_import_export_st p;
    const void *buf;
    size_t buf_len;

    if (!ossl_prov_is_running() || key == NULL
        || (selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == 0
        || !ml_kem_composite_import_export_decoder(params, &p))
        return 0;

    if (p.propq != NULL) {
        char *propq = NULL;

        if (!OSSL_PARAM_get_utf8_string(p.propq, &propq, 0))
            return 0;
        OPENSSL_free(key->propq);
        key->propq = propq;
    }

    if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0 && p.privkey != NULL)
        return OSSL_PARAM_get_octet_string_ptr(p.privkey, &buf, &buf_len)
            && ossl_ml_kem_composite_set_prvkey(key, buf, buf_len)
            && (p.pubkey == NULL || composite_key_check_pub(key, p.pubkey));
    if (p.pubkey != NULL)
        return OSSL_PARAM_get_octet_string_ptr(p.pubkey, &buf, &buf_len)
            && ossl_ml_kem_composite_set_pubkey(key, buf, buf_len);
    ERR_raise(ERR_LIB_PROV, PROV_R_MISSING_KEY);
    return 0;
}

static int ml_kem_composite_export(void *keydata, int selection,
    OSSL_CALLBACK *param_cb, void *cbarg)
{
    ML_KEM_COMPOSITE_KEY *key = keydata;
    unsigned char *priv = NULL, *pub = NULL;
    int priv_len = 0, pub_len = 0, ret = 0;
    OSSL_PARAM params[3], *p = params;

    if (!ossl_prov_is_running() || key == NULL
        || (selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == 0)
        return 0;
    if (!composite_key_has_components(key)) {
        ERR_raise(ERR_LIB_PROV, PROV_R_MISSING_KEY);
        return 0;
    }

    /* A public key is exported without the private key if there is none */
    if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0 && key->has_priv) {
        if ((priv_len = ossl_ml_kem_composite_i2d_prvkey(key, &priv)) <= 0)
            goto end;
        *p++ = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PRIV_KEY,
            priv, priv_len);
    }
    if ((selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) != 0) {
        if ((pub_len = ossl_ml_kem_composite_i2d_pubkey(key, &pub)) <= 0)
            goto end;
        *p++ = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY,
            pub, pub_len);
    }
    *p = OSSL_PARAM_construct_end();
    ret = param_cb(params, cbarg);
end:
    OPENSSL_clear_free(priv, priv_len);
    OPENSSL_free(pub);
    return ret;
}

static const OSSL_PARAM *ml_kem_composite_gettable_params(ossl_unused void *provctx)
{
    return ml_kem_composite_get_params_list;
}

/**
 * @brief OSSL_FUNC_keymgmt_get_params: get key parameters.
 * OSSL_PKEY_PARAM_BITS is the ML-KEM public key size plus the classical key's
 * size, in bits.
 * OSSL_PKEY_PARAM_SECURITY_BITS is the minimum of the two components.
 * OSSL_PKEY_PARAM_MAX_SIZE is the composite ciphertext size.
 * @param keydata the ML_KEM_COMPOSITE_KEY
 * @param params the parameters to fill in, absent entries are skipped
 * @returns 1 on success, 0 if a value is unavailable or cannot be set
 */
static int ml_kem_composite_get_params(void *keydata, OSSL_PARAM params[])
{
    ML_KEM_COMPOSITE_KEY *key = keydata;
    struct ml_kem_composite_get_params_st p;

    if (key == NULL || !ml_kem_composite_get_params_decoder(params, &p))
        return 0;

    if (p.maxsize != NULL
        && !OSSL_PARAM_set_size_t(p.maxsize,
            key->ml_kem_info->ctext_bytes + key->variant->classic_ct_len))
        return 0;

    if (p.bits != NULL) {
        int bits = 0;

        if (key->classic_key == NULL
            || !EVP_PKEY_get_int_param(key->classic_key, OSSL_PKEY_PARAM_BITS, &bits)
            || !OSSL_PARAM_set_int(p.bits,
                (int)(8 * key->ml_kem_info->pubkey_bytes) + bits))
            return 0;
    }

    if (p.secbits != NULL) {
        int secbits = 0;

        if (key->classic_key == NULL
            || !EVP_PKEY_get_int_param(key->classic_key,
                OSSL_PKEY_PARAM_SECURITY_BITS, &secbits))
            return 0;
        if (secbits > key->ml_kem_info->secbits)
            secbits = key->ml_kem_info->secbits;
        if (!OSSL_PARAM_set_int(p.secbits, secbits))
            return 0;
    }

    if (p.pubkey != NULL) {
        unsigned char *pub = NULL;
        int pub_len = ossl_ml_kem_composite_i2d_pubkey(key, &pub);
        int ok = pub_len > 0
            && OSSL_PARAM_set_octet_string(p.pubkey, pub, pub_len);

        OPENSSL_free(pub);
        if (!ok)
            return 0;
    }

    if (p.privkey != NULL) {
        unsigned char *priv = NULL;
        int priv_len = ossl_ml_kem_composite_i2d_prvkey(key, &priv);
        int ok = priv_len > 0
            && OSSL_PARAM_set_octet_string(p.privkey, priv, priv_len);

        OPENSSL_clear_free(priv, priv_len);
        if (!ok)
            return 0;
    }
    return 1;
}

/**
 * @brief Create a key generation context for a variant. The per-variant
 * OSSL_FUNC_keymgmt_gen_init functions call this.
 * @param provctx the provider context
 * @param selection OSSL_KEYMGMT_SELECT_* bits; without a key pair, an empty key
 * is generated
 * @param params optional OSSL_PARAMs applied as by
 * ml_kem_composite_gen_set_params()
 * @param variant the variant to generate
 * @returns a newly allocated ML_KEM_COMPOSITE_GEN_CTX, or NULL on failure or
 * when the provider is not running
 */
static void *ml_kem_composite_gen_init_for(void *provctx, int selection,
    const OSSL_PARAM params[], const ML_KEM_COMPOSITE_VARIANT *variant)
{
    ML_KEM_COMPOSITE_GEN_CTX *gctx;

    if (!ossl_prov_is_running()
        || (gctx = OPENSSL_zalloc(sizeof(*gctx))) == NULL)
        return NULL;

    gctx->variant = variant;
    gctx->selection = selection;
    gctx->libctx = PROV_LIBCTX_OF(provctx);
    if (!ml_kem_composite_gen_set_params(gctx, params)) {
        ml_kem_composite_gen_cleanup(gctx);
        return NULL;
    }
    return gctx;
}

static void ml_kem_composite_gen_cleanup(void *genctx)
{
    ML_KEM_COMPOSITE_GEN_CTX *gctx = genctx;

    if (gctx == NULL)
        return;
    OPENSSL_secure_clear_free(gctx->priv_seed, gctx->priv_seed_len);
    OPENSSL_free(gctx->propq);
    OPENSSL_free(gctx);
}

static const OSSL_PARAM *ml_kem_composite_gen_settable_params(ossl_unused void *genctx,
    ossl_unused void *provctx)
{
    return ml_kem_composite_gen_set_params_list;
}

/**
 * @brief OSSL_FUNC_keymgmt_gen_set_params: set key generation parameters.
 * OSSL_PKEY_PARAM_PRIV_KEY supplies mlkemSeed||tradSK for deterministic
 * generation; OSSL_PKEY_PARAM_PROPERTIES supplies the property query.
 * @param genctx the ML_KEM_COMPOSITE_GEN_CTX to update
 * @param params the parameters to set, absent entries leave the context unchanged
 * @returns 1 on success, 0 on failure
 */
static int ml_kem_composite_gen_set_params(void *genctx, const OSSL_PARAM params[])
{
    ML_KEM_COMPOSITE_GEN_CTX *gctx = genctx;
    struct ml_kem_composite_gen_set_params_st p;

    if (gctx == NULL || !ml_kem_composite_gen_set_params_decoder(params, &p))
        return 0;

    if (p.privkey != NULL) {
        const void *seed;
        size_t seed_len;

        if (!OSSL_PARAM_get_octet_string_ptr(p.privkey, &seed, &seed_len))
            return 0;
        OPENSSL_secure_clear_free(gctx->priv_seed, gctx->priv_seed_len);
        gctx->priv_seed_len = 0;
        if ((gctx->priv_seed = OPENSSL_secure_malloc(seed_len)) == NULL)
            return 0;
        memcpy(gctx->priv_seed, seed, seed_len);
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

#if defined(FIPS_MODULE)
static int ml_kem_composite_gen_get_params(void *genctx, OSSL_PARAM params[])
{
    ML_KEM_COMPOSITE_GEN_CTX *gctx = genctx;
    struct keymgmt_fips_gen_get_params_st p;

    if (gctx == NULL || !keymgmt_fips_gen_get_params_decoder(params, &p))
        return 0;
    return p.ind == NULL
        || OSSL_PARAM_set_int(p.ind, strcmp(gctx->variant->classic_alg, SN_X448) != 0);
}
#endif /* defined(FIPS_MODULE) */

/**
 * @brief OSSL_FUNC_keymgmt_gen: generate a composite key.
 * If the context holds a private key (mlkemSeed || tradSK) the key is loaded
 * from it; otherwise both components are freshly generated. If no key pair is
 * selected the key is empty.
 * @param genctx the ML_KEM_COMPOSITE_GEN_CTX
 * @param osslcb unused
 * @param cbarg unused
 * @returns a newly allocated key, or NULL on failure
 */
static void *ml_kem_composite_gen(void *genctx, ossl_unused OSSL_CALLBACK *osslcb,
    ossl_unused void *cbarg)
{
    ML_KEM_COMPOSITE_GEN_CTX *gctx = genctx;
    const ML_KEM_COMPOSITE_VARIANT *variant;
    ML_KEM_COMPOSITE_KEY *key;

    if (gctx == NULL)
        return NULL;
    variant = gctx->variant;
    key = ossl_ml_kem_composite_key_new(gctx->libctx, gctx->propq, variant);
    if (key == NULL)
        return NULL;
    if ((gctx->selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == 0)
        return key;

    if (gctx->priv_seed != NULL) {
        if (!ossl_ml_kem_composite_set_prvkey(key, gctx->priv_seed, gctx->priv_seed_len))
            goto err;
        return key;
    }

    key->ml_kem_key = EVP_PKEY_Q_keygen(key->libctx, key->propq,
        key->ml_kem_info->algorithm_name);
    if (variant->classic_type == ML_KEM_COMPOSITE_CLASSIC_RSA_OAEP)
        key->classic_key = EVP_PKEY_Q_keygen(key->libctx, key->propq,
            variant->classic_alg, variant->classic_bits);
    else
        key->classic_key = EVP_PKEY_Q_keygen(key->libctx, key->propq,
            variant->classic_alg, variant->ec_curve);
    if (!composite_key_has_components(key)) {
        ERR_raise(ERR_LIB_PROV, PROV_R_FAILED_TO_GENERATE_KEY);
        goto err;
    }
    key->has_priv = 1;
    return key;
err:
    ossl_ml_kem_composite_key_free(key);
    return NULL;
}

/**
 * @brief OSSL_FUNC_keymgmt_load: take ownership of a key from an object reference.
 * @param reference pointer to the ML_KEM_COMPOSITE_KEY address, cleared on success
 * @param reference_sz size of the reference
 * @returns the key, or NULL if the arguments are invalid
 */
static void *ml_kem_composite_load(const void *reference, size_t reference_sz)
{
    ML_KEM_COMPOSITE_KEY *key;

    if (!ossl_prov_is_running() || reference_sz != sizeof(key))
        return NULL;

    /* The contents of the reference is the address to our object */
    key = *(ML_KEM_COMPOSITE_KEY **)reference;
    /* We grabbed, so we detach it */
    *(ML_KEM_COMPOSITE_KEY **)reference = NULL;
    return key;
}

/**
 * @brief OSSL_FUNC_keymgmt_new_ex: allocate an empty key, using the caller's
 * property query from OSSL_PKEY_PARAM_PROPERTIES if one is given.
 * @param provctx the provider context
 * @param params parameters that may hold OSSL_PKEY_PARAM_PROPERTIES, may be NULL
 * @param variant the composite variant of the key
 * @returns the new key, or NULL on failure or a non-string "properties"
 */
static void *ml_kem_composite_new_key_ex_for(void *provctx,
    const OSSL_PARAM params[], const ML_KEM_COMPOSITE_VARIANT *variant)
{
    struct ml_kem_composite_new_key_ex_params_st p;
    const char *propq = NULL;

    if (!ml_kem_composite_new_key_ex_params_decoder(params, &p))
        return NULL;
    if (p.propq != NULL && !OSSL_PARAM_get_utf8_string_ptr(p.propq, &propq))
        return NULL;
    return ossl_ml_kem_composite_key_new(PROV_LIBCTX_OF(provctx), propq, variant);
}

/*
 * The per-variant keymgmt functions: new, new_ex and gen_init cannot tell
 * which variant they serve, so each variant has its own. Every other callback
 * in the dispatch tables is shared by all variants.
 */

/* ML-KEM-768-RSA2048-SHA3-256 */

static void *ml_kem_composite_mlkem768_rsa2048_sha3_256_new_key(void *provctx)
{
    return ossl_ml_kem_composite_key_new(PROV_LIBCTX_OF(provctx), NULL,
        &ossl_ml_kem_composite_variant_mlkem768_rsa2048_sha3_256);
}

static void *ml_kem_composite_mlkem768_rsa2048_sha3_256_new_key_ex(void *provctx,
    const OSSL_PARAM params[])
{
    return ml_kem_composite_new_key_ex_for(provctx, params,
        &ossl_ml_kem_composite_variant_mlkem768_rsa2048_sha3_256);
}

static void *ml_kem_composite_mlkem768_rsa2048_sha3_256_gen_init(void *provctx,
    int selection, const OSSL_PARAM params[])
{
    return ml_kem_composite_gen_init_for(provctx, selection, params,
        &ossl_ml_kem_composite_variant_mlkem768_rsa2048_sha3_256);
}

const OSSL_DISPATCH ossl_mlkem768_rsa2048_sha3_256_keymgmt_functions[] = {
    { OSSL_FUNC_KEYMGMT_NEW, (OSSL_FUNC)ml_kem_composite_mlkem768_rsa2048_sha3_256_new_key },
    { OSSL_FUNC_KEYMGMT_NEW_EX, (OSSL_FUNC)ml_kem_composite_mlkem768_rsa2048_sha3_256_new_key_ex },
    { OSSL_FUNC_KEYMGMT_FREE, (OSSL_FUNC)ml_kem_composite_free_key },
    { OSSL_FUNC_KEYMGMT_HAS, (OSSL_FUNC)ml_kem_composite_has },
    { OSSL_FUNC_KEYMGMT_MATCH, (OSSL_FUNC)ml_kem_composite_match },
    { OSSL_FUNC_KEYMGMT_IMPORT, (OSSL_FUNC)ml_kem_composite_import },
    { OSSL_FUNC_KEYMGMT_IMPORT_TYPES, (OSSL_FUNC)ml_kem_composite_imexport_types },
    { OSSL_FUNC_KEYMGMT_EXPORT, (OSSL_FUNC)ml_kem_composite_export },
    { OSSL_FUNC_KEYMGMT_EXPORT_TYPES, (OSSL_FUNC)ml_kem_composite_imexport_types },
    { OSSL_FUNC_KEYMGMT_LOAD, (OSSL_FUNC)ml_kem_composite_load },
    { OSSL_FUNC_KEYMGMT_GET_PARAMS, (OSSL_FUNC)ml_kem_composite_get_params },
    { OSSL_FUNC_KEYMGMT_GETTABLE_PARAMS, (OSSL_FUNC)ml_kem_composite_gettable_params },
    { OSSL_FUNC_KEYMGMT_VALIDATE, (OSSL_FUNC)ml_kem_composite_validate },
    { OSSL_FUNC_KEYMGMT_GEN_INIT, (OSSL_FUNC)ml_kem_composite_mlkem768_rsa2048_sha3_256_gen_init },
    { OSSL_FUNC_KEYMGMT_GEN, (OSSL_FUNC)ml_kem_composite_gen },
    { OSSL_FUNC_KEYMGMT_GEN_CLEANUP, (OSSL_FUNC)ml_kem_composite_gen_cleanup },
    { OSSL_FUNC_KEYMGMT_GEN_SET_PARAMS, (OSSL_FUNC)ml_kem_composite_gen_set_params },
    { OSSL_FUNC_KEYMGMT_GEN_SETTABLE_PARAMS, (OSSL_FUNC)ml_kem_composite_gen_settable_params },
    { OSSL_FUNC_KEYMGMT_DUP, (OSSL_FUNC)ml_kem_composite_dup_key },
    OSSL_KEYMGMT_FIPS_GEN_DISPATCH_END(ml_kem_composite_gen_get_params)
};

/* ML-KEM-768-RSA3072-SHA3-256 */

static void *ml_kem_composite_mlkem768_rsa3072_sha3_256_new_key(void *provctx)
{
    return ossl_ml_kem_composite_key_new(PROV_LIBCTX_OF(provctx), NULL,
        &ossl_ml_kem_composite_variant_mlkem768_rsa3072_sha3_256);
}

static void *ml_kem_composite_mlkem768_rsa3072_sha3_256_new_key_ex(void *provctx,
    const OSSL_PARAM params[])
{
    return ml_kem_composite_new_key_ex_for(provctx, params,
        &ossl_ml_kem_composite_variant_mlkem768_rsa3072_sha3_256);
}

static void *ml_kem_composite_mlkem768_rsa3072_sha3_256_gen_init(void *provctx,
    int selection, const OSSL_PARAM params[])
{
    return ml_kem_composite_gen_init_for(provctx, selection, params,
        &ossl_ml_kem_composite_variant_mlkem768_rsa3072_sha3_256);
}

const OSSL_DISPATCH ossl_mlkem768_rsa3072_sha3_256_keymgmt_functions[] = {
    { OSSL_FUNC_KEYMGMT_NEW, (OSSL_FUNC)ml_kem_composite_mlkem768_rsa3072_sha3_256_new_key },
    { OSSL_FUNC_KEYMGMT_NEW_EX, (OSSL_FUNC)ml_kem_composite_mlkem768_rsa3072_sha3_256_new_key_ex },
    { OSSL_FUNC_KEYMGMT_FREE, (OSSL_FUNC)ml_kem_composite_free_key },
    { OSSL_FUNC_KEYMGMT_HAS, (OSSL_FUNC)ml_kem_composite_has },
    { OSSL_FUNC_KEYMGMT_MATCH, (OSSL_FUNC)ml_kem_composite_match },
    { OSSL_FUNC_KEYMGMT_IMPORT, (OSSL_FUNC)ml_kem_composite_import },
    { OSSL_FUNC_KEYMGMT_IMPORT_TYPES, (OSSL_FUNC)ml_kem_composite_imexport_types },
    { OSSL_FUNC_KEYMGMT_EXPORT, (OSSL_FUNC)ml_kem_composite_export },
    { OSSL_FUNC_KEYMGMT_EXPORT_TYPES, (OSSL_FUNC)ml_kem_composite_imexport_types },
    { OSSL_FUNC_KEYMGMT_LOAD, (OSSL_FUNC)ml_kem_composite_load },
    { OSSL_FUNC_KEYMGMT_GET_PARAMS, (OSSL_FUNC)ml_kem_composite_get_params },
    { OSSL_FUNC_KEYMGMT_GETTABLE_PARAMS, (OSSL_FUNC)ml_kem_composite_gettable_params },
    { OSSL_FUNC_KEYMGMT_VALIDATE, (OSSL_FUNC)ml_kem_composite_validate },
    { OSSL_FUNC_KEYMGMT_GEN_INIT, (OSSL_FUNC)ml_kem_composite_mlkem768_rsa3072_sha3_256_gen_init },
    { OSSL_FUNC_KEYMGMT_GEN, (OSSL_FUNC)ml_kem_composite_gen },
    { OSSL_FUNC_KEYMGMT_GEN_CLEANUP, (OSSL_FUNC)ml_kem_composite_gen_cleanup },
    { OSSL_FUNC_KEYMGMT_GEN_SET_PARAMS, (OSSL_FUNC)ml_kem_composite_gen_set_params },
    { OSSL_FUNC_KEYMGMT_GEN_SETTABLE_PARAMS, (OSSL_FUNC)ml_kem_composite_gen_settable_params },
    { OSSL_FUNC_KEYMGMT_DUP, (OSSL_FUNC)ml_kem_composite_dup_key },
    OSSL_KEYMGMT_FIPS_GEN_DISPATCH_END(ml_kem_composite_gen_get_params)
};

/* ML-KEM-768-RSA4096-SHA3-256 */

static void *ml_kem_composite_mlkem768_rsa4096_sha3_256_new_key(void *provctx)
{
    return ossl_ml_kem_composite_key_new(PROV_LIBCTX_OF(provctx), NULL,
        &ossl_ml_kem_composite_variant_mlkem768_rsa4096_sha3_256);
}

static void *ml_kem_composite_mlkem768_rsa4096_sha3_256_new_key_ex(void *provctx,
    const OSSL_PARAM params[])
{
    return ml_kem_composite_new_key_ex_for(provctx, params,
        &ossl_ml_kem_composite_variant_mlkem768_rsa4096_sha3_256);
}

static void *ml_kem_composite_mlkem768_rsa4096_sha3_256_gen_init(void *provctx,
    int selection, const OSSL_PARAM params[])
{
    return ml_kem_composite_gen_init_for(provctx, selection, params,
        &ossl_ml_kem_composite_variant_mlkem768_rsa4096_sha3_256);
}

const OSSL_DISPATCH ossl_mlkem768_rsa4096_sha3_256_keymgmt_functions[] = {
    { OSSL_FUNC_KEYMGMT_NEW, (OSSL_FUNC)ml_kem_composite_mlkem768_rsa4096_sha3_256_new_key },
    { OSSL_FUNC_KEYMGMT_NEW_EX, (OSSL_FUNC)ml_kem_composite_mlkem768_rsa4096_sha3_256_new_key_ex },
    { OSSL_FUNC_KEYMGMT_FREE, (OSSL_FUNC)ml_kem_composite_free_key },
    { OSSL_FUNC_KEYMGMT_HAS, (OSSL_FUNC)ml_kem_composite_has },
    { OSSL_FUNC_KEYMGMT_MATCH, (OSSL_FUNC)ml_kem_composite_match },
    { OSSL_FUNC_KEYMGMT_IMPORT, (OSSL_FUNC)ml_kem_composite_import },
    { OSSL_FUNC_KEYMGMT_IMPORT_TYPES, (OSSL_FUNC)ml_kem_composite_imexport_types },
    { OSSL_FUNC_KEYMGMT_EXPORT, (OSSL_FUNC)ml_kem_composite_export },
    { OSSL_FUNC_KEYMGMT_EXPORT_TYPES, (OSSL_FUNC)ml_kem_composite_imexport_types },
    { OSSL_FUNC_KEYMGMT_LOAD, (OSSL_FUNC)ml_kem_composite_load },
    { OSSL_FUNC_KEYMGMT_GET_PARAMS, (OSSL_FUNC)ml_kem_composite_get_params },
    { OSSL_FUNC_KEYMGMT_GETTABLE_PARAMS, (OSSL_FUNC)ml_kem_composite_gettable_params },
    { OSSL_FUNC_KEYMGMT_VALIDATE, (OSSL_FUNC)ml_kem_composite_validate },
    { OSSL_FUNC_KEYMGMT_GEN_INIT, (OSSL_FUNC)ml_kem_composite_mlkem768_rsa4096_sha3_256_gen_init },
    { OSSL_FUNC_KEYMGMT_GEN, (OSSL_FUNC)ml_kem_composite_gen },
    { OSSL_FUNC_KEYMGMT_GEN_CLEANUP, (OSSL_FUNC)ml_kem_composite_gen_cleanup },
    { OSSL_FUNC_KEYMGMT_GEN_SET_PARAMS, (OSSL_FUNC)ml_kem_composite_gen_set_params },
    { OSSL_FUNC_KEYMGMT_GEN_SETTABLE_PARAMS, (OSSL_FUNC)ml_kem_composite_gen_settable_params },
    { OSSL_FUNC_KEYMGMT_DUP, (OSSL_FUNC)ml_kem_composite_dup_key },
    OSSL_KEYMGMT_FIPS_GEN_DISPATCH_END(ml_kem_composite_gen_get_params)
};

#if !defined(OPENSSL_NO_ECX)
/* ML-KEM-768-X25519-SHA3-256 */

static void *ml_kem_composite_mlkem768_x25519_sha3_256_new_key(void *provctx)
{
    return ossl_ml_kem_composite_key_new(PROV_LIBCTX_OF(provctx), NULL,
        &ossl_ml_kem_composite_variant_mlkem768_x25519_sha3_256);
}

static void *ml_kem_composite_mlkem768_x25519_sha3_256_new_key_ex(void *provctx,
    const OSSL_PARAM params[])
{
    return ml_kem_composite_new_key_ex_for(provctx, params,
        &ossl_ml_kem_composite_variant_mlkem768_x25519_sha3_256);
}

static void *ml_kem_composite_mlkem768_x25519_sha3_256_gen_init(void *provctx,
    int selection, const OSSL_PARAM params[])
{
    return ml_kem_composite_gen_init_for(provctx, selection, params,
        &ossl_ml_kem_composite_variant_mlkem768_x25519_sha3_256);
}

const OSSL_DISPATCH ossl_mlkem768_x25519_sha3_256_keymgmt_functions[] = {
    { OSSL_FUNC_KEYMGMT_NEW, (OSSL_FUNC)ml_kem_composite_mlkem768_x25519_sha3_256_new_key },
    { OSSL_FUNC_KEYMGMT_NEW_EX, (OSSL_FUNC)ml_kem_composite_mlkem768_x25519_sha3_256_new_key_ex },
    { OSSL_FUNC_KEYMGMT_FREE, (OSSL_FUNC)ml_kem_composite_free_key },
    { OSSL_FUNC_KEYMGMT_HAS, (OSSL_FUNC)ml_kem_composite_has },
    { OSSL_FUNC_KEYMGMT_MATCH, (OSSL_FUNC)ml_kem_composite_match },
    { OSSL_FUNC_KEYMGMT_IMPORT, (OSSL_FUNC)ml_kem_composite_import },
    { OSSL_FUNC_KEYMGMT_IMPORT_TYPES, (OSSL_FUNC)ml_kem_composite_imexport_types },
    { OSSL_FUNC_KEYMGMT_EXPORT, (OSSL_FUNC)ml_kem_composite_export },
    { OSSL_FUNC_KEYMGMT_EXPORT_TYPES, (OSSL_FUNC)ml_kem_composite_imexport_types },
    { OSSL_FUNC_KEYMGMT_LOAD, (OSSL_FUNC)ml_kem_composite_load },
    { OSSL_FUNC_KEYMGMT_GET_PARAMS, (OSSL_FUNC)ml_kem_composite_get_params },
    { OSSL_FUNC_KEYMGMT_GETTABLE_PARAMS, (OSSL_FUNC)ml_kem_composite_gettable_params },
    { OSSL_FUNC_KEYMGMT_VALIDATE, (OSSL_FUNC)ml_kem_composite_validate },
    { OSSL_FUNC_KEYMGMT_GEN_INIT, (OSSL_FUNC)ml_kem_composite_mlkem768_x25519_sha3_256_gen_init },
    { OSSL_FUNC_KEYMGMT_GEN, (OSSL_FUNC)ml_kem_composite_gen },
    { OSSL_FUNC_KEYMGMT_GEN_CLEANUP, (OSSL_FUNC)ml_kem_composite_gen_cleanup },
    { OSSL_FUNC_KEYMGMT_GEN_SET_PARAMS, (OSSL_FUNC)ml_kem_composite_gen_set_params },
    { OSSL_FUNC_KEYMGMT_GEN_SETTABLE_PARAMS, (OSSL_FUNC)ml_kem_composite_gen_settable_params },
    { OSSL_FUNC_KEYMGMT_DUP, (OSSL_FUNC)ml_kem_composite_dup_key },
    OSSL_KEYMGMT_FIPS_GEN_DISPATCH_END(ml_kem_composite_gen_get_params)
};
#endif /* !defined(OPENSSL_NO_ECX) */

/* ML-KEM-768-ECDH-P256-SHA3-256 */

static void *ml_kem_composite_mlkem768_ecdh_p256_sha3_256_new_key(void *provctx)
{
    return ossl_ml_kem_composite_key_new(PROV_LIBCTX_OF(provctx), NULL,
        &ossl_ml_kem_composite_variant_mlkem768_ecdh_p256_sha3_256);
}

static void *ml_kem_composite_mlkem768_ecdh_p256_sha3_256_new_key_ex(void *provctx,
    const OSSL_PARAM params[])
{
    return ml_kem_composite_new_key_ex_for(provctx, params,
        &ossl_ml_kem_composite_variant_mlkem768_ecdh_p256_sha3_256);
}

static void *ml_kem_composite_mlkem768_ecdh_p256_sha3_256_gen_init(void *provctx,
    int selection, const OSSL_PARAM params[])
{
    return ml_kem_composite_gen_init_for(provctx, selection, params,
        &ossl_ml_kem_composite_variant_mlkem768_ecdh_p256_sha3_256);
}

const OSSL_DISPATCH ossl_mlkem768_ecdh_p256_sha3_256_keymgmt_functions[] = {
    { OSSL_FUNC_KEYMGMT_NEW, (OSSL_FUNC)ml_kem_composite_mlkem768_ecdh_p256_sha3_256_new_key },
    { OSSL_FUNC_KEYMGMT_NEW_EX, (OSSL_FUNC)ml_kem_composite_mlkem768_ecdh_p256_sha3_256_new_key_ex },
    { OSSL_FUNC_KEYMGMT_FREE, (OSSL_FUNC)ml_kem_composite_free_key },
    { OSSL_FUNC_KEYMGMT_HAS, (OSSL_FUNC)ml_kem_composite_has },
    { OSSL_FUNC_KEYMGMT_MATCH, (OSSL_FUNC)ml_kem_composite_match },
    { OSSL_FUNC_KEYMGMT_IMPORT, (OSSL_FUNC)ml_kem_composite_import },
    { OSSL_FUNC_KEYMGMT_IMPORT_TYPES, (OSSL_FUNC)ml_kem_composite_imexport_types },
    { OSSL_FUNC_KEYMGMT_EXPORT, (OSSL_FUNC)ml_kem_composite_export },
    { OSSL_FUNC_KEYMGMT_EXPORT_TYPES, (OSSL_FUNC)ml_kem_composite_imexport_types },
    { OSSL_FUNC_KEYMGMT_LOAD, (OSSL_FUNC)ml_kem_composite_load },
    { OSSL_FUNC_KEYMGMT_GET_PARAMS, (OSSL_FUNC)ml_kem_composite_get_params },
    { OSSL_FUNC_KEYMGMT_GETTABLE_PARAMS, (OSSL_FUNC)ml_kem_composite_gettable_params },
    { OSSL_FUNC_KEYMGMT_VALIDATE, (OSSL_FUNC)ml_kem_composite_validate },
    { OSSL_FUNC_KEYMGMT_GEN_INIT, (OSSL_FUNC)ml_kem_composite_mlkem768_ecdh_p256_sha3_256_gen_init },
    { OSSL_FUNC_KEYMGMT_GEN, (OSSL_FUNC)ml_kem_composite_gen },
    { OSSL_FUNC_KEYMGMT_GEN_CLEANUP, (OSSL_FUNC)ml_kem_composite_gen_cleanup },
    { OSSL_FUNC_KEYMGMT_GEN_SET_PARAMS, (OSSL_FUNC)ml_kem_composite_gen_set_params },
    { OSSL_FUNC_KEYMGMT_GEN_SETTABLE_PARAMS, (OSSL_FUNC)ml_kem_composite_gen_settable_params },
    { OSSL_FUNC_KEYMGMT_DUP, (OSSL_FUNC)ml_kem_composite_dup_key },
    OSSL_KEYMGMT_FIPS_GEN_DISPATCH_END(ml_kem_composite_gen_get_params)
};

/* ML-KEM-768-ECDH-P384-SHA3-256 */

static void *ml_kem_composite_mlkem768_ecdh_p384_sha3_256_new_key(void *provctx)
{
    return ossl_ml_kem_composite_key_new(PROV_LIBCTX_OF(provctx), NULL,
        &ossl_ml_kem_composite_variant_mlkem768_ecdh_p384_sha3_256);
}

static void *ml_kem_composite_mlkem768_ecdh_p384_sha3_256_new_key_ex(void *provctx,
    const OSSL_PARAM params[])
{
    return ml_kem_composite_new_key_ex_for(provctx, params,
        &ossl_ml_kem_composite_variant_mlkem768_ecdh_p384_sha3_256);
}

static void *ml_kem_composite_mlkem768_ecdh_p384_sha3_256_gen_init(void *provctx,
    int selection, const OSSL_PARAM params[])
{
    return ml_kem_composite_gen_init_for(provctx, selection, params,
        &ossl_ml_kem_composite_variant_mlkem768_ecdh_p384_sha3_256);
}

const OSSL_DISPATCH ossl_mlkem768_ecdh_p384_sha3_256_keymgmt_functions[] = {
    { OSSL_FUNC_KEYMGMT_NEW, (OSSL_FUNC)ml_kem_composite_mlkem768_ecdh_p384_sha3_256_new_key },
    { OSSL_FUNC_KEYMGMT_NEW_EX, (OSSL_FUNC)ml_kem_composite_mlkem768_ecdh_p384_sha3_256_new_key_ex },
    { OSSL_FUNC_KEYMGMT_FREE, (OSSL_FUNC)ml_kem_composite_free_key },
    { OSSL_FUNC_KEYMGMT_HAS, (OSSL_FUNC)ml_kem_composite_has },
    { OSSL_FUNC_KEYMGMT_MATCH, (OSSL_FUNC)ml_kem_composite_match },
    { OSSL_FUNC_KEYMGMT_IMPORT, (OSSL_FUNC)ml_kem_composite_import },
    { OSSL_FUNC_KEYMGMT_IMPORT_TYPES, (OSSL_FUNC)ml_kem_composite_imexport_types },
    { OSSL_FUNC_KEYMGMT_EXPORT, (OSSL_FUNC)ml_kem_composite_export },
    { OSSL_FUNC_KEYMGMT_EXPORT_TYPES, (OSSL_FUNC)ml_kem_composite_imexport_types },
    { OSSL_FUNC_KEYMGMT_LOAD, (OSSL_FUNC)ml_kem_composite_load },
    { OSSL_FUNC_KEYMGMT_GET_PARAMS, (OSSL_FUNC)ml_kem_composite_get_params },
    { OSSL_FUNC_KEYMGMT_GETTABLE_PARAMS, (OSSL_FUNC)ml_kem_composite_gettable_params },
    { OSSL_FUNC_KEYMGMT_VALIDATE, (OSSL_FUNC)ml_kem_composite_validate },
    { OSSL_FUNC_KEYMGMT_GEN_INIT, (OSSL_FUNC)ml_kem_composite_mlkem768_ecdh_p384_sha3_256_gen_init },
    { OSSL_FUNC_KEYMGMT_GEN, (OSSL_FUNC)ml_kem_composite_gen },
    { OSSL_FUNC_KEYMGMT_GEN_CLEANUP, (OSSL_FUNC)ml_kem_composite_gen_cleanup },
    { OSSL_FUNC_KEYMGMT_GEN_SET_PARAMS, (OSSL_FUNC)ml_kem_composite_gen_set_params },
    { OSSL_FUNC_KEYMGMT_GEN_SETTABLE_PARAMS, (OSSL_FUNC)ml_kem_composite_gen_settable_params },
    { OSSL_FUNC_KEYMGMT_DUP, (OSSL_FUNC)ml_kem_composite_dup_key },
    OSSL_KEYMGMT_FIPS_GEN_DISPATCH_END(ml_kem_composite_gen_get_params)
};

#if !defined(FIPS_MODULE)
/* ML-KEM-768-ECDH-brainpoolP256r1-SHA3-256 */

static void *ml_kem_composite_mlkem768_ecdh_brainpoolp256r1_sha3_256_new_key(void *provctx)
{
    return ossl_ml_kem_composite_key_new(PROV_LIBCTX_OF(provctx), NULL,
        &ossl_ml_kem_composite_variant_mlkem768_ecdh_brainpoolp256r1_sha3_256);
}

static void *ml_kem_composite_mlkem768_ecdh_brainpoolp256r1_sha3_256_new_key_ex(void *provctx,
    const OSSL_PARAM params[])
{
    return ml_kem_composite_new_key_ex_for(provctx, params,
        &ossl_ml_kem_composite_variant_mlkem768_ecdh_brainpoolp256r1_sha3_256);
}

static void *ml_kem_composite_mlkem768_ecdh_brainpoolp256r1_sha3_256_gen_init(void *provctx,
    int selection, const OSSL_PARAM params[])
{
    return ml_kem_composite_gen_init_for(provctx, selection, params,
        &ossl_ml_kem_composite_variant_mlkem768_ecdh_brainpoolp256r1_sha3_256);
}

const OSSL_DISPATCH ossl_mlkem768_ecdh_brainpoolp256r1_sha3_256_keymgmt_functions[] = {
    { OSSL_FUNC_KEYMGMT_NEW, (OSSL_FUNC)ml_kem_composite_mlkem768_ecdh_brainpoolp256r1_sha3_256_new_key },
    { OSSL_FUNC_KEYMGMT_NEW_EX, (OSSL_FUNC)ml_kem_composite_mlkem768_ecdh_brainpoolp256r1_sha3_256_new_key_ex },
    { OSSL_FUNC_KEYMGMT_FREE, (OSSL_FUNC)ml_kem_composite_free_key },
    { OSSL_FUNC_KEYMGMT_HAS, (OSSL_FUNC)ml_kem_composite_has },
    { OSSL_FUNC_KEYMGMT_MATCH, (OSSL_FUNC)ml_kem_composite_match },
    { OSSL_FUNC_KEYMGMT_IMPORT, (OSSL_FUNC)ml_kem_composite_import },
    { OSSL_FUNC_KEYMGMT_IMPORT_TYPES, (OSSL_FUNC)ml_kem_composite_imexport_types },
    { OSSL_FUNC_KEYMGMT_EXPORT, (OSSL_FUNC)ml_kem_composite_export },
    { OSSL_FUNC_KEYMGMT_EXPORT_TYPES, (OSSL_FUNC)ml_kem_composite_imexport_types },
    { OSSL_FUNC_KEYMGMT_LOAD, (OSSL_FUNC)ml_kem_composite_load },
    { OSSL_FUNC_KEYMGMT_GET_PARAMS, (OSSL_FUNC)ml_kem_composite_get_params },
    { OSSL_FUNC_KEYMGMT_GETTABLE_PARAMS, (OSSL_FUNC)ml_kem_composite_gettable_params },
    { OSSL_FUNC_KEYMGMT_VALIDATE, (OSSL_FUNC)ml_kem_composite_validate },
    { OSSL_FUNC_KEYMGMT_GEN_INIT, (OSSL_FUNC)ml_kem_composite_mlkem768_ecdh_brainpoolp256r1_sha3_256_gen_init },
    { OSSL_FUNC_KEYMGMT_GEN, (OSSL_FUNC)ml_kem_composite_gen },
    { OSSL_FUNC_KEYMGMT_GEN_CLEANUP, (OSSL_FUNC)ml_kem_composite_gen_cleanup },
    { OSSL_FUNC_KEYMGMT_GEN_SET_PARAMS, (OSSL_FUNC)ml_kem_composite_gen_set_params },
    { OSSL_FUNC_KEYMGMT_GEN_SETTABLE_PARAMS, (OSSL_FUNC)ml_kem_composite_gen_settable_params },
    { OSSL_FUNC_KEYMGMT_DUP, (OSSL_FUNC)ml_kem_composite_dup_key },
    OSSL_KEYMGMT_FIPS_GEN_DISPATCH_END(ml_kem_composite_gen_get_params)
};
#endif /* !defined(FIPS_MODULE) */

/* ML-KEM-1024-RSA3072-SHA3-256 */

static void *ml_kem_composite_mlkem1024_rsa3072_sha3_256_new_key(void *provctx)
{
    return ossl_ml_kem_composite_key_new(PROV_LIBCTX_OF(provctx), NULL,
        &ossl_ml_kem_composite_variant_mlkem1024_rsa3072_sha3_256);
}

static void *ml_kem_composite_mlkem1024_rsa3072_sha3_256_new_key_ex(void *provctx,
    const OSSL_PARAM params[])
{
    return ml_kem_composite_new_key_ex_for(provctx, params,
        &ossl_ml_kem_composite_variant_mlkem1024_rsa3072_sha3_256);
}

static void *ml_kem_composite_mlkem1024_rsa3072_sha3_256_gen_init(void *provctx,
    int selection, const OSSL_PARAM params[])
{
    return ml_kem_composite_gen_init_for(provctx, selection, params,
        &ossl_ml_kem_composite_variant_mlkem1024_rsa3072_sha3_256);
}

const OSSL_DISPATCH ossl_mlkem1024_rsa3072_sha3_256_keymgmt_functions[] = {
    { OSSL_FUNC_KEYMGMT_NEW, (OSSL_FUNC)ml_kem_composite_mlkem1024_rsa3072_sha3_256_new_key },
    { OSSL_FUNC_KEYMGMT_NEW_EX, (OSSL_FUNC)ml_kem_composite_mlkem1024_rsa3072_sha3_256_new_key_ex },
    { OSSL_FUNC_KEYMGMT_FREE, (OSSL_FUNC)ml_kem_composite_free_key },
    { OSSL_FUNC_KEYMGMT_HAS, (OSSL_FUNC)ml_kem_composite_has },
    { OSSL_FUNC_KEYMGMT_MATCH, (OSSL_FUNC)ml_kem_composite_match },
    { OSSL_FUNC_KEYMGMT_IMPORT, (OSSL_FUNC)ml_kem_composite_import },
    { OSSL_FUNC_KEYMGMT_IMPORT_TYPES, (OSSL_FUNC)ml_kem_composite_imexport_types },
    { OSSL_FUNC_KEYMGMT_EXPORT, (OSSL_FUNC)ml_kem_composite_export },
    { OSSL_FUNC_KEYMGMT_EXPORT_TYPES, (OSSL_FUNC)ml_kem_composite_imexport_types },
    { OSSL_FUNC_KEYMGMT_LOAD, (OSSL_FUNC)ml_kem_composite_load },
    { OSSL_FUNC_KEYMGMT_GET_PARAMS, (OSSL_FUNC)ml_kem_composite_get_params },
    { OSSL_FUNC_KEYMGMT_GETTABLE_PARAMS, (OSSL_FUNC)ml_kem_composite_gettable_params },
    { OSSL_FUNC_KEYMGMT_VALIDATE, (OSSL_FUNC)ml_kem_composite_validate },
    { OSSL_FUNC_KEYMGMT_GEN_INIT, (OSSL_FUNC)ml_kem_composite_mlkem1024_rsa3072_sha3_256_gen_init },
    { OSSL_FUNC_KEYMGMT_GEN, (OSSL_FUNC)ml_kem_composite_gen },
    { OSSL_FUNC_KEYMGMT_GEN_CLEANUP, (OSSL_FUNC)ml_kem_composite_gen_cleanup },
    { OSSL_FUNC_KEYMGMT_GEN_SET_PARAMS, (OSSL_FUNC)ml_kem_composite_gen_set_params },
    { OSSL_FUNC_KEYMGMT_GEN_SETTABLE_PARAMS, (OSSL_FUNC)ml_kem_composite_gen_settable_params },
    { OSSL_FUNC_KEYMGMT_DUP, (OSSL_FUNC)ml_kem_composite_dup_key },
    OSSL_KEYMGMT_FIPS_GEN_DISPATCH_END(ml_kem_composite_gen_get_params)
};

/* ML-KEM-1024-ECDH-P384-SHA3-256 */

static void *ml_kem_composite_mlkem1024_ecdh_p384_sha3_256_new_key(void *provctx)
{
    return ossl_ml_kem_composite_key_new(PROV_LIBCTX_OF(provctx), NULL,
        &ossl_ml_kem_composite_variant_mlkem1024_ecdh_p384_sha3_256);
}

static void *ml_kem_composite_mlkem1024_ecdh_p384_sha3_256_new_key_ex(void *provctx,
    const OSSL_PARAM params[])
{
    return ml_kem_composite_new_key_ex_for(provctx, params,
        &ossl_ml_kem_composite_variant_mlkem1024_ecdh_p384_sha3_256);
}

static void *ml_kem_composite_mlkem1024_ecdh_p384_sha3_256_gen_init(void *provctx,
    int selection, const OSSL_PARAM params[])
{
    return ml_kem_composite_gen_init_for(provctx, selection, params,
        &ossl_ml_kem_composite_variant_mlkem1024_ecdh_p384_sha3_256);
}

const OSSL_DISPATCH ossl_mlkem1024_ecdh_p384_sha3_256_keymgmt_functions[] = {
    { OSSL_FUNC_KEYMGMT_NEW, (OSSL_FUNC)ml_kem_composite_mlkem1024_ecdh_p384_sha3_256_new_key },
    { OSSL_FUNC_KEYMGMT_NEW_EX, (OSSL_FUNC)ml_kem_composite_mlkem1024_ecdh_p384_sha3_256_new_key_ex },
    { OSSL_FUNC_KEYMGMT_FREE, (OSSL_FUNC)ml_kem_composite_free_key },
    { OSSL_FUNC_KEYMGMT_HAS, (OSSL_FUNC)ml_kem_composite_has },
    { OSSL_FUNC_KEYMGMT_MATCH, (OSSL_FUNC)ml_kem_composite_match },
    { OSSL_FUNC_KEYMGMT_IMPORT, (OSSL_FUNC)ml_kem_composite_import },
    { OSSL_FUNC_KEYMGMT_IMPORT_TYPES, (OSSL_FUNC)ml_kem_composite_imexport_types },
    { OSSL_FUNC_KEYMGMT_EXPORT, (OSSL_FUNC)ml_kem_composite_export },
    { OSSL_FUNC_KEYMGMT_EXPORT_TYPES, (OSSL_FUNC)ml_kem_composite_imexport_types },
    { OSSL_FUNC_KEYMGMT_LOAD, (OSSL_FUNC)ml_kem_composite_load },
    { OSSL_FUNC_KEYMGMT_GET_PARAMS, (OSSL_FUNC)ml_kem_composite_get_params },
    { OSSL_FUNC_KEYMGMT_GETTABLE_PARAMS, (OSSL_FUNC)ml_kem_composite_gettable_params },
    { OSSL_FUNC_KEYMGMT_VALIDATE, (OSSL_FUNC)ml_kem_composite_validate },
    { OSSL_FUNC_KEYMGMT_GEN_INIT, (OSSL_FUNC)ml_kem_composite_mlkem1024_ecdh_p384_sha3_256_gen_init },
    { OSSL_FUNC_KEYMGMT_GEN, (OSSL_FUNC)ml_kem_composite_gen },
    { OSSL_FUNC_KEYMGMT_GEN_CLEANUP, (OSSL_FUNC)ml_kem_composite_gen_cleanup },
    { OSSL_FUNC_KEYMGMT_GEN_SET_PARAMS, (OSSL_FUNC)ml_kem_composite_gen_set_params },
    { OSSL_FUNC_KEYMGMT_GEN_SETTABLE_PARAMS, (OSSL_FUNC)ml_kem_composite_gen_settable_params },
    { OSSL_FUNC_KEYMGMT_DUP, (OSSL_FUNC)ml_kem_composite_dup_key },
    OSSL_KEYMGMT_FIPS_GEN_DISPATCH_END(ml_kem_composite_gen_get_params)
};

#if !defined(FIPS_MODULE)
/* ML-KEM-1024-ECDH-brainpoolP384r1-SHA3-256 */

static void *ml_kem_composite_mlkem1024_ecdh_brainpoolp384r1_sha3_256_new_key(void *provctx)
{
    return ossl_ml_kem_composite_key_new(PROV_LIBCTX_OF(provctx), NULL,
        &ossl_ml_kem_composite_variant_mlkem1024_ecdh_brainpoolp384r1_sha3_256);
}

static void *ml_kem_composite_mlkem1024_ecdh_brainpoolp384r1_sha3_256_new_key_ex(void *provctx,
    const OSSL_PARAM params[])
{
    return ml_kem_composite_new_key_ex_for(provctx, params,
        &ossl_ml_kem_composite_variant_mlkem1024_ecdh_brainpoolp384r1_sha3_256);
}

static void *ml_kem_composite_mlkem1024_ecdh_brainpoolp384r1_sha3_256_gen_init(void *provctx,
    int selection, const OSSL_PARAM params[])
{
    return ml_kem_composite_gen_init_for(provctx, selection, params,
        &ossl_ml_kem_composite_variant_mlkem1024_ecdh_brainpoolp384r1_sha3_256);
}

const OSSL_DISPATCH ossl_mlkem1024_ecdh_brainpoolp384r1_sha3_256_keymgmt_functions[] = {
    { OSSL_FUNC_KEYMGMT_NEW, (OSSL_FUNC)ml_kem_composite_mlkem1024_ecdh_brainpoolp384r1_sha3_256_new_key },
    { OSSL_FUNC_KEYMGMT_NEW_EX, (OSSL_FUNC)ml_kem_composite_mlkem1024_ecdh_brainpoolp384r1_sha3_256_new_key_ex },
    { OSSL_FUNC_KEYMGMT_FREE, (OSSL_FUNC)ml_kem_composite_free_key },
    { OSSL_FUNC_KEYMGMT_HAS, (OSSL_FUNC)ml_kem_composite_has },
    { OSSL_FUNC_KEYMGMT_MATCH, (OSSL_FUNC)ml_kem_composite_match },
    { OSSL_FUNC_KEYMGMT_IMPORT, (OSSL_FUNC)ml_kem_composite_import },
    { OSSL_FUNC_KEYMGMT_IMPORT_TYPES, (OSSL_FUNC)ml_kem_composite_imexport_types },
    { OSSL_FUNC_KEYMGMT_EXPORT, (OSSL_FUNC)ml_kem_composite_export },
    { OSSL_FUNC_KEYMGMT_EXPORT_TYPES, (OSSL_FUNC)ml_kem_composite_imexport_types },
    { OSSL_FUNC_KEYMGMT_LOAD, (OSSL_FUNC)ml_kem_composite_load },
    { OSSL_FUNC_KEYMGMT_GET_PARAMS, (OSSL_FUNC)ml_kem_composite_get_params },
    { OSSL_FUNC_KEYMGMT_GETTABLE_PARAMS, (OSSL_FUNC)ml_kem_composite_gettable_params },
    { OSSL_FUNC_KEYMGMT_VALIDATE, (OSSL_FUNC)ml_kem_composite_validate },
    { OSSL_FUNC_KEYMGMT_GEN_INIT, (OSSL_FUNC)ml_kem_composite_mlkem1024_ecdh_brainpoolp384r1_sha3_256_gen_init },
    { OSSL_FUNC_KEYMGMT_GEN, (OSSL_FUNC)ml_kem_composite_gen },
    { OSSL_FUNC_KEYMGMT_GEN_CLEANUP, (OSSL_FUNC)ml_kem_composite_gen_cleanup },
    { OSSL_FUNC_KEYMGMT_GEN_SET_PARAMS, (OSSL_FUNC)ml_kem_composite_gen_set_params },
    { OSSL_FUNC_KEYMGMT_GEN_SETTABLE_PARAMS, (OSSL_FUNC)ml_kem_composite_gen_settable_params },
    { OSSL_FUNC_KEYMGMT_DUP, (OSSL_FUNC)ml_kem_composite_dup_key },
    OSSL_KEYMGMT_FIPS_GEN_DISPATCH_END(ml_kem_composite_gen_get_params)
};
#endif /* !defined(FIPS_MODULE) */

#if !defined(OPENSSL_NO_ECX)
/* ML-KEM-1024-X448-SHA3-256 */

static void *ml_kem_composite_mlkem1024_x448_sha3_256_new_key(void *provctx)
{
    return ossl_ml_kem_composite_key_new(PROV_LIBCTX_OF(provctx), NULL,
        &ossl_ml_kem_composite_variant_mlkem1024_x448_sha3_256);
}

static void *ml_kem_composite_mlkem1024_x448_sha3_256_new_key_ex(void *provctx,
    const OSSL_PARAM params[])
{
    return ml_kem_composite_new_key_ex_for(provctx, params,
        &ossl_ml_kem_composite_variant_mlkem1024_x448_sha3_256);
}

static void *ml_kem_composite_mlkem1024_x448_sha3_256_gen_init(void *provctx,
    int selection, const OSSL_PARAM params[])
{
    return ml_kem_composite_gen_init_for(provctx, selection, params,
        &ossl_ml_kem_composite_variant_mlkem1024_x448_sha3_256);
}

const OSSL_DISPATCH ossl_mlkem1024_x448_sha3_256_keymgmt_functions[] = {
    { OSSL_FUNC_KEYMGMT_NEW, (OSSL_FUNC)ml_kem_composite_mlkem1024_x448_sha3_256_new_key },
    { OSSL_FUNC_KEYMGMT_NEW_EX, (OSSL_FUNC)ml_kem_composite_mlkem1024_x448_sha3_256_new_key_ex },
    { OSSL_FUNC_KEYMGMT_FREE, (OSSL_FUNC)ml_kem_composite_free_key },
    { OSSL_FUNC_KEYMGMT_HAS, (OSSL_FUNC)ml_kem_composite_has },
    { OSSL_FUNC_KEYMGMT_MATCH, (OSSL_FUNC)ml_kem_composite_match },
    { OSSL_FUNC_KEYMGMT_IMPORT, (OSSL_FUNC)ml_kem_composite_import },
    { OSSL_FUNC_KEYMGMT_IMPORT_TYPES, (OSSL_FUNC)ml_kem_composite_imexport_types },
    { OSSL_FUNC_KEYMGMT_EXPORT, (OSSL_FUNC)ml_kem_composite_export },
    { OSSL_FUNC_KEYMGMT_EXPORT_TYPES, (OSSL_FUNC)ml_kem_composite_imexport_types },
    { OSSL_FUNC_KEYMGMT_LOAD, (OSSL_FUNC)ml_kem_composite_load },
    { OSSL_FUNC_KEYMGMT_GET_PARAMS, (OSSL_FUNC)ml_kem_composite_get_params },
    { OSSL_FUNC_KEYMGMT_GETTABLE_PARAMS, (OSSL_FUNC)ml_kem_composite_gettable_params },
    { OSSL_FUNC_KEYMGMT_VALIDATE, (OSSL_FUNC)ml_kem_composite_validate },
    { OSSL_FUNC_KEYMGMT_GEN_INIT, (OSSL_FUNC)ml_kem_composite_mlkem1024_x448_sha3_256_gen_init },
    { OSSL_FUNC_KEYMGMT_GEN, (OSSL_FUNC)ml_kem_composite_gen },
    { OSSL_FUNC_KEYMGMT_GEN_CLEANUP, (OSSL_FUNC)ml_kem_composite_gen_cleanup },
    { OSSL_FUNC_KEYMGMT_GEN_SET_PARAMS, (OSSL_FUNC)ml_kem_composite_gen_set_params },
    { OSSL_FUNC_KEYMGMT_GEN_SETTABLE_PARAMS, (OSSL_FUNC)ml_kem_composite_gen_settable_params },
    { OSSL_FUNC_KEYMGMT_DUP, (OSSL_FUNC)ml_kem_composite_dup_key },
    OSSL_KEYMGMT_FIPS_GEN_DISPATCH_END(ml_kem_composite_gen_get_params)
};
#endif /* !defined(OPENSSL_NO_ECX) */

/* ML-KEM-1024-ECDH-P521-SHA3-256 */

static void *ml_kem_composite_mlkem1024_ecdh_p521_sha3_256_new_key(void *provctx)
{
    return ossl_ml_kem_composite_key_new(PROV_LIBCTX_OF(provctx), NULL,
        &ossl_ml_kem_composite_variant_mlkem1024_ecdh_p521_sha3_256);
}

static void *ml_kem_composite_mlkem1024_ecdh_p521_sha3_256_new_key_ex(void *provctx,
    const OSSL_PARAM params[])
{
    return ml_kem_composite_new_key_ex_for(provctx, params,
        &ossl_ml_kem_composite_variant_mlkem1024_ecdh_p521_sha3_256);
}

static void *ml_kem_composite_mlkem1024_ecdh_p521_sha3_256_gen_init(void *provctx,
    int selection, const OSSL_PARAM params[])
{
    return ml_kem_composite_gen_init_for(provctx, selection, params,
        &ossl_ml_kem_composite_variant_mlkem1024_ecdh_p521_sha3_256);
}

const OSSL_DISPATCH ossl_mlkem1024_ecdh_p521_sha3_256_keymgmt_functions[] = {
    { OSSL_FUNC_KEYMGMT_NEW, (OSSL_FUNC)ml_kem_composite_mlkem1024_ecdh_p521_sha3_256_new_key },
    { OSSL_FUNC_KEYMGMT_NEW_EX, (OSSL_FUNC)ml_kem_composite_mlkem1024_ecdh_p521_sha3_256_new_key_ex },
    { OSSL_FUNC_KEYMGMT_FREE, (OSSL_FUNC)ml_kem_composite_free_key },
    { OSSL_FUNC_KEYMGMT_HAS, (OSSL_FUNC)ml_kem_composite_has },
    { OSSL_FUNC_KEYMGMT_MATCH, (OSSL_FUNC)ml_kem_composite_match },
    { OSSL_FUNC_KEYMGMT_IMPORT, (OSSL_FUNC)ml_kem_composite_import },
    { OSSL_FUNC_KEYMGMT_IMPORT_TYPES, (OSSL_FUNC)ml_kem_composite_imexport_types },
    { OSSL_FUNC_KEYMGMT_EXPORT, (OSSL_FUNC)ml_kem_composite_export },
    { OSSL_FUNC_KEYMGMT_EXPORT_TYPES, (OSSL_FUNC)ml_kem_composite_imexport_types },
    { OSSL_FUNC_KEYMGMT_LOAD, (OSSL_FUNC)ml_kem_composite_load },
    { OSSL_FUNC_KEYMGMT_GET_PARAMS, (OSSL_FUNC)ml_kem_composite_get_params },
    { OSSL_FUNC_KEYMGMT_GETTABLE_PARAMS, (OSSL_FUNC)ml_kem_composite_gettable_params },
    { OSSL_FUNC_KEYMGMT_VALIDATE, (OSSL_FUNC)ml_kem_composite_validate },
    { OSSL_FUNC_KEYMGMT_GEN_INIT, (OSSL_FUNC)ml_kem_composite_mlkem1024_ecdh_p521_sha3_256_gen_init },
    { OSSL_FUNC_KEYMGMT_GEN, (OSSL_FUNC)ml_kem_composite_gen },
    { OSSL_FUNC_KEYMGMT_GEN_CLEANUP, (OSSL_FUNC)ml_kem_composite_gen_cleanup },
    { OSSL_FUNC_KEYMGMT_GEN_SET_PARAMS, (OSSL_FUNC)ml_kem_composite_gen_set_params },
    { OSSL_FUNC_KEYMGMT_GEN_SETTABLE_PARAMS, (OSSL_FUNC)ml_kem_composite_gen_settable_params },
    { OSSL_FUNC_KEYMGMT_DUP, (OSSL_FUNC)ml_kem_composite_dup_key },
    OSSL_KEYMGMT_FIPS_GEN_DISPATCH_END(ml_kem_composite_gen_get_params)
};
