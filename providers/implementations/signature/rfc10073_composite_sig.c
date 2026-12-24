/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include "internal/deprecated.h"

#include <openssl/types.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/proverr.h>
#include "crypto/evp.h"
#include "crypto/ml_dsa.h"
#include "internal/der.h"
#include "internal/packet.h"
#include "prov/implementations.h"
#include "prov/provider_ctx.h"
#include "prov/providercommon.h"
#include "prov/rfc10073_composite.h"
#include "prov/names.h"

#define rfc10073_composite_set_ctx_params_st rfc10073_composite_verifymsg_set_ctx_params_st
#define rfc10073_composite_set_ctx_params_decoder rfc10073_composite_verifymsg_set_ctx_params_decoder
#include "providers/implementations/signature/rfc10073_composite_sig.inc"
#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/rand.h>

/**
 * @struct prov_rfc10073_composite_ctx_st
 * @brief Signature context for an RFC 10073 composite algorithm.
 */
typedef struct prov_rfc10073_composite_ctx_st {
    OSSL_LIB_CTX *libctx; /**< Library context used for algorithm fetches */
    char *propq; /**< Property query used for algorithm fetches, NULL if unset */
    const RFC10073_COMPOSITE_VARIANT *variant; /**< The variant being signed or verified */
    uint8_t context_string[255]; /**< Caller-supplied context string (ML_DSA_MAX_CONTEXT_STRING_LEN) */
    size_t context_string_len; /**< Length in bytes of context_string */

    RFC10073_COMPOSITE_KEY *key; /**< The key in use */

    int operation; /**< EVP_PKEY_OP_SIGN or EVP_PKEY_OP_VERIFY; selects which ctx params apply */
    int have_prehash; /**< 1 if the caller supplies PH(M) directly via OSSL_SIGNATURE_PARAM_RFC10073_COMPOSITE_PREHASH */
    EVP_MD_CTX *prehash_ctx; /**< Streaming digest for PH(M), created on the first msg_update() */
    unsigned char *sig; /**< Signature to check, set via "signature" for verify_message_final() */
    size_t siglen; /**< Length in bytes of sig */
} PROV_RFC10073_COMPOSITE_CTX;

/*
 * Fixed 32-byte domain separation prefix per RFC 10073.
 * Byte encoding of the ASCII string "CompositeAlgorithmSignatures2025":
 *   436F6D706F73697465416C676F726974686D5369676E61747572657332303235
 */
static const uint8_t rfc10073_composite_sig_prefix[32] = {
    0x43, 0x6F, 0x6D, 0x70, 0x6F, 0x73, 0x69, 0x74, /* Composit */ /* codespell:ignore */
    0x65, 0x41, 0x6C, 0x67, 0x6F, 0x72, 0x69, 0x74, /* eAlgorit */
    0x68, 0x6D, 0x53, 0x69, 0x67, 0x6E, 0x61, 0x74, /* hmSignat */
    0x75, 0x72, 0x65, 0x73, 0x32, 0x30, 0x32, 0x35 /* ures2025 */
};

static OSSL_FUNC_signature_sign_fn rfc10073_composite_sign;

/**
 * @brief Allocate a zeroed composite signature context for a variant.
 * @param provctx the provider context, used for the library context
 * @param propq the property query for algorithm fetches, copied; may be NULL
 * @param variant the composite variant the context signs or verifies
 * @returns the new context, or NULL if the provider is not running, variant is
 * NULL or allocation fails
 */
static void *rfc10073_composite_newctx(void *provctx, const char *propq,
    const RFC10073_COMPOSITE_VARIANT *variant)
{
    PROV_RFC10073_COMPOSITE_CTX *ctx;

    if (!ossl_prov_is_running() || variant == NULL)
        return NULL;

    ctx = OPENSSL_zalloc(sizeof(PROV_RFC10073_COMPOSITE_CTX));
    if (ctx == NULL)
        return NULL;

    ctx->libctx = PROV_LIBCTX_OF(provctx);
    ctx->variant = variant;
    if (propq != NULL && (ctx->propq = OPENSSL_strdup(propq)) == NULL) {
        OPENSSL_free(ctx);
        return NULL;
    }
    return ctx;
}

/**
 * @brief Compute PH(M) for M' construction per RFC 10073.
 *
 * Variable naming follows the spec:
 * - PH(M): prehash of the message, output in out
 *
 * @param libctx library context for the digest fetch
 * @param propq property query for the digest fetch, may be NULL
 * @param info algorithm entry selecting the prehash digest
 * @param msg the message M
 * @param msg_len length in bytes of msg
 * @param out output buffer of at least info->prehash_len bytes
 * @returns 1 on success, 0 on failure
 */
static int rfc10073_composite_compute_prehash(OSSL_LIB_CTX *libctx,
    const char *propq,
    const RFC10073_COMPOSITE_VARIANT *info,
    const uint8_t *msg, size_t msg_len,
    uint8_t *out)
{
    return EVP_Q_digest(libctx, info->prehash_alg, propq, msg, msg_len, out, NULL);
}

/**
 * @brief Build M' = Prefix(32) || Label || uint8(ctx_len) || ctx || PH(M) into a
 * newly allocated buffer, per RFC 10073 §2.2.
 * Caller must OPENSSL_free() (or OPENSSL_clear_free()) the result.
 *
 * Variable naming follows the spec:
 * - M' (tbs): the message representative to be signed
 * - PH(M) (ph): prehash of the message
 * - Label: info->label
 * - ctx: ctx->context_string
 *
 * @param ctx the signature context supplying the context string
 * @param info algorithm entry supplying Label and the expected PH(M) length
 * @param ph PH(M)
 * @param ph_len length in bytes of ph; must equal info->prehash_len
 * @param tbs_len set to the length in bytes of the returned buffer
 * @returns the newly allocated M', or NULL if ph_len is wrong or allocation
 * fails
 * @see https://datatracker.ietf.org/doc/html/rfc10073
 */
static uint8_t *rfc10073_composite_build_mprime(PROV_RFC10073_COMPOSITE_CTX *ctx,
    const RFC10073_COMPOSITE_VARIANT *info,
    const uint8_t *ph, size_t ph_len,
    size_t *tbs_len)
{
    uint8_t *tbs;
    size_t offset;

    if (ph_len != info->prehash_len)
        return NULL;

    *tbs_len = 32 + strlen(info->label) + 1 + ctx->context_string_len + info->prehash_len;
    tbs = OPENSSL_malloc(*tbs_len);
    if (tbs == NULL)
        return NULL;

    offset = 0;
    memcpy(tbs + offset, rfc10073_composite_sig_prefix, 32);
    offset += 32;
    memcpy(tbs + offset, info->label, strlen(info->label));
    offset += strlen(info->label);
    tbs[offset++] = (uint8_t)ctx->context_string_len;
    if (ctx->context_string_len > 0) {
        memcpy(tbs + offset, ctx->context_string, ctx->context_string_len);
        offset += ctx->context_string_len;
    }
    memcpy(tbs + offset, ph, info->prehash_len);
    return tbs;
}

/**
 * @brief Sign tbs/tbs_len with the traditional (non-ML-DSA) component key.
 * Uses ECDSA or RSA-PSS as selected by info->classic_type.
 * @param ctx the signature context supplying the library context and key
 * @param info algorithm entry selecting the type, hash and PSS salt length
 * @param tbs data to sign (M')
 * @param tbs_len length in bytes of tbs
 * @param sig output buffer for the traditional signature
 * @param siglen on input the size of sig, on output the signature length
 * @returns 1 on success, 0 on failure
 */
static int rfc10073_composite_classic_sign(PROV_RFC10073_COMPOSITE_CTX *ctx,
    const RFC10073_COMPOSITE_VARIANT *info,
    const uint8_t *tbs, size_t tbs_len,
    uint8_t *sig, size_t *siglen)
{
    EVP_MD_CTX *md_ctx = EVP_MD_CTX_new();
    EVP_PKEY_CTX *pctx = NULL;
    int ret = 0;

    if (md_ctx == NULL)
        return 0;

    switch (info->classic_type) {
    case RFC10073_COMPOSITE_CLASSIC_ECDSA:
        if (!EVP_DigestSignInit_ex(md_ctx, NULL, info->classic_hash,
                ctx->libctx, ctx->propq,
                ctx->key->classic_key, NULL))
            goto err;
        break;

    case RFC10073_COMPOSITE_CLASSIC_RSA_PSS:
        if (!EVP_DigestSignInit_ex(md_ctx, &pctx, info->classic_hash,
                ctx->libctx, ctx->propq,
                ctx->key->classic_key, NULL))
            goto err;
        if (EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PSS_PADDING) <= 0
            || EVP_PKEY_CTX_set_rsa_pss_saltlen(pctx, info->pss_salt_len) <= 0
            || EVP_PKEY_CTX_set_rsa_mgf1_md_name(pctx, info->classic_hash, ctx->propq) <= 0)
            goto err;
        break;

    default:
        ERR_raise(ERR_LIB_PROV, ERR_R_UNSUPPORTED);
        goto err;
    }

    if (!EVP_DigestSign(md_ctx, sig, siglen, tbs, tbs_len))
        goto err;

    ret = 1;
err:
    EVP_MD_CTX_free(md_ctx);
    return ret;
}

/**
 * @brief Shared core of signing: given an already-computed PH(M) — whether from
 * hashing the whole message in one shot, from the streaming msg_update()/
 * msg_final() path, or supplied directly by the caller via
 * OSSL_SIGNATURE_PARAM_RFC10073_COMPOSITE_PREHASH — build M' and produce the
 * composite signature (ML-DSA component || classic component).
 * If sig is NULL, only an upper bound of the signature size is returned.
 *
 * Variable naming follows RFC 10073:
 * - M' (tbs): message representative signed by both components
 * - PH(M) (ph): prehash of the message
 *
 * @param ctx the signature context
 * @param info the variant of ctx
 * @param sig output buffer, or NULL for a size query
 * @param siglen set to the signature length (an upper bound for a size query)
 * @param sigsize size in bytes of sig
 * @param ph PH(M); ignored for a size query
 * @param ph_len length in bytes of ph; ignored for a size query
 * @returns 1 on success, 0 on failure
 * @see https://datatracker.ietf.org/doc/html/rfc10073
 */
static int rfc10073_composite_sign_ph(PROV_RFC10073_COMPOSITE_CTX *ctx,
    const RFC10073_COMPOSITE_VARIANT *info,
    uint8_t *sig, size_t *siglen, size_t sigsize,
    const uint8_t *ph, size_t ph_len)
{
    uint8_t *tbs = NULL;
    size_t tbs_len = 0;
    uint8_t rnd[32];
    size_t ml_dsa_siglen, classic_siglen, ml_dsa_sig_max;
    int ret = 0;

    ml_dsa_sig_max = ossl_ml_dsa_key_get_sig_len(ctx->key->ml_dsa_key);

    /*
     * Size query: upper bound only (EVP_PKEY_get_size() for EC is the max
     * DER size, not exact); real length is set after signing below.
     */
    if (sig == NULL) {
        *siglen = ml_dsa_sig_max
            + (size_t)EVP_PKEY_get_size(ctx->key->classic_key);
        return 1;
    }

    tbs = rfc10073_composite_build_mprime(ctx, info, ph, ph_len, &tbs_len);
    if (tbs == NULL)
        goto err;

    /* ML-DSA component: pure ML-DSA on M', with Label as mldsa_ctx per §3.1 */
    if (RAND_priv_bytes_ex(ctx->libctx, rnd, sizeof(rnd), 0) <= 0)
        goto err;

    ml_dsa_siglen = ml_dsa_sig_max;
    if (!ossl_ml_dsa_sign(ctx->key->ml_dsa_key, 0,
            tbs, tbs_len,
            (const unsigned char *)info->label, strlen(info->label),
            rnd, sizeof(rnd), 1,
            sig, &ml_dsa_siglen, sigsize))
        goto err;

    /* Traditional component: sign M' with the classic key */
    classic_siglen = sigsize - ml_dsa_siglen;
    if (!rfc10073_composite_classic_sign(ctx, info, tbs, tbs_len,
            sig + ml_dsa_siglen, &classic_siglen))
        goto err;

    /* Wire format: mldsaSig || tradSig (flat concatenation) */
    *siglen = ml_dsa_siglen + classic_siglen;
    ret = 1;

err:
    OPENSSL_clear_free(tbs, tbs_len);
    return ret;
}

/**
 * @brief OSSL_FUNC_signature_sign: one-shot composite sign.
 * Hashes msg to PH(M), or takes msg as PH(M) if the prehash param is set.
 * @param vctx the PROV_RFC10073_COMPOSITE_CTX
 * @param sig output buffer, or NULL for a size query
 * @param siglen set to the signature length (an upper bound for a size query)
 * @param sigsize size in bytes of sig
 * @param msg the message, or PH(M) if ctx->have_prehash is set
 * @param msg_len length in bytes of msg
 * @returns 1 on success, 0 on failure, including provider not running, no
 * key or variant set
 */
static int rfc10073_composite_sign(void *vctx, uint8_t *sig, size_t *siglen, size_t sigsize,
    const uint8_t *msg, size_t msg_len)
{
    PROV_RFC10073_COMPOSITE_CTX *ctx = (PROV_RFC10073_COMPOSITE_CTX *)vctx;
    const RFC10073_COMPOSITE_VARIANT *info;
    uint8_t prehash[64]; /* max prehash output size */
    const uint8_t *ph = NULL;
    size_t ph_len = 0;

    if (!ossl_prov_is_running())
        return 0;

    if (ctx->key == NULL || ctx->variant == NULL)
        return 0;

    info = ctx->variant;

    if (sig != NULL) {
        if (ctx->have_prehash) {
            /* Caller pre-computed PH(M) itself and passed it in as msg. */
            ph = msg;
            ph_len = msg_len;
        } else {
            if (!rfc10073_composite_compute_prehash(ctx->libctx, ctx->propq, info, msg, msg_len, prehash))
                return 0;
            ph = prehash;
            ph_len = info->prehash_len;
        }
    }

    return rfc10073_composite_sign_ph(ctx, info, sig, siglen, sigsize, ph, ph_len);
}

/**
 * @brief OSSL_FUNC_signature_freectx: free a composite signature context.
 * The key is not owned and is not freed.
 * @param vctx the PROV_RFC10073_COMPOSITE_CTX to free
 */
static void rfc10073_composite_freectx(void *vctx)
{
    PROV_RFC10073_COMPOSITE_CTX *ctx = (PROV_RFC10073_COMPOSITE_CTX *)vctx;

    EVP_MD_CTX_free(ctx->prehash_ctx);
    OPENSSL_free(ctx->sig);
    OPENSSL_free(ctx->propq);
    OPENSSL_free(ctx);
}

/**
 * @brief OSSL_FUNC_signature_dupctx: duplicate a composite signature context.
 * The streaming digest and stored signature are deep-copied; the key is shared.
 * @param vctx the PROV_RFC10073_COMPOSITE_CTX to duplicate
 * @returns the new context, or NULL on failure
 */
static void *rfc10073_composite_dupctx(void *vctx)
{
    PROV_RFC10073_COMPOSITE_CTX *src = (PROV_RFC10073_COMPOSITE_CTX *)vctx;
    PROV_RFC10073_COMPOSITE_CTX *dst;

    dst = OPENSSL_memdup(src, sizeof(*src));
    if (dst == NULL)
        return NULL;

    dst->prehash_ctx = NULL;
    dst->sig = NULL;
    dst->propq = NULL;

    if (src->propq != NULL) {
        dst->propq = OPENSSL_strdup(src->propq);
        if (dst->propq == NULL)
            goto err;
    }

    if (src->prehash_ctx != NULL) {
        dst->prehash_ctx = EVP_MD_CTX_dup(src->prehash_ctx);
        if (dst->prehash_ctx == NULL)
            goto err;
    }

    if (src->sig != NULL) {
        dst->sig = OPENSSL_memdup(src->sig, src->siglen);
        if (dst->sig == NULL)
            goto err;
    }

    return dst;
err:
    EVP_MD_CTX_free(dst->prehash_ctx);
    OPENSSL_free(dst->sig);
    OPENSSL_free(dst->propq);
    OPENSSL_free(dst);
    return NULL;
}

static int rfc10073_composite_set_ctx_params(void *vctx, const OSSL_PARAM params[]);

/**
 * @brief Bind a key to a signature context: the key must belong to the
 * variant of the context.
 * @param ctx the signature context
 * @param vkey the RFC10073_COMPOSITE_KEY (not owned)
 * @param operation EVP_PKEY_OP_SIGN or EVP_PKEY_OP_VERIFY
 * @returns 1 on success, 0 if ctx or vkey is NULL or the key is of another
 * variant
 */
static int rfc10073_composite_bind_key(PROV_RFC10073_COMPOSITE_CTX *ctx,
    void *vkey, int operation)
{
    RFC10073_COMPOSITE_KEY *key = (RFC10073_COMPOSITE_KEY *)vkey;

    if (ctx == NULL || key == NULL)
        return 0;
    if (ctx->variant == NULL || key->variant != ctx->variant) {
        ERR_raise(ERR_LIB_PROV, PROV_R_INVALID_KEY);
        return 0;
    }

    ctx->key = key;
    ctx->operation = operation;
    return 1;
}

/**
 * @brief OSSL_FUNC_signature_sign_init: set up a context for composite signing.
 * Binds the key and applies params.
 * @param vctx the PROV_RFC10073_COMPOSITE_CTX
 * @param vkey the RFC10073_COMPOSITE_KEY to sign with (not owned)
 * @param params context parameters to set, may be NULL
 * @returns 1 on success, 0 on failure, including NULL vctx or vkey, or a key
 * of another variant
 */
static int rfc10073_composite_sign_init(void *vctx, void *vkey, const OSSL_PARAM params[])
{
    PROV_RFC10073_COMPOSITE_CTX *ctx = (PROV_RFC10073_COMPOSITE_CTX *)vctx;

    if (!rfc10073_composite_bind_key(ctx, vkey, EVP_PKEY_OP_SIGN))
        return 0;

    return rfc10073_composite_set_ctx_params(ctx, params);
}

/**
 * @brief OSSL_FUNC_signature_verify_init: set up a context for composite verification.
 * Binds the key and applies params.
 * @param vctx the PROV_RFC10073_COMPOSITE_CTX
 * @param vkey the RFC10073_COMPOSITE_KEY to verify with (not owned)
 * @param params context parameters to set, may be NULL
 * @returns 1 on success, 0 on failure, including NULL vctx or vkey, or a key
 * of another variant
 */
static int rfc10073_composite_verify_init(void *vctx, void *vkey, const OSSL_PARAM params[])
{
    PROV_RFC10073_COMPOSITE_CTX *ctx = (PROV_RFC10073_COMPOSITE_CTX *)vctx;

    if (!rfc10073_composite_bind_key(ctx, vkey, EVP_PKEY_OP_VERIFY))
        return 0;

    return rfc10073_composite_set_ctx_params(ctx, params);
}

/**
 * @brief Shared core of verification: mirrors rfc10073_composite_sign_ph(), taking an
 * already-computed PH(M) from any of the same three sources.
 * The signature is the flat concatenation mldsaSig || tradSig; both
 * components must verify over M'.
 *
 * Variable naming follows RFC 10073:
 * - M' (tbs): message representative verified by both components
 * - PH(M) (ph): prehash of the message
 *
 * @param ctx the signature context
 * @param info the variant of ctx
 * @param sig the composite signature
 * @param siglen length in bytes of sig; must exceed the ML-DSA signature length
 * @param ph PH(M)
 * @param ph_len length in bytes of ph
 * @returns 1 if both components verify, 0 otherwise
 * @see https://datatracker.ietf.org/doc/html/rfc10073
 */
static int rfc10073_composite_verify_ph(PROV_RFC10073_COMPOSITE_CTX *ctx,
    const RFC10073_COMPOSITE_VARIANT *info,
    const uint8_t *sig, size_t siglen,
    const uint8_t *ph, size_t ph_len)
{
    uint8_t *tbs = NULL;
    size_t tbs_len = 0;
    size_t ml_dsa_sig_len;
    EVP_MD_CTX *md_ctx = NULL;
    EVP_PKEY_CTX *pctx = NULL;
    int ret = 0;

    ml_dsa_sig_len = ossl_ml_dsa_key_get_sig_len(ctx->key->ml_dsa_key);
    if (siglen <= ml_dsa_sig_len) {
        ERR_raise(ERR_LIB_PROV, PROV_R_BAD_ENCODING);
        return 0;
    }

    tbs = rfc10073_composite_build_mprime(ctx, info, ph, ph_len, &tbs_len);
    if (tbs == NULL)
        goto err;

    /* Verify ML-DSA component, with Label as mldsa_ctx per §3.2 */
    if (!ossl_ml_dsa_verify(ctx->key->ml_dsa_key, 0,
            tbs, tbs_len,
            (const unsigned char *)info->label, strlen(info->label),
            1, sig, ml_dsa_sig_len))
        goto err;

    /* Verify classic component */
    md_ctx = EVP_MD_CTX_new();
    if (md_ctx == NULL)
        goto err;

    switch (info->classic_type) {
    case RFC10073_COMPOSITE_CLASSIC_ECDSA:
        if (!EVP_DigestVerifyInit_ex(md_ctx, NULL, info->classic_hash,
                ctx->libctx, ctx->propq,
                ctx->key->classic_key, NULL))
            goto err;
        break;

    case RFC10073_COMPOSITE_CLASSIC_RSA_PSS:
        if (!EVP_DigestVerifyInit_ex(md_ctx, &pctx, info->classic_hash,
                ctx->libctx, ctx->propq,
                ctx->key->classic_key, NULL))
            goto err;
        if (EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PSS_PADDING) <= 0
            || EVP_PKEY_CTX_set_rsa_pss_saltlen(pctx, info->pss_salt_len) <= 0
            || EVP_PKEY_CTX_set_rsa_mgf1_md_name(pctx, info->classic_hash, ctx->propq) <= 0)
            goto err;
        break;

    default:
        ERR_raise(ERR_LIB_PROV, ERR_R_UNSUPPORTED);
        goto err;
    }

    if (EVP_DigestVerify(md_ctx,
            sig + ml_dsa_sig_len,
            siglen - ml_dsa_sig_len,
            tbs, tbs_len)
        != 1)
        goto err;

    ret = 1;
err:
    EVP_MD_CTX_free(md_ctx);
    OPENSSL_clear_free(tbs, tbs_len);
    return ret;
}

/**
 * @brief OSSL_FUNC_signature_verify: one-shot composite verify.
 * Hashes msg to PH(M), or takes msg as PH(M) if the prehash param is set.
 * @param vctx the PROV_RFC10073_COMPOSITE_CTX
 * @param sig the composite signature
 * @param siglen length in bytes of sig
 * @param msg the message, or PH(M) if ctx->have_prehash is set
 * @param msg_len length in bytes of msg
 * @returns 1 if the signature is valid, 0 otherwise, including provider not
 * running, NULL key, variant, sig or msg
 */
static int rfc10073_composite_verify(void *vctx, const uint8_t *sig, size_t siglen,
    const uint8_t *msg, size_t msg_len)
{
    PROV_RFC10073_COMPOSITE_CTX *ctx = (PROV_RFC10073_COMPOSITE_CTX *)vctx;
    const RFC10073_COMPOSITE_VARIANT *info;
    uint8_t prehash[64]; /* max prehash output size */
    const uint8_t *ph;
    size_t ph_len;

    if (!ossl_prov_is_running())
        return 0;

    if (ctx->key == NULL || ctx->variant == NULL || sig == NULL || msg == NULL)
        return 0;

    info = ctx->variant;

    if (ctx->have_prehash) {
        /* Caller pre-computed PH(M) itself and passed it in as msg. */
        ph = msg;
        ph_len = msg_len;
    } else {
        if (!rfc10073_composite_compute_prehash(ctx->libctx, ctx->propq, info, msg, msg_len, prehash))
            return 0;
        ph = prehash;
        ph_len = info->prehash_len;
    }

    return rfc10073_composite_verify_ph(ctx, info, sig, siglen, ph, ph_len);
}

/**
 * @brief Start (idempotently) the streaming digest of the message for PH(M), using
 * the algorithm's prehash digest (e.g. SHA-512).
 * Called eagerly from the *_MESSAGE_INIT() functions; allows
 * *_MESSAGE_FINAL() to hash an empty message even if *_MESSAGE_UPDATE() is
 * never called.
 * @param ctx the signature context; ctx->prehash_ctx is set on success
 * @returns 1 if the digest is started or already running, 0 on failure
 */
static int rfc10073_composite_start_prehash(PROV_RFC10073_COMPOSITE_CTX *ctx)
{
    EVP_MD *md;

    if (ctx->prehash_ctx != NULL)
        return 1;

    if (ctx->variant == NULL)
        return 0;

    md = EVP_MD_fetch(ctx->libctx, ctx->variant->prehash_alg, ctx->propq);
    if (md == NULL)
        return 0;

    ctx->prehash_ctx = EVP_MD_CTX_new();
    if (ctx->prehash_ctx == NULL || !EVP_DigestInit_ex2(ctx->prehash_ctx, md, NULL)) {
        EVP_MD_CTX_free(ctx->prehash_ctx);
        ctx->prehash_ctx = NULL;
        EVP_MD_free(md);
        return 0;
    }
    EVP_MD_free(md);
    return 1;
}

/**
 * @brief Reject the streaming message API when the caller-supplied PH(M) flag
 * is set. The streaming calls always hash their input, so honouring the flag
 * would sign PH(PH(M)); the flag only applies to the one-shot sign/verify.
 * @param ctx the signature context
 * @returns 1 and raises an error if the flag is set, 0 otherwise
 */
static int rfc10073_composite_stream_prehash_rejected(
    const PROV_RFC10073_COMPOSITE_CTX *ctx)
{
    if (!ctx->have_prehash)
        return 0;
    ERR_raise_data(ERR_LIB_PROV, PROV_R_INVALID_STATE,
        "the prehash parameter cannot be used with the streaming message API");
    return 1;
}

/**
 * @brief OSSL_FUNC_signature_sign_message_update and
 * OSSL_FUNC_signature_verify_message_update: feed message data into PH(M).
 * @param vctx the PROV_RFC10073_COMPOSITE_CTX
 * @param data message data
 * @param datalen length in bytes of data
 * @returns 1 on success, 0 on failure, including NULL vctx, provider not
 * running, or the prehash parameter being set
 */
static int rfc10073_composite_signverify_msg_update(void *vctx,
    const unsigned char *data,
    size_t datalen)
{
    PROV_RFC10073_COMPOSITE_CTX *ctx = (PROV_RFC10073_COMPOSITE_CTX *)vctx;

    if (ctx == NULL || !ossl_prov_is_running())
        return 0;

    if (rfc10073_composite_stream_prehash_rejected(ctx))
        return 0;

    if (!rfc10073_composite_start_prehash(ctx))
        return 0;

    return EVP_DigestUpdate(ctx->prehash_ctx, data, datalen);
}

/**
 * @brief OSSL_FUNC_signature_sign_message_init: sign_init, then start the PH(M) digest.
 * @param vctx the PROV_RFC10073_COMPOSITE_CTX
 * @param vkey the RFC10073_COMPOSITE_KEY to sign with
 * @param params context parameters to set, may be NULL
 * @returns 1 on success, 0 on failure
 */
static int rfc10073_composite_sign_msg_init(void *vctx, void *vkey,
    const OSSL_PARAM params[])
{
    PROV_RFC10073_COMPOSITE_CTX *ctx = (PROV_RFC10073_COMPOSITE_CTX *)vctx;

    return rfc10073_composite_sign_init(vctx, vkey, params)
        && rfc10073_composite_start_prehash(ctx);
}

/**
 * @brief OSSL_FUNC_signature_sign_message_final: finish PH(M) and produce the signature.
 * With a NULL sig, only the size is queried and the digest is left running.
 * @param vctx the PROV_RFC10073_COMPOSITE_CTX
 * @param sig output buffer, or NULL for a size query
 * @param siglen set to the signature length (an upper bound for a size query)
 * @param sigsize size in bytes of sig
 * @returns 1 on success, 0 on failure, including NULL vctx, provider not
 * running, no variant, msg_init() never called, or the prehash
 * parameter being set (a size query with a NULL sig is still allowed)
 */
static int rfc10073_composite_sign_msg_final(void *vctx, unsigned char *sig,
    size_t *siglen, size_t sigsize)
{
    PROV_RFC10073_COMPOSITE_CTX *ctx = (PROV_RFC10073_COMPOSITE_CTX *)vctx;
    const RFC10073_COMPOSITE_VARIANT *info;
    uint8_t ph[64];
    unsigned int ph_len;

    if (ctx == NULL || !ossl_prov_is_running())
        return 0;

    info = ctx->variant;
    if (info == NULL) {
        ERR_raise(ERR_LIB_PROV, ERR_R_UNSUPPORTED);
        return 0;
    }

    if (sig == NULL)
        return rfc10073_composite_sign_ph(ctx, info, sig, siglen, sigsize, NULL, 0);

    if (rfc10073_composite_stream_prehash_rejected(ctx))
        return 0;

    if (ctx->prehash_ctx == NULL)
        return 0; /* msg_init() was never called */

    if (!EVP_DigestFinal_ex(ctx->prehash_ctx, ph, &ph_len))
        return 0;
    EVP_MD_CTX_free(ctx->prehash_ctx);
    ctx->prehash_ctx = NULL;

    return rfc10073_composite_sign_ph(ctx, info, sig, siglen, sigsize, ph, ph_len);
}

/**
 * @brief OSSL_FUNC_signature_verify_message_init: verify_init, then start the PH(M) digest.
 * @param vctx the PROV_RFC10073_COMPOSITE_CTX
 * @param vkey the RFC10073_COMPOSITE_KEY to verify with
 * @param params context parameters to set, may be NULL
 * @returns 1 on success, 0 on failure
 */
static int rfc10073_composite_verify_msg_init(void *vctx, void *vkey,
    const OSSL_PARAM params[])
{
    PROV_RFC10073_COMPOSITE_CTX *ctx = (PROV_RFC10073_COMPOSITE_CTX *)vctx;

    return rfc10073_composite_verify_init(vctx, vkey, params)
        && rfc10073_composite_start_prehash(ctx);
}

/**
 * @brief OSSL_FUNC_signature_verify_message_final: finish PH(M) and verify the signature.
 * Per provider-signature.pod, the signature to check is supplied out of
 * band via OSSL_SIGNATURE_PARAM_SIGNATURE (see rfc10073_composite_set_ctx_params()),
 * not as an argument here.
 * @param vctx the PROV_RFC10073_COMPOSITE_CTX
 * @returns 1 if the signature is valid, 0 otherwise, including NULL vctx,
 * provider not running, msg_init() never called, no signature set, no
 * variant, or the prehash parameter being set
 */
static int rfc10073_composite_verify_msg_final(void *vctx)
{
    PROV_RFC10073_COMPOSITE_CTX *ctx = (PROV_RFC10073_COMPOSITE_CTX *)vctx;
    const RFC10073_COMPOSITE_VARIANT *info;
    uint8_t ph[64];
    unsigned int ph_len;

    if (ctx == NULL || !ossl_prov_is_running())
        return 0;

    if (rfc10073_composite_stream_prehash_rejected(ctx))
        return 0;

    if (ctx->sig == NULL || ctx->prehash_ctx == NULL)
        return 0; /* msg_init() was never called, or no signature was set */

    info = ctx->variant;
    if (info == NULL) {
        ERR_raise(ERR_LIB_PROV, ERR_R_UNSUPPORTED);
        return 0;
    }

    if (!EVP_DigestFinal_ex(ctx->prehash_ctx, ph, &ph_len))
        return 0;
    EVP_MD_CTX_free(ctx->prehash_ctx);
    ctx->prehash_ctx = NULL;

    return rfc10073_composite_verify_ph(ctx, info, ctx->sig, ctx->siglen, ph, ph_len);
}

/**
 * @brief OSSL_FUNC_signature_get_ctx_params: get context parameters.
 * Supports OSSL_SIGNATURE_PARAM_ALGORITHM_ID, the DER AlgorithmIdentifier of
 * the composite algorithm.
 * @param vctx the PROV_RFC10073_COMPOSITE_CTX
 * @param params parameters to fill in
 * @returns 1 on success, 0 on failure, including NULL vctx, or an unset OID
 * when the algorithm id is requested
 */
static int rfc10073_composite_get_ctx_params(void *vctx, OSSL_PARAM params[])
{
    PROV_RFC10073_COMPOSITE_CTX *ctx = (PROV_RFC10073_COMPOSITE_CTX *)vctx;
    struct rfc10073_composite_get_ctx_params_st p;

    if (ctx == NULL || !rfc10073_composite_get_ctx_params_decoder(params, &p))
        return 0;

    if (p.id != NULL) {
        /* DER AlgorithmIdentifier = SEQUENCE { OID }, built like the other signature providers */
        WPACKET pkt;
        unsigned char aid_buf[32];
        unsigned char *aid;
        size_t aid_len;
        int ok;

        if (ctx->variant == NULL || ctx->variant->oid_sz == 0)
            return 0;

        if (!WPACKET_init_der(&pkt, aid_buf, sizeof(aid_buf)))
            return 0;

        ok = ossl_DER_w_begin_sequence(&pkt, -1)
            && ossl_DER_w_precompiled(&pkt, -1, ctx->variant->oid,
                ctx->variant->oid_sz)
            && ossl_DER_w_end_sequence(&pkt, -1)
            && WPACKET_finish(&pkt);
        if (ok) {
            WPACKET_get_total_written(&pkt, &aid_len);
            aid = WPACKET_get_curr(&pkt);
            ok = OSSL_PARAM_set_octet_string(p.id, aid, aid_len);
        }
        WPACKET_cleanup(&pkt);
        if (!ok)
            return 0;
    }

    return 1;
}

/**
 * @brief OSSL_FUNC_signature_gettable_ctx_params: list the gettable context parameters.
 * @param vctx unused
 * @param provctx unused
 * @returns the gettable parameter list
 */
static const OSSL_PARAM *rfc10073_composite_gettable_ctx_params(void *vctx, void *provctx)
{
    return rfc10073_composite_get_ctx_params_list;
}

/**
 * @brief OSSL_FUNC_signature_set_ctx_params: set context parameters.
 * Handles the context string, the caller-supplied prehash flag, and, for
 * verification only, the signature to check.
 * @param vctx the PROV_RFC10073_COMPOSITE_CTX
 * @param params parameters to apply
 * @returns 1 on success, 0 on failure, including NULL vctx or a bad parameter
 */
static int rfc10073_composite_set_ctx_params(void *vctx, const OSSL_PARAM params[])
{
    PROV_RFC10073_COMPOSITE_CTX *ctx = (PROV_RFC10073_COMPOSITE_CTX *)vctx;
    struct rfc10073_composite_verifymsg_set_ctx_params_st p;

    if (ctx == NULL || !rfc10073_composite_verifymsg_set_ctx_params_decoder(params, &p))
        return 0;

    if (p.ctx != NULL) {
        void *vp = ctx->context_string;

        if (!OSSL_PARAM_get_octet_string(p.ctx, &vp, sizeof(ctx->context_string),
                &ctx->context_string_len)) {
            ctx->context_string_len = 0;
            return 0;
        }
    }

    if (p.ph != NULL && !OSSL_PARAM_get_int(p.ph, &ctx->have_prehash))
        return 0;

    if (p.sig != NULL && ctx->operation == EVP_PKEY_OP_VERIFY) {
        OPENSSL_free(ctx->sig);
        ctx->sig = NULL;
        ctx->siglen = 0;
        if (!OSSL_PARAM_get_octet_string(p.sig, (void **)&ctx->sig, 0, &ctx->siglen))
            return 0;
    }

    return 1;
}

/**
 * @brief OSSL_FUNC_signature_settable_ctx_params: list the settable context parameters.
 * The verify list additionally contains OSSL_SIGNATURE_PARAM_SIGNATURE.
 * @param vctx the PROV_RFC10073_COMPOSITE_CTX, may be NULL
 * @param provctx unused
 * @returns the verify list if ctx->operation is EVP_PKEY_OP_VERIFY, otherwise
 * the sign list
 */
static const OSSL_PARAM *rfc10073_composite_settable_ctx_params(void *vctx, void *provctx)
{
    PROV_RFC10073_COMPOSITE_CTX *ctx = (PROV_RFC10073_COMPOSITE_CTX *)vctx;

    if (ctx != NULL && ctx->operation == EVP_PKEY_OP_VERIFY)
        return rfc10073_composite_verifymsg_set_ctx_params_list;
    return rfc10073_composite_set_ctx_params_list;
}

/**
 * @brief OSSL_FUNC_signature_digest_sign_init and
 * OSSL_FUNC_signature_digest_verify_init: init for the digest sign/verify API.
 * The digest is fixed by the algorithm, so an explicit digest is rejected.
 * @param vctx the PROV_RFC10073_COMPOSITE_CTX
 * @param mdname must be NULL or empty
 * @param vkey the RFC10073_COMPOSITE_KEY, or NULL to keep the key already
 * set and only apply params, as EVP_DigestSignInit(3) allows to reset a context
 * @param params context parameters to set, may be NULL
 * @returns 1 on success, 0 on failure, including a non-empty mdname, or a
 * NULL vkey on a context that has no key yet
 * @note Delegates to rfc10073_composite_sign_init() for both operations.
 */
static int rfc10073_composite_digest_signverify_init(void *vctx, const char *mdname,
    void *vkey,
    const OSSL_PARAM params[])
{
    PROV_RFC10073_COMPOSITE_CTX *ctx = (PROV_RFC10073_COMPOSITE_CTX *)vctx;

    if (mdname != NULL && mdname[0] != '\0') {
        ERR_raise_data(ERR_LIB_PROV, PROV_R_INVALID_DIGEST,
            "Explicit digest not supported for ml dsa composite "
            "signature operations");
        return 0;
    }

    if (ctx != NULL && vkey == NULL && ctx->key != NULL)
        return rfc10073_composite_set_ctx_params(ctx, params);

    return rfc10073_composite_sign_init(vctx, vkey, params);
}

/**
 * @brief OSSL_FUNC_signature_digest_sign: one-shot sign; calls rfc10073_composite_sign().
 * @param vctx the PROV_RFC10073_COMPOSITE_CTX
 * @param sig output buffer, or NULL for a size query
 * @param siglen set to the signature length (an upper bound for a size query)
 * @param sigsize size in bytes of sig
 * @param tbs the message, or PH(M) if ctx->have_prehash is set
 * @param tbslen length in bytes of tbs
 * @returns 1 on success, 0 on failure
 */
static int rfc10073_composite_digest_sign(void *vctx, uint8_t *sig, size_t *siglen,
    size_t sigsize, const uint8_t *tbs,
    size_t tbslen)
{
    return rfc10073_composite_sign(vctx, sig, siglen, sigsize, tbs, tbslen);
}

/**
 * @brief OSSL_FUNC_signature_digest_verify: one-shot verify; calls rfc10073_composite_verify().
 * @param vctx the PROV_RFC10073_COMPOSITE_CTX
 * @param sig the composite signature
 * @param siglen length in bytes of sig
 * @param tbs the message, or PH(M) if ctx->have_prehash is set
 * @param tbslen length in bytes of tbs
 * @returns 1 if the signature is valid, 0 otherwise
 */
static int rfc10073_composite_digest_verify(void *vctx, const uint8_t *sig,
    size_t siglen, const uint8_t *tbs,
    size_t tbslen)
{
    return rfc10073_composite_verify(vctx, sig, siglen, tbs, tbslen);
}

/*
 * The per-variant newctx functions and the OSSL_DISPATCH tables. newctx
 * receives no information about the variant, so each variant has its own,
 * which gets the variant from the table in rfc10073_composite_codecs.c; every
 * other callback is shared by all variants. A new variant needs a newctx and a
 * dispatch table.
 */

/* ML-DSA-44-RSA2048-PSS-SHA256 */

static void *rfc10073_composite_mldsa44_rsa2048_pss_sha256_newctx(void *provctx,
    const char *propq)
{
    return rfc10073_composite_newctx(provctx, propq,
        &ossl_rfc10073_composite_variant_mldsa44_rsa2048_pss_sha256);
}

const OSSL_DISPATCH ossl_mldsa44_rsa2048_pss_sha256_signature_functions[] = {
    { OSSL_FUNC_SIGNATURE_NEWCTX, (void (*)(void))rfc10073_composite_mldsa44_rsa2048_pss_sha256_newctx },
    { OSSL_FUNC_SIGNATURE_FREECTX, (void (*)(void))rfc10073_composite_freectx },
    { OSSL_FUNC_SIGNATURE_DUPCTX, (void (*)(void))rfc10073_composite_dupctx },
    { OSSL_FUNC_SIGNATURE_SIGN_INIT, (void (*)(void))rfc10073_composite_sign_init },
    { OSSL_FUNC_SIGNATURE_SIGN_MESSAGE_INIT, (void (*)(void))rfc10073_composite_sign_msg_init },
    { OSSL_FUNC_SIGNATURE_SIGN_MESSAGE_UPDATE, (void (*)(void))rfc10073_composite_signverify_msg_update },
    { OSSL_FUNC_SIGNATURE_SIGN_MESSAGE_FINAL, (void (*)(void))rfc10073_composite_sign_msg_final },
    { OSSL_FUNC_SIGNATURE_SIGN, (void (*)(void))rfc10073_composite_sign },
    { OSSL_FUNC_SIGNATURE_VERIFY_INIT, (void (*)(void))rfc10073_composite_verify_init },
    { OSSL_FUNC_SIGNATURE_VERIFY_MESSAGE_INIT, (void (*)(void))rfc10073_composite_verify_msg_init },
    { OSSL_FUNC_SIGNATURE_VERIFY_MESSAGE_UPDATE, (void (*)(void))rfc10073_composite_signverify_msg_update },
    { OSSL_FUNC_SIGNATURE_VERIFY_MESSAGE_FINAL, (void (*)(void))rfc10073_composite_verify_msg_final },
    { OSSL_FUNC_SIGNATURE_VERIFY, (void (*)(void))rfc10073_composite_verify },
    { OSSL_FUNC_SIGNATURE_DIGEST_SIGN_INIT, (void (*)(void))rfc10073_composite_digest_signverify_init },
    { OSSL_FUNC_SIGNATURE_DIGEST_SIGN, (void (*)(void))rfc10073_composite_digest_sign },
    { OSSL_FUNC_SIGNATURE_DIGEST_VERIFY_INIT, (void (*)(void))rfc10073_composite_digest_signverify_init },
    { OSSL_FUNC_SIGNATURE_DIGEST_VERIFY, (void (*)(void))rfc10073_composite_digest_verify },
    { OSSL_FUNC_SIGNATURE_GET_CTX_PARAMS, (void (*)(void))rfc10073_composite_get_ctx_params },
    { OSSL_FUNC_SIGNATURE_GETTABLE_CTX_PARAMS, (void (*)(void))rfc10073_composite_gettable_ctx_params },
    { OSSL_FUNC_SIGNATURE_SET_CTX_PARAMS, (void (*)(void))rfc10073_composite_set_ctx_params },
    { OSSL_FUNC_SIGNATURE_SETTABLE_CTX_PARAMS, (void (*)(void))rfc10073_composite_settable_ctx_params },
    OSSL_DISPATCH_END
};

/* ML-DSA-65-ECDSA-P384-SHA512 */

static void *rfc10073_composite_mldsa65_ecdsa_p384_sha512_newctx(void *provctx,
    const char *propq)
{
    return rfc10073_composite_newctx(provctx, propq,
        &ossl_rfc10073_composite_variant_mldsa65_ecdsa_p384_sha512);
}

const OSSL_DISPATCH ossl_mldsa65_ecdsa_p384_sha512_signature_functions[] = {
    { OSSL_FUNC_SIGNATURE_NEWCTX, (void (*)(void))rfc10073_composite_mldsa65_ecdsa_p384_sha512_newctx },
    { OSSL_FUNC_SIGNATURE_FREECTX, (void (*)(void))rfc10073_composite_freectx },
    { OSSL_FUNC_SIGNATURE_DUPCTX, (void (*)(void))rfc10073_composite_dupctx },
    { OSSL_FUNC_SIGNATURE_SIGN_INIT, (void (*)(void))rfc10073_composite_sign_init },
    { OSSL_FUNC_SIGNATURE_SIGN_MESSAGE_INIT, (void (*)(void))rfc10073_composite_sign_msg_init },
    { OSSL_FUNC_SIGNATURE_SIGN_MESSAGE_UPDATE, (void (*)(void))rfc10073_composite_signverify_msg_update },
    { OSSL_FUNC_SIGNATURE_SIGN_MESSAGE_FINAL, (void (*)(void))rfc10073_composite_sign_msg_final },
    { OSSL_FUNC_SIGNATURE_SIGN, (void (*)(void))rfc10073_composite_sign },
    { OSSL_FUNC_SIGNATURE_VERIFY_INIT, (void (*)(void))rfc10073_composite_verify_init },
    { OSSL_FUNC_SIGNATURE_VERIFY_MESSAGE_INIT, (void (*)(void))rfc10073_composite_verify_msg_init },
    { OSSL_FUNC_SIGNATURE_VERIFY_MESSAGE_UPDATE, (void (*)(void))rfc10073_composite_signverify_msg_update },
    { OSSL_FUNC_SIGNATURE_VERIFY_MESSAGE_FINAL, (void (*)(void))rfc10073_composite_verify_msg_final },
    { OSSL_FUNC_SIGNATURE_VERIFY, (void (*)(void))rfc10073_composite_verify },
    { OSSL_FUNC_SIGNATURE_DIGEST_SIGN_INIT, (void (*)(void))rfc10073_composite_digest_signverify_init },
    { OSSL_FUNC_SIGNATURE_DIGEST_SIGN, (void (*)(void))rfc10073_composite_digest_sign },
    { OSSL_FUNC_SIGNATURE_DIGEST_VERIFY_INIT, (void (*)(void))rfc10073_composite_digest_signverify_init },
    { OSSL_FUNC_SIGNATURE_DIGEST_VERIFY, (void (*)(void))rfc10073_composite_digest_verify },
    { OSSL_FUNC_SIGNATURE_GET_CTX_PARAMS, (void (*)(void))rfc10073_composite_get_ctx_params },
    { OSSL_FUNC_SIGNATURE_GETTABLE_CTX_PARAMS, (void (*)(void))rfc10073_composite_gettable_ctx_params },
    { OSSL_FUNC_SIGNATURE_SET_CTX_PARAMS, (void (*)(void))rfc10073_composite_set_ctx_params },
    { OSSL_FUNC_SIGNATURE_SETTABLE_CTX_PARAMS, (void (*)(void))rfc10073_composite_settable_ctx_params },
    OSSL_DISPATCH_END
};

/* ML-DSA-87-ECDSA-P384-SHA512 */

static void *rfc10073_composite_mldsa87_ecdsa_p384_sha512_newctx(void *provctx,
    const char *propq)
{
    return rfc10073_composite_newctx(provctx, propq,
        &ossl_rfc10073_composite_variant_mldsa87_ecdsa_p384_sha512);
}

const OSSL_DISPATCH ossl_mldsa87_ecdsa_p384_sha512_signature_functions[] = {
    { OSSL_FUNC_SIGNATURE_NEWCTX, (void (*)(void))rfc10073_composite_mldsa87_ecdsa_p384_sha512_newctx },
    { OSSL_FUNC_SIGNATURE_FREECTX, (void (*)(void))rfc10073_composite_freectx },
    { OSSL_FUNC_SIGNATURE_DUPCTX, (void (*)(void))rfc10073_composite_dupctx },
    { OSSL_FUNC_SIGNATURE_SIGN_INIT, (void (*)(void))rfc10073_composite_sign_init },
    { OSSL_FUNC_SIGNATURE_SIGN_MESSAGE_INIT, (void (*)(void))rfc10073_composite_sign_msg_init },
    { OSSL_FUNC_SIGNATURE_SIGN_MESSAGE_UPDATE, (void (*)(void))rfc10073_composite_signverify_msg_update },
    { OSSL_FUNC_SIGNATURE_SIGN_MESSAGE_FINAL, (void (*)(void))rfc10073_composite_sign_msg_final },
    { OSSL_FUNC_SIGNATURE_SIGN, (void (*)(void))rfc10073_composite_sign },
    { OSSL_FUNC_SIGNATURE_VERIFY_INIT, (void (*)(void))rfc10073_composite_verify_init },
    { OSSL_FUNC_SIGNATURE_VERIFY_MESSAGE_INIT, (void (*)(void))rfc10073_composite_verify_msg_init },
    { OSSL_FUNC_SIGNATURE_VERIFY_MESSAGE_UPDATE, (void (*)(void))rfc10073_composite_signverify_msg_update },
    { OSSL_FUNC_SIGNATURE_VERIFY_MESSAGE_FINAL, (void (*)(void))rfc10073_composite_verify_msg_final },
    { OSSL_FUNC_SIGNATURE_VERIFY, (void (*)(void))rfc10073_composite_verify },
    { OSSL_FUNC_SIGNATURE_DIGEST_SIGN_INIT, (void (*)(void))rfc10073_composite_digest_signverify_init },
    { OSSL_FUNC_SIGNATURE_DIGEST_SIGN, (void (*)(void))rfc10073_composite_digest_sign },
    { OSSL_FUNC_SIGNATURE_DIGEST_VERIFY_INIT, (void (*)(void))rfc10073_composite_digest_signverify_init },
    { OSSL_FUNC_SIGNATURE_DIGEST_VERIFY, (void (*)(void))rfc10073_composite_digest_verify },
    { OSSL_FUNC_SIGNATURE_GET_CTX_PARAMS, (void (*)(void))rfc10073_composite_get_ctx_params },
    { OSSL_FUNC_SIGNATURE_GETTABLE_CTX_PARAMS, (void (*)(void))rfc10073_composite_gettable_ctx_params },
    { OSSL_FUNC_SIGNATURE_SET_CTX_PARAMS, (void (*)(void))rfc10073_composite_set_ctx_params },
    { OSSL_FUNC_SIGNATURE_SETTABLE_CTX_PARAMS, (void (*)(void))rfc10073_composite_settable_ctx_params },
    OSSL_DISPATCH_END
};

/* ML-DSA-87-RSA4096-PSS-SHA512 */

static void *rfc10073_composite_mldsa87_rsa4096_pss_sha512_newctx(void *provctx,
    const char *propq)
{
    return rfc10073_composite_newctx(provctx, propq,
        &ossl_rfc10073_composite_variant_mldsa87_rsa4096_pss_sha512);
}

const OSSL_DISPATCH ossl_mldsa87_rsa4096_pss_sha512_signature_functions[] = {
    { OSSL_FUNC_SIGNATURE_NEWCTX, (void (*)(void))rfc10073_composite_mldsa87_rsa4096_pss_sha512_newctx },
    { OSSL_FUNC_SIGNATURE_FREECTX, (void (*)(void))rfc10073_composite_freectx },
    { OSSL_FUNC_SIGNATURE_DUPCTX, (void (*)(void))rfc10073_composite_dupctx },
    { OSSL_FUNC_SIGNATURE_SIGN_INIT, (void (*)(void))rfc10073_composite_sign_init },
    { OSSL_FUNC_SIGNATURE_SIGN_MESSAGE_INIT, (void (*)(void))rfc10073_composite_sign_msg_init },
    { OSSL_FUNC_SIGNATURE_SIGN_MESSAGE_UPDATE, (void (*)(void))rfc10073_composite_signverify_msg_update },
    { OSSL_FUNC_SIGNATURE_SIGN_MESSAGE_FINAL, (void (*)(void))rfc10073_composite_sign_msg_final },
    { OSSL_FUNC_SIGNATURE_SIGN, (void (*)(void))rfc10073_composite_sign },
    { OSSL_FUNC_SIGNATURE_VERIFY_INIT, (void (*)(void))rfc10073_composite_verify_init },
    { OSSL_FUNC_SIGNATURE_VERIFY_MESSAGE_INIT, (void (*)(void))rfc10073_composite_verify_msg_init },
    { OSSL_FUNC_SIGNATURE_VERIFY_MESSAGE_UPDATE, (void (*)(void))rfc10073_composite_signverify_msg_update },
    { OSSL_FUNC_SIGNATURE_VERIFY_MESSAGE_FINAL, (void (*)(void))rfc10073_composite_verify_msg_final },
    { OSSL_FUNC_SIGNATURE_VERIFY, (void (*)(void))rfc10073_composite_verify },
    { OSSL_FUNC_SIGNATURE_DIGEST_SIGN_INIT, (void (*)(void))rfc10073_composite_digest_signverify_init },
    { OSSL_FUNC_SIGNATURE_DIGEST_SIGN, (void (*)(void))rfc10073_composite_digest_sign },
    { OSSL_FUNC_SIGNATURE_DIGEST_VERIFY_INIT, (void (*)(void))rfc10073_composite_digest_signverify_init },
    { OSSL_FUNC_SIGNATURE_DIGEST_VERIFY, (void (*)(void))rfc10073_composite_digest_verify },
    { OSSL_FUNC_SIGNATURE_GET_CTX_PARAMS, (void (*)(void))rfc10073_composite_get_ctx_params },
    { OSSL_FUNC_SIGNATURE_GETTABLE_CTX_PARAMS, (void (*)(void))rfc10073_composite_gettable_ctx_params },
    { OSSL_FUNC_SIGNATURE_SET_CTX_PARAMS, (void (*)(void))rfc10073_composite_set_ctx_params },
    { OSSL_FUNC_SIGNATURE_SETTABLE_CTX_PARAMS, (void (*)(void))rfc10073_composite_settable_ctx_params },
    OSSL_DISPATCH_END
};

/* ML-DSA-87-ECDSA-P521-SHA512 */

static void *rfc10073_composite_mldsa87_ecdsa_p521_sha512_newctx(void *provctx,
    const char *propq)
{
    return rfc10073_composite_newctx(provctx, propq,
        &ossl_rfc10073_composite_variant_mldsa87_ecdsa_p521_sha512);
}

const OSSL_DISPATCH ossl_mldsa87_ecdsa_p521_sha512_signature_functions[] = {
    { OSSL_FUNC_SIGNATURE_NEWCTX, (void (*)(void))rfc10073_composite_mldsa87_ecdsa_p521_sha512_newctx },
    { OSSL_FUNC_SIGNATURE_FREECTX, (void (*)(void))rfc10073_composite_freectx },
    { OSSL_FUNC_SIGNATURE_DUPCTX, (void (*)(void))rfc10073_composite_dupctx },
    { OSSL_FUNC_SIGNATURE_SIGN_INIT, (void (*)(void))rfc10073_composite_sign_init },
    { OSSL_FUNC_SIGNATURE_SIGN_MESSAGE_INIT, (void (*)(void))rfc10073_composite_sign_msg_init },
    { OSSL_FUNC_SIGNATURE_SIGN_MESSAGE_UPDATE, (void (*)(void))rfc10073_composite_signverify_msg_update },
    { OSSL_FUNC_SIGNATURE_SIGN_MESSAGE_FINAL, (void (*)(void))rfc10073_composite_sign_msg_final },
    { OSSL_FUNC_SIGNATURE_SIGN, (void (*)(void))rfc10073_composite_sign },
    { OSSL_FUNC_SIGNATURE_VERIFY_INIT, (void (*)(void))rfc10073_composite_verify_init },
    { OSSL_FUNC_SIGNATURE_VERIFY_MESSAGE_INIT, (void (*)(void))rfc10073_composite_verify_msg_init },
    { OSSL_FUNC_SIGNATURE_VERIFY_MESSAGE_UPDATE, (void (*)(void))rfc10073_composite_signverify_msg_update },
    { OSSL_FUNC_SIGNATURE_VERIFY_MESSAGE_FINAL, (void (*)(void))rfc10073_composite_verify_msg_final },
    { OSSL_FUNC_SIGNATURE_VERIFY, (void (*)(void))rfc10073_composite_verify },
    { OSSL_FUNC_SIGNATURE_DIGEST_SIGN_INIT, (void (*)(void))rfc10073_composite_digest_signverify_init },
    { OSSL_FUNC_SIGNATURE_DIGEST_SIGN, (void (*)(void))rfc10073_composite_digest_sign },
    { OSSL_FUNC_SIGNATURE_DIGEST_VERIFY_INIT, (void (*)(void))rfc10073_composite_digest_signverify_init },
    { OSSL_FUNC_SIGNATURE_DIGEST_VERIFY, (void (*)(void))rfc10073_composite_digest_verify },
    { OSSL_FUNC_SIGNATURE_GET_CTX_PARAMS, (void (*)(void))rfc10073_composite_get_ctx_params },
    { OSSL_FUNC_SIGNATURE_GETTABLE_CTX_PARAMS, (void (*)(void))rfc10073_composite_gettable_ctx_params },
    { OSSL_FUNC_SIGNATURE_SET_CTX_PARAMS, (void (*)(void))rfc10073_composite_set_ctx_params },
    { OSSL_FUNC_SIGNATURE_SETTABLE_CTX_PARAMS, (void (*)(void))rfc10073_composite_settable_ctx_params },
    OSSL_DISPATCH_END
};
