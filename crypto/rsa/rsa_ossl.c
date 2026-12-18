/*
 * Copyright 1995-2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

/*
 * RSA low level APIs are deprecated for public use, but still ok for
 * internal use.
 */
#include "internal/deprecated.h"

#include "internal/cryptlib.h"
#include "crypto/bn.h"
#include "crypto/fxn.h"
#include "crypto/fxn_intern.h"
#include "crypto/sparse_array.h"
#include "rsa_local.h"
#include "internal/constant_time.h"
#if defined(OPENSSL_SYS_TANDEM)
#include "internal/tsan_assist.h"
#include "internal/threads_common.h"
#endif
#include <openssl/evp.h>
#include <openssl/sha.h>
#include <openssl/hmac.h>

DEFINE_SPARSE_ARRAY_OF(BN_BLINDING);

static int rsa_ossl_public_encrypt(int flen, const unsigned char *from,
    unsigned char *to, RSA *rsa, int padding);
static int rsa_ossl_private_encrypt(int flen, const unsigned char *from,
    unsigned char *to, RSA *rsa, int padding);
static int rsa_ossl_public_decrypt(int flen, const unsigned char *from,
    unsigned char *to, RSA *rsa, int padding);
static int rsa_ossl_private_decrypt(int flen, const unsigned char *from,
    unsigned char *to, RSA *rsa, int padding);
static int rsa_ossl_mod_exp(BIGNUM *r0, const BIGNUM *i, RSA *rsa,
    BN_CTX *ctx);
static int rsa_ossl_mod_exp_bn(BIGNUM *r0, const BIGNUM *i, RSA *rsa,
    BN_CTX *ctx);
static int rsa_ossl_fxn_rsa_mod_exp(OSSL_FXN *r0, const OSSL_FXN *I, RSA *rsa,
    OSSL_FXN_CTX *ctx);
static int rsa_ossl_fxn_mod_exp(OSSL_FXN *r, const OSSL_FXN *a,
    const OSSL_FXN *p, const OSSL_FXN *m,
    OSSL_FXN_CTX *ctx, OSSL_FXN_MONT_CTX *m_ctx);
static int rsa_ossl_init(RSA *rsa);
static int rsa_ossl_finish(RSA *rsa);
#ifdef S390X_MOD_EXP
static int rsa_ossl_s390x_mod_exp(BIGNUM *r0, const BIGNUM *i, RSA *rsa,
    BN_CTX *ctx);
static const RSA_METHOD rsa_pkcs1_ossl_meth = {
    "OpenSSL PKCS#1 RSA",
    rsa_ossl_public_encrypt,
    rsa_ossl_public_decrypt, /* signature verification */
    rsa_ossl_private_encrypt, /* signing */
    rsa_ossl_private_decrypt,
    rsa_ossl_s390x_mod_exp,
    s390x_mod_exp,
    rsa_ossl_init,
    rsa_ossl_finish,
    RSA_FLAG_FIPS_METHOD, /* flags */
    NULL,
    0, /* rsa_sign */
    0, /* rsa_verify */
    NULL, /* rsa_keygen */
    NULL, /* rsa_multi_prime_keygen */
    rsa_ossl_fxn_rsa_mod_exp,
    rsa_ossl_fxn_mod_exp
};
#else
static const RSA_METHOD rsa_pkcs1_ossl_meth = {
    "OpenSSL PKCS#1 RSA",
    rsa_ossl_public_encrypt,
    rsa_ossl_public_decrypt, /* signature verification */
    rsa_ossl_private_encrypt, /* signing */
    rsa_ossl_private_decrypt,
    rsa_ossl_mod_exp,
    BN_mod_exp_mont, /* XXX probably we should not use Montgomery
                      * if e == 3 */
    rsa_ossl_init,
    rsa_ossl_finish,
    RSA_FLAG_FIPS_METHOD, /* flags */
    NULL,
    0, /* rsa_sign */
    0, /* rsa_verify */
    NULL, /* rsa_keygen */
    NULL, /* rsa_multi_prime_keygen */
    rsa_ossl_fxn_rsa_mod_exp,
    rsa_ossl_fxn_mod_exp
};
#endif

static const RSA_METHOD *default_RSA_meth = &rsa_pkcs1_ossl_meth;

void RSA_set_default_method(const RSA_METHOD *meth)
{
    default_RSA_meth = meth;
}

const RSA_METHOD *RSA_get_default_method(void)
{
    return default_RSA_meth;
}

const RSA_METHOD *RSA_PKCS1_OpenSSL(void)
{
    return &rsa_pkcs1_ossl_meth;
}

const RSA_METHOD *RSA_null_method(void)
{
    return NULL;
}

static int rsa_ossl_public_encrypt(int flen, const unsigned char *from,
    unsigned char *to, RSA *rsa, int padding)
{
    BIGNUM *f, *ret;
    int i, num = 0, r = -1;
    unsigned char *buf = NULL;
    BN_CTX *ctx = NULL;

    if (BN_num_bits(rsa->n) > OPENSSL_RSA_MAX_MODULUS_BITS) {
        ERR_raise(ERR_LIB_RSA, RSA_R_MODULUS_TOO_LARGE);
        return -1;
    }

    if (BN_ucmp(rsa->n, rsa->e) <= 0) {
        ERR_raise(ERR_LIB_RSA, RSA_R_BAD_E_VALUE);
        return -1;
    }

    /* for large moduli, enforce exponent limit */
    if (BN_num_bits(rsa->n) > OPENSSL_RSA_SMALL_MODULUS_BITS) {
        if (BN_num_bits(rsa->e) > OPENSSL_RSA_MAX_PUBEXP_BITS) {
            ERR_raise(ERR_LIB_RSA, RSA_R_BAD_E_VALUE);
            return -1;
        }
    }

    if ((ctx = BN_CTX_new_ex(rsa->libctx)) == NULL)
        goto err;
    BN_CTX_start(ctx);
    f = BN_CTX_get(ctx);
    ret = BN_CTX_get(ctx);
    num = BN_num_bytes(rsa->n);
    buf = OPENSSL_malloc(num);
    if (ret == NULL || buf == NULL)
        goto err;

    switch (padding) {
    case RSA_PKCS1_PADDING:
        i = ossl_rsa_padding_add_PKCS1_type_2_ex(rsa->libctx, buf, num,
            from, flen);
        break;
    case RSA_PKCS1_OAEP_PADDING:
        i = ossl_rsa_padding_add_PKCS1_OAEP_mgf1_ex(rsa->libctx, buf, num,
            from, flen, NULL, 0,
            NULL, NULL);
        break;
    case RSA_NO_PADDING:
        i = RSA_padding_add_none(buf, num, from, flen);
        break;
    default:
        ERR_raise(ERR_LIB_RSA, RSA_R_UNKNOWN_PADDING_TYPE);
        goto err;
    }
    if (i <= 0)
        goto err;

    if (BN_bin2bn(buf, num, f) == NULL)
        goto err;

#ifdef FIPS_MODULE
    /*
     * See SP800-56Br2, section 7.1.1.1
     * RSAEP: 1 < f < (n – 1).
     * (where f is the plaintext).
     *
     * This bound is somewhat overkill here.  RSASVE.GENERATE (7.2.1.2)
     * regenerates z until 1 < z < n-1, so on that path the plaintext is in
     * range unconditionally.  On the OAEP path the leading 0x00 octet of the
     * encoding forces m < n-1 unconditionally, while m = 0 or 1 is only
     * cryptographically negligible, not impossible.  The check is kept to
     * mirror the RSADP bound in rsa_ossl_private_decrypt() and to keep RSAEP
     * faithful to 7.1.1 of the SP; nothing in the SP relies on it here.
     */
    if (padding == RSA_NO_PADDING) {
        BIGNUM *nminus1 = BN_CTX_get(ctx);

        if (BN_ucmp(f, BN_value_one()) <= 0) {
            ERR_raise(ERR_LIB_RSA, RSA_R_DATA_TOO_SMALL);
            goto err;
        }
        if (nminus1 == NULL
            || BN_copy(nminus1, rsa->n) == NULL
            || !BN_sub_word(nminus1, 1))
            goto err;
        if (BN_ucmp(f, nminus1) >= 0) {
            ERR_raise(ERR_LIB_RSA, RSA_R_DATA_TOO_LARGE_FOR_MODULUS);
            goto err;
        }
    } else
#endif
    {
        if (BN_ucmp(f, rsa->n) >= 0) {
            /* usually the padding functions would catch this */
            ERR_raise(ERR_LIB_RSA, RSA_R_DATA_TOO_LARGE_FOR_MODULUS);
            goto err;
        }
    }

    if (rsa->flags & RSA_FLAG_CACHE_PUBLIC)
        if (!BN_MONT_CTX_set_locked(&rsa->_method_mod_n, rsa->lock,
                rsa->n, ctx))
            goto err;

    if (!rsa->meth->bn_mod_exp(ret, f, rsa->e, rsa->n, ctx,
            rsa->_method_mod_n))
        goto err;

    /*
     * BN_bn2binpad puts in leading 0 bytes if the number is less than
     * the length of the modulus.
     */
    r = BN_bn2binpad(ret, to, num);
err:
    BN_CTX_end(ctx);
    BN_CTX_free(ctx);
    OPENSSL_clear_free(buf, num);
    return r;
}

#if defined(OPENSSL_SYS_TANDEM)
static TSAN_QUALIFIER uint64_t tsan_thread_id = 1;
#endif

static uintptr_t get_unique_thread_id(void)
{
#if defined(OPENSSL_SYS_TANDEM)
    uintptr_t thread_id = (uintptr_t)CRYPTO_THREAD_get_local_ex(CRYPTO_THREAD_LOCAL_TANDEM_ID_KEY,
        NULL);

    if (thread_id == 0) {
        thread_id = tsan_counter(&tsan_thread_id);
        CRYPTO_THREAD_set_local_ex(CRYPTO_THREAD_LOCAL_TANDEM_ID_KEY, NULL, (void *)thread_id);
    }
    return thread_id;
#else
    return (uintptr_t)CRYPTO_THREAD_get_current_id();
#endif
}

static void free_bn_blinding(ossl_uintmax_t idx, BN_BLINDING *b, void *arg)
{
    BN_BLINDING_free(b);
}

void ossl_rsa_free_blinding(RSA *rsa)
{
    SPARSE_ARRAY_OF(BN_BLINDING) *blindings = rsa->blindings_sa;

    ossl_sa_BN_BLINDING_doall_arg(blindings, free_bn_blinding, NULL);
    ossl_sa_BN_BLINDING_free(blindings);
}

void *ossl_rsa_alloc_blinding(void)
{
    return ossl_sa_BN_BLINDING_new();
}

static BN_BLINDING *ossl_rsa_get_thread_bn_blinding(RSA *rsa)
{
    SPARSE_ARRAY_OF(BN_BLINDING) *blindings = rsa->blindings_sa;
    uintptr_t tid = get_unique_thread_id();

    return ossl_sa_BN_BLINDING_get(blindings, tid);
}

static int ossl_rsa_set_thread_bn_blinding(RSA *rsa, BN_BLINDING *b)
{
    SPARSE_ARRAY_OF(BN_BLINDING) *blindings = rsa->blindings_sa;
    uintptr_t tid = get_unique_thread_id();

    return ossl_sa_BN_BLINDING_set(blindings, tid, b);
}

static BN_BLINDING *rsa_get_blinding(RSA *rsa, BN_CTX *ctx)
{
    BN_BLINDING *ret;

    if (!CRYPTO_THREAD_read_lock(rsa->lock))
        return NULL;

    ret = ossl_rsa_get_thread_bn_blinding(rsa);
    CRYPTO_THREAD_unlock(rsa->lock);

    if (ret == NULL) {
        ret = RSA_setup_blinding(rsa, ctx);
        if (!CRYPTO_THREAD_write_lock(rsa->lock)) {
            BN_BLINDING_free(ret);
            ret = NULL;
        } else {
            if (!ossl_rsa_set_thread_bn_blinding(rsa, ret)) {
                BN_BLINDING_free(ret);
                ret = NULL;
            }
            CRYPTO_THREAD_unlock(rsa->lock);
        }
    }

    return ret;
}

static int rsa_blinding_convert(BN_BLINDING *b, BIGNUM *f, BN_CTX *ctx)
{
    /*
     * Local blinding: store the unblinding factor in BN_BLINDING.
     */
    return BN_BLINDING_convert_ex(f, NULL, b, ctx);
}

static int rsa_blinding_invert(BN_BLINDING *b, BIGNUM *f, BN_CTX *ctx)
{
    /*
     * For local blinding, unblind is set to NULL, and BN_BLINDING_invert_ex
     * will use the unblinding factor stored in BN_BLINDING. If BN_BLINDING
     * is shared between threads, unblind must be non-null:
     * BN_BLINDING_invert_ex will then use the local unblinding factor, and
     * will only read the modulus from BN_BLINDING. In both cases it's safe
     * to access the blinding without a lock.
     */
    BN_set_flags(f, BN_FLG_CONSTTIME);
    return BN_BLINDING_invert_ex(f, NULL, b, ctx);
}

/* signing */
static int rsa_ossl_private_encrypt(int flen, const unsigned char *from,
    unsigned char *to, RSA *rsa, int padding)
{
    BIGNUM *f, *ret, *res;
    int i, num = 0, r = -1;
    unsigned char *buf = NULL;
    BN_CTX *ctx = NULL;
    BN_BLINDING *blinding = NULL;

    if ((ctx = BN_CTX_new_ex(rsa->libctx)) == NULL)
        goto err;
    BN_CTX_start(ctx);
    f = BN_CTX_get(ctx);
    ret = BN_CTX_get(ctx);
    num = BN_num_bytes(rsa->n);
    buf = OPENSSL_malloc(num);
    if (ret == NULL || buf == NULL)
        goto err;

    switch (padding) {
    case RSA_PKCS1_PADDING:
        i = RSA_padding_add_PKCS1_type_1(buf, num, from, flen);
        break;
    case RSA_X931_PADDING:
        i = RSA_padding_add_X931(buf, num, from, flen);
        break;
    case RSA_NO_PADDING:
        i = RSA_padding_add_none(buf, num, from, flen);
        break;
    default:
        ERR_raise(ERR_LIB_RSA, RSA_R_UNKNOWN_PADDING_TYPE);
        goto err;
    }
    if (i <= 0)
        goto err;

    if (BN_bin2bn(buf, num, f) == NULL)
        goto err;

    if (BN_ucmp(f, rsa->n) >= 0) {
        /* usually the padding functions would catch this */
        ERR_raise(ERR_LIB_RSA, RSA_R_DATA_TOO_LARGE_FOR_MODULUS);
        goto err;
    }

    if (rsa->flags & RSA_FLAG_CACHE_PUBLIC)
        if (!BN_MONT_CTX_set_locked(&rsa->_method_mod_n, rsa->lock,
                rsa->n, ctx))
            goto err;

    if (!(rsa->flags & RSA_FLAG_NO_BLINDING)) {
        blinding = rsa_get_blinding(rsa, ctx);
        if (blinding == NULL) {
            ERR_raise(ERR_LIB_RSA, ERR_R_INTERNAL_ERROR);
            goto err;
        }

        if (!rsa_blinding_convert(blinding, f, ctx))
            goto err;
    }

    if ((rsa->flags & RSA_FLAG_EXT_PKEY) || (rsa->version == RSA_ASN1_VERSION_MULTI) || ((rsa->p != NULL) && (rsa->q != NULL) && (rsa->dmp1 != NULL) && (rsa->dmq1 != NULL) && (rsa->iqmp != NULL))) {
        if (!rsa->meth->rsa_mod_exp(ret, f, rsa, ctx))
            goto err;
    } else {
        BIGNUM *d = BN_new();
        if (d == NULL) {
            ERR_raise(ERR_LIB_RSA, ERR_R_BN_LIB);
            goto err;
        }
        if (rsa->d == NULL) {
            ERR_raise(ERR_LIB_RSA, RSA_R_MISSING_PRIVATE_KEY);
            BN_free(d);
            goto err;
        }
        BN_with_flags(d, rsa->d, BN_FLG_CONSTTIME);

        if (!rsa->meth->bn_mod_exp(ret, f, d, rsa->n, ctx,
                rsa->_method_mod_n)) {
            BN_free(d);
            goto err;
        }
        /* We MUST free d before any further use of rsa->d */
        BN_free(d);
    }

    if (blinding)
        if (!rsa_blinding_invert(blinding, ret, ctx))
            goto err;

    if (padding == RSA_X931_PADDING) {
        /* f = n - ret, on OSSL_FXN views; pick the smaller of ret and f */
        const OSSL_FXN *fxn_n = bn_get_ossl_fxn(rsa->n);
        OSSL_FXN *fxn_f, *fxn_ret;
        size_t nl;

        if (fxn_n == NULL)
            goto err;
        nl = ossl_fxn_get_dsize((OSSL_FXN *)fxn_n);
        fxn_f = bn_acquire_ossl_fxn(f, (int)nl);
        fxn_ret = bn_acquire_ossl_fxn(ret, (int)nl);
        if (fxn_f == NULL || fxn_ret == NULL)
            goto err;
        if (!OSSL_FXN_sub(fxn_f, fxn_n, fxn_ret))
            goto err;
        bn_release(f, (int)nl);
        bn_release(ret, (int)nl);
        if (BN_cmp(ret, f) > 0)
            res = f;
        else
            res = ret;
    } else {
        res = ret;
    }

    /*
     * BN_bn2binpad puts in leading 0 bytes if the number is less than
     * the length of the modulus.
     */
    r = BN_bn2binpad(res, to, num);
err:
    BN_CTX_end(ctx);
    BN_CTX_free(ctx);
    OPENSSL_clear_free(buf, num);
    return r;
}

static int derive_kdk(int flen, const unsigned char *from, RSA *rsa,
    unsigned char *buf, int num, unsigned char *kdk)
{
    int ret = 0;
    HMAC_CTX *hmac = NULL;
    EVP_MD *md = NULL;
    unsigned int md_len = SHA256_DIGEST_LENGTH;
    unsigned char d_hash[SHA256_DIGEST_LENGTH] = { 0 };
    /*
     * because we use d as a handle to rsa->d we need to keep it local and
     * free before any further use of rsa->d
     */
    BIGNUM *d = BN_new();

    if (d == NULL) {
        ERR_raise(ERR_LIB_RSA, ERR_R_CRYPTO_LIB);
        goto err;
    }
    if (rsa->d == NULL) {
        ERR_raise(ERR_LIB_RSA, RSA_R_MISSING_PRIVATE_KEY);
        BN_free(d);
        goto err;
    }
    BN_with_flags(d, rsa->d, BN_FLG_CONSTTIME);
    if (BN_bn2binpad(d, buf, num) < 0) {
        ERR_raise(ERR_LIB_RSA, ERR_R_INTERNAL_ERROR);
        BN_free(d);
        goto err;
    }
    BN_free(d);

    /*
     * we use hardcoded hash so that migrating between versions that use
     * different hash doesn't provide a Bleichenbacher oracle:
     * if the attacker can see that different versions return different
     * messages for the same ciphertext, they'll know that the message is
     * synthetically generated, which means that the padding check failed
     */
    md = EVP_MD_fetch(rsa->libctx, "sha256", NULL);
    if (md == NULL) {
        ERR_raise(ERR_LIB_RSA, ERR_R_FETCH_FAILED);
        goto err;
    }

    if (EVP_Digest(buf, num, d_hash, NULL, md, NULL) <= 0) {
        ERR_raise(ERR_LIB_RSA, ERR_R_INTERNAL_ERROR);
        goto err;
    }

    hmac = HMAC_CTX_new();
    if (hmac == NULL) {
        ERR_raise(ERR_LIB_RSA, ERR_R_CRYPTO_LIB);
        goto err;
    }

    if (HMAC_Init_ex(hmac, d_hash, sizeof(d_hash), md, NULL) <= 0) {
        ERR_raise(ERR_LIB_RSA, ERR_R_INTERNAL_ERROR);
        goto err;
    }

    if (flen < num) {
        memset(buf, 0, num - flen);
        if (HMAC_Update(hmac, buf, num - flen) <= 0) {
            ERR_raise(ERR_LIB_RSA, ERR_R_INTERNAL_ERROR);
            goto err;
        }
    }
    if (HMAC_Update(hmac, from, flen) <= 0) {
        ERR_raise(ERR_LIB_RSA, ERR_R_INTERNAL_ERROR);
        goto err;
    }

    md_len = SHA256_DIGEST_LENGTH;
    if (HMAC_Final(hmac, kdk, &md_len) <= 0) {
        ERR_raise(ERR_LIB_RSA, ERR_R_INTERNAL_ERROR);
        goto err;
    }
    ret = 1;

err:
    HMAC_CTX_free(hmac);
    EVP_MD_free(md);
    return ret;
}

static int rsa_ossl_private_decrypt(int flen, const unsigned char *from,
    unsigned char *to, RSA *rsa, int padding)
{
    BIGNUM *f, *ret;
    int j, num = 0, r = -1;
    unsigned char *buf = NULL;
    unsigned char kdk[SHA256_DIGEST_LENGTH] = { 0 };
    BN_CTX *ctx = NULL;
    BN_BLINDING *blinding = NULL;

    /*
     * we need the value of the private exponent to perform implicit rejection
     */
    if ((rsa->flags & RSA_FLAG_EXT_PKEY) && (padding == RSA_PKCS1_PADDING))
        padding = RSA_PKCS1_NO_IMPLICIT_REJECT_PADDING;

    if ((ctx = BN_CTX_new_ex(rsa->libctx)) == NULL)
        goto err;
    BN_CTX_start(ctx);
    f = BN_CTX_get(ctx);
    ret = BN_CTX_get(ctx);
    if (ret == NULL) {
        ERR_raise(ERR_LIB_RSA, ERR_R_BN_LIB);
        goto err;
    }
    num = BN_num_bytes(rsa->n);
    buf = OPENSSL_malloc(num);
    if (buf == NULL)
        goto err;

    /*
     * This check was for equality but PGP does evil things and chops off the
     * top '0' bytes
     */
    if (flen > num) {
        ERR_raise(ERR_LIB_RSA, RSA_R_DATA_GREATER_THAN_MOD_LEN);
        goto err;
    }

    if (flen < 1) {
        ERR_raise(ERR_LIB_RSA, RSA_R_DATA_TOO_SMALL);
        goto err;
    }

    /* make data into a big number */
    if (BN_bin2bn(from, (int)flen, f) == NULL)
        goto err;

#ifdef FIPS_MODULE
    /*
     * See SP800-56Br2, section 7.1.2.1
     * RSADP: 1 < f < (n – 1)
     * (where f is the ciphertext).
     *
     * Kept under FIPS_MODULE because SP 800-56B KTS-OAEP (section 9.2) also
     * decrypts through RSADP and needs this bound in a FIPS build, and there
     * is no KTS-OAEP-specific path to attach it to.  The non-FIPS RSASVE path
     * applies the same 1 < c < n-1 in rsasve_recover()
     * (providers/implementations/kem/rsa_kem.c); keep the two in step.
     */
    if (padding == RSA_NO_PADDING) {
        BIGNUM *nminus1 = BN_CTX_get(ctx);

        if (BN_ucmp(f, BN_value_one()) <= 0) {
            ERR_raise(ERR_LIB_RSA, RSA_R_DATA_TOO_SMALL);
            goto err;
        }
        if (nminus1 == NULL
            || BN_copy(nminus1, rsa->n) == NULL
            || !BN_sub_word(nminus1, 1))
            goto err;
        if (BN_ucmp(f, nminus1) >= 0) {
            ERR_raise(ERR_LIB_RSA, RSA_R_DATA_TOO_LARGE_FOR_MODULUS);
            goto err;
        }
    } else
#endif
    {
        if (BN_ucmp(f, rsa->n) >= 0) {
            ERR_raise(ERR_LIB_RSA, RSA_R_DATA_TOO_LARGE_FOR_MODULUS);
            goto err;
        }
    }
    if (rsa->flags & RSA_FLAG_CACHE_PUBLIC)
        if (!BN_MONT_CTX_set_locked(&rsa->_method_mod_n, rsa->lock,
                rsa->n, ctx))
            goto err;

    if (!(rsa->flags & RSA_FLAG_NO_BLINDING)) {
        blinding = rsa_get_blinding(rsa, ctx);
        if (blinding == NULL) {
            ERR_raise(ERR_LIB_RSA, ERR_R_INTERNAL_ERROR);
            goto err;
        }

        if (!rsa_blinding_convert(blinding, f, ctx))
            goto err;
    }

    /* do the decrypt */
    if ((rsa->flags & RSA_FLAG_EXT_PKEY) || (rsa->version == RSA_ASN1_VERSION_MULTI) || ((rsa->p != NULL) && (rsa->q != NULL) && (rsa->dmp1 != NULL) && (rsa->dmq1 != NULL) && (rsa->iqmp != NULL))) {
        if (!rsa->meth->rsa_mod_exp(ret, f, rsa, ctx))
            goto err;
    } else {
        BIGNUM *d = BN_new();
        if (d == NULL) {
            ERR_raise(ERR_LIB_RSA, ERR_R_BN_LIB);
            goto err;
        }
        if (rsa->d == NULL) {
            ERR_raise(ERR_LIB_RSA, RSA_R_MISSING_PRIVATE_KEY);
            BN_free(d);
            goto err;
        }
        BN_with_flags(d, rsa->d, BN_FLG_CONSTTIME);
        if (!rsa->meth->bn_mod_exp(ret, f, d, rsa->n, ctx,
                rsa->_method_mod_n)) {
            BN_free(d);
            goto err;
        }
        /* We MUST free d before any further use of rsa->d */
        BN_free(d);
    }

    if (blinding)
        if (!rsa_blinding_invert(blinding, ret, ctx))
            goto err;

    /*
     * derive the Key Derivation Key from private exponent and public
     * ciphertext
     */
    if (padding == RSA_PKCS1_PADDING) {
        if (derive_kdk(flen, from, rsa, buf, num, kdk) == 0)
            goto err;
    }

    j = BN_bn2binpad(ret, buf, num);
    if (j < 0)
        goto err;

    switch (padding) {
    case RSA_PKCS1_NO_IMPLICIT_REJECT_PADDING:
        r = RSA_padding_check_PKCS1_type_2(to, num, buf, j, num);
        break;
    case RSA_PKCS1_PADDING:
        r = ossl_rsa_padding_check_PKCS1_type_2(rsa->libctx, to, num, buf, j, num, kdk);
        break;
    case RSA_PKCS1_OAEP_PADDING:
        r = RSA_padding_check_PKCS1_OAEP(to, num, buf, j, num, NULL, 0);
        break;
    case RSA_NO_PADDING:
        memcpy(to, buf, (r = j));
        break;
    default:
        ERR_raise(ERR_LIB_RSA, RSA_R_UNKNOWN_PADDING_TYPE);
        goto err;
    }
#ifndef FIPS_MODULE
    /*
     * This trick doesn't work in the FIPS provider because libcrypto manages
     * the error stack. Instead we opt not to put an error on the stack at all
     * in case of padding failure in the FIPS provider.
     */
    ERR_raise(ERR_LIB_RSA, RSA_R_PADDING_CHECK_FAILED);
    err_clear_last_constant_time(1 & ~constant_time_msb(r));
#endif

err:
    BN_CTX_end(ctx);
    BN_CTX_free(ctx);
    OPENSSL_clear_free(buf, num);
    return r;
}

/* signature verification */
static int rsa_ossl_public_decrypt(int flen, const unsigned char *from,
    unsigned char *to, RSA *rsa, int padding)
{
    BIGNUM *f, *ret;
    int i, num = 0, r = -1;
    unsigned char *buf = NULL;
    BN_CTX *ctx = NULL;

    if (BN_num_bits(rsa->n) > OPENSSL_RSA_MAX_MODULUS_BITS) {
        ERR_raise(ERR_LIB_RSA, RSA_R_MODULUS_TOO_LARGE);
        return -1;
    }

    if (BN_ucmp(rsa->n, rsa->e) <= 0) {
        ERR_raise(ERR_LIB_RSA, RSA_R_BAD_E_VALUE);
        return -1;
    }

    /* for large moduli, enforce exponent limit */
    if (BN_num_bits(rsa->n) > OPENSSL_RSA_SMALL_MODULUS_BITS) {
        if (BN_num_bits(rsa->e) > OPENSSL_RSA_MAX_PUBEXP_BITS) {
            ERR_raise(ERR_LIB_RSA, RSA_R_BAD_E_VALUE);
            return -1;
        }
    }

    if ((ctx = BN_CTX_new_ex(rsa->libctx)) == NULL)
        goto err;
    BN_CTX_start(ctx);
    f = BN_CTX_get(ctx);
    ret = BN_CTX_get(ctx);
    if (ret == NULL) {
        ERR_raise(ERR_LIB_RSA, ERR_R_BN_LIB);
        goto err;
    }
    num = BN_num_bytes(rsa->n);
    buf = OPENSSL_malloc(num);
    if (buf == NULL)
        goto err;

    /*
     * This check was for equality but PGP does evil things and chops off the
     * top '0' bytes
     */
    if (flen > num) {
        ERR_raise(ERR_LIB_RSA, RSA_R_DATA_GREATER_THAN_MOD_LEN);
        goto err;
    }

    if (BN_bin2bn(from, flen, f) == NULL)
        goto err;

    if (BN_ucmp(f, rsa->n) >= 0) {
        ERR_raise(ERR_LIB_RSA, RSA_R_DATA_TOO_LARGE_FOR_MODULUS);
        goto err;
    }

    if (rsa->flags & RSA_FLAG_CACHE_PUBLIC)
        if (!BN_MONT_CTX_set_locked(&rsa->_method_mod_n, rsa->lock,
                rsa->n, ctx))
            goto err;

    if (!rsa->meth->bn_mod_exp(ret, f, rsa->e, rsa->n, ctx,
            rsa->_method_mod_n))
        goto err;

    /* For X9.31: Assuming e is odd it does a 12 mod 16 test */
    if ((padding == RSA_X931_PADDING) && ((bn_get_words(ret)[0] & 0xf) != 12))
        if (!BN_sub(ret, rsa->n, ret))
            goto err;

    i = BN_bn2binpad(ret, buf, num);
    if (i < 0)
        goto err;

    switch (padding) {
    case RSA_PKCS1_PADDING:
        r = RSA_padding_check_PKCS1_type_1(to, num, buf, i, num);
        break;
    case RSA_X931_PADDING:
        r = RSA_padding_check_X931(to, num, buf, i, num);
        break;
    case RSA_NO_PADDING:
        memcpy(to, buf, (r = i));
        break;
    default:
        ERR_raise(ERR_LIB_RSA, RSA_R_UNKNOWN_PADDING_TYPE);
        goto err;
    }
    if (r < 0)
        ERR_raise(ERR_LIB_RSA, RSA_R_PADDING_CHECK_FAILED);

err:
    BN_CTX_end(ctx);
    BN_CTX_free(ctx);
    OPENSSL_clear_free(buf, num);
    return r;
}

/*
 * The default RSA_METHOD::ossl_fxn_mod_exp implementation: a single
 * modular exponentiation on OSSL_FXN views, backed by OSSL_FXN_mod_exp_mont().
 * This is where the default method's modular exponentiation conversion
 * happens; the BIGNUM::bn_mod_exp slot remains BN_mod_exp_mont() for
 * BIGNUM-level callers and external overrides.
 */
static int rsa_ossl_fxn_mod_exp(OSSL_FXN *r, const OSSL_FXN *a,
    const OSSL_FXN *p, const OSSL_FXN *m,
    OSSL_FXN_CTX *ctx, OSSL_FXN_MONT_CTX *m_ctx)
{
    return OSSL_FXN_mod_exp_mont(r, a, p, m, ctx, m_ctx);
}

/**
 * Calculate the arena payload size that rsa_ossl_fxn_mod_exp_vartime() needs.
 *
 * @param[in]   n_dsize  The width of the modulus, which is also that of the
 *                       base and the result, in limbs
 * @returns              The arena payload size, in bytes.
 * @retval      0        on arithmetic overflow or invalid input.
 */
static size_t rsa_ossl_fxn_mod_exp_vartime_ctx_size(size_t n_dsize)
{
    /* The Montgomery form of the base */
    size_t own_size = OSSL_FXN_CTX_size(1, 1, n_dsize);
    /* The Montgomery operations run one after another */
    size_t nested_size = ossl_fxn_ctx_max_size(
        ossl_fxn_ctx_max_size(
            OSSL_FXN_to_mont_quick_ctx_size_from_sizes(n_dsize, n_dsize,
                n_dsize),
            OSSL_FXN_mul_mont_quick_ctx_size_from_sizes(n_dsize, n_dsize,
                n_dsize, n_dsize)),
        OSSL_FXN_from_mont_ctx_size_from_sizes(n_dsize, n_dsize, n_dsize));

    return ossl_fxn_ctx_add_size(own_size, nested_size);
}

/**
 * Modular exponentiation, variable time in the exponent: r = a^p mod m.
 *
 * This is plain left-to-right square-and-multiply in the Montgomery domain,
 * with no window: an RSA public exponent is normally short and sparse
 * (typically 65537), and for such exponents no window is needed.
 *
 * @param[out]  r       The result, at m's width.  It may be the same as @p a.
 * @param[in]   a       The base, at m's width and less than m.
 * @param[in]   p       The exponent, of any width.  It must be public; see
 *                      the note below.
 * @param[in]   m       The modulus, odd and greater than 1.
 * @param[in]   ctx     A context to get temporary OSSL_FXN instances from,
 *                      sized with rsa_ossl_fxn_mod_exp_vartime_ctx_size().
 * @param[in]   mont    The Montgomery context of @p m, or NULL to have one
 *                      created and freed here.
 * @returns             1 on success, 0 on error.
 *
 * @note This is not constant time in @p p: the sequence of squarings and
 * multiplications follows the bits of @p p, so its length and bit pattern
 * leak.  Never pass a secret exponent.  Nothing depends on the value of
 * @p a, neither the operation sequence nor the memory access pattern, so a
 * secret base, such as the CRT result checked against the public exponent,
 * is safe.
 */
static int rsa_ossl_fxn_mod_exp_vartime(OSSL_FXN *r, const OSSL_FXN *a,
    const OSSL_FXN *p, const OSSL_FXN *m,
    OSSL_FXN_CTX *ctx, OSSL_FXN_MONT_CTX *mont)
{
    OSSL_FXN_MONT_CTX *own_mont = NULL;
    OSSL_FXN *am;
    const void *token;
    size_t i = OSSL_FXN_num_bits(p);
    int ret = 0;

    /* a^0 = 1, and m > 1 */
    if (i == 0)
        return OSSL_FXN_set_word(r, 1);

    if ((token = OSSL_FXN_CTX_start(ctx)) == NULL)
        return 0;
    if (mont == NULL && (mont = own_mont = OSSL_FXN_MONT_CTX_new(m)) == NULL)
        goto err;

    /* r = am = a in Montgomery form, which covers the top bit of p */
    am = OSSL_FXN_CTX_get_limbs(ctx, token, ossl_fxn_get_dsize(m));
    if (am == NULL
        || !OSSL_FXN_to_mont_quick(am, a, mont, ctx)
        || OSSL_FXN_copy(r, am) == NULL)
        goto err;

    /* The remaining bits, from the top down */
    while (--i > 0) {
        if (!OSSL_FXN_mul_mont_quick(r, r, r, mont, ctx))
            goto err;
        if (OSSL_FXN_is_bit_set(p, i - 1)
            && !OSSL_FXN_mul_mont_quick(r, r, am, mont, ctx))
            goto err;
    }

    ret = OSSL_FXN_from_mont(r, r, mont, ctx);

err:
    OSSL_FXN_MONT_CTX_free(own_mont);
    if (!OSSL_FXN_CTX_end(ctx, token))
        ret = 0;
    return ret;
}

/**
 * The default RSA_METHOD::ossl_fxn_rsa_mod_exp implementation: the full CRT
 * private-key exponentiation, operating on OSSL_FXN throughout.  This is a
 * faithful OSSL_FXN rendering of the legacy BIGNUM body
 * (rsa_ossl_mod_exp_bn), including its smooth (same-width primes,
 * prime-width Montgomery) fast path and the generic path.  The
 * exponentiations by secret exponents dispatch through
 * rsa->meth->ossl_fxn_mod_exp so surgical method overrides are honored,
 * except for the smooth path's two prime exponentiations: that path runs
 * only with the default ossl_fxn_mod_exp, and does them together with
 * OSSL_FXN_mod_exp_mont_x2() where the dual RSAZ kernel applies, as the
 * BIGNUM body does with BN_mod_exp_mont_consttime_x2().  The CRT
 * recombination uses OSSL_FXN arithmetic directly.  The result is checked
 * against the public exponent with rsa_ossl_fxn_mod_exp_vartime().
 *
 * OSSL_FXN is unsigned, so the BIGNUM body's negative-intermediate
 * corrections are replaced by their unsigned modular equivalents
 * (OSSL_FXN_mod_sub et al).
 *
 * @param[out]  r0      The result, I^d mod n, at n's significant width.
 * @param[in]   I       The input, of any width.  One below n, as this
 *                      method's own callers pass, keeps the operation
 *                      constant time; a larger one is reduced first, by a
 *                      division that is not.
 * @param[in]   rsa     The private key, with p, q, dmp1, dmq1 and iqmp.
 * @param[in]   ctx     A context to get temporary OSSL_FXN instances from,
 *                      sized as rsa_ossl_mod_exp() does.
 * @returns             1 on success, 0 on error.
 */
static int rsa_ossl_fxn_rsa_mod_exp(OSSL_FXN *r0, const OSSL_FXN *I, RSA *rsa,
    OSSL_FXN_CTX *ctx)
{
    const OSSL_FXN *fxn_p, *fxn_q, *fxn_n, *fxn_e, *fxn_d;
    const OSSL_FXN *fxn_dmp1, *fxn_dmq1, *fxn_iqmp;
    OSSL_FXN *r1 = NULL, *m1 = NULL, *vrfy = NULL, *t = NULL;
    OSSL_FXN *sp = NULL, *sq = NULL;
    OSSL_FXN *f_n = NULL, *f_p = NULL, *f_q = NULL;
    OSSL_FXN *f_dmp1 = NULL, *f_dmq1 = NULL, *f_iqmp = NULL, *f_d = NULL;
    OSSL_FXN *f_I = NULL;
    OSSL_FXN_MONT_CTX *mont_p = NULL, *mont_q = NULL, *mont_n = NULL;
    const void *token = NULL;
    size_t nl, pl, ql;
    int ret = 0, smooth = 0;
#ifndef FIPS_MODULE
    int i, ex_primes = 0;
    RSA_PRIME_INFO *pinfo;
#endif

    fxn_p = bn_get_ossl_fxn(rsa->p);
    fxn_q = bn_get_ossl_fxn(rsa->q);
    fxn_n = bn_get_ossl_fxn(rsa->n);
    fxn_dmp1 = bn_get_ossl_fxn(rsa->dmp1);
    fxn_dmq1 = bn_get_ossl_fxn(rsa->dmq1);
    fxn_iqmp = bn_get_ossl_fxn(rsa->iqmp);
    if (fxn_p == NULL || fxn_q == NULL || fxn_n == NULL
        || fxn_dmp1 == NULL || fxn_dmq1 == NULL || fxn_iqmp == NULL)
        return 0;
    fxn_e = rsa->e != NULL ? bn_get_ossl_fxn(rsa->e) : NULL;
    fxn_d = rsa->d != NULL ? bn_get_ossl_fxn(rsa->d) : NULL;

    /*
     * Working widths are the components' significant limbs (top), not
     * their allocation (dsize): every value here is reduced below its
     * modulus, and dsize padding (fresh keys exhibit dsize > top) would
     * inflate the Montgomery contexts and the exponentiation cost.
     */
    nl = (size_t)bn_get_top(rsa->n);
    pl = (size_t)bn_get_top(rsa->p);
    ql = (size_t)bn_get_top(rsa->q);

#ifndef FIPS_MODULE
    if (rsa->version == RSA_ASN1_VERSION_MULTI
        && ((ex_primes = sk_RSA_PRIME_INFO_num(rsa->prime_infos)) <= 0
            || ex_primes > RSA_MAX_PRIME_NUM - 2))
        return 0;
#endif

    if ((token = OSSL_FXN_CTX_start(ctx)) == NULL)
        return 0;

    r1 = OSSL_FXN_CTX_get_limbs(ctx, token, nl);
    m1 = OSSL_FXN_CTX_get_limbs(ctx, token, nl);
    vrfy = OSSL_FXN_CTX_get_limbs(ctx, token, nl);
    t = OSSL_FXN_CTX_get_limbs(ctx, token, 2 * nl);
    /*
     * Prime-width scratch for the smooth path's Montgomery operations,
     * which require operands and result to match the prime's width
     * exactly (the OSSL_FXN_*_mont functions are strict-width).
     */
    sp = OSSL_FXN_CTX_get_limbs(ctx, token, pl);
    sq = OSSL_FXN_CTX_get_limbs(ctx, token, ql);
    /*
     * Top-width copies of the key components: the strict-width
     * operations require the exponents and MONT_CTX moduli at the
     * working widths too, which the (possibly over-allocated) BIGNUM
     * views don't guarantee.  Truncation is lossless, every value
     * being below its modulus.
     */
    f_n = OSSL_FXN_CTX_get_limbs(ctx, token, nl);
    f_p = OSSL_FXN_CTX_get_limbs(ctx, token, pl);
    f_q = OSSL_FXN_CTX_get_limbs(ctx, token, ql);
    f_dmp1 = OSSL_FXN_CTX_get_limbs(ctx, token, pl);
    f_dmq1 = OSSL_FXN_CTX_get_limbs(ctx, token, ql);
    f_iqmp = OSSL_FXN_CTX_get_limbs(ctx, token, pl);
    if (fxn_d != NULL)
        f_d = OSSL_FXN_CTX_get_limbs(ctx, token, nl);
    f_I = OSSL_FXN_CTX_get_limbs(ctx, token, nl);
    if (r1 == NULL || m1 == NULL || vrfy == NULL || t == NULL
        || sp == NULL || sq == NULL || f_n == NULL || f_p == NULL
        || f_q == NULL || f_dmp1 == NULL || f_dmq1 == NULL
        || f_iqmp == NULL || (fxn_d != NULL && f_d == NULL)
        || f_I == NULL)
        goto err;
    if (!OSSL_FXN_copy_truncate(f_n, fxn_n)
        || !OSSL_FXN_copy_truncate(f_p, fxn_p)
        || !OSSL_FXN_copy_truncate(f_q, fxn_q)
        || !OSSL_FXN_copy_truncate(f_dmp1, fxn_dmp1)
        || !OSSL_FXN_copy_truncate(f_dmq1, fxn_dmq1)
        || !OSSL_FXN_copy_truncate(f_iqmp, fxn_iqmp)
        || (fxn_d != NULL && !OSSL_FXN_copy_truncate(f_d, fxn_d)))
        goto err;

    /*
     * The code below needs I < n at n's width.  Our own callers ensure
     * that, but a direct caller of the method's rsa_mod_exp may pass any
     * value at any allocation.  The range check is constant time; the
     * division by n that follows for an I >= n is not, but constant time
     * is not guaranteed for such an input anyway.
     */
    if (OSSL_FXN_cmp(I, f_n) < 0) {
        if (OSSL_FXN_copy_truncate(f_I, I) == NULL)
            goto err;
    } else if (!OSSL_FXN_mod(f_I, I, f_n, ctx)) {
        goto err;
    }

    if (rsa->flags & RSA_FLAG_CACHE_PRIVATE) {
        mont_p = OSSL_FXN_MONT_CTX_set_locked(&rsa->_method_mod_fxn_p,
            rsa->lock, f_p);
        mont_q = OSSL_FXN_MONT_CTX_set_locked(&rsa->_method_mod_fxn_q,
            rsa->lock, f_q);
        if (mont_p == NULL || mont_q == NULL)
            goto err;
#ifndef FIPS_MODULE
        for (i = 0; i < ex_primes; i++) {
            pinfo = sk_RSA_PRIME_INFO_value(rsa->prime_infos, i);
            if (OSSL_FXN_MONT_CTX_set_locked(&pinfo->m_fxn, rsa->lock,
                    bn_get_ossl_fxn(pinfo->r))
                == NULL)
                goto err;
        }
#endif

        /*
         * Bit-length equality gives matching prime container widths for
         * the strict-width operations, and bounds sq < q < 2*p, which
         * OSSL_FXN_mod_sub_quick(sp, sp, sq, f_p) requires.
         */
        smooth = (rsa->meth->ossl_fxn_mod_exp == rsa_ossl_fxn_mod_exp)
#ifndef FIPS_MODULE
            && (ex_primes == 0)
#endif
            && (OSSL_FXN_num_bits(fxn_q) == OSSL_FXN_num_bits(fxn_p));
    }

    if (rsa->flags & RSA_FLAG_CACHE_PUBLIC) {
        mont_n = OSSL_FXN_MONT_CTX_set_locked(&rsa->_method_mod_fxn_n,
            rsa->lock, f_n);
        if (mont_n == NULL)
            goto err;
    }

    if (smooth) {
        /*
         * The strict-width Montgomery operations cannot take the
         * full-width input I directly, so it is first reduced into the
         * prime-width scratch (sq / sp); the exponentiation engine
         * takes a normal-domain base and converts it internally.  The
         * reduction is by Montgomery reductions, not division, which
         * would leak the secret primes: I < n < q * R, and n is no wider
         * than p and q together.
         */
        if (/* sq = I mod q (reduce the full-width I into q's width) */
            !OSSL_FXN_mont_reduce(sq, f_I, mont_q, ctx)
            /* sp = I mod p, likewise */
            || !OSSL_FXN_mont_reduce(sp, f_I, mont_p, ctx)
            /*
             * Use parallel exponentiations where possible, otherwise
             * two sequential ones (smooth implies the default
             * ossl_fxn_mod_exp, which this stands in for):
             *    m1 = sq^dmq1 mod q
             *    r1 = sp^dmp1 mod p
             */
            || !OSSL_FXN_mod_exp_mont_x2(sq, sq, f_dmq1, f_q, mont_q,
                sp, sp, f_dmp1, f_p, mont_p, ctx)
            /*
             * r1 = (sp - sq) mod p, into the p-wide scratch.  sp is
             * reduced mod p, and sq is no wider than p on this path, so
             * the quick variant applies.
             */
            || !OSSL_FXN_mod_sub_quick(sp, sp, sq, f_p)

            /*
             * r1 = sp * iqmp mod p.  mul_mont with a Montgomery-domain
             * and a plain operand yields a plain result.  The quick
             * variants test neither operand: sp < p, and iqmp only has to
             * fit p's width for the product to come out reduced.
             */
            || !OSSL_FXN_to_mont_quick(sp, sp, mont_p, ctx)
            || !OSSL_FXN_mul_mont_quick(sp, sp, f_iqmp, mont_p, ctx)
            /*
             * r0 = r1 * q + m1.  Widen the p-wide r1 and q-wide m1 into
             * the full-width result.  t holds the full-width product,
             * less than n since r1 < p; m1 < q < n as well, so the quick
             * variant applies.
             */
            || !OSSL_FXN_copy_truncate(r1, sp)
            || !OSSL_FXN_copy_truncate(m1, sq)
            || !OSSL_FXN_mul(t, r1, f_q, ctx)
            || !OSSL_FXN_mod_add_quick(r0, t, m1, f_n))
            goto err;

        goto tail;
    }

    /* m1 = I^dmq1 mod q */
    if (!OSSL_FXN_mod(m1, f_I, f_q, ctx)
        || !rsa->meth->ossl_fxn_mod_exp(m1, m1, f_dmq1, f_q, ctx, mont_q))
        goto err;

    /* r1 = I^dmp1 mod p */
    if (!OSSL_FXN_mod(r1, f_I, f_p, ctx)
        || !rsa->meth->ossl_fxn_mod_exp(r1, r1, f_dmp1, f_p, ctx, mont_p))
        goto err;

    /* r0 = (r1 - m1) mod p   (unsigned: r1, m1 both already reduced mod p/q) */
    if (!OSSL_FXN_mod_sub(r0, r1, m1, f_p, ctx))
        goto err;

    /* r0 = r0 * iqmp mod p */
    if (!OSSL_FXN_mod_mul(r0, r0, f_iqmp, f_p, ctx))
        goto err;

    /* r0 = r0 * q + m1  (full-width multiply, then add the reduced m1) */
    if (!OSSL_FXN_mul(t, r0, f_q, ctx))
        goto err;
    if (!OSSL_FXN_add(r0, t, m1))
        goto err;

#ifndef FIPS_MODULE
    /* add m_i to m in multi-prime case */
    for (i = 0; i < ex_primes; i++) {
        const OSSL_FXN *fxn_r, *fxn_di, *fxn_ti, *fxn_pp;

        pinfo = sk_RSA_PRIME_INFO_value(rsa->prime_infos, i);
        fxn_r = bn_get_ossl_fxn(pinfo->r);
        fxn_di = bn_get_ossl_fxn(pinfo->d);
        fxn_ti = bn_get_ossl_fxn(pinfo->t);
        fxn_pp = bn_get_ossl_fxn(pinfo->pp);
        if (fxn_r == NULL || fxn_di == NULL || fxn_ti == NULL || fxn_pp == NULL)
            goto err;

        /* m1 = I^d_i mod r_i */
        if (!OSSL_FXN_mod(m1, f_I, fxn_r, ctx)
            || !rsa->meth->ossl_fxn_mod_exp(m1, m1, fxn_di, fxn_r, ctx,
                pinfo->m_fxn))
            goto err;
        /* r1 = (m_i - r0) mod r_i */
        if (!OSSL_FXN_mod_sub(r1, m1, r0, fxn_r, ctx))
            goto err;
        /* r1 = r1 * t_i mod r_i */
        if (!OSSL_FXN_mod_mul(r1, r1, fxn_ti, fxn_r, ctx))
            goto err;
        /* r0 = r0 + r1 * pp_i */
        if (!OSSL_FXN_mul(t, r1, fxn_pp, ctx)
            || !OSSL_FXN_add(r0, r0, t))
            goto err;
    }
#endif

tail:
    /*
     * Verify the result against the public exponent.  'I' and 'vrfy' must
     * be congruent mod n; if not, don't leak the miscalculated CRT output,
     * do a raw (slower) mod_exp and return that instead.  Both are below
     * n, so the quick subtraction applies; OSSL_FXN_mod_sub() would divide.
     *
     * The exponent being public, the verify uses the variable-time
     * exponentiation, which is several times cheaper than the
     * constant-time one.  It belongs to this CRT body, not to the
     * exponentiation slot, which serves the secret exponents and could not
     * know that this one is public; the recomputation with d goes through
     * the slot.
     */
    if (fxn_e != NULL) {
        if (!rsa_ossl_fxn_mod_exp_vartime(vrfy, r0, fxn_e, f_n, ctx, mont_n))
            goto err;
        if (!OSSL_FXN_mod_sub_quick(vrfy, vrfy, f_I, f_n))
            goto err;
        if (!OSSL_FXN_is_zero(vrfy)) {
            if (f_d == NULL)
                goto err;
            if (!rsa->meth->ossl_fxn_mod_exp(r0, f_I, f_d, f_n, ctx, mont_n))
                goto err;
        }
    }

    ret = 1;
err:
    if (!OSSL_FXN_CTX_end(ctx, token))
        ret = 0;
    return ret;
}

/**
 * The default RSA_METHOD::rsa_mod_exp implementation.  When the method
 * provides an OSSL_FXN CRT slot, this is a thin BIGNUM boundary: acquire
 * OSSL_FXN views, arrange an explicitly sized OSSL_FXN_CTX, dispatch to the
 * OSSL_FXN CRT implementation, release.  Otherwise the legacy BIGNUM CRT
 * body below runs.  Keeping the conversion behind this hook means
 * whole-method swaps and surgical RSA_meth_set_mod_exp() overrides keep
 * being honored.
 *
 * A surgical RSA_meth_set_bn_mod_exp() override cannot be honored by the
 * OSSL_FXN CRT implementation, as the OSSL_FXN slots have no setters; such
 * a method gets the legacy BIGNUM body, which dispatches through the
 * BIGNUM slot.
 *
 * @param[out]  r0      The result, I^d mod n.
 * @param[in]   I       The input; a negative one is reduced into [0, n).
 * @param[in]   rsa     The private key.
 * @param[in]   ctx     The BIGNUM context, for the legacy body and the
 *                      reduction of a negative input.
 * @returns             1 on success, 0 on error.
 */
static int rsa_ossl_mod_exp(BIGNUM *r0, const BIGNUM *I, RSA *rsa, BN_CTX *ctx)
{
    OSSL_FXN_CTX *fxn_ctx = NULL;
    OSSL_FXN *fxn_r0 = NULL;
    const OSSL_FXN *fxn_I = NULL, *fxn_n = NULL;
    const OSSL_FXN *fxn_dmp1, *fxn_p, *fxn_dmq1, *fxn_q;
    size_t fxn_size, nl, Il, pl, ql;
    int ret = 0, cache_priv;

    if (rsa->meth->ossl_fxn_rsa_mod_exp == NULL
        || rsa->meth->bn_mod_exp != BN_mod_exp_mont)
        return rsa_ossl_mod_exp_bn(r0, I, rsa, ctx);

    /*
     * OSSL_FXN is unsigned, so a direct caller's negative I is brought into
     * [0, n) first.  RSA's own callers never pass one.
     */
    if (BN_is_negative(I)) {
        BIGNUM *t;

        BN_CTX_start(ctx);
        ret = (t = BN_CTX_get(ctx)) != NULL
            && BN_nnmod(t, I, rsa->n, ctx)
            && rsa_ossl_mod_exp(r0, t, rsa, ctx);
        BN_CTX_end(ctx);
        return ret;
    }

    fxn_I = bn_get_ossl_fxn(I);
    fxn_n = bn_get_ossl_fxn(rsa->n);
    if (fxn_I == NULL || !ossl_assert(fxn_n != NULL))
        return 0;
    /*
     * The working width is the modulus' significant limbs (BIGNUM top),
     * not its allocation; see rsa_ossl_fxn_rsa_mod_exp().
     */
    nl = (size_t)bn_get_top(rsa->n);

    /* Acquire the writable result before OSSL_FXN_CTX sizing. */
    if ((fxn_r0 = bn_acquire_ossl_fxn(r0, (int)nl)) == NULL)
        return 0;

    /*
     * Size the arena for the whole CRT sequence: the CRT body's scratch
     * frame plus the nested per-operation frames.  Sequential nested
     * frames reuse arena space, so the budget pairs a flat scratch
     * allowance with the two prime-width mod_exp sizings (which
     * together dominate the modulus-wide one of the recomputation after
     * a failed verify), trading slack for not having to track every
     * operand width exactly.  The verify itself, by
     * rsa_ossl_fxn_mod_exp_vartime(), runs after them.  The
     * multi-prime loop reuses the same scratch, adding at most one
     * smaller-prime exponentiation per extra prime.
     *
     * The mod_exp sizings intentionally use the key components' own
     * (possibly over-allocated) widths; a little arena over-allocation
     * is harmless, the use of it is what matters.  The operands proper
     * are the CRT body's scratch, which does not exist yet, so the
     * sizing works from widths.
     */
    fxn_dmp1 = bn_get_ossl_fxn(rsa->dmp1);
    fxn_p = bn_get_ossl_fxn(rsa->p);
    fxn_dmq1 = bn_get_ossl_fxn(rsa->dmq1);
    fxn_q = bn_get_ossl_fxn(rsa->q);
    if (fxn_dmp1 == NULL || fxn_p == NULL || fxn_dmq1 == NULL || fxn_q == NULL)
        goto err;
    Il = ossl_fxn_get_dsize(fxn_I);
    pl = ossl_fxn_get_dsize(fxn_p);
    ql = ossl_fxn_get_dsize(fxn_q);
    /* The prime Montgomery contexts are only used when they are cached */
    cache_priv = (rsa->flags & RSA_FLAG_CACHE_PRIVATE) != 0;
    fxn_size = ossl_fxn_ctx_add_size(
        ossl_fxn_ctx_max_size(
            ossl_fxn_ctx_add_size(
                OSSL_FXN_mod_exp_mont_ctx_size_from_sizes(nl, Il,
                    ossl_fxn_get_dsize(fxn_dmp1), pl, cache_priv ? pl : 0),
                OSSL_FXN_mod_exp_mont_ctx_size_from_sizes(nl, Il,
                    ossl_fxn_get_dsize(fxn_dmq1), ql, cache_priv ? ql : 0)),
            ossl_fxn_ctx_max_size(
                cache_priv
                    ? OSSL_FXN_mod_exp_mont_x2_ctx_size_from_sizes(ql, ql, ql,
                          ql, ql, pl, pl, pl, pl, pl)
                    : OSSL_FXN_CTX_SIZE_NONE,
                rsa_ossl_fxn_mod_exp_vartime_ctx_size(nl))),
        OSSL_FXN_CTX_size(8, 48, 24 * nl + 16));
    /* Bringing I below n: f_I, and a reduction into it modulo f_n */
    fxn_size = ossl_fxn_ctx_add_size(fxn_size,
        ossl_fxn_ctx_add_size(OSSL_FXN_CTX_size(1, 1, nl),
            OSSL_FXN_mod_ctx_size_from_sizes(nl, Il, nl)));
    if (fxn_size == 0)
        goto err;

    /* TODO(FIXNUM): a secure arena is a possible future consideration */
    fxn_ctx = OSSL_FXN_CTX_new_size(rsa->libctx, fxn_size);
    if (fxn_ctx == NULL)
        goto err;

    ret = rsa->meth->ossl_fxn_rsa_mod_exp(fxn_r0, fxn_I, rsa, fxn_ctx);

err:
    /* r0 = I^d mod n is less than n, which fits in nl limbs */
    bn_release(r0, (int)nl);
    OSSL_FXN_CTX_free(fxn_ctx);
    return ret;
}

/*
 * The legacy BIGNUM CRT body, kept for methods that do not provide an
 * OSSL_FXN CRT slot.  See rsa_ossl_mod_exp() above.
 */
static int rsa_ossl_mod_exp_bn(BIGNUM *r0, const BIGNUM *I, RSA *rsa, BN_CTX *ctx)
{
    BIGNUM *r1, *m1, *vrfy;
    int ret = 0, smooth = 0;
#ifndef FIPS_MODULE
    BIGNUM *r2, *m[RSA_MAX_PRIME_NUM - 2];
    int i, ex_primes = 0;
    RSA_PRIME_INFO *pinfo;
#endif

    BN_CTX_start(ctx);

    r1 = BN_CTX_get(ctx);
#ifndef FIPS_MODULE
    r2 = BN_CTX_get(ctx);
#endif
    m1 = BN_CTX_get(ctx);
    vrfy = BN_CTX_get(ctx);
    if (vrfy == NULL)
        goto err;

#ifndef FIPS_MODULE
    if (rsa->version == RSA_ASN1_VERSION_MULTI
        && ((ex_primes = sk_RSA_PRIME_INFO_num(rsa->prime_infos)) <= 0
            || ex_primes > RSA_MAX_PRIME_NUM - 2))
        goto err;
#endif

    if (rsa->flags & RSA_FLAG_CACHE_PRIVATE) {
        BIGNUM *factor = BN_new();

        if (factor == NULL)
            goto err;

        /*
         * Make sure BN_mod_inverse in Montgomery initialization uses the
         * BN_FLG_CONSTTIME flag
         */
        if (!(BN_with_flags(factor, rsa->p, BN_FLG_CONSTTIME),
                BN_MONT_CTX_set_locked(&rsa->_method_mod_p, rsa->lock,
                    factor, ctx))
            || !(BN_with_flags(factor, rsa->q, BN_FLG_CONSTTIME),
                BN_MONT_CTX_set_locked(&rsa->_method_mod_q, rsa->lock,
                    factor, ctx))) {
            BN_free(factor);
            goto err;
        }
#ifndef FIPS_MODULE
        for (i = 0; i < ex_primes; i++) {
            pinfo = sk_RSA_PRIME_INFO_value(rsa->prime_infos, i);
            BN_with_flags(factor, pinfo->r, BN_FLG_CONSTTIME);
            if (!BN_MONT_CTX_set_locked(&pinfo->m, rsa->lock, factor, ctx)) {
                BN_free(factor);
                goto err;
            }
        }
#endif
        /*
         * We MUST free |factor| before any further use of the prime factors
         */
        BN_free(factor);

        smooth = (rsa->meth->bn_mod_exp == BN_mod_exp_mont)
#ifndef FIPS_MODULE
            && (ex_primes == 0)
#endif
            && (BN_num_bits(rsa->q) == BN_num_bits(rsa->p));
    }

    if (rsa->flags & RSA_FLAG_CACHE_PUBLIC)
        if (!BN_MONT_CTX_set_locked(&rsa->_method_mod_n, rsa->lock,
                rsa->n, ctx))
            goto err;

    if (smooth) {
        /*
         * Conversion from Montgomery domain, a.k.a. Montgomery reduction,
         * accepts values in [0-m*2^w) range. w is m's bit width rounded up
         * to limb width. So that at the very least if |I| is fully reduced,
         * i.e. less than p*q, we can count on from-to round to perform
         * below modulo operations on |I|. Unlike BN_mod it's constant time.
         */
        if (/* m1 = I moq q */
            !bn_from_mont_fixed_top(m1, I, rsa->_method_mod_q, ctx)
            || !bn_to_mont_fixed_top(m1, m1, rsa->_method_mod_q, ctx)
            /* r1 = I mod p */
            || !bn_from_mont_fixed_top(r1, I, rsa->_method_mod_p, ctx)
            || !bn_to_mont_fixed_top(r1, r1, rsa->_method_mod_p, ctx)
            /*
             * Use parallel exponentiations optimization if possible,
             * otherwise fallback to two sequential exponentiations:
             *    m1 = m1^dmq1 mod q
             *    r1 = r1^dmp1 mod p
             */
            || !BN_mod_exp_mont_consttime_x2(m1, m1, rsa->dmq1, rsa->q,
                rsa->_method_mod_q,
                r1, r1, rsa->dmp1, rsa->p,
                rsa->_method_mod_p,
                ctx)
            /* r1 = (r1 - m1) mod p */
            /*
             * bn_mod_sub_fixed_top is not regular modular subtraction,
             * it can tolerate subtrahend to be larger than modulus, but
             * not bit-wise wider. This makes up for uncommon q>p case,
             * when |m1| can be larger than |rsa->p|.
             */
            || !bn_mod_sub_fixed_top(r1, r1, m1, rsa->p)

            /* r1 = r1 * iqmp mod p */
            || !bn_to_mont_fixed_top(r1, r1, rsa->_method_mod_p, ctx)
            || !bn_mul_mont_fixed_top(r1, r1, rsa->iqmp, rsa->_method_mod_p,
                ctx)
            /* r0 = r1 * q + m1 */
            || !bn_mul_fixed_top(r0, r1, rsa->q, ctx)
            || !bn_mod_add_fixed_top(r0, r0, m1, rsa->n))
            goto err;

        goto tail;
    }

    /* compute I mod q */
    {
        BIGNUM *c = BN_new();
        if (c == NULL)
            goto err;
        BN_with_flags(c, I, BN_FLG_CONSTTIME);

        if (!BN_mod(r1, c, rsa->q, ctx)) {
            BN_free(c);
            goto err;
        }

        {
            BIGNUM *dmq1 = BN_new();
            if (dmq1 == NULL) {
                BN_free(c);
                goto err;
            }
            BN_with_flags(dmq1, rsa->dmq1, BN_FLG_CONSTTIME);

            /* compute r1^dmq1 mod q */
            if (!rsa->meth->bn_mod_exp(m1, r1, dmq1, rsa->q, ctx,
                    rsa->_method_mod_q)) {
                BN_free(c);
                BN_free(dmq1);
                goto err;
            }
            /* We MUST free dmq1 before any further use of rsa->dmq1 */
            BN_free(dmq1);
        }

        /* compute I mod p */
        if (!BN_mod(r1, c, rsa->p, ctx)) {
            BN_free(c);
            goto err;
        }
        /* We MUST free c before any further use of I */
        BN_free(c);
    }

    {
        BIGNUM *dmp1 = BN_new();
        if (dmp1 == NULL)
            goto err;
        BN_with_flags(dmp1, rsa->dmp1, BN_FLG_CONSTTIME);

        /* compute r1^dmp1 mod p */
        if (!rsa->meth->bn_mod_exp(r0, r1, dmp1, rsa->p, ctx,
                rsa->_method_mod_p)) {
            BN_free(dmp1);
            goto err;
        }
        /* We MUST free dmp1 before any further use of rsa->dmp1 */
        BN_free(dmp1);
    }

#ifndef FIPS_MODULE
    if (ex_primes > 0) {
        BIGNUM *di = BN_new(), *cc = BN_new();

        if (cc == NULL || di == NULL) {
            BN_free(cc);
            BN_free(di);
            goto err;
        }

        for (i = 0; i < ex_primes; i++) {
            /* prepare m_i */
            if ((m[i] = BN_CTX_get(ctx)) == NULL) {
                BN_free(cc);
                BN_free(di);
                goto err;
            }

            pinfo = sk_RSA_PRIME_INFO_value(rsa->prime_infos, i);

            /* prepare c and d_i */
            BN_with_flags(cc, I, BN_FLG_CONSTTIME);
            BN_with_flags(di, pinfo->d, BN_FLG_CONSTTIME);

            if (!BN_mod(r1, cc, pinfo->r, ctx)) {
                BN_free(cc);
                BN_free(di);
                goto err;
            }
            /* compute r1 ^ d_i mod r_i */
            if (!rsa->meth->bn_mod_exp(m[i], r1, di, pinfo->r, ctx, pinfo->m)) {
                BN_free(cc);
                BN_free(di);
                goto err;
            }
        }

        BN_free(cc);
        BN_free(di);
    }
#endif

    if (!BN_sub(r0, r0, m1))
        goto err;
    /*
     * This will help stop the size of r0 increasing, which does affect the
     * multiply if it optimised for a power of 2 size
     */
    if (BN_is_negative(r0))
        if (!BN_add(r0, r0, rsa->p))
            goto err;

    if (!BN_mul(r1, r0, rsa->iqmp, ctx))
        goto err;

    {
        BIGNUM *pr1 = BN_new();
        if (pr1 == NULL)
            goto err;
        BN_with_flags(pr1, r1, BN_FLG_CONSTTIME);

        if (!BN_mod(r0, pr1, rsa->p, ctx)) {
            BN_free(pr1);
            goto err;
        }
        /* We MUST free pr1 before any further use of r1 */
        BN_free(pr1);
    }

    /*
     * If p < q it is occasionally possible for the correction of adding 'p'
     * if r0 is negative above to leave the result still negative. This can
     * break the private key operations: the following second correction
     * should *always* correct this rare occurrence. This will *never* happen
     * with OpenSSL generated keys because they ensure p > q [steve]
     */
    if (BN_is_negative(r0))
        if (!BN_add(r0, r0, rsa->p))
            goto err;
    if (!BN_mul(r1, r0, rsa->q, ctx))
        goto err;
    if (!BN_add(r0, r1, m1))
        goto err;

#ifndef FIPS_MODULE
    /* add m_i to m in multi-prime case */
    if (ex_primes > 0) {
        BIGNUM *pr2 = BN_new();

        if (pr2 == NULL)
            goto err;

        for (i = 0; i < ex_primes; i++) {
            pinfo = sk_RSA_PRIME_INFO_value(rsa->prime_infos, i);
            if (!BN_sub(r1, m[i], r0)) {
                BN_free(pr2);
                goto err;
            }

            if (!BN_mul(r2, r1, pinfo->t, ctx)) {
                BN_free(pr2);
                goto err;
            }

            BN_with_flags(pr2, r2, BN_FLG_CONSTTIME);

            if (!BN_mod(r1, pr2, pinfo->r, ctx)) {
                BN_free(pr2);
                goto err;
            }

            if (BN_is_negative(r1))
                if (!BN_add(r1, r1, pinfo->r)) {
                    BN_free(pr2);
                    goto err;
                }
            if (!BN_mul(r1, r1, pinfo->pp, ctx)) {
                BN_free(pr2);
                goto err;
            }
            if (!BN_add(r0, r0, r1)) {
                BN_free(pr2);
                goto err;
            }
        }
        BN_free(pr2);
    }
#endif

tail:
    if (rsa->e && rsa->n) {
        if (rsa->meth->bn_mod_exp == BN_mod_exp_mont) {
            if (!BN_mod_exp_mont(vrfy, r0, rsa->e, rsa->n, ctx,
                    rsa->_method_mod_n))
                goto err;
        } else {
            bn_correct_top(r0);
            if (!rsa->meth->bn_mod_exp(vrfy, r0, rsa->e, rsa->n, ctx,
                    rsa->_method_mod_n))
                goto err;
        }
        /*
         * If 'I' was greater than (or equal to) rsa->n, the operation will
         * be equivalent to using 'I mod n'. However, the result of the
         * verify will *always* be less than 'n' so we don't check for
         * absolute equality, just congruency.
         */
        if (!BN_sub(vrfy, vrfy, I))
            goto err;
        if (BN_is_zero(vrfy)) {
            bn_correct_top(r0);
            ret = 1;
            goto err; /* not actually error */
        }
        if (!BN_mod(vrfy, vrfy, rsa->n, ctx))
            goto err;
        if (BN_is_negative(vrfy))
            if (!BN_add(vrfy, vrfy, rsa->n))
                goto err;
        if (!BN_is_zero(vrfy)) {
            /*
             * 'I' and 'vrfy' aren't congruent mod n. Don't leak
             * miscalculated CRT output, just do a raw (slower) mod_exp and
             * return that instead.
             */

            BIGNUM *d = BN_new();
            if (d == NULL)
                goto err;
            BN_with_flags(d, rsa->d, BN_FLG_CONSTTIME);

            if (!rsa->meth->bn_mod_exp(r0, I, d, rsa->n, ctx,
                    rsa->_method_mod_n)) {
                BN_free(d);
                goto err;
            }
            /* We MUST free d before any further use of rsa->d */
            BN_free(d);
        }
    }
    /*
     * It's unfortunate that we have to bn_correct_top(r0). What hopefully
     * saves the day is that correction is highly unlike, and private key
     * operations are customarily performed on blinded message. Which means
     * that attacker won't observe correlation with chosen plaintext.
     * Secondly, remaining code would still handle it in same computational
     * time and even conceal memory access pattern around corrected top.
     */
    bn_correct_top(r0);
    ret = 1;
err:
    BN_CTX_end(ctx);
    return ret;
}

static int rsa_ossl_init(RSA *rsa)
{
    rsa->flags |= RSA_FLAG_CACHE_PUBLIC | RSA_FLAG_CACHE_PRIVATE;
    return 1;
}

static int rsa_ossl_finish(RSA *rsa)
{
#ifndef FIPS_MODULE
    int i;
    RSA_PRIME_INFO *pinfo;

    for (i = 0; i < sk_RSA_PRIME_INFO_num(rsa->prime_infos); i++) {
        pinfo = sk_RSA_PRIME_INFO_value(rsa->prime_infos, i);
        BN_MONT_CTX_free(pinfo->m);
        OSSL_FXN_MONT_CTX_free(pinfo->m_fxn);
    }
#endif

    BN_MONT_CTX_free(rsa->_method_mod_n);
    BN_MONT_CTX_free(rsa->_method_mod_p);
    BN_MONT_CTX_free(rsa->_method_mod_q);
    OSSL_FXN_MONT_CTX_free(rsa->_method_mod_fxn_n);
    OSSL_FXN_MONT_CTX_free(rsa->_method_mod_fxn_p);
    OSSL_FXN_MONT_CTX_free(rsa->_method_mod_fxn_q);
    return 1;
}

#ifdef S390X_MOD_EXP
static int rsa_ossl_s390x_mod_exp(BIGNUM *r0, const BIGNUM *i, RSA *rsa,
    BN_CTX *ctx)
{
    int rc;

    if (rsa->version != RSA_ASN1_VERSION_MULTI) {
        rc = s390x_crt(r0, i, rsa->p, rsa->q, rsa->dmp1, rsa->dmq1, rsa->iqmp, rsa->n);
        if (rc >= 0)
            return rc;
    }
    return rsa_ossl_mod_exp(r0, i, rsa, ctx);
}

#endif
