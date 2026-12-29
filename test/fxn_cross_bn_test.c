/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

/**
 * @file Cross-checks of OSSL_FXN operations against their BN counterparts
 *
 * This tests that an OSSL_FXN operation and its BN counterpart agree on the
 * result for the same number, for operations where an equivalent BN oracle
 * exists.  fxn_api_test.c is kept purely OSSL_FXN; anything that needs the
 * BIGNUM API for comparison lives here.
 */

/*
 * The BN side of the X9.31 cross-check calls the deprecated
 * BN_X931_derive_prime_ex(), same as its remaining in-tree consumer
 * crypto/rsa/rsa_x931g.c.
 */
#define OPENSSL_SUPPRESS_DEPRECATED

#include <openssl/bn.h>
#include <openssl/kdf.h>
#include <openssl/provider.h>
#include "internal/deterministic_nonce.h"
#include "crypto/bn.h" /* For the BN counterpart being cross-checked */
#include "crypto/fxn.h"
#include "crypto/fxn_intern.h"
#include "crypto/fxnerr.h"
#include "testutil.h"

static int test_check_zero_bn(void)
{
    BIGNUM *bn = BN_new();
    const OSSL_FXN *fxn = bn_get_ossl_fxn(bn);
    int ok = 1; /* Hope for the best */

    if (!TEST_true(OSSL_FXN_is_zero(fxn))
        || !TEST_true(BN_is_zero(bn))
        || !TEST_ptr_null(bn_get_words(bn)))
        ok = 0;

    BN_free(bn);
    return ok;
}

/*-
 * Cross-check ossl_fxn_check_prime() against BN_check_prime() on multi-limb
 * values: the two must agree on the result for the same number.
 */
static int test_check_prime_cross_bn(void)
{
    int ret = 0;
    OSSL_FXN *w = NULL;
    OSSL_FXN_CTX *ctx = NULL;
    BIGNUM *bw = NULL;
    BN_CTX *bctx = NULL;
    size_t i;
    /*
     * Multi-limb candidates: primes and composites wider than one limb,
     * spelled as 2^n - k so the same values are exercised on any limb
     * width.  All are odd, so every case reaches the primality machinery.
     */
    const struct {
        size_t n;
        OSSL_FXN_ULONG k;
    } wide_cases[] = {
        { 127, 1 }, /* 2^127 - 1, a Mersenne prime */
        { 127, 3 }, /* 2^127 - 3, a wide odd composite */
        { 89, 1 }, /* 2^89 - 1, a Mersenne prime */
        { 101, 1 }, /* 2^101 - 1, a wide odd composite */
    };

    if (!TEST_ptr(w = OSSL_FXN_new_limbs(4))
        || !TEST_ptr(ctx = OSSL_FXN_CTX_new_size(NULL,
                         ossl_fxn_check_prime_ctx_size_from_nums(w)))
        || !TEST_ptr(bctx = BN_CTX_new())
        || !TEST_ptr(bw = BN_new()))
        goto err;

    for (i = 0; i < OSSL_NELEM(wide_cases); i++) {
        int fxn_result, bn_result;

        /* Build 2^n - k as an OSSL_FXN and as a BIGNUM. */
        OSSL_FXN_clear(w);
        if (!TEST_true(OSSL_FXN_set_bit(w, wide_cases[i].n))
            || !TEST_true(OSSL_FXN_sub_word(w, wide_cases[i].k)))
            goto err;
        if (!TEST_true(BN_set_word(bw, 0))
            || !TEST_true(BN_set_bit(bw, (int)wide_cases[i].n))
            || !TEST_true(BN_sub_word(bw, wide_cases[i].k)))
            goto err;

        fxn_result = ossl_fxn_check_prime(w, 0, ctx, 1, NULL, NULL);
        bn_result = BN_check_prime(bw, bctx, NULL);
        if (!TEST_int_eq(fxn_result, bn_result))
            goto err;
    }

    ret = 1;
err:
    OSSL_FXN_CTX_free(ctx);
    OSSL_FXN_free(w);
    BN_free(bw);
    BN_CTX_free(bctx);
    return ret;
}

#ifndef OPENSSL_NO_DEPRECATED_3_0
/*
 * Cross-check OSSL_FXN_X931_derive_prime() against its BN counterpart
 * BN_X931_derive_prime_ex(): given identical odd Xp1 / Xp2, an Xp and an
 * odd exponent e, the two must derive the same prime p and the same
 * intermediate primes p1 / p2.
 */
static int test_x931_derive_prime_cross_bn(void)
{
    int ret = 0, nlimbs = 0, p_limbs = 0, p_acq = 0, p1_acq = 0, p2_acq = 0;
    OSSL_FXN *fp = NULL, *fp1 = NULL, *fp2 = NULL;
    OSSL_FXN_CTX *fctx = NULL;
    BN_CTX *bctx = NULL;
    BIGNUM *bXp = NULL, *bXp1 = NULL, *bXp2 = NULL, *be = NULL;
    BIGNUM *bp = NULL, *bp1 = NULL, *bp2 = NULL;
    BIGNUM *fxn_p = NULL, *fxn_p1 = NULL, *fxn_p2 = NULL;
    size_t size;

    if (!TEST_ptr(bctx = BN_CTX_new())
        || !TEST_ptr(bXp = BN_new())
        || !TEST_ptr(bXp1 = BN_new())
        || !TEST_ptr(bXp2 = BN_new())
        || !TEST_ptr(be = BN_new())
        || !TEST_ptr(bp = BN_new())
        || !TEST_ptr(bp1 = BN_new())
        || !TEST_ptr(bp2 = BN_new())
        || !TEST_ptr(fxn_p = BN_new())
        || !TEST_ptr(fxn_p1 = BN_new())
        || !TEST_ptr(fxn_p2 = BN_new()))
        goto err;

    /*
     * Small auxiliary parameters keep the derived prime comfortably
     * inside one limb even on 32-bit builds, same as the corresponding
     * fxn_api_test coverage.  Xp is chosen well above p1 * p2 (~2^21 for
     * these auxiliaries), the regime X9.31 is actually used in: the
     * Xp fold then sets the derived prime's magnitude, so dropping it
     * changes the result rather than being absorbed by the search loop.
     */
    if (!TEST_true(BN_set_word(bXp, 0x0BEEFBEF))
        || !TEST_true(BN_set_word(bXp1, 1021))
        || !TEST_true(BN_set_word(bXp2, 1031))
        || !TEST_true(BN_set_word(be, 65537)))
        goto err;

    /* The BN side derives p, p1 and p2 first, as the oracle. */
    if (!TEST_true(BN_X931_derive_prime_ex(bp, bp1, bp2, bXp, bXp1, bXp2,
            be, bctx, NULL)))
        goto err;

    /*
     * The OSSL_FXN side works on bn_get_ossl_fxn() views of the same inputs
     * and writes into acquired BIGNUMs.  p is acquired at double Xp's
     * width, as OSSL_FXN_X931_derive_prime() requires; p1 and p2 at the
     * view width.
     */
    nlimbs = (int)bn_get_ossl_fxn(bXp)->dsize;
    p_limbs = 2 * nlimbs;
    if (!TEST_ptr(fp = bn_acquire_ossl_fxn(fxn_p, p_limbs)))
        goto err;
    p_acq = 1;
    if (!TEST_ptr(fp1 = bn_acquire_ossl_fxn(fxn_p1, nlimbs)))
        goto err;
    p1_acq = 1;
    if (!TEST_ptr(fp2 = bn_acquire_ossl_fxn(fxn_p2, nlimbs)))
        goto err;
    p2_acq = 1;

    size = OSSL_FXN_X931_derive_prime_ctx_size_from_nums(fp, fp1, fp2,
        bn_get_ossl_fxn(bXp), bn_get_ossl_fxn(bXp1),
        bn_get_ossl_fxn(bXp2), bn_get_ossl_fxn(be));
    if (!TEST_size_t_ne(size, 0)
        || !TEST_ptr(fctx = OSSL_FXN_CTX_new_size(NULL, size)))
        goto err;

    if (!TEST_true(OSSL_FXN_X931_derive_prime(fp, fp1, fp2,
            bn_get_ossl_fxn(bXp), bn_get_ossl_fxn(bXp1),
            bn_get_ossl_fxn(bXp2), bn_get_ossl_fxn(be),
            fctx, NULL, NULL)))
        goto err;

    bn_release(fxn_p, p_limbs);
    p_acq = 0;
    bn_release(fxn_p1, nlimbs);
    p1_acq = 0;
    bn_release(fxn_p2, nlimbs);
    p2_acq = 0;

    if (!TEST_BN_eq(fxn_p, bp)
        || !TEST_BN_eq(fxn_p1, bp1)
        || !TEST_BN_eq(fxn_p2, bp2))
        goto err;

    ret = 1;
err:
    if (p_acq)
        bn_release(fxn_p, p_limbs);
    if (p1_acq)
        bn_release(fxn_p1, nlimbs);
    if (p2_acq)
        bn_release(fxn_p2, nlimbs);
    OSSL_FXN_CTX_free(fctx);
    BN_free(bXp);
    BN_free(bXp1);
    BN_free(bXp2);
    BN_free(be);
    BN_free(bp);
    BN_free(bp1);
    BN_free(bp2);
    BN_free(fxn_p);
    BN_free(fxn_p1);
    BN_free(fxn_p2);
    BN_CTX_free(bctx);
    return ret;
}
#endif

/*
 * Cross-check of the OSSL_FXN RSA FIPS 186-5 probable-prime peers against
 * their BN counterparts: with fixed Xp / Xp1 / Xp2 inputs the generation
 * is deterministic, so the two must return the same prime (and the same
 * random draw echo, and the same auxiliary primes when those are
 * returned).  With internally generated Xp1 / Xp2 the two sides draw
 * independently, so only success is comparable.  An invalid key size
 * must fail on both sides.
 */
struct rsa_fips186_5_case_st {
    int nlen;
    uint32_t c;
    const char *xp;
    const char *xp1; /* NULL: internally generated */
    const char *xp2; /* NULL: internally generated */
    int out_p1p2; /* 1: p1 / p2 are supplied as out params */
    int expect_success;
};

/* A ~1000-bit random draw image for Xin; a bit short of 2^1024. */
#define RSA_FIPS186_5_XP                                             \
    "C9A7F3E1B5D20846"                                               \
    "B46CDD0E3E5B814F3A6C31BC7D2EAF252D13D4C6951C4C6E8B01E0A5B7B0C8" \
    "D6EE4F4675AF433A96DAF0C3B8F4070D0B7A24FEDCA1B95FB3C61A26FE96"   \
    "FCA5A60D1790A2B29B0CD2E6A59A3C9B8F63C3D21B7AD9F86C1B0F9E84"     \
    "A83D4C6920A2E05A9C2E3B6E00319A5D2E63E9F9B0C9CDF5D3AB741C"
/* Two 144-bit odd starting points for the auxiliary primes. */
#define RSA_FIPS186_5_XP1 "F18A3202B8FB0696C7D64A98AD3FC4B0D55D"
#define RSA_FIPS186_5_XP2 "DD79AC442F884A51D120A712B047B17DC553"

static const struct rsa_fips186_5_case_st rsa_fips186_5_cases[] = {
    /* Fully supplied, deterministic: the two sides must agree. */
    { 2048, 0, RSA_FIPS186_5_XP, RSA_FIPS186_5_XP1, RSA_FIPS186_5_XP2, 0, 1 },
    { 2048, 5, RSA_FIPS186_5_XP, RSA_FIPS186_5_XP1, RSA_FIPS186_5_XP2, 0, 1 },
    /* Fully supplied, with the auxiliary primes returned too. */
    { 2048, 0, RSA_FIPS186_5_XP, RSA_FIPS186_5_XP1, RSA_FIPS186_5_XP2, 1, 1 },
    /* Xp1 / Xp2 internally generated: success only, not comparable. */
    { 2048, 0, RSA_FIPS186_5_XP, NULL, NULL, 0, 1 },
    /* Xp1 / Xp2 internally generated, p1 / p2 returned. */
    { 2048, 0, RSA_FIPS186_5_XP, NULL, NULL, 1, 1 },
    /* Invalid key size must fail on both sides. */
    { 1024, 0, RSA_FIPS186_5_XP, RSA_FIPS186_5_XP1, RSA_FIPS186_5_XP2, 0, 0 },
};

static int test_rsa_fips186_5_gen_prob_primes_cross_bn(int idx)
{
    int ret = 0, bn_ok, fxn_ok;
    const struct rsa_fips186_5_case_st *t = &rsa_fips186_5_cases[idx];
    int bits = t->nlen >> 1;
    size_t bits_limbs = (size_t)bits / (OSSL_FXN_BYTES * 8)
        + ((size_t)bits % (OSSL_FXN_BYTES * 8) != 0);
    /* FIPS 186-5 Table A.1: 141-bit auxiliary primes for a 2048-bit key */
    size_t aux_limbs = (size_t)141 / (OSSL_FXN_BYTES * 8)
        + ((size_t)141 % (OSSL_FXN_BYTES * 8) != 0);
    int deterministic = t->xp1 != NULL;
    BIGNUM *b_p = NULL, *b_x = NULL, *b_xp = NULL, *b_xp1 = NULL;
    BIGNUM *b_xp2 = NULL, *b_e = NULL, *b_p1 = NULL, *b_p2 = NULL;
    BN_CTX *bctx = NULL;
    OSSL_FXN *f_p = NULL, *f_x = NULL, *f_p1 = NULL, *f_p2 = NULL;
    OSSL_FXN_CTX *ctx = NULL;
    const OSSL_FXN *v_xp = NULL, *v_xp1 = NULL, *v_xp2 = NULL, *v_e = NULL;
    size_t fxn_ctxsize;

    if (!TEST_ptr(bctx = BN_CTX_new())
        || !TEST_ptr(b_p = BN_new()) || !TEST_ptr(b_x = BN_new())
        || !TEST_ptr(b_e = BN_new())
        || !TEST_true(BN_hex2bn(&b_xp, t->xp) != 0)
        || !TEST_true(BN_set_word(b_e, 65537)))
        goto err;
    if (t->xp1 != NULL && !TEST_true(BN_hex2bn(&b_xp1, t->xp1) != 0))
        goto err;
    if (t->xp2 != NULL && !TEST_true(BN_hex2bn(&b_xp2, t->xp2) != 0))
        goto err;
    if (t->out_p1p2
        && (!TEST_ptr(b_p1 = BN_new()) || !TEST_ptr(b_p2 = BN_new())
            || !TEST_ptr(f_p1 = OSSL_FXN_new_limbs(aux_limbs))
            || !TEST_ptr(f_p2 = OSSL_FXN_new_limbs(aux_limbs))))
        goto err;

    bn_ok = ossl_bn_rsa_fips186_5_gen_prob_primes(b_p, b_x, b_p1, b_p2,
        b_xp, b_xp1, b_xp2, t->nlen, b_e, bctx, NULL, t->c);
    if (!TEST_int_eq(bn_ok, t->expect_success))
        goto err;

    if (!TEST_ptr(f_p = OSSL_FXN_new_limbs(bits_limbs + 1))
        || !TEST_ptr(f_x = OSSL_FXN_new_limbs(bits_limbs + 1)))
        goto err;
    v_e = bn_get_ossl_fxn(b_e);
    if (bn_ok) {
        v_xp = bn_get_ossl_fxn(b_xp);
        if (b_xp1 != NULL)
            v_xp1 = bn_get_ossl_fxn(b_xp1);
        if (b_xp2 != NULL)
            v_xp2 = bn_get_ossl_fxn(b_xp2);
    }

    /*
     * Size the arena with the operation's sizing companion.  For the
     * invalid key size it returns 0; a minimal arena suffices then,
     * since the call fails before allocating more than its frame.
     */
    fxn_ctxsize = ossl_fxn_rsa_fips186_5_gen_prob_primes_ctx_size_from_nums(
        f_p, f_x, f_p1, f_p2, v_xp1, v_xp2, t->nlen, v_e);
    if (fxn_ctxsize == 0)
        fxn_ctxsize = OSSL_FXN_CTX_size(2, 1, 8);
    if (!TEST_ptr(ctx = OSSL_FXN_CTX_new_size(NULL, fxn_ctxsize)))
        goto err;
    fxn_ok = ossl_fxn_rsa_fips186_5_gen_prob_primes(f_p, f_x, f_p1, f_p2,
        v_xp, v_xp1, v_xp2, t->nlen, v_e, ctx, NULL, t->c, NULL);
    if (!TEST_int_eq(fxn_ok, t->expect_success))
        goto err;
    if (fxn_ok) {
        /* The c mod 8 requirement must hold on the FXN result. */
        if (t->c != 0
            && !TEST_ulong_eq(f_p->d[0] & 7, (OSSL_FXN_ULONG)t->c))
            goto err;
        if (deterministic
            && (!TEST_int_eq(OSSL_FXN_cmp(f_p, bn_get_ossl_fxn(b_p)), 0)
                || !TEST_int_eq(OSSL_FXN_cmp(f_x, bn_get_ossl_fxn(b_x)), 0)
                /* The FXN prime must be as wide as the BN oracle says */
                || !TEST_size_t_eq(OSSL_FXN_num_bits(f_p),
                    (size_t)BN_num_bits(b_p))))
            goto err;
        if (deterministic && t->out_p1p2
            && (!TEST_int_eq(OSSL_FXN_cmp(f_p1, bn_get_ossl_fxn(b_p1)), 0)
                || !TEST_int_eq(OSSL_FXN_cmp(f_p2, bn_get_ossl_fxn(b_p2)), 0)))
            goto err;
    }

    ret = 1;
err:
    OSSL_FXN_CTX_free(ctx);
    OSSL_FXN_free(f_p);
    OSSL_FXN_free(f_x);
    OSSL_FXN_free(f_p1);
    OSSL_FXN_free(f_p2);
    BN_free(b_p);
    BN_free(b_x);
    BN_free(b_xp);
    BN_free(b_xp1);
    BN_free(b_xp2);
    BN_free(b_e);
    BN_free(b_p1);
    BN_free(b_p2);
    BN_CTX_free(bctx);
    return ret;
}

/* A fake RNG that returns the same fixed bytes on every draw. */
static int fixed_rand_cb(unsigned char *out, size_t outlen,
    const char *name, EVP_RAND_CTX *ctx)
{
    size_t i;

    for (i = 0; i < outlen; i++)
        out[i] = (unsigned char)(0x5a + i);
    return 1;
}

/*
 * Drive ossl_fxn_gen_dsa_nonce() and its BIGNUM counterpart
 * ossl_bn_gen_dsa_nonce_fixed_top() from the same fixed RNG output and check
 * that they return the identical nonce.  Fed the same random bytes the two
 * hash identical octets, so byte-for-byte agreement is guaranteed; any
 * divergence (endianness, prefix handling, masking) would break it.
 */
static int gen_dsa_nonce_case(OSSL_LIB_CTX *libctx,
    const unsigned char *order, size_t orderlen,
    const unsigned char *priv, size_t privlen,
    const unsigned char *msg, size_t msglen)
{
    const size_t nl = (orderlen + OSSL_FXN_BYTES - 1) / OSSL_FXN_BYTES;
    int ret = 0;
    BN_CTX *ctx = NULL;
    BIGNUM *q_bn = NULL, *priv_bn = NULL, *k_bn = NULL;
    const OSSL_FXN *q_fxn = NULL, *priv_fxn = NULL, *k_bn_fxn = NULL;
    OSSL_FXN *k_fxn = NULL;

    /*
     * The FXN inputs are just the read-only OSSL_FXN views of the BIGNUMs; only
     * the output nonce k_fxn needs its own storage.
     */
    if (!TEST_ptr(ctx = BN_CTX_new_ex(libctx))
        || !TEST_ptr(q_bn = BN_bin2bn(order, (int)orderlen, NULL))
        || !TEST_ptr(priv_bn = BN_bin2bn(priv, (int)privlen, NULL))
        || !TEST_ptr(k_bn = BN_new())
        || !TEST_ptr(k_fxn = OSSL_FXN_new_limbs(nl))
        || !TEST_ptr(q_fxn = bn_get_ossl_fxn(q_bn))
        || !TEST_ptr(priv_fxn = bn_get_ossl_fxn(priv_bn)))
        goto err;

    /*
     * The fake RNG returns the same fixed bytes on every draw, so both
     * generators hash identical octets and must return the identical nonce.
     */
    if (!TEST_true(ossl_bn_gen_dsa_nonce_fixed_top(k_bn, q_bn, priv_bn,
            msg, msglen, ctx)))
        goto err;

    if (!TEST_true(ossl_fxn_gen_dsa_nonce(k_fxn, q_fxn, priv_fxn,
            msg, msglen, libctx)))
        goto err;

    /* The two nonces must be identical, and below the order. */
    if (!TEST_ptr(k_bn_fxn = bn_get_ossl_fxn(k_bn))
        || !TEST_int_eq(OSSL_FXN_cmp(k_bn_fxn, k_fxn), 0)
        || !TEST_int_lt(OSSL_FXN_cmp(k_fxn, q_fxn), 0))
        goto err;

    ret = 1;
err:
    OSSL_FXN_free(k_fxn);
    BN_free(q_bn);
    BN_free(priv_bn);
    BN_free(k_bn);
    BN_CTX_free(ctx);
    return ret;
}

static int test_fxn_gen_dsa_nonce(void)
{
    /* A 256-bit order: byte-aligned, so the mask step is skipped. */
    static const unsigned char order_aligned[32] = {
        0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84,
        0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51
    };
    /*
     * A 249-bit order (top byte 0x01): the 32-byte load carries 7 surplus bits
     * above the order's width that must be masked off.  With the fixed RNG the
     * derived value has some of those bits set, so a broken mask would leave
     * the value >= order and the (deterministic) rejection loop would fail
     * outright -- this genuinely exercises the masking path.  A 255-bit order
     * would not: only bit 255 is surplus and it happens to be clear for this
     * fixed input.
     */
    static const unsigned char order_unaligned[32] = {
        0x01, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
    };
    static const unsigned char priv[32] = {
        0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0,
        0x0f, 0xed, 0xcb, 0xa9, 0x87, 0x65, 0x43, 0x21,
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
        0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01
    };
    static const unsigned char msg[] = "OSSL_FXN DSA nonce equivalence";
    OSSL_LIB_CTX *libctx = NULL;
    OSSL_PROVIDER *defp = NULL, *rp = NULL;
    int ret = 0;

    /*
     * Use a private library context so we can install the deterministic fake
     * RNG: its DRBG type can only be set before the RNG is first drawn from,
     * and the shared default context has already been used by earlier tests.
     */
    if (!TEST_ptr(libctx = OSSL_LIB_CTX_new())
        || !TEST_ptr(defp = OSSL_PROVIDER_load(libctx, "default"))
        || !TEST_ptr(rp = fake_rand_start(libctx)))
        goto err;
    fake_rand_set_public_private_callbacks(libctx, fixed_rand_cb);

    if (!gen_dsa_nonce_case(libctx, order_aligned, sizeof(order_aligned),
            priv, sizeof(priv), msg, sizeof(msg) - 1)
        || !gen_dsa_nonce_case(libctx, order_unaligned, sizeof(order_unaligned),
            priv, sizeof(priv), msg, sizeof(msg) - 1))
        goto err;

    /*
     * A destination too narrow to hold the order is rejected up front, with
     * OSSL_FXN_R_RESULT_ARG_TOO_SMALL -- proving the width check fired before
     * any bytes were drawn, rather than a later incidental failure.
     */
    {
        const size_t nl = (sizeof(order_aligned) + OSSL_FXN_BYTES - 1) / OSSL_FXN_BYTES;
        BIGNUM *q_bn = NULL;
        const OSSL_FXN *q_fxn = NULL;
        OSSL_FXN *narrow = NULL;
        unsigned long e;
        int ok;

        ERR_clear_error();
        ok = TEST_ptr(q_bn = BN_bin2bn(order_aligned, sizeof(order_aligned),
                          NULL))
            && TEST_ptr(q_fxn = bn_get_ossl_fxn(q_bn))
            && TEST_ptr(narrow = OSSL_FXN_new_limbs(nl - 1))
            && TEST_false(ossl_fxn_gen_dsa_nonce(narrow, q_fxn, q_fxn,
                msg, sizeof(msg) - 1, libctx));
        e = ERR_peek_last_error();
        ok = ok
            && TEST_int_eq(ERR_GET_LIB(e), ERR_LIB_OSSL_FXN)
            && TEST_int_eq(ERR_GET_REASON(e), OSSL_FXN_R_RESULT_ARG_TOO_SMALL);

        OSSL_FXN_free(narrow);
        BN_free(q_bn);
        if (!ok)
            goto err;
    }

    ret = 1;
err:
    fake_rand_finish(rp);
    OSSL_PROVIDER_unload(defp);
    OSSL_LIB_CTX_free(libctx);
    return ret;
}

/*
 * RFC 6979 nonces are deterministic (no RNG), so the OSSL_FXN generator and its
 * BIGNUM counterpart, given the same q/priv/message/digest, must return the
 * identical nonce.  Any divergence in the shared entropy/nonce derivation or in
 * the FXN bits2int/rejection would break it.
 */
static int deterministic_nonce_case(const unsigned char *order, size_t orderlen,
    const unsigned char *priv, size_t privlen,
    const unsigned char *hm, size_t hmlen,
    const char *digestname)
{
    const size_t nl = (orderlen + OSSL_FXN_BYTES - 1) / OSSL_FXN_BYTES;
    int ret = 0;
    BIGNUM *q_bn = NULL, *priv_bn = NULL, *k_bn = NULL;
    const OSSL_FXN *q_fxn = NULL, *priv_fxn = NULL, *k_bn_fxn = NULL;
    OSSL_FXN *k_fxn = NULL;

    if (!TEST_ptr(q_bn = BN_bin2bn(order, (int)orderlen, NULL))
        || !TEST_ptr(priv_bn = BN_bin2bn(priv, (int)privlen, NULL))
        || !TEST_ptr(k_bn = BN_new())
        || !TEST_ptr(k_fxn = OSSL_FXN_new_limbs(nl))
        || !TEST_ptr(q_fxn = bn_get_ossl_fxn(q_bn))
        || !TEST_ptr(priv_fxn = bn_get_ossl_fxn(priv_bn)))
        goto err;

    if (!TEST_true(ossl_gen_deterministic_nonce_rfc6979(k_bn, q_bn, priv_bn,
            hm, hmlen, digestname, NULL, NULL)))
        goto err;

    if (!TEST_true(ossl_fxn_gen_deterministic_nonce_rfc6979(k_fxn, q_bn, priv_fxn,
            hm, hmlen, digestname, NULL, NULL)))
        goto err;

    /* The two nonces must be identical, and below the order. */
    if (!TEST_ptr(k_bn_fxn = bn_get_ossl_fxn(k_bn))
        || !TEST_int_eq(OSSL_FXN_cmp(k_bn_fxn, k_fxn), 0)
        || !TEST_int_lt(OSSL_FXN_cmp(k_fxn, q_fxn), 0))
        goto err;

    ret = 1;
err:
    OSSL_FXN_free(k_fxn);
    BN_free(q_bn);
    BN_free(priv_bn);
    BN_free(k_bn);
    return ret;
}

static int test_fxn_deterministic_nonce(void)
{
    /* A 256-bit order: byte-aligned, so bits2int shifts by zero. */
    static const unsigned char order_aligned[32] = {
        0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84,
        0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51
    };
    /* A 255-bit order: not byte-aligned, so bits2int shifts by one. */
    static const unsigned char order_unaligned[32] = {
        0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
    };
    static const unsigned char priv[32] = {
        0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0,
        0x0f, 0xed, 0xcb, 0xa9, 0x87, 0x65, 0x43, 0x21,
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
        0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01
    };
    /* A stand-in 32-byte message digest. */
    static const unsigned char hm[32] = {
        0xde, 0xad, 0xbe, 0xef, 0xfe, 0xed, 0xfa, 0xce,
        0xca, 0xfe, 0xba, 0xbe, 0x00, 0x11, 0x22, 0x33,
        0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
        0xcc, 0xdd, 0xee, 0xff, 0x13, 0x37, 0xc0, 0xde
    };
    EVP_KDF *kdf;

    /*
     * RFC 6979 relies on HMAC-DRBG-KDF, which a no-bulk (minimal) build omits;
     * skip rather than fail where the generators cannot run at all.
     */
    if ((kdf = EVP_KDF_fetch(NULL, "HMAC-DRBG-KDF", NULL)) == NULL)
        return TEST_skip("HMAC-DRBG-KDF is not available in this build");
    EVP_KDF_free(kdf);

    return deterministic_nonce_case(order_aligned, sizeof(order_aligned),
               priv, sizeof(priv), hm, sizeof(hm), "SHA256")
        && deterministic_nonce_case(order_unaligned, sizeof(order_unaligned),
            priv, sizeof(priv), hm, sizeof(hm), "SHA256")
        && deterministic_nonce_case(order_aligned, sizeof(order_aligned),
            priv, sizeof(priv), hm, sizeof(hm), "SHA512");
}

/**
 * @struct mod_exp_mont_case_st
 * @brief An operand shape for test_mod_exp_mont_cross_bn().
 * The cases cover the shapes the accelerated fixed-size kernels take
 * (full-width moduli of 512 to 2048 bits, exponents of the moduli's width)
 * as well as near misses that must fall back: a modulus one bit short, an
 * exponent one limb short, and moduli of different widths in one x2 call.
 */
static const struct mod_exp_mont_case_st {
    int m1_bits; /**< The first modulus' bit length */
    int m2_bits; /**< The second modulus' bit length */
    int a_limbs_extra; /**< Base width beyond the modulus' width, in limbs */
    int p_limbs_short; /**< Exponent width short of the modulus', in limbs */
} mod_exp_mont_cases[] = {
    { 512, 512, 0, 0 },
    { 512, 512, 8, 0 },
    { 1024, 1024, 0, 0 },
    { 1024, 1024, 16, 0 },
    { 1536, 1536, 0, 0 },
    { 2048, 2048, 0, 0 },
    { 2048, 2048, 32, 0 },
    { 1023, 1023, 0, 0 },
    { 2047, 2048, 0, 0 },
    { 2048, 2048, 0, 1 },
    { 1024, 2048, 0, 0 },
};

/**
 * Make a fixed-width OSSL_FXN copy of a BIGNUM.
 *
 * @param[in]   bn     The number to copy.
 * @param[in]   limbs  The width of the copy, in limbs; a wider |bn| is
 *                     truncated.
 * @returns            The copy, owned by the caller, or NULL on error.
 */
static OSSL_FXN *fxn_from_bn(const BIGNUM *bn, size_t limbs)
{
    OSSL_FXN *f = OSSL_FXN_new_limbs(limbs);

    if (f != NULL && OSSL_FXN_copy_truncate(f, bn_get_ossl_fxn(bn)) == NULL) {
        OSSL_FXN_free(f);
        f = NULL;
    }
    return f;
}

/**
 * Cross-check OSSL_FXN_mod_exp_mont() and OSSL_FXN_mod_exp_mont_x2() against
 * BN_mod_exp_mont() (without BN_FLG_CONSTTIME, so on the generic path), on
 * random operands of one shape: single exponentiations with and without a
 * borrowed Montgomery context, both at once likewise, and both at once with
 * each result in place of its base.  Which kernels actually run depends on
 * the processor; the test recipe also runs this with processor capabilities
 * masked.
 *
 * @param[in]   idx  The index of the shape in mod_exp_mont_cases[].
 * @returns          1 if every result matches, 0 otherwise.
 */
static int test_mod_exp_mont_cross_bn(int idx)
{
    const struct mod_exp_mont_case_st *tc = &mod_exp_mont_cases[idx];
    BN_CTX *bctx = NULL;
    BIGNUM *bm[2] = { NULL }, *ba[2] = { NULL }, *bp[2] = { NULL };
    BIGNUM *bref[2] = { NULL };
    OSSL_FXN *m[2] = { NULL }, *a[2] = { NULL }, *p[2] = { NULL };
    OSSL_FXN *r[2] = { NULL }, *ra[2] = { NULL };
    OSSL_FXN_MONT_CTX *mont[2] = { NULL };
    OSSL_FXN_CTX *ctx = NULL;
    size_t ml[2], size;
    int i, iter, ret = 0;

    if (!TEST_ptr(bctx = BN_CTX_new()))
        goto err;

    for (i = 0; i < 2; i++) {
        int bits = i == 0 ? tc->m1_bits : tc->m2_bits;

        ml[i] = ((size_t)bits + OSSL_FXN_BITS - 1) / OSSL_FXN_BITS;
        if (!TEST_ptr(bm[i] = BN_new()) || !TEST_ptr(ba[i] = BN_new())
            || !TEST_ptr(bp[i] = BN_new()) || !TEST_ptr(bref[i] = BN_new())
            || !TEST_ptr(r[i] = OSSL_FXN_new_limbs(ml[i])))
            goto err;
    }

    for (iter = 0; iter < 4; iter++) {
        for (i = 0; i < 2; i++) {
            int bits = i == 0 ? tc->m1_bits : tc->m2_bits;
            size_t al = ml[i] + (size_t)tc->a_limbs_extra;
            size_t pl = ml[i] - (size_t)tc->p_limbs_short;

            OSSL_FXN_free(m[i]);
            OSSL_FXN_free(a[i]);
            OSSL_FXN_free(p[i]);
            OSSL_FXN_free(ra[i]);
            OSSL_FXN_MONT_CTX_free(mont[i]);
            m[i] = a[i] = p[i] = ra[i] = NULL;
            mont[i] = NULL;
            if (!TEST_true(BN_rand(bm[i], bits, BN_RAND_TOP_ONE,
                    BN_RAND_BOTTOM_ODD))
                || !TEST_true(BN_rand(ba[i], (int)(al * OSSL_FXN_BITS),
                    BN_RAND_TOP_ANY, BN_RAND_BOTTOM_ANY))
                || !TEST_true(BN_rand(bp[i], (int)(pl * OSSL_FXN_BITS),
                    BN_RAND_TOP_ANY, BN_RAND_BOTTOM_ANY))
                || !TEST_true(BN_mod_exp_mont(bref[i], ba[i], bp[i], bm[i],
                    bctx, NULL))
                || !TEST_ptr(m[i] = fxn_from_bn(bm[i], ml[i]))
                || !TEST_ptr(a[i] = fxn_from_bn(ba[i], al))
                || !TEST_ptr(p[i] = fxn_from_bn(bp[i], pl))
                || !TEST_ptr(mont[i] = OSSL_FXN_MONT_CTX_new(m[i])))
                goto err;
            /* An ml-wide copy of the base, to be overwritten by the result */
            if (al == ml[i] && !TEST_ptr(ra[i] = fxn_from_bn(ba[i], al)))
                goto err;
        }

        size = OSSL_FXN_mod_exp_mont_x2_ctx_size_from_nums(r[0], a[0], p[0],
            m[0], mont[0], r[1], a[1], p[1], m[1], mont[1]);
        OSSL_FXN_CTX_free(ctx);
        if (!TEST_size_t_ne(size, 0)
            || !TEST_ptr(ctx = OSSL_FXN_CTX_new_size(NULL, size)))
            goto err;

        /* Single exponentiations, with and without a borrowed context */
        for (i = 0; i < 2; i++) {
            if (!TEST_true(OSSL_FXN_mod_exp_mont(r[i], a[i], p[i], m[i], ctx,
                    NULL))
                || !TEST_int_eq(OSSL_FXN_cmp(r[i], bn_get_ossl_fxn(bref[i])), 0))
                goto err;
            OSSL_FXN_clear(r[i]);
            if (!TEST_true(OSSL_FXN_mod_exp_mont(r[i], a[i], p[i], m[i], ctx,
                    mont[i]))
                || !TEST_int_eq(OSSL_FXN_cmp(r[i], bn_get_ossl_fxn(bref[i])), 0))
                goto err;
        }

        /* Both at once, with and without borrowed contexts */
        OSSL_FXN_clear(r[0]);
        OSSL_FXN_clear(r[1]);
        if (!TEST_true(OSSL_FXN_mod_exp_mont_x2(r[0], a[0], p[0], m[0], NULL,
                r[1], a[1], p[1], m[1], NULL, ctx))
            || !TEST_int_eq(OSSL_FXN_cmp(r[0], bn_get_ossl_fxn(bref[0])), 0)
            || !TEST_int_eq(OSSL_FXN_cmp(r[1], bn_get_ossl_fxn(bref[1])), 0))
            goto err;
        OSSL_FXN_clear(r[0]);
        OSSL_FXN_clear(r[1]);
        if (!TEST_true(OSSL_FXN_mod_exp_mont_x2(r[0], a[0], p[0], m[0],
                mont[0], r[1], a[1], p[1], m[1], mont[1], ctx))
            || !TEST_int_eq(OSSL_FXN_cmp(r[0], bn_get_ossl_fxn(bref[0])), 0)
            || !TEST_int_eq(OSSL_FXN_cmp(r[1], bn_get_ossl_fxn(bref[1])), 0))
            goto err;

        /* Each result in place of its base, as the RSA CRT does */
        if (ra[0] != NULL && ra[1] != NULL
            && (!TEST_true(OSSL_FXN_mod_exp_mont_x2(ra[0], ra[0], p[0], m[0],
                    mont[0], ra[1], ra[1], p[1], m[1], mont[1], ctx))
                || !TEST_int_eq(OSSL_FXN_cmp(ra[0], bn_get_ossl_fxn(bref[0])), 0)
                || !TEST_int_eq(OSSL_FXN_cmp(ra[1], bn_get_ossl_fxn(bref[1])), 0)))
            goto err;
    }

    ret = 1;
err:
    for (i = 0; i < 2; i++) {
        BN_free(bm[i]);
        BN_free(ba[i]);
        BN_free(bp[i]);
        BN_free(bref[i]);
        OSSL_FXN_free(m[i]);
        OSSL_FXN_free(a[i]);
        OSSL_FXN_free(p[i]);
        OSSL_FXN_free(r[i]);
        OSSL_FXN_free(ra[i]);
        OSSL_FXN_MONT_CTX_free(mont[i]);
    }
    OSSL_FXN_CTX_free(ctx);
    BN_CTX_free(bctx);
    return ret;
}

int setup_tests(void)
{
    ADD_TEST(test_check_zero_bn);
    ADD_TEST(test_check_prime_cross_bn);
    ADD_TEST(test_fxn_gen_dsa_nonce);
    ADD_TEST(test_fxn_deterministic_nonce);
#ifndef OPENSSL_NO_DEPRECATED_3_0
    ADD_TEST(test_x931_derive_prime_cross_bn);
#endif
    ADD_ALL_TESTS(test_rsa_fips186_5_gen_prob_primes_cross_bn, 6);
    ADD_ALL_TESTS(test_mod_exp_mont_cross_bn, OSSL_NELEM(mod_exp_mont_cases));
    return 1;
}
