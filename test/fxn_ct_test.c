/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

/*
 * Functional and constant-time tests for the OSSL_FXN "quick" modular
 * helpers, which the constant-time EC point arithmetic applies to secret
 * coordinates, for OSSL_FXN_mod_exp_mont() with a secret exponent, and for
 * OSSL_FXN_gcd() with secret operands of equal width.  Only the widths and
 * the modulus are public.  OSSL_FXN_gcd() with operands of different widths
 * is checked only functionally, as its reduction step is not constant-time.
 *
 * When built with enable-ct-validation, CONSTTIME_SECRET marks the operands
 * as undefined for Valgrind's memcheck, so any branch or memory index derived
 * from them makes Valgrind exit non-zero.  Outside a CT build the macros are
 * no-ops and this is an ordinary functional test against BIGNUM.
 */

#include <openssl/bn.h>
#include "crypto/fxn.h"
#include "crypto/fxn_intern.h"
#include "internal/constant_time.h"
#include "internal/nelem.h"
#include "fxn_local.h"
#include "testutil.h"

/* The P-384 and P-521 field primes: a full and a partial top limb */
static const char *moduli[] = {
    "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe"
    "ffffffff0000000000000000ffffffff",
    "01ff"
    "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
    "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
};

/* Operand values, all less than m; OP_PATTERN is a fixed value mod m */
enum operand {
    OP_ZERO,
    OP_ONE,
    OP_M_MINUS_1,
    OP_HALF,
    OP_PATTERN
};

/*
 * The (a, b) pairs, chosen for the cases of the quick add and subtract.  The
 * shifts use a alone, which takes each operand value in turn.
 */
static const struct {
    enum operand a, b;
} pairs[] = {
    /* add: largest sum that does not wrap; sub: borrow */
    { OP_ZERO, OP_M_MINUS_1 },
    /* add: no wrap; sub: borrow */
    { OP_ONE, OP_HALF },
    /* add: wraps to exactly 0, with no carry out of the top limb */
    { OP_M_MINUS_1, OP_ONE },
    /* add: wraps, with a carry out of the top limb for P-384 */
    { OP_M_MINUS_1, OP_PATTERN },
    /* add: a + a without wrapping; sub: result 0 */
    { OP_HALF, OP_HALF },
    /* b == 0 */
    { OP_PATTERN, OP_ZERO },
};

static const int shifts[] = { 0, 1, 2, 3, 7, 64, 130 };

static int set_operand(BIGNUM *a, const BIGNUM *m, enum operand k,
    BN_CTX *ctx)
{
    switch (k) {
    case OP_ZERO:
        BN_zero(a);
        return 1;
    case OP_ONE:
        return BN_one(a);
    case OP_M_MINUS_1:
        return BN_copy(a, m) != NULL && BN_sub_word(a, 1);
    case OP_HALF:
        return BN_copy(a, m) != NULL && BN_sub_word(a, 1) && BN_rshift1(a, a);
    case OP_PATTERN:
    default:
        return BN_hex2bn(&a, "a5a5a5a5c3c3c3c3f0f0f0f00ff00ff0"
                             "123456789abcdef0fedcba9876543210"
                             "deadbeefcafebabe0123456789abcdef")
            && BN_nnmod(a, a, m, ctx);
    }
}

static OSSL_FXN *fxn_from_bn(const BIGNUM *bn, size_t limbs, size_t len)
{
    unsigned char buf[256];
    OSSL_FXN *f = OSSL_FXN_new_limbs(limbs);

    if (f == NULL
        || BN_bn2binpad(bn, buf, (int)len) < 0
        || !OSSL_FXN_from_bytes_be(f, buf, len)) {
        OSSL_FXN_free(f);
        return NULL;
    }
    return f;
}

static void fxn_secret(const OSSL_FXN *f, size_t limbs)
{
    CONSTTIME_SECRET((void *)ossl_fxn_get_words(f), limbs * OSSL_FXN_BYTES);
}

static void fxn_declassify(const OSSL_FXN *f, size_t limbs)
{
    CONSTTIME_DECLASSIFY((void *)ossl_fxn_get_words(f), limbs * OSSL_FXN_BYTES);
}

/* Declassify |r| and compare it with |expected| */
static int check(const char *op, const OSSL_FXN *r, size_t limbs,
    const BIGNUM *expected, size_t len)
{
    unsigned char got[128], want[128];

    fxn_declassify(r, limbs);
    if (!TEST_true(OSSL_FXN_to_bytes_be(r, got, len))
        || !TEST_int_ge(BN_bn2binpad(expected, want, (int)len), 0)
        || !TEST_mem_eq(got, len, want, len)) {
        TEST_info("%s", op);
        return 0;
    }
    return 1;
}

static int test_quick_ops(int idx)
{
    size_t mi = idx / OSSL_NELEM(pairs), pi = idx % OSSL_NELEM(pairs);
    BN_CTX *bnctx = BN_CTX_new();
    BIGNUM *m = NULL, *a = BN_new(), *b = BN_new(), *e = BN_new();
    OSSL_FXN *fm = NULL, *fa = NULL, *fb = NULL, *r = NULL;
    size_t len = 0, limbs = 0, i;
    int ret = 0;

    if (!TEST_ptr(bnctx) || !TEST_ptr(a) || !TEST_ptr(b) || !TEST_ptr(e)
        || !TEST_true(BN_hex2bn(&m, moduli[mi]))
        || !TEST_true(set_operand(a, m, pairs[pi].a, bnctx))
        || !TEST_true(set_operand(b, m, pairs[pi].b, bnctx)))
        goto err;

    len = (size_t)BN_num_bytes(m);
    limbs = (len + OSSL_FXN_BYTES - 1) / OSSL_FXN_BYTES;
    if (!TEST_ptr(fm = fxn_from_bn(m, limbs, len))
        || !TEST_ptr(fa = fxn_from_bn(a, limbs, len))
        || !TEST_ptr(fb = fxn_from_bn(b, limbs, len))
        || !TEST_ptr(r = OSSL_FXN_new_limbs(limbs)))
        goto err;

    fxn_secret(fa, limbs);
    fxn_secret(fb, limbs);

    if (!TEST_true(OSSL_FXN_mod_add_quick(r, fa, fb, fm))
        || !TEST_true(BN_mod_add(e, a, b, m, bnctx))
        || !check("mod_add_quick", r, limbs, e, len))
        goto err;

    if (!TEST_true(OSSL_FXN_mod_sub_quick(r, fa, fb, fm))
        || !TEST_true(BN_mod_sub(e, a, b, m, bnctx))
        || !check("mod_sub_quick", r, limbs, e, len))
        goto err;

    if (!TEST_true(OSSL_FXN_mod_lshift1_quick(r, fa, fm))
        || !TEST_true(BN_mod_lshift1(e, a, m, bnctx))
        || !check("mod_lshift1_quick", r, limbs, e, len))
        goto err;

    for (i = 0; i < OSSL_NELEM(shifts); i++) {
        if (!TEST_true(OSSL_FXN_mod_lshift_quick(r, fa, shifts[i], fm))
            || !TEST_true(BN_mod_lshift(e, a, shifts[i], m, bnctx))
            || !check("mod_lshift_quick", r, limbs, e, len)) {
            TEST_info("n = %d", shifts[i]);
            goto err;
        }
    }

    /* The result may alias the operand */
    if (!TEST_ptr(OSSL_FXN_copy_truncate(r, fa))
        || !TEST_true(OSSL_FXN_mod_lshift_quick(r, r, 3, fm))
        || !TEST_true(BN_mod_lshift(e, a, 3, m, bnctx))
        || !check("mod_lshift_quick, r == a", r, limbs, e, len))
        goto err;

    ret = 1;
err:
    if (fa != NULL)
        fxn_declassify(fa, limbs);
    if (fb != NULL)
        fxn_declassify(fb, limbs);
    OSSL_FXN_free(fm);
    OSSL_FXN_free(fa);
    OSSL_FXN_free(fb);
    OSSL_FXN_free(r);
    BN_free(m);
    BN_free(a);
    BN_free(b);
    BN_free(e);
    BN_CTX_free(bnctx);
    return ret;
}

/*
 * Montgomery arithmetic as used for constant-time modular multiplication:
 * mul_mont_quick(to_mont_quick(a), b) gives a * b mod m directly, and
 * from_mont undoes to_mont_quick.  from_mont also reduces wider inputs:
 * to_mont_quick of the result gives the input mod m.
 */
static int test_mont_ops(int idx)
{
    size_t mi = idx / OSSL_NELEM(pairs), pi = idx % OSSL_NELEM(pairs);
    BN_CTX *bnctx = BN_CTX_new();
    BIGNUM *m = NULL, *a = BN_new(), *b = BN_new(), *e = BN_new();
    OSSL_FXN *fm = NULL, *fa = NULL, *fb = NULL, *am = NULL, *r = NULL;
    OSSL_FXN *wide = NULL, *wider = NULL;
    OSSL_FXN_MONT_CTX *mont = NULL;
    OSSL_FXN_CTX *ctx = NULL;
    size_t len = 0, limbs = 0;
    int ret = 0;

    if (!TEST_ptr(bnctx) || !TEST_ptr(a) || !TEST_ptr(b) || !TEST_ptr(e)
        || !TEST_true(BN_hex2bn(&m, moduli[mi]))
        || !TEST_true(set_operand(a, m, pairs[pi].a, bnctx))
        || !TEST_true(set_operand(b, m, pairs[pi].b, bnctx)))
        goto err;

    len = (size_t)BN_num_bytes(m);
    limbs = (len + OSSL_FXN_BYTES - 1) / OSSL_FXN_BYTES;
    if (!TEST_ptr(fm = fxn_from_bn(m, limbs, len))
        || !TEST_ptr(fa = fxn_from_bn(a, limbs, len))
        || !TEST_ptr(fb = fxn_from_bn(b, limbs, len))
        || !TEST_ptr(am = OSSL_FXN_new_limbs(limbs))
        || !TEST_ptr(r = OSSL_FXN_new_limbs(limbs))
        || !TEST_ptr(mont = OSSL_FXN_MONT_CTX_new(fm))
        || !TEST_ptr(OSSL_FXN_MONT_CTX_get0_modulus(mont))
        || !TEST_int_eq(OSSL_FXN_MONT_CTX_get0_modulus(mont)->dsize, (int)limbs)
        || !TEST_true(BN_mul(e, a, b, bnctx))
        || !TEST_ptr(wide = fxn_from_bn(e, 2 * limbs, 2 * limbs * OSSL_FXN_BYTES))
        || !TEST_ptr(wider = fxn_from_bn(a, limbs + 1,
                         (limbs + 1) * OSSL_FXN_BYTES))
        || !TEST_ptr(ctx = OSSL_FXN_CTX_new_size(NULL,
                         OSSL_FXN_from_mont_ctx_size_from_nums(r, wide, mont))))
        goto err;

    fxn_secret(fa, limbs);
    fxn_secret(fb, limbs);
    fxn_secret(wide, 2 * limbs);
    fxn_secret(wider, limbs + 1);

    if (!TEST_true(OSSL_FXN_to_mont_quick(am, fa, mont, ctx))
        || !TEST_true(OSSL_FXN_mul_mont_quick(r, am, fb, mont, ctx))
        || !TEST_true(BN_mod_mul(e, a, b, m, bnctx))
        || !check("to_mont_quick + mul_mont_quick", r, limbs, e, len))
        goto err;

    if (!TEST_true(OSSL_FXN_from_mont(r, am, mont, ctx))
        || !check("from_mont(to_mont_quick)", r, limbs, a, len))
        goto err;

    /*
     * from_mont multiplies by R^-1 and to_mont_quick by R, so together they
     * reduce a double-width value mod m without division.
     */
    if (!TEST_true(OSSL_FXN_from_mont(am, wide, mont, ctx))
        || !TEST_true(OSSL_FXN_to_mont_quick(r, am, mont, ctx))
        || !TEST_true(BN_mod_mul(e, a, b, m, bnctx))
        || !check("to_mont_quick(from_mont(a * b))", r, limbs, e, len))
        goto err;

    if (!TEST_true(OSSL_FXN_from_mont(am, wider, mont, ctx))
        || !TEST_true(OSSL_FXN_to_mont_quick(r, am, mont, ctx))
        || !check("to_mont_quick(from_mont(a, one limb wider))", r, limbs,
            a, len))
        goto err;

    ret = 1;
err:
    if (fa != NULL)
        fxn_declassify(fa, limbs);
    if (fb != NULL)
        fxn_declassify(fb, limbs);
    if (wide != NULL)
        fxn_declassify(wide, 2 * limbs);
    if (wider != NULL)
        fxn_declassify(wider, limbs + 1);
    OSSL_FXN_CTX_free(ctx);
    OSSL_FXN_MONT_CTX_free(mont);
    OSSL_FXN_free(fm);
    OSSL_FXN_free(fa);
    OSSL_FXN_free(fb);
    OSSL_FXN_free(am);
    OSSL_FXN_free(r);
    OSSL_FXN_free(wide);
    OSSL_FXN_free(wider);
    BN_free(m);
    BN_free(a);
    BN_free(b);
    BN_free(e);
    BN_CTX_free(bnctx);
    return ret;
}

static void mont_secret(OSSL_FXN_MONT_CTX *mont, int on)
{
    size_t limbs = (size_t)mont->N->dsize;

    if (on) {
        fxn_secret(mont->N, limbs);
        fxn_secret(mont->RR, limbs);
        CONSTTIME_SECRET(mont->n0, sizeof(mont->n0));
    } else {
        fxn_declassify(mont->N, limbs);
        fxn_declassify(mont->RR, limbs);
        CONSTTIME_DECLASSIFY(mont->n0, sizeof(mont->n0));
    }
}

/*
 * OSSL_FXN_mont_reduce() of a double-width product and of a narrower value.
 * Odd indices also make the modulus secret, as an RSA prime is.
 */
static int test_mont_reduce(int idx)
{
    int secret_mod = idx & 1;
    BN_CTX *bnctx = BN_CTX_new();
    BIGNUM *m = NULL, *a = BN_new(), *b = BN_new(), *e = BN_new();
    OSSL_FXN *fm = NULL, *wide = NULL, *narrow = NULL, *r = NULL;
    OSSL_FXN_MONT_CTX *mont = NULL;
    OSSL_FXN_CTX *ctx = NULL;
    size_t len = 0, limbs = 0;
    int ret = 0;

    if (!TEST_ptr(bnctx) || !TEST_ptr(a) || !TEST_ptr(b) || !TEST_ptr(e)
        || !TEST_true(BN_hex2bn(&m, moduli[idx / 2]))
        || !TEST_true(set_operand(a, m, OP_PATTERN, bnctx))
        || !TEST_true(set_operand(b, m, OP_M_MINUS_1, bnctx))
        || !TEST_true(BN_mul(e, a, b, bnctx)))
        goto err;

    len = (size_t)BN_num_bytes(m);
    limbs = (len + OSSL_FXN_BYTES - 1) / OSSL_FXN_BYTES;
    if (!TEST_ptr(fm = fxn_from_bn(m, limbs, len))
        || !TEST_ptr(wide = fxn_from_bn(e, 2 * limbs, 2 * limbs * OSSL_FXN_BYTES))
        || !TEST_true(BN_rshift(a, a, OSSL_FXN_BITS))
        || !TEST_ptr(
            narrow = fxn_from_bn(a, limbs - 1, (limbs - 1) * OSSL_FXN_BYTES))
        || !TEST_ptr(r = OSSL_FXN_new_limbs(limbs))
        || !TEST_ptr(mont = OSSL_FXN_MONT_CTX_new(fm))
        || !TEST_ptr(
            ctx = OSSL_FXN_CTX_new_size(NULL,
                ossl_fxn_ctx_max_size(
                    OSSL_FXN_mont_reduce_ctx_size_from_nums(r, wide, mont),
                    OSSL_FXN_mont_reduce_ctx_size_from_nums(r, narrow, mont)))))
        goto err;

    fxn_secret(wide, 2 * limbs);
    fxn_secret(narrow, limbs - 1);
    if (secret_mod)
        mont_secret(mont, 1);

    if (!TEST_true(OSSL_FXN_mont_reduce(r, wide, mont, ctx))
        || !TEST_true(BN_nnmod(e, e, m, bnctx))
        || !check("mont_reduce(a * b)", r, limbs, e, len))
        goto err;

    if (!TEST_true(OSSL_FXN_mont_reduce(r, narrow, mont, ctx))
        || !check("mont_reduce(narrower)", r, limbs, a, len))
        goto err;

    ret = 1;
err:
    if (mont != NULL && secret_mod)
        mont_secret(mont, 0);
    if (wide != NULL)
        fxn_declassify(wide, 2 * limbs);
    if (narrow != NULL)
        fxn_declassify(narrow, limbs - 1);
    OSSL_FXN_CTX_free(ctx);
    OSSL_FXN_MONT_CTX_free(mont);
    OSSL_FXN_free(fm);
    OSSL_FXN_free(wide);
    OSSL_FXN_free(narrow);
    OSSL_FXN_free(r);
    BN_free(m);
    BN_free(a);
    BN_free(b);
    BN_free(e);
    BN_CTX_free(bnctx);
    return ret;
}

/*
 * Exponent widths in limbs.  They select fixed windows of 3, 4 and 5 bits:
 * window 3 uses the one-mask-per-entry gather and windows 4 and 5 the
 * four-way split one in mod_exp_ctime_copy_from_prebuf().
 */
static const size_t exp_limbs[] = { 1, 4, 6 };

static int test_mod_exp(int idx)
{
    BN_CTX *bnctx = BN_CTX_new();
    BIGNUM *m = NULL, *a = BN_new(), *p = BN_new(), *e = BN_new();
    OSSL_FXN *fm = NULL, *fa = NULL, *fp = NULL, *r = NULL;
    OSSL_FXN_CTX *ctx = NULL;
    unsigned char pbuf[6 * OSSL_FXN_BYTES];
    size_t len = 0, limbs = 0, plen = exp_limbs[idx] * OSSL_FXN_BYTES, i;
    int ret = 0, secret = 0;

    /*
     * Constants chosen so that every table index occurs in the exponent, for
     * each exponent width and for both 32-bit and 64-bit limbs
     */
    for (i = 0; i < plen; i++)
        pbuf[i] = (unsigned char)(i * 0x2f + 0x18);

    if (!TEST_ptr(bnctx) || !TEST_ptr(a) || !TEST_ptr(p) || !TEST_ptr(e)
        || !TEST_true(BN_hex2bn(&m, moduli[0]))
        || !TEST_true(set_operand(a, m, OP_PATTERN, bnctx))
        || !TEST_ptr(BN_bin2bn(pbuf, (int)plen, p)))
        goto err;

    len = (size_t)BN_num_bytes(m);
    limbs = (len + OSSL_FXN_BYTES - 1) / OSSL_FXN_BYTES;
    if (!TEST_ptr(fm = fxn_from_bn(m, limbs, len))
        || !TEST_ptr(fa = fxn_from_bn(a, limbs, len))
        || !TEST_ptr(fp = fxn_from_bn(p, exp_limbs[idx], plen))
        || !TEST_ptr(r = OSSL_FXN_new_limbs(limbs))
        || !TEST_ptr(
            ctx = OSSL_FXN_CTX_new_size(NULL,
                OSSL_FXN_mod_exp_mont_ctx_size_from_nums(r, fa, fp, fm, NULL))))
        goto err;

    fxn_secret(fp, exp_limbs[idx]);
    secret = 1;

    if (!TEST_true(OSSL_FXN_mod_exp_mont(r, fa, fp, fm, ctx, NULL))
        || !TEST_true(BN_mod_exp(e, a, p, m, bnctx))
        || !check("mod_exp_mont", r, limbs, e, len)) {
        TEST_info("exponent limbs = %zu", exp_limbs[idx]);
        goto err;
    }

    ret = 1;
err:
    if (secret)
        fxn_declassify(fp, exp_limbs[idx]);
    OSSL_FXN_CTX_free(ctx);
    OSSL_FXN_free(fm);
    OSSL_FXN_free(fa);
    OSSL_FXN_free(fp);
    OSSL_FXN_free(r);
    BN_free(m);
    BN_free(a);
    BN_free(p);
    BN_free(e);
    BN_CTX_free(bnctx);
    return ret;
}

/*
 * The Fermat inverse a^(m-2) mod m with a secret a, as used for ECDSA, DSA
 * and SM2 nonces and keys and for projective EC coordinates.
 */
static int test_mod_inverse_prime(int idx)
{
    size_t mi = idx / OSSL_NELEM(pairs), pi = idx % OSSL_NELEM(pairs);
    BN_CTX *bnctx = BN_CTX_new();
    BIGNUM *m = NULL, *a = BN_new(), *e = BN_new();
    OSSL_FXN *fm = NULL, *fa = NULL, *r = NULL;
    OSSL_FXN_MONT_CTX *mont = NULL;
    OSSL_FXN_CTX *ctx = NULL;
    size_t len = 0, limbs = 0;
    int ret = 0;

    if (!TEST_ptr(bnctx) || !TEST_ptr(a) || !TEST_ptr(e)
        || !TEST_true(BN_hex2bn(&m, moduli[mi]))
        || !TEST_true(set_operand(a, m, pairs[pi].a, bnctx)))
        goto err;
    /* Zero has no inverse */
    if (BN_is_zero(a)) {
        ret = 1;
        goto err;
    }

    len = (size_t)BN_num_bytes(m);
    limbs = (len + OSSL_FXN_BYTES - 1) / OSSL_FXN_BYTES;
    if (!TEST_ptr(fm = fxn_from_bn(m, limbs, len))
        || !TEST_ptr(fa = fxn_from_bn(a, limbs, len))
        || !TEST_ptr(r = OSSL_FXN_new_limbs(limbs))
        || !TEST_ptr(mont = OSSL_FXN_MONT_CTX_new(fm))
        || !TEST_ptr(
            ctx = OSSL_FXN_CTX_new_size(NULL,
                OSSL_FXN_mod_inverse_prime_ctx_size_from_nums(r, fa, fm, mont))))
        goto err;

    fxn_secret(fa, limbs);

    if (!TEST_true(OSSL_FXN_mod_inverse_prime(r, fa, fm, ctx, mont))
        || !TEST_ptr(BN_mod_inverse(e, a, m, bnctx))
        || !check("mod_inverse_prime", r, limbs, e, len))
        goto err;

    ret = 1;
err:
    if (fa != NULL)
        fxn_declassify(fa, limbs);
    OSSL_FXN_CTX_free(ctx);
    OSSL_FXN_MONT_CTX_free(mont);
    OSSL_FXN_free(fm);
    OSSL_FXN_free(fa);
    OSSL_FXN_free(r);
    BN_free(m);
    BN_free(a);
    BN_free(e);
    BN_CTX_free(bnctx);
    return ret;
}

/*
 * The OSSL_FXN_gcd() cases: the operands, their widths in bytes, and whether
 * the operands are marked secret.  Equal widths run safegcd alone, which is
 * constant-time, so both operands are secret.  A narrower b takes the path
 * that first reduces a modulo b, as for gcd(Y - 1, e) in RSA key generation;
 * that division is not constant-time yet (OSSL_FXN_div()'s quotient
 * estimation branches on both operands), so those cases mark nothing secret
 * and only check the result.  Mark them secret once OSSL_FXN_div() is
 * constant-time.
 */
enum gcd_operand {
    GCD_ZERO,
    GCD_X, /* the pattern mod P-384, even */
    GCD_Y, /* P-384 - 1 */
    GCD_X_POW2, /* GCD_X * 2^67 */
    GCD_Y_POW2, /* GCD_Y * 2^67 */
    GCD_F4 /* 65537 */
};

static const struct {
    enum gcd_operand a, b;
    size_t alen, blen;
    int secret;
} gcd_cases[] = {
    { GCD_X, GCD_Y, 64, 64, 1 },
    { GCD_Y, GCD_X, 64, 64, 1 },
    { GCD_X_POW2, GCD_Y_POW2, 64, 64, 1 },
    { GCD_X, GCD_X, 64, 64, 1 },
    { GCD_ZERO, GCD_Y, 64, 64, 1 },
    { GCD_Y, GCD_ZERO, 64, 64, 1 },
    { GCD_ZERO, GCD_ZERO, 64, 64, 1 },
    { GCD_Y, GCD_F4, 64, 8, 0 },
    { GCD_X_POW2, GCD_F4, 64, 8, 0 },
    { GCD_Y, GCD_ZERO, 64, 8, 0 },
};

/**
 * Set a gcd test operand.
 *
 * @param[out]  a       The operand
 * @param[in]   k       Which operand
 * @param[in]   ctx     A BN_CTX for the reductions
 * @returns             1 on success, 0 on error
 */
static int set_gcd_operand(BIGNUM *a, enum gcd_operand k, BN_CTX *ctx)
{
    BIGNUM *m = NULL;
    int ok;

    switch (k) {
    case GCD_ZERO:
        BN_zero(a);
        return 1;
    case GCD_F4:
        return BN_set_word(a, 65537);
    default:
        break;
    }
    ok = BN_hex2bn(&m, moduli[0])
        && set_operand(a, m, k == GCD_X || k == GCD_X_POW2 ? OP_PATTERN : OP_M_MINUS_1,
            ctx)
        && (k == GCD_X || k == GCD_Y || BN_lshift(a, a, 67));
    BN_free(m);
    return ok;
}

/*
 * OSSL_FXN_gcd() with secret operands, as in the RSA key generation and
 * checks and in the enhanced Miller-Rabin test.
 */
static int test_gcd(int idx)
{
    BN_CTX *bnctx = BN_CTX_new();
    BIGNUM *a = BN_new(), *b = BN_new(), *e = BN_new();
    OSSL_FXN *fa = NULL, *fb = NULL, *r = NULL;
    OSSL_FXN_CTX *ctx = NULL;
    size_t alen = gcd_cases[idx].alen, blen = gcd_cases[idx].blen;
    size_t al = alen / OSSL_FXN_BYTES, bl = blen / OSSL_FXN_BYTES;
    int ret = 0, secret = gcd_cases[idx].secret;

    if (!TEST_ptr(bnctx) || !TEST_ptr(a) || !TEST_ptr(b) || !TEST_ptr(e)
        || !TEST_true(set_gcd_operand(a, gcd_cases[idx].a, bnctx))
        || !TEST_true(set_gcd_operand(b, gcd_cases[idx].b, bnctx))
        || !TEST_true(BN_gcd(e, a, b, bnctx))
        || !TEST_ptr(fa = fxn_from_bn(a, al, alen))
        || !TEST_ptr(fb = fxn_from_bn(b, bl, blen))
        || !TEST_ptr(r = OSSL_FXN_new_limbs(al))
        || !TEST_ptr(ctx = OSSL_FXN_CTX_new_size(NULL,
                         OSSL_FXN_gcd_ctx_size_from_nums(fa, fb))))
        goto err;

    if (secret) {
        fxn_secret(fa, al);
        fxn_secret(fb, bl);
    }

    if (!TEST_true(OSSL_FXN_gcd(r, fa, fb, ctx))
        || !check("gcd", r, al, e, alen)) {
        TEST_info("gcd case %d", idx);
        goto err;
    }

    ret = 1;
err:
    if (fa != NULL && secret)
        fxn_declassify(fa, al);
    if (fb != NULL && secret)
        fxn_declassify(fb, bl);
    OSSL_FXN_CTX_free(ctx);
    OSSL_FXN_free(fa);
    OSSL_FXN_free(fb);
    OSSL_FXN_free(r);
    BN_free(a);
    BN_free(b);
    BN_free(e);
    BN_CTX_free(bnctx);
    return ret;
}

int setup_tests(void)
{
    ADD_ALL_TESTS(test_quick_ops, (int)(OSSL_NELEM(moduli) * OSSL_NELEM(pairs)));
    ADD_ALL_TESTS(test_mont_ops, (int)(OSSL_NELEM(moduli) * OSSL_NELEM(pairs)));
    ADD_ALL_TESTS(test_mont_reduce, (int)(2 * OSSL_NELEM(moduli)));
    ADD_ALL_TESTS(test_mod_exp, (int)OSSL_NELEM(exp_limbs));
    ADD_ALL_TESTS(test_mod_inverse_prime,
        (int)(OSSL_NELEM(moduli) * OSSL_NELEM(pairs)));
    ADD_ALL_TESTS(test_gcd, (int)OSSL_NELEM(gcd_cases));
    return 1;
}
