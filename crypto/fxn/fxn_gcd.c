/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You may obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include <openssl/err.h>
#include "internal/safe_math.h"
#include "crypto/cryptlib.h"
#include "crypto/fxnerr.h"
#include "../bn/bn_local.h" /* For using the low level bignum functions */
#include "internal/constant_time.h"
#include "fxn_local.h"

OSSL_SAFE_MATH_ADDU(size_t, size_t, OSSL_SAFE_MATH_MAXU(size_t))
OSSL_SAFE_MATH_MULU(size_t, size_t, OSSL_SAFE_MATH_MAXU(size_t))

/*-
 * OSSL_FXN_gcd() is the safegcd algorithm of Bernstein and Yang:
 *
 *   D. J. Bernstein, B.-Y. Yang, "Fast constant-time gcd computation and
 *   modular inversion", IACR TCHES 2019(3), https://eprint.iacr.org/2019/266
 *
 * The algorithm iterates the "divstep" map on (delta, f, g), with f odd:
 *
 *   divstep(delta, f, g) = (1 - delta, g, (g - f) / 2)   if delta > 0, g odd
 *                          (1 + delta, f, (g + (g mod 2) * f) / 2) otherwise
 *
 * Starting from delta = 1, g reaches zero and f reaches +-gcd(f, g) within
 * the number of steps given by the paper's Theorem 11.2, a bound on the
 * operands' bit width alone.  Running exactly that many steps, with the
 * branch above made by masks, is what makes the algorithm constant-time.
 *
 * Each step's decision depends only on the low bits of f and g, so the steps
 * are batched as in the paper's section 8 and in libsecp256k1: GCD_BATCH
 * steps run on the low limbs only, accumulating a 2x2 transition matrix,
 * which is then applied once to the full-width f and g.  After i steps the
 * matrix rows satisfy |u| + |v| <= 2^i and |q| + |r| <= 2^i, so with
 * GCD_BATCH = OSSL_FXN_BITS - 2 every entry fits a signed limb.
 *
 * During the divsteps f and g take negative values.  OSSL_FXN itself is
 * unsigned, so they are only stored in K = L + 1 limb OSSL_FXN temporaries
 * and interpreted as two's complement by the word-level helpers in this
 * file; no OSSL_FXN arithmetic is applied to them, and f is made
 * non-negative before it leaves gcd_safegcd().  L is the wider operand's
 * width: |f|, |g| never exceed the larger input, so L limbs hold the
 * magnitude and the extra limb the sign.  The matrix products
 * |u * f + v * g| <= 2^GCD_BATCH * 2^(L * OSSL_FXN_BITS) fit there too, so
 * all arithmetic is done modulo 2^(K * OSSL_FXN_BITS).
 *
 * Divsteps need an odd f.  The shared power of two of the inputs is removed
 * first and restored at the end; both shifts are by a secret amount and are
 * done in constant time (gcd_ct_rshift(), gcd_ct_lshift()).
 */

/* Divsteps run on the low limbs between two full-width updates. */
#define GCD_BATCH (OSSL_FXN_BITS - 2)

/* Temporaries that OSSL_FXN_gcd() takes from the arena, K limbs each. */
#define GCD_NUMS 5

/**
 * Compute the number of divsteps that brings g to zero for any odd f and any
 * g below 2^d, from Theorem 11.2 of Bernstein and Yang (their condition
 * f^2 + 4g^2 <= 5 * 2^(2d) holds for |f|, |g| < 2^d).
 *
 * @param[in]   d       The operands' bit width
 * @param[out]  steps   The number of divsteps
 * @returns             1 on success, 0 on arithmetic overflow
 */
static int gcd_divsteps(size_t d, size_t *steps)
{
    int err = 0;
    size_t m = safe_add_size_t(safe_mul_size_t(49, d, &err), d < 46 ? 80 : 57,
        &err);

    *steps = m / 17;
    return err == 0;
}

/**
 * Count the trailing zero bits of x | y, in constant time.
 *
 * @param[in]   x       The first number's limbs
 * @param[in]   y       The second number's limbs
 * @param[in]   n       The number of limbs in each
 * @returns             The count; n * OSSL_FXN_BITS when both are zero
 */
static size_t gcd_ct_ctz(const OSSL_FXN_ULONG *x, const OSSL_FXN_ULONG *y,
    size_t n)
{
    OSSL_FXN_ULONG searching = OSSL_FXN_MASK, first = 0, ones, run;
    size_t zeros = 0;

    for (size_t i = 0; i < n; i++) {
        OSSL_FXN_ULONG w = x[i] | y[i];
        OSSL_FXN_ULONG found = searching & ~constant_time_is_zero_bn(w);

        first = constant_time_select_bn(found, w, first);
        searching &= ~found;
        zeros += (size_t)(searching & 1);
    }

    /* The trailing zeros of |first| are the trailing ones of ~first. */
    ones = ~first;
    run = 1;
    zeros *= OSSL_FXN_BITS;
    for (int j = 0; j < OSSL_FXN_BITS; j++) {
        run &= ones;
        zeros += (size_t)run;
        ones >>= 1;
    }
    return zeros;
}

/**
 * Shift a number right by a secret amount, in place and in constant time:
 * for each power of two below the width, shift by it or not under a mask.
 *
 * @param[in,out]  a    The number's limbs
 * @param[in]      n    The number of limbs
 * @param[in]      s    The shift; bits of it at or above the width are
 *                      ignored, which is only correct for a zero |a|
 */
static void gcd_ct_rshift(OSSL_FXN_ULONG *a, size_t n, size_t s)
{
    for (size_t bit = 0; ((size_t)1 << bit) < n * OSSL_FXN_BITS; bit++) {
        size_t k = (size_t)1 << bit;
        size_t w = k / OSSL_FXN_BITS;
        unsigned int b = (unsigned int)(k % OSSL_FXN_BITS);
        OSSL_FXN_ULONG mask = 0 - (OSSL_FXN_ULONG)((s >> bit) & 1);

        /* Walk upward: a[i] only reads limbs at or above i. */
        for (size_t i = 0; i < n; i++) {
            OSSL_FXN_ULONG lo = i + w < n ? a[i + w] : 0;
            OSSL_FXN_ULONG hi = i + w + 1 < n ? a[i + w + 1] : 0;
            OSSL_FXN_ULONG v = b == 0 ? lo
                                      : (lo >> b) | (hi << (OSSL_FXN_BITS - b));

            a[i] = constant_time_select_bn(mask, v, a[i]);
        }
    }
}

/**
 * Shift a number left by a secret amount, in place and in constant time,
 * dropping the bits that leave the width.  The counterpart of
 * gcd_ct_rshift().
 *
 * @param[in,out]  a    The number's limbs
 * @param[in]      n    The number of limbs
 * @param[in]      s    The shift; bits of it at or above the width are
 *                      ignored, which is only correct for a zero |a|
 */
static void gcd_ct_lshift(OSSL_FXN_ULONG *a, size_t n, size_t s)
{
    for (size_t bit = 0; ((size_t)1 << bit) < n * OSSL_FXN_BITS; bit++) {
        size_t k = (size_t)1 << bit;
        size_t w = k / OSSL_FXN_BITS;
        unsigned int b = (unsigned int)(k % OSSL_FXN_BITS);
        OSSL_FXN_ULONG mask = 0 - (OSSL_FXN_ULONG)((s >> bit) & 1);

        /* Walk downward: a[i] only reads limbs at or below i. */
        for (size_t i = n; i-- > 0;) {
            OSSL_FXN_ULONG hi = i >= w ? a[i - w] : 0;
            OSSL_FXN_ULONG lo = i >= w + 1 ? a[i - w - 1] : 0;
            OSSL_FXN_ULONG v = b == 0 ? hi
                                      : (hi << b) | (lo >> (OSSL_FXN_BITS - b));

            a[i] = constant_time_select_bn(mask, v, a[i]);
        }
    }
}

/**
 * Swap two numbers under a mask, in constant time.
 *
 * @param[in]      mask All-ones to swap, zero to leave both as they are
 * @param[in,out]  a    The first number's limbs
 * @param[in,out]  b    The second number's limbs
 * @param[in]      n    The number of limbs in each
 */
static void gcd_ct_swap(OSSL_FXN_ULONG mask, OSSL_FXN_ULONG *a,
    OSSL_FXN_ULONG *b, size_t n)
{
    mask = value_barrier_bn(mask);
    for (size_t i = 0; i < n; i++) {
        OSSL_FXN_ULONG t = (a[i] ^ b[i]) & mask;

        a[i] ^= t;
        b[i] ^= t;
    }
}

/**
 * Negate a two's complement number under a mask, in constant time.
 *
 * @param[in,out]  a    The number's limbs
 * @param[in]      n    The number of limbs
 * @param[in]      mask All-ones to negate, zero to leave |a| as it is
 */
static void gcd_ct_negate(OSSL_FXN_ULONG *a, size_t n, OSSL_FXN_ULONG mask)
{
    OSSL_FXN_ULONG carry;

    mask = value_barrier_bn(mask);
    carry = mask & 1;
    for (size_t i = 0; i < n; i++) {
        OSSL_FXN_ULONG v = (a[i] ^ mask) + carry;

        carry = constant_time_lt_bn(v, carry) & 1;
        a[i] = v;
    }
}

/**
 * Run GCD_BATCH divsteps on the low limbs of f and g, in constant time, and
 * return the transition matrix [u v; q r] that maps the full-width (f, g) to
 * 2^GCD_BATCH times their new values.
 *
 * Only the low GCD_BATCH + 1 bits of f and g decide the steps, and each step
 * corrupts one more high bit of the local copies, so one limb is enough.
 *
 * @param[in]   delta   The current delta, as a two's complement limb
 * @param[in]   f       The low limb of f, which is odd
 * @param[in]   g       The low limb of g
 * @param[out]  t       The matrix, row by row, as two's complement limbs
 * @returns             The new delta
 */
static OSSL_FXN_ULONG gcd_divsteps_batch(OSSL_FXN_ULONG delta,
    OSSL_FXN_ULONG f, OSSL_FXN_ULONG g, OSSL_FXN_ULONG t[4])
{
    OSSL_FXN_ULONG u = 1, v = 0, q = 0, r = 1;

    for (int i = 0; i < GCD_BATCH; i++) {
        /* delta > 0 exactly when -delta is negative. */
        OSSL_FXN_ULONG c = constant_time_msb_bn(0 - delta) & (0 - (g & 1));
        OSSL_FXN_ULONG x, odd;

        /*
         * If c, (delta, f, g) := (-delta, g, -f), with the matrix rows
         * following f and g.  The step below then gives
         * (1 - delta, g, (g - f) / 2), as the divstep requires.
         */
        c = value_barrier_bn(c);
        x = (f ^ g) & c;
        f ^= x;
        g ^= x;
        x = (u ^ q) & c;
        u ^= x;
        q ^= x;
        x = (v ^ r) & c;
        v ^= x;
        r ^= x;
        g = (g ^ c) - c;
        q = (q ^ c) - c;
        r = (r ^ c) - c;
        delta = (delta ^ c) - c;

        /* g := (g + (g mod 2) * f) / 2, with u and v doubled instead. */
        odd = value_barrier_bn(0 - (g & 1));
        g += f & odd;
        q += u & odd;
        r += v & odd;
        g >>= 1;
        u <<= 1;
        v <<= 1;
        delta++;
    }

    t[0] = u;
    t[1] = v;
    t[2] = q;
    t[3] = r;
    return delta;
}

/**
 * Compute r = (x * f + y * g) / 2^GCD_BATCH on two's complement numbers, in
 * constant time.  The division is exact: the caller passes a row of the
 * matrix from gcd_divsteps_batch().
 *
 * @param[out]  r       The result's limbs, distinct from f and g
 * @param[in]   f       The first number's limbs
 * @param[in]   g       The second number's limbs
 * @param[in]   x       The coefficient of f, as a two's complement limb
 * @param[in]   y       The coefficient of g, as a two's complement limb
 * @param[out]  tmp     Scratch, n - 1 limbs
 * @param[in]   n       The number of limbs in r, f and g; at least 2
 */
static void gcd_lincomb(OSSL_FXN_ULONG *r, const OSSL_FXN_ULONG *f,
    const OSSL_FXN_ULONG *g, OSSL_FXN_ULONG x, OSSL_FXN_ULONG y,
    OSSL_FXN_ULONG *tmp, size_t n)
{
    OSSL_FXN_ULONG xneg = constant_time_msb_bn(x);
    OSSL_FXN_ULONG yneg = constant_time_msb_bn(y);
    OSSL_FXN_ULONG sign;
    size_t i;

    /*
     * The limb multiplications read x and y as unsigned, which is
     * 2^OSSL_FXN_BITS too much for a negative one: subtract that multiple of
     * f or g back, one limb up.  The carries out of the top are dropped, as
     * the arithmetic is modulo 2^(n * OSSL_FXN_BITS).
     */
    bn_mul_words(r, f, (int)n, x);
    bn_mul_add_words(r, g, (int)n, y);
    for (i = 0; i < n - 1; i++)
        tmp[i] = f[i] & xneg;
    bn_sub_words(r + 1, r + 1, tmp, (int)(n - 1));
    for (i = 0; i < n - 1; i++)
        tmp[i] = g[i] & yneg;
    bn_sub_words(r + 1, r + 1, tmp, (int)(n - 1));

    /* Arithmetic shift right by GCD_BATCH. */
    sign = constant_time_msb_bn(r[n - 1]);
    for (i = 0; i < n - 1; i++)
        r[i] = (r[i] >> GCD_BATCH) | (r[i + 1] << (OSSL_FXN_BITS - GCD_BATCH));
    r[n - 1] = (r[n - 1] >> GCD_BATCH) | (sign << (OSSL_FXN_BITS - GCD_BATCH));
}

/**
 * Run the divsteps on f and g until g is zero, in constant time, and make
 * the result non-negative.  f and g are swapped with the scratch numbers
 * along the way, so the result is returned rather than left in f.
 *
 * @param[in,out]  f    The first number, non-negative and odd unless both
 *                      are zero
 * @param[in,out]  g    The second number, non-negative
 * @param[out]     nf   Scratch, as wide as f
 * @param[out]     ng   Scratch, as wide as f
 * @param[out]     tmp  Scratch, as wide as f
 * @param[in]      k    The width of all five, at least 2; f and g must
 *                      be below 2^((k - 1) * OSSL_FXN_BITS)
 * @param[in]      steps  The number of divsteps, from gcd_divsteps()
 * @returns             Whichever of f and nf holds gcd(f, g)
 */
static OSSL_FXN *gcd_safegcd(OSSL_FXN *f, OSSL_FXN *g, OSSL_FXN *nf,
    OSSL_FXN *ng, OSSL_FXN *tmp, size_t k, size_t steps)
{
    size_t batches = (steps + GCD_BATCH - 1) / GCD_BATCH;
    OSSL_FXN_ULONG delta = 1, t[4];
    OSSL_FXN *swp;

    for (size_t i = 0; i < batches; i++) {
        delta = gcd_divsteps_batch(delta, f->d[0], g->d[0], t);
        gcd_lincomb(nf->d, f->d, g->d, t[0], t[1], tmp->d, k);
        gcd_lincomb(ng->d, f->d, g->d, t[2], t[3], tmp->d, k);
        swp = f;
        f = nf;
        nf = swp;
        swp = g;
        g = ng;
        ng = swp;
    }

    /* Now g = 0 and f = +-gcd. */
    gcd_ct_negate(f->d, k, constant_time_msb_bn(f->d[k - 1]));
    return f;
}

/**
 * Tell whether OSSL_FXN_gcd() first reduces the wider operand modulo the
 * narrower one: when the widths differ and the narrower one has limbs.
 *
 * @param[in]   wl      The wider operand's width, in limbs
 * @param[in]   nl      The narrower operand's width, in limbs
 * @returns             1 if it does, 0 if not
 */
static int gcd_reduces(size_t wl, size_t nl)
{
    return nl > 0 && nl < wl;
}

size_t OSSL_FXN_gcd_ctx_size_from_sizes(size_t a_dsize, size_t b_dsize)
{
    size_t wl = a_dsize > b_dsize ? a_dsize : b_dsize;
    size_t nl = a_dsize > b_dsize ? b_dsize : a_dsize;
    size_t k, limbs, own;
    int err = 0;

    if (wl == 0)
        wl = 1;
    if (!gcd_reduces(wl, nl)) {
        k = safe_add_size_t(wl, 1, &err);
        limbs = safe_mul_size_t(GCD_NUMS, k, &err);
        return err == 0 ? OSSL_FXN_CTX_size(1, GCD_NUMS, limbs) : 0;
    }

    /* The divisor, the remainder and the result, then the reduction. */
    k = nl + 1;
    limbs = safe_add_size_t(safe_mul_size_t(GCD_NUMS, k, &err),
        safe_add_size_t(safe_mul_size_t(2, nl, &err), wl, &err), &err);
    if (err != 0)
        return 0;
    own = OSSL_FXN_CTX_size(1, GCD_NUMS + 3, limbs);
    return ossl_fxn_ctx_add_size(own,
        OSSL_FXN_mod_ctx_size_from_sizes(nl, wl, nl));
}

size_t OSSL_FXN_gcd_ctx_size_from_nums(const OSSL_FXN *a, const OSSL_FXN *b)
{
    if (a == NULL || b == NULL)
        return 0;

    return OSSL_FXN_gcd_ctx_size_from_sizes(a->dsize, b->dsize);
}

/*-
 * When the widths differ, gcd(w, n) = gcd(n, w mod n) brings the divsteps
 * down to the narrower width, which is what makes gcd(Y - 1, e) cheap in RSA
 * key generation.  This step is not constant-time: OSSL_FXN_mod() branches
 * on the divisor's significant limb count, and OSSL_FXN_div()'s quotient
 * estimation branches on the values of both the divisor and the running
 * remainder, so on w.  It becomes constant-time once OSSL_FXN_div() is.
 * A zero n would make the division fail, so it is
 * replaced by 1 under a mask (w mod 1 = 0, gcd(0, 0) = 0) and w is selected
 * as the result under the same mask.
 */
int OSSL_FXN_gcd(OSSL_FXN *r, const OSSL_FXN *a, const OSSL_FXN *b,
    OSSL_FXN_CTX *ctx)
{
    if (ossl_unlikely(r == NULL || a == NULL || b == NULL)) {
        ERR_raise(ERR_LIB_OSSL_FXN, ERR_R_PASSED_NULL_PARAMETER);
        return 0;
    }

    const void *token = OSSL_FXN_CTX_start(ctx);
    if (token == NULL)
        return 0;

    int ret = 0;
    const OSSL_FXN *wide = a->dsize >= b->dsize ? a : b;
    const OSSL_FXN *narrow = a->dsize >= b->dsize ? b : a;
    size_t wl = (size_t)wide->dsize, nl = (size_t)narrow->dsize;
    size_t k, shift, steps;
    int reduce;
    OSSL_FXN *f, *g, *nf, *ng, *tmp, *d = NULL, *rem = NULL, *out = NULL;
    OSSL_FXN_ULONG nzero = 0;

    if (wl == 0)
        wl = 1;
    reduce = gcd_reduces(wl, nl);
    k = (reduce ? nl : wl) + 1;
    if (!gcd_divsteps((k - 1) * OSSL_FXN_BITS, &steps)
        || (f = OSSL_FXN_CTX_get_limbs(ctx, token, k)) == NULL
        || (g = OSSL_FXN_CTX_get_limbs(ctx, token, k)) == NULL
        || (nf = OSSL_FXN_CTX_get_limbs(ctx, token, k)) == NULL
        || (ng = OSSL_FXN_CTX_get_limbs(ctx, token, k)) == NULL
        || (tmp = OSSL_FXN_CTX_get_limbs(ctx, token, k)) == NULL)
        goto err;

    if (reduce) {
        OSSL_FXN_ULONG acc = 0;

        if ((d = OSSL_FXN_CTX_get_limbs(ctx, token, nl)) == NULL
            || (rem = OSSL_FXN_CTX_get_limbs(ctx, token, nl)) == NULL
            || (out = OSSL_FXN_CTX_get_limbs(ctx, token, wl)) == NULL
            || ossl_fxn_copy_internal(d, narrow, -1) == NULL)
            goto err;
        for (size_t i = 0; i < nl; i++)
            acc |= d->d[i];
        nzero = constant_time_is_zero_bn(acc);
        d->d[0] |= nzero & 1;
        if (!OSSL_FXN_mod(rem, wide, d, ctx)
            || ossl_fxn_copy_internal(f, narrow, -1) == NULL
            || ossl_fxn_copy_internal(g, rem, -1) == NULL)
            goto err;
    } else if (ossl_fxn_copy_internal(f, a, -1) == NULL
        || ossl_fxn_copy_internal(g, b, -1) == NULL) {
        goto err;
    }

    /*
     * Remove the shared power of two, then make f the odd one.  If both
     * numbers are zero, the oversized shift and the missing odd f are
     * harmless: no divstep changes (f, g) = (0, 0).
     */
    shift = gcd_ct_ctz(f->d, g->d, k);
    gcd_ct_rshift(f->d, k, shift);
    gcd_ct_rshift(g->d, k, shift);
    gcd_ct_swap(0 - (~f->d[0] & 1), f->d, g->d, k);

    f = gcd_safegcd(f, g, nf, ng, tmp, k, steps);
    gcd_ct_lshift(f->d, k, shift);

    if (reduce) {
        for (size_t i = 0; i < wl; i++)
            out->d[i] = constant_time_select_bn(nzero, wide->d[i],
                i < k ? f->d[i] : 0);
        f = out;
    }
    if (OSSL_FXN_copy_truncate(r, f) == NULL)
        goto err;
    ret = 1;
err:
    OSSL_FXN_CTX_end(ctx, token);
    return ret;
}
