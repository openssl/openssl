/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include <openssl/err.h>
#include "crypto/fxnerr.h"
#include "crypto/bn.h" /* For BN_GENCB / BN_GENCB_call and the prime-test status codes */
#include "../bn/bn_prime.h" /* For the sieve primes[] table and prime_t */
#include "fxn_local.h"

#define square(x) ((OSSL_FXN_ULONG)(x) * (OSSL_FXN_ULONG)(x))

/*
 * Calculate the number of trial divisions that gives the best speed in
 * combination with the Miller-Rabin prime test, based on the size of the
 * candidate prime.  The size is the candidate's significant size in bits.
 */
static int ossl_fxn_calc_trial_divisions(size_t bits)
{
    if (bits <= 512)
        return 64;
    else if (bits <= 1024)
        return 128;
    else if (bits <= 2048)
        return 384;
    else if (bits <= 4096)
        return 1024;
    return NUMPRIMES;
}

/*
 * Use a minimum of 64 rounds of Miller-Rabin, which should give a false
 * positive rate of 2^-128.  If the size of the prime is larger than 2048
 * the caller probably wants a higher security level than 128, so switch
 * to 128 rounds giving a false positive rate of 2^-256.
 * Returns the number of rounds.  The size is the candidate's significant
 * size in bits.
 */
static int ossl_fxn_mr_min_checks(size_t bits)
{
    if (bits > 2048)
        return 128;
    return 64;
}

/*-
 * The operation holds eight numbers for the whole round set: the
 * candidate's exact-width copy and seven working values, none wider than
 * |w_dsize|.  The gcd, modular exponentiation and modular multiplication it
 * calls run sequentially within that frame, so their nested needs combine
 * by maximum.  The enhanced variant's gcd calls are accounted for whether
 * the caller uses them or not.  Everything is sized at |w_dsize|, an upper
 * bound for the exact width the test actually works at.
 */
size_t ossl_fxn_miller_rabin_is_prime_ctx_size_from_sizes(size_t w_dsize)
{
    size_t scratch, exp, mul, gcd, inner;

    if (w_dsize == 0 || ossl_fxn_totalsize(w_dsize) == 0)
        return 0;

    /* Eight numbers of at most |w_dsize| limbs, held for the whole round set */
    scratch = OSSL_FXN_CTX_size(1, 8, 8 * w_dsize);

    /* z = b^m mod w, with the Montgomery context built for |w| */
    exp = OSSL_FXN_mod_exp_mont_ctx_size_from_sizes(w_dsize, w_dsize, w_dsize,
        w_dsize, w_dsize);
    mul = OSSL_FXN_mod_mul_ctx_size_from_sizes(w_dsize, w_dsize, w_dsize,
        w_dsize);
    gcd = OSSL_FXN_gcd_ctx_size_from_sizes(w_dsize, w_dsize);
    inner = ossl_fxn_ctx_max_size(exp, ossl_fxn_ctx_max_size(mul, gcd));

    return ossl_fxn_ctx_add_size(scratch, inner);
}

size_t ossl_fxn_miller_rabin_is_prime_ctx_size_from_nums(const OSSL_FXN *w)
{
    if (w == NULL)
        return 0;

    return ossl_fxn_miller_rabin_is_prime_ctx_size_from_sizes(w->dsize);
}

/*-
 * Refer to FIPS 186-4 C.3.2 Enhanced Miller-Rabin Probabilistic Primality
 * Test, or C.3.1 Miller-Rabin Probabilistic Primality Test (if |enhanced| is
 * zero).  The Step numbers listed in the code refer to the enhanced case.
 *
 * The test works on a copy of |w| at the width of its significant bits, not
 * at |w|'s own, possibly wider, container.  A candidate generated with
 * headroom limbs, or held in an over-allocated BIGNUM, would otherwise run
 * every exponentiation one limb or more wider than needed, and miss the
 * kernels that require the modulus to fill its width (RSAZ, and the
 * full-width Montgomery paths).
 *
 * The number of rounds, the random-base draws and the working width branch
 * on |w|'s significant bit count and on the public iteration count, not on
 * limb values beyond that; the modular arithmetic (gcd, modexp, modmul) is
 * constant-time with respect to the operand values.  What leaks, as
 * OSSL_FXN's own properties: the magnitude of |w| (via its significant bit
 * count), the iteration count, and the composite/prime verdict that is the
 * whole point of the test.
 *
 * |mont| is storage for the Montgomery context, set to the candidate here, so
 * that a prime search allocates it once and not for every candidate.  If it is
 * NULL, the test allocates its own, securely as candidates are secret.
 *
 * If |enhanced| is set, then |status| returns one of the following:
 *     BN_PRIMETEST_PROBABLY_PRIME
 *     BN_PRIMETEST_COMPOSITE_WITH_FACTOR
 *     BN_PRIMETEST_COMPOSITE_NOT_POWER_OF_PRIME
 * if |enhanced| is zero, then |status| returns either
 *     BN_PRIMETEST_PROBABLY_PRIME or BN_PRIMETEST_COMPOSITE
 *
 * Returns 1 on success (|status| is set), 0 on error.
 */
int ossl_fxn_miller_rabin_is_prime(const OSSL_FXN *w, int iterations,
    OSSL_FXN_CTX *ctx, OSSL_FXN_MONT_CTX *mont, BN_GENCB *cb, int enhanced,
    int *status, OSSL_LIB_CTX *libctx)
{
    int i, j, a, ret = 0;
    OSSL_FXN *g = NULL, *w1 = NULL, *w3 = NULL, *x = NULL, *m = NULL, *z = NULL,
             *b = NULL, *wn = NULL;
    OSSL_FXN_MONT_CTX *own_mont = NULL;
    const void *token = NULL;
    /*
     * The default round count is calibrated to the candidate's actual
     * magnitude, so it is derived from the significant bit count; the
     * container width may round up into the next calibration band.
     */
    size_t wbits = OSSL_FXN_num_bits(w);
    /* The working width: just the significant limbs, see above */
    size_t wl = (wbits + OSSL_FXN_BITS - 1) / OSSL_FXN_BITS;

    /* w must be odd */
    if (!OSSL_FXN_is_odd(w))
        return 0;

    if ((token = OSSL_FXN_CTX_start(ctx)) == NULL)
        goto err;
    wn = OSSL_FXN_CTX_get_limbs(ctx, token, wl);
    g = OSSL_FXN_CTX_get_limbs(ctx, token, wl);
    w1 = OSSL_FXN_CTX_get_limbs(ctx, token, wl);
    w3 = OSSL_FXN_CTX_get_limbs(ctx, token, wl);
    x = OSSL_FXN_CTX_get_limbs(ctx, token, wl);
    m = OSSL_FXN_CTX_get_limbs(ctx, token, wl);
    z = OSSL_FXN_CTX_get_limbs(ctx, token, wl);
    b = OSSL_FXN_CTX_get_limbs(ctx, token, wl);

    /* From here on, the candidate is the exact-width copy wn */
    if (!(b != NULL
            && OSSL_FXN_copy_truncate(wn, w) != NULL
            /* w1 := w - 1 */
            && OSSL_FXN_copy(w1, wn) != NULL
            && OSSL_FXN_sub_word(w1, 1)
            /* w3 := w - 3 */
            && OSSL_FXN_copy(w3, wn) != NULL
            && OSSL_FXN_sub_word(w3, 3)))
        goto err;

    /*
     * check w is larger than 3, otherwise the random b will be too small;
     * w == 1 makes w3 underflow to a huge positive, so test w1 (w - 1) as
     * well -- w is odd, so w == 1 is the only underflow case
     */
    if (OSSL_FXN_is_zero(w1) || OSSL_FXN_is_zero(w3))
        goto err;

    /* (Step 1) Calculate largest integer 'a' such that 2^a divides w-1 */
    a = 1;
    while (!OSSL_FXN_is_bit_set(w1, a))
        a++;
    /* (Step 2) m = (w-1) / 2^a */
    if (!OSSL_FXN_rshift(m, w1, a))
        goto err;

    /* Montgomery setup for computations mod w */
    if (mont == NULL
        && (mont = own_mont = OSSL_FXN_MONT_CTX_secure_new_limbs(wl)) == NULL)
        goto err;
    if (!OSSL_FXN_MONT_CTX_init(mont, wn))
        goto err;

    if (iterations == 0)
        iterations = ossl_fxn_mr_min_checks(wbits);

    /* (Step 4) */
    for (i = 0; i < iterations; ++i) {
        /* (Step 4.1) obtain a random b where 1 < b < w-1 */
        if (!OSSL_FXN_priv_rand_range(b, w3, 0, libctx)
            || !OSSL_FXN_add_word(b, 2)) /* 1 < b < w-1 */
            goto err;

        if (enhanced) {
            /* (Step 4.3) */
            if (!OSSL_FXN_gcd(g, b, wn, ctx))
                goto err;
            /* (Step 4.4) */
            if (!OSSL_FXN_is_one(g)) {
                *status = BN_PRIMETEST_COMPOSITE_WITH_FACTOR;
                ret = 1;
                goto err;
            }
        }
        /* (Step 4.5) z = b^m mod w */
        if (!OSSL_FXN_mod_exp_mont(z, b, m, wn, ctx, mont))
            goto err;
        /* (Step 4.6) if (z = 1 or z = w-1) */
        if (OSSL_FXN_is_one(z) || OSSL_FXN_cmp(z, w1) == 0)
            goto outer_loop;
        /* (Step 4.7) for j = 1 to a-1 */
        for (j = 1; j < a; ++j) {
            /* (Step 4.7.1 - 4.7.2) x = z. z = x^2 mod w */
            if (OSSL_FXN_copy(x, z) == NULL
                || !OSSL_FXN_mod_mul(z, x, x, wn, ctx))
                goto err;
            /* (Step 4.7.3) */
            if (OSSL_FXN_cmp(z, w1) == 0)
                goto outer_loop;
            /* (Step 4.7.4) */
            if (OSSL_FXN_is_one(z))
                goto composite;
        }
        /* At this point z = b^((w-1)/2) mod w */
        /* (Steps 4.8 - 4.9) x = z, z = x^2 mod w */
        if (OSSL_FXN_copy(x, z) == NULL || !OSSL_FXN_mod_mul(z, x, x, wn, ctx))
            goto err;
        /* (Step 4.10) */
        if (OSSL_FXN_is_one(z))
            goto composite;
        /* (Step 4.11) x = b^(w-1) mod w */
        if (OSSL_FXN_copy(x, z) == NULL)
            goto err;
    composite:
        if (enhanced) {
            /* (Step 4.1.2) g = GCD(x-1, w) */
            if (!OSSL_FXN_sub_word(x, 1) || !OSSL_FXN_gcd(g, x, wn, ctx))
                goto err;
            /* (Steps 4.1.3 - 4.1.4) */
            if (OSSL_FXN_is_one(g))
                *status = BN_PRIMETEST_COMPOSITE_NOT_POWER_OF_PRIME;
            else
                *status = BN_PRIMETEST_COMPOSITE_WITH_FACTOR;
        } else {
            *status = BN_PRIMETEST_COMPOSITE;
        }
        ret = 1;
        goto err;
    outer_loop:;
        /* (Step 4.1.5) */
        if (!BN_GENCB_call(cb, 1, i))
            goto err;
    }
    /* (Step 5) */
    *status = BN_PRIMETEST_PROBABLY_PRIME;
    ret = 1;
err:
    if (b != NULL) {
        OSSL_FXN_clear(g);
        OSSL_FXN_clear(w1);
        OSSL_FXN_clear(w3);
        OSSL_FXN_clear(x);
        OSSL_FXN_clear(m);
        OSSL_FXN_clear(z);
        OSSL_FXN_clear(b);
        OSSL_FXN_clear(wn);
    }
    if (token != NULL)
        OSSL_FXN_CTX_end(ctx, token);
    OSSL_FXN_MONT_CTX_free(own_mont);
    return ret;
}

/*
 * Tests that |w| is probably prime.
 * See FIPS 186-4 C.3.1 Miller Rabin Probabilistic Primality Test.
 *
 * Returns 0 when composite, 1 when probable prime, -1 on error.
 */
static int ossl_fxn_is_prime_int(const OSSL_FXN *w, int checks, OSSL_FXN_CTX *ctx,
    OSSL_FXN_MONT_CTX *mont, int do_trial_division, BN_GENCB *cb,
    OSSL_LIB_CTX *libctx)
{
    int i, status, ret = -1;
    /*
     * The trial-division depth is calibrated to the candidate's actual
     * magnitude, so it is derived from the significant bit count; the
     * container width may round up into the next calibration band.
     */
    size_t wbits = OSSL_FXN_num_bits(w);

    /* w must be bigger than 1 */
    if (OSSL_FXN_is_zero(w) || OSSL_FXN_is_one(w))
        return 0;

    /* w must be odd */
    if (OSSL_FXN_is_odd(w)) {
        /* Take care of the really small prime 3 */
        if (OSSL_FXN_is_word(w, 3))
            return 1;
    } else {
        /* 2 is the only even prime */
        return OSSL_FXN_is_word(w, 2);
    }

    /* first look for small factors */
    if (do_trial_division) {
        int trial_divisions = ossl_fxn_calc_trial_divisions(wbits);

        for (i = 1; i < trial_divisions; i++) {
            OSSL_FXN_ULONG mod = OSSL_FXN_mod_word(w, primes[i]);

            if (mod == (OSSL_FXN_ULONG)-1)
                return -1;
            if (mod == 0)
                return OSSL_FXN_is_word(w, primes[i]);
        }
        if (!BN_GENCB_call(cb, 1, -1))
            return -1;
    }

    if (!ossl_fxn_miller_rabin_is_prime(w, checks, ctx, mont, cb, 0,
            &status, libctx)) {
        ret = -1;
        goto err;
    }
    ret = (status == BN_PRIMETEST_PROBABLY_PRIME);
err:
    return ret;
}

/*
 * Wrapper around ossl_fxn_is_prime_int that sets the minimum number of checks
 */
int ossl_fxn_check_prime(const OSSL_FXN *w, int checks, OSSL_FXN_CTX *ctx,
    int do_trial_division, BN_GENCB *cb, OSSL_LIB_CTX *libctx)
{
    /* Significant bit count, for the calibration reason given above. */
    int min_checks = ossl_fxn_mr_min_checks(OSSL_FXN_num_bits(w));

    if (checks < min_checks)
        checks = min_checks;

    return ossl_fxn_is_prime_int(w, checks, ctx, NULL, do_trial_division, cb,
        libctx);
}

/*
 * Use this only for key generation.
 * It always uses trial division.  The number of checks (MR rounds) passed in
 * is used without being clamped to a minimum value.
 */
int ossl_fxn_check_generated_prime(const OSSL_FXN *w, int checks,
    OSSL_FXN_CTX *ctx, OSSL_FXN_MONT_CTX *mont, BN_GENCB *cb,
    OSSL_LIB_CTX *libctx)
{
    return ossl_fxn_is_prime_int(w, checks, ctx, mont, 1, cb, libctx);
}

/*
 * Both primality test variants need what the Miller-Rabin test needs;
 * trial division uses no context space.
 */
size_t ossl_fxn_check_prime_ctx_size_from_sizes(size_t w_dsize)
{
    return ossl_fxn_miller_rabin_is_prime_ctx_size_from_sizes(w_dsize);
}

size_t ossl_fxn_check_prime_ctx_size_from_nums(const OSSL_FXN *w)
{
    return ossl_fxn_miller_rabin_is_prime_ctx_size_from_nums(w);
}

size_t ossl_fxn_check_generated_prime_ctx_size_from_sizes(size_t w_dsize)
{
    return ossl_fxn_miller_rabin_is_prime_ctx_size_from_sizes(w_dsize);
}

size_t ossl_fxn_check_generated_prime_ctx_size_from_nums(const OSSL_FXN *w)
{
    return ossl_fxn_miller_rabin_is_prime_ctx_size_from_nums(w);
}

/*
 * Generate a random number of |bits| bits that is probably prime by sieving.
 * If |safe| != 0, it generates a safe prime.
 * |mods| is a preallocated array that gets reused when called again.
 *
 * |rnd| must have room for |bits| bits plus one limb of headroom: the sieve
 * adds a word-sized delta, and a carry past |bits| is detected by the
 * significance check below rather than silently truncated.
 *
 * The probably prime is saved in |rnd|.
 *
 * Returns 1 on success and 0 on error.
 */
static int ossl_fxn_probable_prime(OSSL_FXN *rnd, size_t bits, int safe,
    prime_t *mods, OSSL_LIB_CTX *libctx)
{
    int i;
    OSSL_FXN_ULONG delta;
    int trial_divisions = ossl_fxn_calc_trial_divisions(bits);
    OSSL_FXN_ULONG maxdelta = OSSL_FXN_MASK - primes[trial_divisions - 1];

again:
    if (!OSSL_FXN_priv_rand(rnd, bits, OSSL_FXN_RAND_TOP_TWO,
            OSSL_FXN_RAND_BOTTOM_ODD, 0, libctx))
        return 0;
    if (safe && !OSSL_FXN_set_bit(rnd, 1))
        return 0;
    /* we now have a random number 'rnd' to test. */
    for (i = 1; i < trial_divisions; i++) {
        OSSL_FXN_ULONG mod = OSSL_FXN_mod_word(rnd, (OSSL_FXN_ULONG)primes[i]);

        if (mod == (OSSL_FXN_ULONG)-1)
            return 0;
        mods[i] = (prime_t)mod;
    }
    delta = 0;
loop:
    for (i = 1; i < trial_divisions; i++) {
        /*
         * check that rnd is a prime and also that
         * gcd(rnd-1,primes) == 1 (except for 2)
         * do the second check only if we are interested in safe primes
         * in the case that the candidate prime is a single word then
         * we check only the primes up to sqrt(rnd)
         */
        if (bits <= 31 && delta <= 0x7fffffff
            && square(primes[i]) > OSSL_FXN_get_word(rnd) + delta)
            break;
        if (safe ? (mods[i] + delta) % primes[i] <= 1
                 : (mods[i] + delta) % primes[i] == 0) {
            delta += safe ? 4 : 2;
            if (delta > maxdelta)
                goto again;
            goto loop;
        }
    }
    if (!OSSL_FXN_add_word(rnd, delta))
        return 0;
    /*
     * A carry past |bits| lands in the headroom limb and is caught here;
     * the candidate is redrawn in that case.
     */
    if (OSSL_FXN_num_bits(rnd) != bits)
        goto again;
    return 1;
}

/*
 * Generate a random number |rnd| of |bits| bits that is probably prime
 * and satisfies |rnd| % |add| == |rem| by sieving.
 * If |safe| != 0, it generates a safe prime.
 * |mods| is a preallocated array that gets reused when called again.
 *
 * |rnd| must have room for |bits| bits plus one limb of headroom: the
 * residue adjustment and the sieve delta can push the candidate slightly
 * past |bits| bits, and the headroom lets the significance check below
 * detect that and redraw rather than silently truncate.
 *
 * The probably prime is saved in |rnd|.
 *
 * Returns 1 on success and 0 on error.
 */
static int ossl_fxn_probable_prime_dh(OSSL_FXN *rnd, size_t bits, int safe,
    prime_t *mods, const OSSL_FXN *add, const OSSL_FXN *rem,
    OSSL_FXN_CTX *ctx, OSSL_LIB_CTX *libctx)
{
    int i, ret = 0;
    OSSL_FXN *t1;
    OSSL_FXN_ULONG delta;
    int trial_divisions = ossl_fxn_calc_trial_divisions(bits);
    /*
     * Saturating low-limb read of |add|: when its value doesn't fit in one
     * limb, treat it as OSSL_FXN_MASK, which makes maxdelta zero so that
     * every sieve hit forces a redraw -- slow, but never wrong.  Stepping
     * the sieve by the low limb alone would silently break the invariant
     * rnd % add == rem.
     */
    const OSSL_FXN_ULONG addw = OSSL_FXN_num_bits(add) > OSSL_FXN_BITS
        ? OSSL_FXN_MASK
        : OSSL_FXN_get_word(add);
    OSSL_FXN_ULONG maxdelta = OSSL_FXN_MASK - primes[trial_divisions - 1];
    const void *token = NULL;

    if (maxdelta > OSSL_FXN_MASK - addw)
        maxdelta = OSSL_FXN_MASK - addw;

    if ((token = OSSL_FXN_CTX_start(ctx)) == NULL)
        return 0;
    if ((t1 = OSSL_FXN_CTX_get_limbs(ctx, token, rnd->dsize)) == NULL)
        goto err;

again:
    if (!OSSL_FXN_rand(rnd, bits, OSSL_FXN_RAND_TOP_ONE,
            OSSL_FXN_RAND_BOTTOM_ODD, 0, libctx))
        goto err;

    /* we need ((rnd-rem) % add) == 0 */

    if (!OSSL_FXN_div(NULL, t1, rnd, add, ctx))
        goto err;
    if (!OSSL_FXN_sub(rnd, rnd, t1))
        goto err;
    if (rem == NULL) {
        if (!OSSL_FXN_add_word(rnd, safe ? 3u : 1u))
            goto err;
    } else {
        if (!OSSL_FXN_add(rnd, rnd, rem))
            goto err;
    }

    if (OSSL_FXN_num_bits(rnd) < bits
        || OSSL_FXN_get_word(rnd) < (safe ? 5u : 3u)) {
        if (!OSSL_FXN_add(rnd, rnd, add))
            goto err;
    }

    /* we now have a random number 'rnd' to test. */
    for (i = 1; i < trial_divisions; i++) {
        OSSL_FXN_ULONG mod = OSSL_FXN_mod_word(rnd, (OSSL_FXN_ULONG)primes[i]);

        if (mod == (OSSL_FXN_ULONG)-1)
            goto err;
        mods[i] = (prime_t)mod;
    }
    delta = 0;
loop:
    for (i = 1; i < trial_divisions; i++) {
        /* check that rnd is a prime */
        if (bits <= 31 && delta <= 0x7fffffff
            && square(primes[i]) > OSSL_FXN_get_word(rnd) + delta)
            break;
        /* rnd mod p == 1 implies q = (rnd-1)/2 is divisible by p */
        if (safe ? (mods[i] + delta) % primes[i] <= 1
                 : (mods[i] + delta) % primes[i] == 0) {
            delta += addw;
            if (delta > maxdelta)
                goto again;
            goto loop;
        }
    }
    if (!OSSL_FXN_add_word(rnd, delta))
        goto err;
    /*
     * The residue adjustment and the sieve delta can push the candidate
     * past |bits| bits; the carry lands in the headroom limb and is caught
     * here, and the candidate is redrawn in that case.
     */
    if (OSSL_FXN_num_bits(rnd) != bits)
        goto again;
    ret = 1;

err:
    if (token != NULL)
        OSSL_FXN_CTX_end(ctx, token);
    return ret;
}

/*
 * Generate a random number of |bits| bits that is probably prime.
 * If |safe| != 0, it generates a safe prime.  If |add| is not NULL, the
 * prime satisfies ret % |add| == |rem| (or ret % |add| == (safe ? 3 : 1)
 * when |rem| is NULL).
 *
 * The result is generated in an arena temporary with one limb of headroom
 * over |bits|, so that a sieve carry past |bits| is detected and redrawn
 * rather than truncated, and is copied to |ret| on success.  |ret| must
 * have room for |bits| bits.
 *
 * Returns 1 on success and 0 on error.
 */
int OSSL_FXN_generate_prime(OSSL_FXN *ret, size_t bits, int safe,
    const OSSL_FXN *add, const OSSL_FXN *rem, BN_GENCB *cb,
    OSSL_FXN_CTX *ctx, OSSL_LIB_CTX *libctx)
{
    OSSL_FXN *t = NULL, *rntmp = NULL;
    int found = 0;
    int i, j, c1 = 0;
    prime_t *mods = NULL;
    OSSL_FXN_MONT_CTX *mont = NULL;
    int checks = ossl_fxn_mr_min_checks(bits);
    size_t limbs = bits / OSSL_FXN_BITS + (bits % OSSL_FXN_BITS != 0);
    const void *token = NULL;

    if (ossl_unlikely(ret == NULL)) {
        ERR_raise(ERR_LIB_OSSL_FXN, ERR_R_PASSED_NULL_PARAMETER);
        return 0;
    }
    if (bits < 2) {
        /* There are no prime numbers this small. */
        ERR_raise(ERR_LIB_OSSL_FXN, OSSL_FXN_R_BITS_TOO_SMALL);
        return 0;
    } else if (add == NULL && safe && bits < 6 && bits != 3) {
        /*
         * The smallest safe prime (7) is three bits.
         * But the following two safe primes with less than 6 bits (11, 23)
         * are unreachable for OSSL_FXN_rand with OSSL_FXN_RAND_TOP_TWO.
         */
        ERR_raise(ERR_LIB_OSSL_FXN, OSSL_FXN_R_BITS_TOO_SMALL);
        return 0;
    }

    /* The destination must have room for |bits| bits. */
    if ((size_t)ret->dsize < limbs) {
        ERR_raise(ERR_LIB_OSSL_FXN, OSSL_FXN_R_RESULT_ARG_TOO_SMALL);
        return 0;
    }

    /*
     * With |add| of |bits| bits or more, the progression rem + k*add may
     * contain no value of exactly |bits| bits, and the sieve's redraw
     * loop would then never terminate.  Anything narrower always has one.
     */
    if (add != NULL && OSSL_FXN_num_bits(add) >= bits) {
        ERR_raise(ERR_LIB_OSSL_FXN, OSSL_FXN_R_INVALID_RANGE);
        return 0;
    }

    mods = OPENSSL_calloc(NUMPRIMES, sizeof(*mods));
    if (mods == NULL)
        return 0;

    if ((token = OSSL_FXN_CTX_start(ctx)) == NULL)
        goto err;
    /* One limb of headroom over |bits|, for carry detection. */
    rntmp = OSSL_FXN_CTX_get_limbs(ctx, token, limbs + 1);
    t = OSSL_FXN_CTX_get_limbs(ctx, token, limbs + 1);
    if (t == NULL || rntmp == NULL)
        goto err;
    /* The candidates, and their halves, have at most |bits| bits */
    if ((mont = OSSL_FXN_MONT_CTX_secure_new_limbs(limbs)) == NULL)
        goto err;
loop:
    /* make a random number and set the top and bottom bits */
    if (add == NULL) {
        if (!ossl_fxn_probable_prime(rntmp, bits, safe, mods, libctx))
            goto err;
    } else {
        if (!ossl_fxn_probable_prime_dh(rntmp, bits, safe, mods, add, rem,
                ctx, libctx))
            goto err;
    }

    if (!BN_GENCB_call(cb, 0, c1++))
        /* aborted */
        goto err;

    if (!safe) {
        i = ossl_fxn_is_prime_int(rntmp, checks, ctx, mont, 0, cb, libctx);
        if (i == -1)
            goto err;
        if (i == 0)
            goto loop;
    } else {
        /*
         * for "safe prime" generation, check that (p-1)/2 is prime.  Since a
         * prime is odd, we just need to divide by 2.
         */
        if (!OSSL_FXN_rshift1(t, rntmp))
            goto err;

        for (i = 0; i < checks; i++) {
            j = ossl_fxn_is_prime_int(rntmp, 1, ctx, mont, 0, cb, libctx);
            if (j == -1)
                goto err;
            if (j == 0)
                goto loop;

            j = ossl_fxn_is_prime_int(t, 1, ctx, mont, 0, cb, libctx);
            if (j == -1)
                goto err;
            if (j == 0)
                goto loop;

            if (!BN_GENCB_call(cb, 2, c1 - 1))
                goto err;
            /* We have a safe prime test pass */
        }
    }
    /* we have a prime :-) */
    found = 1;
err:
    if (found)
        /*
         * The candidate has exactly |bits| bits; the copy is exact when
         * |ret| is sized per the contract above.
         */
        OSSL_FXN_copy_truncate(ret, rntmp);
    OPENSSL_free(mods);
    OSSL_FXN_MONT_CTX_free(mont);
    if (token != NULL)
        OSSL_FXN_CTX_end(ctx, token);
    return found;
}

/*
 * Estimate the arena payload for OSSL_FXN_generate_prime().  The frame
 * holds two numbers of one limb more than |bits| needs; each generation
 * attempt adds the residue adjustment when |add| is not NULL, and one or
 * two primality tests, all run sequentially.
 */
size_t OSSL_FXN_generate_prime_ctx_size_from_sizes(size_t ret_dsize,
    size_t bits, int safe, size_t add_dsize, size_t rem_dsize)
{
    size_t limbs = bits / OSSL_FXN_BITS + (bits % OSSL_FXN_BITS != 0);
    size_t cand, scratch, mr, div, sz;

    /* An absent |ret|, |add| or |rem| is passed as 0. */
    if (bits < 2 || limbs == 0 || (add_dsize == 0 && rem_dsize != 0)
        || (ret_dsize != 0 && ret_dsize < limbs))
        return 0;

    /* Candidates carry one limb of headroom over |bits|. */
    cand = limbs + 1;

    scratch = OSSL_FXN_CTX_size(1, 2, 2 * cand);
    mr = ossl_fxn_miller_rabin_is_prime_ctx_size_from_sizes(cand);
    /* probable_prime_dh's own frame (t1) is open while the div runs */
    div = add_dsize != 0
        ? ossl_fxn_ctx_add_size(OSSL_FXN_CTX_size(1, 1, cand),
              OSSL_FXN_div_ctx_size_from_sizes(0, cand, cand, add_dsize))
        : OSSL_FXN_CTX_SIZE_NONE;

    /* The one or two primality tests run sequentially, so max. */
    sz = ossl_fxn_ctx_add_size(scratch, ossl_fxn_ctx_max_size(div, mr));

    return sz;
}

size_t OSSL_FXN_generate_prime_ctx_size_from_nums(const OSSL_FXN *ret,
    size_t bits, int safe, const OSSL_FXN *add, const OSSL_FXN *rem)
{
    if (add == NULL && rem != NULL)
        return 0;

    return OSSL_FXN_generate_prime_ctx_size_from_sizes(OSSL_FXN_size_limbs(ret),
        bits, safe, OSSL_FXN_size_limbs(add), OSSL_FXN_size_limbs(rem));
}
