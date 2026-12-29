/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include <limits.h>
#include "internal/cryptlib.h"
#include "internal/constant_time.h"
#include "crypto/fxnerr.h"
#include "fxn_local.h"
#include "../bn/bn_local.h"
#include "../bn/rsaz_exp.h"

/*
 * Exponentiation strategy macros.
 *
 * The Montgomery path (MONT_MUL_MOD) and the simple fallback are currently
 * implemented.
 *
 * The even-modulus reciprocal remaindering (RECP_MUL_MOD) is a placeholder,
 * left for future implementations.
 *
 * The runtime dispatcher (OSSL_FXN_mod_exp) guards against these; the sizing
 * companion (OSSL_FXN_mod_exp_ctx_size_from_sizes) budgets the largest
 * implemented path instead, so it stays width-only.
 */
#define MONT_MUL_MOD
#undef RECP_MUL_MOD

/* maximum precomputation table size for *variable* sliding windows */
#define TABLE_SIZE 32

/*
 * Sliding-window size selection: a function of the exponent bit count (a
 * public magnitude), capped at 6, so TABLE_SIZE == 1 << 5 always suffices.
 */
#define OSSL_FXN_WINDOW_BITS_FOR_EXPONENT_SIZE(b) \
    ((b) > 671 ? 6 : (b) > 239 ? 5                \
            : (b) > 79         ? 4                \
            : (b) > 23         ? 3                \
                               : 1)

/*
 * The fixed-window Montgomery path assumes the L1 data cache line width of
 * the target processor is at least the following value.
 */
#define MOD_EXP_CTIME_MIN_CACHE_LINE_WIDTH (64)
#define MOD_EXP_CTIME_MIN_CACHE_LINE_MASK (MOD_EXP_CTIME_MIN_CACHE_LINE_WIDTH - 1)

/*
 * Given a pointer value, compute the next address that is a cache line
 * multiple.
 */
#define MOD_EXP_CTIME_ALIGN(x_) \
    ((unsigned char *)(x_) + (MOD_EXP_CTIME_MIN_CACHE_LINE_WIDTH - (((size_t)(x_)) & (MOD_EXP_CTIME_MIN_CACHE_LINE_MASK))))

/*
 * Window size selection for the fixed-window Montgomery path.  To keep the
 * table gather cache-line uniform, the window size must not exceed
 * log_2(MOD_EXP_CTIME_MIN_CACHE_LINE_WIDTH).
 *
 * TODO(FIXNUM): thresholds follow the cache-line-width reasoning above;
 * revisit if dedicated accelerated Montgomery paths appear.
 */
#if MOD_EXP_CTIME_MIN_CACHE_LINE_WIDTH == 64

#define OSSL_FXN_WINDOW_BITS_FOR_CTIME_EXPONENT_SIZE(b) \
    ((b) > 937 ? 6 : (b) > 306 ? 5                      \
            : (b) > 89         ? 4                      \
            : (b) > 22         ? 3                      \
                               : 1)

#elif MOD_EXP_CTIME_MIN_CACHE_LINE_WIDTH == 32

#define OSSL_FXN_WINDOW_BITS_FOR_CTIME_EXPONENT_SIZE(b) \
    ((b) > 306 ? 5 : (b) > 89 ? 4                       \
            : (b) > 22        ? 3                       \
                              : 1)

#endif

/*
 * Number of limbs the fixed-window precomputed-powers buffer needs:
 * |numpowers| powers of |ml| limbs each, plus |extra_limbs| of tail space
 * (the accelerated gather path keeps a cache-local copy of the modulus
 * right after the table), plus slack to align the buffer to the minimum
 * cache line width within the containing OSSL_FXN's limb array.  Returns 0
 * on overflow (the buffer must fit in one OSSL_FXN, whose limb count is an
 * int).
 */
static int mod_exp_mont_power_limbs(size_t *power_limbs, size_t numpowers,
    size_t ml, size_t extra_limbs)
{
    size_t slack = MOD_EXP_CTIME_MIN_CACHE_LINE_WIDTH / OSSL_FXN_BYTES;

    if (ml == 0 || extra_limbs > (size_t)INT_MAX - slack
        || numpowers > ((size_t)INT_MAX - slack - extra_limbs) / ml)
        return 0;
    *power_limbs = numpowers * ml + extra_limbs + slack;
    return 1;
}

/*
 * Window size selection for the fixed-window Montgomery path.  The window
 * derives from the exponent's and modulus' widths only, so sizing and
 * runtime always agree.
 */
static size_t mod_exp_mont_ctime_window(size_t bits, size_t ml)
{
    size_t window = OSSL_FXN_WINDOW_BITS_FOR_CTIME_EXPONENT_SIZE(bits);

#if defined(OPENSSL_BN_ASM_MONT5)
    /* The accelerated gather path is fixed at window 5. */
    if (window >= 5 && ml > 1 && ml <= BN_SOFT_LIMIT)
        window = 5; /* ~5% improvement for RSA2048 sign, and even
                     * for RSA4096 */
#endif
    return window;
}

/* Whether the accelerated gather path applies for these widths. */
static int mod_exp_mont_asm5(size_t window, size_t ml)
{
#if defined(OPENSSL_BN_ASM_MONT5)
    return window == 5 && ml > 1 && ml <= BN_SOFT_LIMIT;
#else
    return 0;
#endif
}

#ifdef RSAZ_ENABLED
/**
 * Tell whether a modulus fills all the bits of |ml| limbs, as the RSAZ
 * kernels require.
 *
 * @param[in]   m   The modulus.
 * @param[in]   ml  The kernel's width, in limbs; must be non-zero.
 * @returns         1 if |m| is |ml| limbs wide and its top bit is set,
 *                  0 otherwise.
 *
 * @note The result depends on |m|'s top bit, so a caller branching on it
 *       reveals that bit.
 */
static int mod_exp_rsaz_full_width(const OSSL_FXN *m, size_t ml)
{
    return (size_t)m->dsize == ml
        && (m->d[ml - 1] & OSSL_FXN_HIGH_BIT_MASK) != 0;
}

/**
 * Tell whether OSSL_FXN_mod_exp_mont() can hand its exponentiation to a
 * single-exponentiation RSAZ kernel: RSAZ_512_mod_exp() for an 8-limb
 * (512-bit) modulus, or RSAZ_1024_mod_exp_avx2() for a 16-limb (1024-bit)
 * one where rsaz_avx2_eligible() holds.
 *
 * @param[in]   p  The exponent; the kernels need it as wide as |m|.
 * @param[in]   m  The modulus; the kernels need it to fill its width.
 * @returns        1 if a kernel applies, 0 otherwise.
 */
static int mod_exp_rsaz_x1(const OSSL_FXN *p, const OSSL_FXN *m)
{
    size_t ml = (size_t)m->dsize;

    if ((size_t)p->dsize != ml || !mod_exp_rsaz_full_width(m, ml))
        return 0;
    return ml == 8 || (ml == 16 && rsaz_avx2_eligible());
}

/**
 * Tell whether OSSL_FXN_mod_exp_mont_x2() can hand both exponentiations to
 * the dual RSAZ kernel ossl_rsaz_mod_exp_avx512_x2(): both moduli 16, 24 or
 * 32 limbs (1024, 1536 or 2048 bits) wide and filling that width, both
 * exponents as wide as the moduli, and the processor having AVX512_IFMA or
 * AVX-IFMA.
 *
 * @param[in]   p1  The first exponent.
 * @param[in]   m1  The first modulus.
 * @param[in]   p2  The second exponent.
 * @param[in]   m2  The second modulus.
 * @returns         1 if the kernel applies, 0 otherwise.
 */
static int mod_exp_rsaz_x2(const OSSL_FXN *p1, const OSSL_FXN *m1,
    const OSSL_FXN *p2, const OSSL_FXN *m2)
{
    size_t ml = (size_t)m1->dsize;

    if (ml != 16 && ml != 24 && ml != 32)
        return 0;
    if ((size_t)p1->dsize != ml || (size_t)p2->dsize != ml
        || !mod_exp_rsaz_full_width(m1, ml)
        || !mod_exp_rsaz_full_width(m2, ml))
        return 0;
    return ossl_rsaz_avx512ifma_eligible() || ossl_rsaz_avxifma_eligible();
}

/**
 * Reduce a base below the modulus, in the normal (not Montgomery) domain,
 * as the RSAZ kernels take it.  The reduction is chosen by the widths
 * alone, as OSSL_FXN_mod_exp_mont() does: a base no wider than the modulus
 * is reduced with Montgomery reductions, a wider one goes through
 * to_mont()'s division and back.
 *
 * @param[out]  b     The reduced base, a mod N; ml limbs wide, ml being
 *                    the width of |mont|'s modulus N.
 * @param[out]  tmp   Scratch, ml limbs wide; used for a base wider than
 *                    N only.  Must not alias |b| or |a|.
 * @param[in]   a     The base, of any width.
 * @param[in]   mont  The Montgomery context of the modulus.
 * @param[in]   ctx   A context to get temporary OSSL_FXN instances from,
 *                    with mod_exp_mont_nested()'s budget for |a|'s width.
 * @returns           1 on success, 0 on error.
 */
static int mod_exp_reduce_base(OSSL_FXN *b, OSSL_FXN *tmp,
    const OSSL_FXN *a, OSSL_FXN_MONT_CTX *mont, OSSL_FXN_CTX *ctx)
{
    if (a->dsize <= mont->N->dsize)
        return OSSL_FXN_mont_reduce(b, a, mont, ctx);
    return OSSL_FXN_to_mont(tmp, a, mont, ctx)
        && OSSL_FXN_from_mont(b, tmp, mont, ctx);
}
#endif

/*
 * Read a limb's worth of exponent bits starting at |bitpos|.  Reads at
 * fixed offsets derived from the (public) bit position only; the bounds
 * checks are width-based, not value-based.
 */
static OSSL_FXN_ULONG fxn_get_bits(const OSSL_FXN *a, size_t bitpos)
{
    OSSL_FXN_ULONG ret = 0;
    size_t wordpos = bitpos / OSSL_FXN_BITS;

    bitpos %= OSSL_FXN_BITS;
    if (wordpos < (size_t)a->dsize) {
        ret = a->d[wordpos];
        if (bitpos != 0) {
            ret >>= bitpos;
            if (++wordpos < (size_t)a->dsize)
                ret |= a->d[wordpos] << (OSSL_FXN_BITS - bitpos);
        }
    }
    return ret;
}

/*
 * The fixed-window Montgomery path stores the precomputed powers in a
 * strided layout -- limb i of power j lives at table[j + i * width] -- so
 * that gathering any power shows the same cache-line access pattern
 * regardless of the exponent's value.  These helpers transfer an OSSL_FXN
 * to and from that table.
 */
static void mod_exp_ctime_copy_to_prebuf(const OSSL_FXN *b,
    OSSL_FXN_ULONG *table, size_t idx, size_t width)
{
    size_t i, j;
    size_t top = (size_t)b->dsize;

    for (i = 0, j = idx; i < top; i++, j += width)
        table[j] = b->d[i];
}

static void mod_exp_ctime_copy_from_prebuf(OSSL_FXN *b,
    const OSSL_FXN_ULONG *buf, size_t idx, size_t window, size_t top)
{
    size_t i, j;
    size_t width = (size_t)1 << window;
    /*
     * We declare table 'volatile' in order to discourage the compiler from
     * reordering loads from the table.  The concern is that if reordered
     * in a specific manner, loads might give away the information we are
     * trying to conceal.
     */
    volatile const OSSL_FXN_ULONG *table = buf;

    if (window <= 3) {
        for (i = 0; i < top; i++, table += width) {
            OSSL_FXN_ULONG acc = 0;

            for (j = 0; j < width; j++) {
                acc |= table[j]
                    & value_barrier_bn((OSSL_FXN_ULONG)0
                        - (constant_time_eq_int((int)j, (int)idx) & 1));
            }
            b->d[i] = acc;
        }
    } else {
        size_t xstride = (size_t)1 << (window - 2);
        OSSL_FXN_ULONG y0, y1, y2, y3;

        i = idx >> (window - 2); /* equivalent of idx / xstride */
        idx &= xstride - 1; /* equivalent of idx % xstride */

        y0 = (OSSL_FXN_ULONG)0 - (constant_time_eq_int((int)i, 0) & 1);
        y1 = (OSSL_FXN_ULONG)0 - (constant_time_eq_int((int)i, 1) & 1);
        y2 = (OSSL_FXN_ULONG)0 - (constant_time_eq_int((int)i, 2) & 1);
        y3 = (OSSL_FXN_ULONG)0 - (constant_time_eq_int((int)i, 3) & 1);

        for (i = 0; i < top; i++, table += width) {
            OSSL_FXN_ULONG acc = 0;

            for (j = 0; j < xstride; j++) {
                acc |= ((table[j + 0 * xstride] & value_barrier_bn(y0))
                           | (table[j + 1 * xstride] & value_barrier_bn(y1))
                           | (table[j + 2 * xstride] & value_barrier_bn(y2))
                           | (table[j + 3 * xstride] & value_barrier_bn(y3)))
                    & value_barrier_bn((OSSL_FXN_ULONG)0
                        - (constant_time_eq_int((int)j, (int)idx) & 1));
            }
            b->d[i] = acc;
        }
    }
}

/**
 * Calculate the nested arena payload size of OSSL_FXN_mod_exp_mont()'s
 * Montgomery path.  The function's own frame is added by the callers.
 * Nested frames are sequential, so the size is their max.
 *
 * The size is the same whether OSSL_FXN_mod_exp_mont() builds its own
 * Montgomery context or reuses one: the mont sizing helpers depend on
 * the context through its modulus width only, and its modulus is |m|
 * either way (a reused context holds a copy made by
 * OSSL_FXN_MONT_CTX_new()).  The loop and from_mont operate on reduced
 * ml-wide Montgomery-domain values, whose widths the mont sizing helpers
 * do not need.
 *
 * @param[in]   a_dsize  The width of the base, in limbs.
 * @param[in]   m_dsize  The width of the modulus, in limbs.
 * @returns              The nested arena payload size, in bytes.
 * @retval      0        on arithmetic overflow or invalid input.
 */
static size_t mod_exp_mont_nested(size_t a_dsize, size_t m_dsize)
{
    size_t mont_size;

    /*
     * Base conversion / loop mul_mont_quick / from_mont, via their ctx_size
     * companions in fxn_mont.c; only one is live at a time, so take the max.
     * A base no wider than m is reduced with OSSL_FXN_mont_reduce(), a wider
     * one by to_mont() (via the reducing OSSL_FXN_mul_mont), so no separate
     * OSSL_FXN_mod() frame is sized.  The fixed-window loop multiplies only
     * already-reduced Montgomery-domain values, so it uses the non-reducing
     * OSSL_FXN_mul_mont_quick() and its smaller ctx_size.
     */
    mont_size = a_dsize <= m_dsize
        ? OSSL_FXN_mont_reduce_ctx_size_from_sizes(0, a_dsize, m_dsize)
        : OSSL_FXN_to_mont_ctx_size_from_sizes(0, a_dsize, m_dsize);
    mont_size = ossl_fxn_ctx_max_size(mont_size,
        ossl_fxn_ctx_max_size(
            OSSL_FXN_mul_mont_quick_ctx_size_from_sizes(0, 0, 0, m_dsize),
            OSSL_FXN_from_mont_ctx_size_from_sizes(0, 0, m_dsize)));

    return mont_size;
}

/*-
 * OSSL_FXN_mod_exp_mont_ctx_size_from_sizes() -- arena sizing for
 * OSSL_FXN_mod_exp_mont().  Sizes only the Montgomery path; see
 * mod_exp_mont_nested() for why a reused Montgomery context currently makes
 * no difference.
 */
size_t OSSL_FXN_mod_exp_mont_ctx_size_from_sizes(size_t r_dsize,
    size_t a_dsize, size_t p_dsize, size_t m_dsize, size_t in_mont_dsize)
{
    size_t ml = m_dsize;
    /* A zero-limb modulus is invalid; OSSL_FXN_mod_exp_mont() rejects it. */
    if (ml == 0 || ossl_fxn_totalsize(ml) == 0)
        return 0;
    /* OSSL_FXN_mod_exp_mont() rejects a context whose modulus is not |m| */
    if (in_mont_dsize != 0 && in_mont_dsize != ml)
        return 0;

    /*
     * The window size derives from the exponent's and modulus' widths only,
     * so the sizing matches the runtime choice exactly.
     */
    if (p_dsize > SIZE_MAX / OSSL_FXN_BITS)
        return 0;

    size_t bits = p_dsize * OSSL_FXN_BITS;
    size_t window = mod_exp_mont_ctime_window(bits, ml);
    size_t power_limbs;
    /* The accelerated gather path parks a copy of N's limbs after the table. */
    size_t np_limbs = mod_exp_mont_asm5(window, ml) ? ml : 0;

    if (!mod_exp_mont_power_limbs(&power_limbs, (size_t)1 << window, ml,
            np_limbs))
        return 0;

    /* power table, accumulator (tmp), gathered power (am) */
    size_t n_numbers = 3;
    size_t own_size = OSSL_FXN_CTX_size(1, n_numbers, power_limbs + 2 * ml);

    size_t nested_size = mod_exp_mont_nested(a_dsize, ml);
    return ossl_fxn_ctx_add_size(own_size, nested_size);
}

size_t OSSL_FXN_mod_exp_mont_ctx_size_from_nums(const OSSL_FXN *r,
    const OSSL_FXN *a, const OSSL_FXN *p, const OSSL_FXN *m,
    OSSL_FXN_MONT_CTX *in_mont)
{
    if (a == NULL || p == NULL || m == NULL)
        return 0;

    return OSSL_FXN_mod_exp_mont_ctx_size_from_sizes(OSSL_FXN_size_limbs(r),
        a->dsize, p->dsize, m->dsize,
        in_mont == NULL ? 0 : OSSL_FXN_size_limbs(in_mont->N));
}

/*
 * Arena sizing for OSSL_FXN_mod_exp_mont_x2().
 */
size_t OSSL_FXN_mod_exp_mont_x2_ctx_size_from_sizes(size_t r1_dsize,
    size_t a1_dsize, size_t p1_dsize, size_t m1_dsize, size_t in_mont1_dsize,
    size_t r2_dsize, size_t a2_dsize, size_t p2_dsize, size_t m2_dsize,
    size_t in_mont2_dsize)
{
    size_t size = ossl_fxn_ctx_max_size(
        OSSL_FXN_mod_exp_mont_ctx_size_from_sizes(r1_dsize, a1_dsize,
            p1_dsize, m1_dsize, in_mont1_dsize),
        OSSL_FXN_mod_exp_mont_ctx_size_from_sizes(r2_dsize, a2_dsize,
            p2_dsize, m2_dsize, in_mont2_dsize));

#ifdef RSAZ_ENABLED
    if (size != 0 && m1_dsize == m2_dsize) {
        size_t ml = m1_dsize;

        /* reduced bases |b1| and |b2|, reduction scratch |tmp| */
        size = ossl_fxn_ctx_max_size(size,
            ossl_fxn_ctx_add_size(OSSL_FXN_CTX_size(1, 3, 3 * ml),
                ossl_fxn_ctx_max_size(mod_exp_mont_nested(a1_dsize, ml),
                    mod_exp_mont_nested(a2_dsize, ml))));
    }
#endif
    return size;
}

/*
 * Arena sizing for OSSL_FXN_mod_exp_mont_x2().
 */
size_t OSSL_FXN_mod_exp_mont_x2_ctx_size_from_nums(const OSSL_FXN *r1,
    const OSSL_FXN *a1, const OSSL_FXN *p1, const OSSL_FXN *m1,
    OSSL_FXN_MONT_CTX *in_mont1,
    const OSSL_FXN *r2, const OSSL_FXN *a2, const OSSL_FXN *p2,
    const OSSL_FXN *m2, OSSL_FXN_MONT_CTX *in_mont2)
{
    if (a1 == NULL || p1 == NULL || m1 == NULL
        || a2 == NULL || p2 == NULL || m2 == NULL)
        return 0;

    return OSSL_FXN_mod_exp_mont_x2_ctx_size_from_sizes(
        OSSL_FXN_size_limbs(r1), a1->dsize, p1->dsize, m1->dsize,
        in_mont1 == NULL ? 0 : OSSL_FXN_size_limbs(in_mont1->N),
        OSSL_FXN_size_limbs(r2), a2->dsize, p2->dsize, m2->dsize,
        in_mont2 == NULL ? 0 : OSSL_FXN_size_limbs(in_mont2->N));
}

/*
 * Arena sizing for OSSL_FXN_mod_exp_simple().
 */
size_t OSSL_FXN_mod_exp_simple_ctx_size_from_sizes(size_t r_dsize,
    size_t a_dsize, size_t p_dsize, size_t m_dsize)
{
    size_t ml = m_dsize;
    /* A zero-limb modulus is invalid; OSSL_FXN_mod_exp_simple() rejects it. */
    if (ml == 0 || ossl_fxn_totalsize(ml) == 0)
        return 0;

    size_t n_numbers = 1 + 1 + TABLE_SIZE;
    size_t own_size = OSSL_FXN_CTX_size(1, n_numbers, n_numbers * ml);

    /* Initial reduction OSSL_FXN_mod(val[0], a, m); |a| may be wider than |m|. */
    size_t mod_size = OSSL_FXN_mod_ctx_size_from_sizes(0, a_dsize, ml);

    /*
     * Loop multiply OSSL_FXN_mod_mul(rr, rr, rr|val, m): all operands are
     * ml-wide.  With equal operand widths the sizing covers both the
     * squaring (a == b) and the multiplication step, so one call covers
     * both loop steps.
     */
    size_t mul_size = OSSL_FXN_mod_mul_ctx_size_from_sizes(ml, ml, ml, ml);

    size_t nested_size = ossl_fxn_ctx_max_size(mod_size, mul_size);
    return ossl_fxn_ctx_add_size(own_size, nested_size);
}

/*
 * Arena sizing for OSSL_FXN_mod_exp_simple().
 */
size_t OSSL_FXN_mod_exp_simple_ctx_size_from_nums(const OSSL_FXN *r,
    const OSSL_FXN *a, const OSSL_FXN *p, const OSSL_FXN *m)
{
    if (a == NULL || m == NULL)
        return 0;

    return OSSL_FXN_mod_exp_simple_ctx_size_from_sizes(OSSL_FXN_size_limbs(r),
        a->dsize, OSSL_FXN_size_limbs(p), m->dsize);
}

#ifdef RECP_MUL_MOD
/**
 * Calculate the arena payload size that ossl_fxn_mod_exp_recp() needs, from
 * the operand widths alone.  Not implemented, like the operator itself.
 *
 * @param[in]   r_dsize  The width of the result, in limbs
 * @param[in]   a_dsize  The width of the base, in limbs
 * @param[in]   p_dsize  The width of the exponent, in limbs
 * @param[in]   m_dsize  The width of the modulus, in limbs
 * @returns              The arena payload size, in bytes.
 * @retval      0        always, for now.
 */
static size_t ossl_fxn_mod_exp_recp_ctx_size_from_sizes(size_t r_dsize,
    size_t a_dsize, size_t p_dsize, size_t m_dsize)
{
    /* Not implemented; see ossl_fxn_mod_exp_recp(). */
    return 0;
}

/**
 * Calculate the arena payload size that ossl_fxn_mod_exp_recp() needs.
 *
 * @param[in]   r       The result
 * @param[in]   a       The base
 * @param[in]   p       The exponent
 * @param[in]   m       The modulus
 * @returns             The arena payload size, in bytes.
 * @retval      0       always, for now; see
 *                      ossl_fxn_mod_exp_recp_ctx_size_from_sizes().
 */
static size_t ossl_fxn_mod_exp_recp_ctx_size_from_nums(const OSSL_FXN *r,
    const OSSL_FXN *a, const OSSL_FXN *p, const OSSL_FXN *m)
{
    if (a == NULL || p == NULL || m == NULL)
        return 0;

    return ossl_fxn_mod_exp_recp_ctx_size_from_sizes(OSSL_FXN_size_limbs(r),
        a->dsize, p->dsize, m->dsize);
}
#endif

/*-
 * OSSL_FXN_mod_exp_ctx_size_from_sizes() -- arena sizing for
 * OSSL_FXN_mod_exp().  Budgets the largest implemented path rather than
 * reading the modulus' parity, keeping this companion width-only (see
 * include/crypto/fxn.h); the runtime dispatcher still picks the path.  When
 * another path is wired in, add its ctx_size to the max() below.
 *
 * The over-budget is modest; limbs budgeted per path, 2048-bit modulus
 * and exponent, 64-bit limbs (ml = 32):
 *
 *      mont, asm5 (window 5)      ~1128
 *      mont, non-asm (window 6)   ~2120
 *      simple                     ~1088
 */
size_t OSSL_FXN_mod_exp_ctx_size_from_sizes(size_t r_dsize, size_t a_dsize,
    size_t p_dsize, size_t m_dsize)
{
#ifdef MONT_MUL_MOD
    return ossl_fxn_ctx_max_size(
        /* OSSL_FXN_mod_exp() calls OSSL_FXN_mod_exp_mont() with no context */
        OSSL_FXN_mod_exp_mont_ctx_size_from_sizes(r_dsize, a_dsize, p_dsize,
            m_dsize, 0),
        OSSL_FXN_mod_exp_simple_ctx_size_from_sizes(r_dsize, a_dsize, p_dsize,
            m_dsize));
#else
    return OSSL_FXN_mod_exp_simple_ctx_size_from_sizes(r_dsize, a_dsize,
        p_dsize, m_dsize);
#endif
}

size_t OSSL_FXN_mod_exp_ctx_size_from_nums(const OSSL_FXN *r, const OSSL_FXN *a,
    const OSSL_FXN *p, const OSSL_FXN *m)
{
    if (a == NULL || p == NULL || m == NULL)
        return 0;

    return OSSL_FXN_mod_exp_ctx_size_from_sizes(OSSL_FXN_size_limbs(r), a->dsize,
        p->dsize, m->dsize);
}

/*-
 * OSSL_FXN_mod_exp_simple() -- sliding-window modular exponentiation (even
 * moduli and the non-Montgomery fallback).  Public: this is the entry point
 * OSSL_FXN_mod_exp() dispatches to for even moduli.
 *
 * Not constant-time: branches on the exponent's bits; do not use for secret
 * exponents (see the leak note in OSSL_FXN_mod_exp()).  Fixed-width:
 * runs in an ml-limb accumulator |rr|, copy-truncated to |r| at the end, so
 * |r == p| is safe and |r == m| is rejected; |a| is reduced into [0, m) first.
 * OSSL_FXN is unsigned.
 */
int OSSL_FXN_mod_exp_simple(OSSL_FXN *r, const OSSL_FXN *a,
    const OSSL_FXN *p, const OSSL_FXN *m, OSSL_FXN_CTX *ctx)
{
    if (ossl_unlikely(r == NULL || a == NULL || p == NULL || m == NULL)) {
        ERR_raise(ERR_LIB_OSSL_FXN, ERR_R_PASSED_NULL_PARAMETER);
        return 0;
    }

    const void *token = OSSL_FXN_CTX_start(ctx);
    int i, j;
    int ret = 0;

    if (token == NULL)
        return 0;

    if (r == m) {
        ERR_raise(ERR_LIB_OSSL_FXN, ERR_R_PASSED_INVALID_ARGUMENT);
        goto err;
    }

    if (OSSL_FXN_is_zero(m)) {
        ERR_raise(ERR_LIB_OSSL_FXN, OSSL_FXN_R_DIV_BY_ZERO);
        goto err;
    }

    int bits = (int)OSSL_FXN_num_bits(p);
    if (bits == 0) {
        /*
         * TODO(FIXNUM): BN parity returns 1 for 0**0; mathematically
         * undefined, so consider erroring out instead.  Kept as-is until
         * existing call sites are analysed.
         */
        OSSL_FXN_clear(r);
        if (!OSSL_FXN_is_one(m)) {
            /* Set r = 1 directly; OSSL_FXN_one() would raise
             * OSSL_FXN_R_RESULT_ARG_TOO_SMALL on a zero-limb r. */
            if (r->dsize > 0)
                r->d[0] = OSSL_FXN_ULONG_C(1);
        }
        ret = 1;
        goto err;
    }

    size_t ml = (size_t)m->dsize;

    OSSL_FXN *rr = OSSL_FXN_CTX_get_limbs(ctx, token, ml);
    OSSL_FXN *d = OSSL_FXN_CTX_get_limbs(ctx, token, ml);
    if (rr == NULL || d == NULL)
        goto err;

    OSSL_FXN *val[TABLE_SIZE];

    /* Clear the val[] table so OSSL_FXN_CTX_end() never sees stale pointers. */
    for (i = 0; i < TABLE_SIZE; i++)
        val[i] = NULL;

    if ((val[0] = OSSL_FXN_CTX_get_limbs(ctx, token, ml)) == NULL)
        goto err;
    if (!OSSL_FXN_mod(val[0], a, m, ctx))
        goto err;
    if (OSSL_FXN_is_zero(val[0])) {
        OSSL_FXN_clear(r);
        ret = 1;
        goto err;
    }

    int window = OSSL_FXN_WINDOW_BITS_FOR_EXPONENT_SIZE(bits);
    if (window > 1) {
        if (!OSSL_FXN_mod_mul(d, val[0], val[0], m, ctx))
            goto err;
        j = 1 << (window - 1);
        for (i = 1; i < j; i++) {
            if ((val[i] = OSSL_FXN_CTX_get_limbs(ctx, token, ml)) == NULL)
                goto err;
            if (!OSSL_FXN_mod_mul(val[i], val[i - 1], d, m, ctx))
                goto err;
        }
    }

    int start = 1; /* skip the leading mul while the accumulator is still 1 */
    int wstart = bits - 1;
    int wend = 0;

    /* ml > 0 is guaranteed (m is non-zero), so OSSL_FXN_one() cannot fail. */
    OSSL_FXN_one(rr);

    for (;;) {
        int wvalue;

        if (OSSL_FXN_is_bit_set(p, wstart) == 0) {
            if (!start)
                if (!OSSL_FXN_mod_mul(rr, rr, rr, m, ctx))
                    goto err;
            if (wstart == 0)
                break;
            wstart--;
            continue;
        }
        /* wstart is on a set bit; scan forward to find the window end. */
        wvalue = 1;
        wend = 0;
        for (i = 1; i < window; i++) {
            if (wstart < i)
                break;
            if (OSSL_FXN_is_bit_set(p, wstart - i)) {
                wvalue <<= (i - wend);
                wvalue |= 1;
                wend = i;
            }
        }

        j = wend + 1;
        if (!start)
            for (i = 0; i < j; i++) {
                if (!OSSL_FXN_mod_mul(rr, rr, rr, m, ctx))
                    goto err;
            }

        /* wvalue will be an odd number < 2^window */
        if (!OSSL_FXN_mod_mul(rr, rr, val[wvalue >> 1], m, ctx))
            goto err;

        wstart -= wend + 1;
        start = 0;
        if (wstart < 0)
            break;
    }

    if (OSSL_FXN_copy_truncate(r, rr) == NULL)
        goto err;
    ret = 1;

err:
    OSSL_FXN_CTX_end(ctx, token);
    return ret;
}

/*-
 * OSSL_FXN_mod_exp_mont() -- Montgomery fixed-window modular exponentiation
 * (odd moduli).  Public: callers reusing a Montgomery context across
 * exponentiations with the same modulus may call directly and pass |in_mont|
 * (mirroring BN_mod_exp_mont()); NULL => build and free a temporary one.  A
 * non-NULL |in_mont| is borrowed (never freed here) and its modulus must be
 * |m|.
 *
 * Constant-time profile:
 *   - Fixed-width windows over the exponent's full allocation width; the
 *     window size and the loop iteration count depend only on |p|'s and
 *     |m|'s widths, never on their values, and there is no early exit on
 *     the exponent's value.
 *   - The precomputed powers are stored in a strided table layout and
 *     gathered with value-masked selection (every table entry is read at
 *     fixed offsets and combined with masks), so the table access pattern
 *     does not depend on the exponent's value.
 *   - Where an RSAZ kernel applies (see mod_exp_rsaz_x1()), it replaces
 *     the window loop and the table; the kernels (crypto/bn/rsaz_exp*.c)
 *     are likewise fixed-window with table access independent of the
 *     exponent's value.
 *   - What may leak: the operand widths (which set the window size, the
 *     iteration count and whether an RSAZ kernel applies) and properties
 *     of the modulus, though not its value: the m == 1 early exit (a
 *     degenerate case that never occurs in cryptographic calculations),
 *     the parity dispatch, and whether m's top bit is set, on which the
 *     mont(1) init and the RSAZ kernel choice both branch.  The latter is
 *     not public for every caller: with the secret primes of an RSA CRT,
 *     it reveals whether a prime fills its width.
 *
 * Fixed-width: OSSL_FXN_mul_mont_quick requires ml-limb, <N operands,
 * so the algorithm runs in ml-limb accumulators, copy-truncated
 * to |r| at the end (|r == p| / |r == a| safe, |r == m| rejected); |a| is
 * reduced by to_mont() itself.  OSSL_FXN is unsigned; |m| is odd by dispatch.
 */
int OSSL_FXN_mod_exp_mont(OSSL_FXN *r, const OSSL_FXN *a, const OSSL_FXN *p,
    const OSSL_FXN *m, OSSL_FXN_CTX *ctx, OSSL_FXN_MONT_CTX *in_mont)
{
    if (ossl_unlikely(r == NULL || a == NULL || p == NULL || m == NULL)) {
        ERR_raise(ERR_LIB_OSSL_FXN, ERR_R_PASSED_NULL_PARAMETER);
        return 0;
    }

    const void *token = OSSL_FXN_CTX_start(ctx);
    OSSL_FXN_MONT_CTX *mont = NULL;
    OSSL_FXN *powerfxn = NULL;
    OSSL_FXN_ULONG *powerbuf = NULL;
    size_t table_limbs = 0;
    size_t i;
    int ret = 0;

    if (token == NULL)
        return 0;

    if (r == m) {
        ERR_raise(ERR_LIB_OSSL_FXN, ERR_R_PASSED_INVALID_ARGUMENT);
        goto err;
    }

    /*
     * Defensive: dispatcher routes only odd moduli and OSSL_FXN_MONT_CTX_new()
     * rejects even ones, but diagnose explicitly.
     */
    if (m->dsize <= 0 || (m->d[0] & OSSL_FXN_ULONG_C(1)) == 0) {
        ERR_raise(ERR_LIB_OSSL_FXN, ERR_R_PASSED_INVALID_ARGUMENT);
        goto err;
    }

    /*
     * m == 1: the result is always zero.  Exited explicitly (branching on
     * the modulus is public, like the parity dispatch above) because the
     * mont(1) accumulator init below assumes N > 1; with N == 1, to_mont(1)
     * would force a reduction that the sizing model does not budget.
     */
    if (OSSL_FXN_is_one(m)) {
        OSSL_FXN_clear(r);
        ret = 1;
        goto err;
    }

    size_t ml = (size_t)m->dsize;

    /*
     * Use all bits allocated for |p| rather than scanning for the most
     * significant set bit, so the loop count does not leak whether the top
     * bits are zero.  An exponent of value zero in a non-zero-width |p|
     * therefore flows through the loop and yields 1 naturally (table entry
     * 0 holds mont(1), and multiplying by it is the identity).
     */
    size_t bits = (size_t)p->dsize * OSSL_FXN_BITS;
    if (bits == 0) {
        /*
         * TODO(FIXNUM): BN parity returns 1 for 0**0; mathematically
         * undefined, so consider erroring out instead.  Kept as-is until
         * existing call sites are analysed.
         */
        OSSL_FXN_clear(r);
        if (r->dsize > 0)
            r->d[0] = OSSL_FXN_ULONG_C(1);
        ret = 1;
        goto err;
    }

    size_t window = mod_exp_mont_ctime_window(bits, ml);
    size_t numpowers = (size_t)1 << window;
    size_t np_limbs = mod_exp_mont_asm5(window, ml) ? ml : 0;
    size_t power_limbs;

    if (!mod_exp_mont_power_limbs(&power_limbs, numpowers, ml, np_limbs)) {
        ERR_raise(ERR_LIB_OSSL_FXN, ERR_R_PASSED_INVALID_ARGUMENT);
        goto err;
    }
    table_limbs = numpowers * ml + np_limbs;

    OSSL_FXN *tmp = OSSL_FXN_CTX_get_limbs(ctx, token, ml);
    OSSL_FXN *am = OSSL_FXN_CTX_get_limbs(ctx, token, ml);

    powerfxn = OSSL_FXN_CTX_get_limbs(ctx, token, power_limbs);
    if (tmp == NULL || am == NULL || powerfxn == NULL)
        goto err;
    powerbuf = (OSSL_FXN_ULONG *)MOD_EXP_CTIME_ALIGN(powerfxn->d);
    /*
     * No memset of the table: every slot of every power is written below
     * (by bn_scatter5() on the accelerated path, by
     * mod_exp_ctime_copy_to_prebuf() on the portable path), since the
     * copied values are all ml limbs wide.
     */

    if (in_mont != NULL) {
        /* A reused context must have been built for this same modulus. */
        /*
         * TODO(FIXNUM): the width check shouldn't be necessary; a size
         * difference should generally not matter.  Reconsider if the mont
         * functions are ever made width-agnostic.
         */
        if (m->dsize != in_mont->N->dsize || OSSL_FXN_cmp(m, in_mont->N) != 0) {
            ERR_raise(ERR_LIB_OSSL_FXN, ERR_R_PASSED_INVALID_ARGUMENT);
            goto err;
        }
        mont = in_mont;
    } else {
        mont = OSSL_FXN_MONT_CTX_new(m);
        if (mont == NULL)
            goto err;
    }

#ifdef RSAZ_ENABLED
    if (mod_exp_rsaz_x1(p, m)) {
        if (!mod_exp_reduce_base(am, tmp, a, mont, ctx))
            goto err;
        if (ml == 16) {
            RSAZ_1024_mod_exp_avx2(am->d, am->d, p->d, mont->N->d,
                mont->RR->d, mont->n0[0]);
        } else if (ml == 8) {
            RSAZ_512_mod_exp(am->d, am->d, p->d, mont->N->d, mont->n0[0],
                mont->RR->d);
        } else {
            /* mod_exp_rsaz_x1() admits no other width */
            ERR_raise(ERR_LIB_OSSL_FXN, ERR_R_INTERNAL_ERROR);
            goto err;
        }
        if (OSSL_FXN_copy_truncate(r, am) == NULL)
            goto err;
        ret = 1;
        goto err;
    }
#endif

    /*
     * a^0 = mont(1) = R mod N.  When N's top bit is set, R mod N == R - N
     * (the two's complement of N); otherwise convert 1 to Montgomery form.
     * Branches on the modulus, which is public.
     */
    if (m->d[ml - 1] & OSSL_FXN_HIGH_BIT_MASK) {
        tmp->d[0] = OSSL_FXN_ULONG_C(0) - m->d[0];
        for (i = 1; i < ml; i++)
            tmp->d[i] = ~m->d[i];
    } else {
        /* ml > 0 is guaranteed, so OSSL_FXN_one() cannot fail. */
        if (!ossl_assert(OSSL_FXN_one(am)))
            goto err;
        if (!OSSL_FXN_to_mont_quick(tmp, am, mont, ctx))
            goto err;
    }

    /*
     * a^1 in Montgomery domain.  A base no wider than m is below R, so
     * OSSL_FXN_mont_reduce() reduces it without testing its value; a wider
     * one is left to to_mont(), which reduces it by division.  The choice
     * depends on the widths alone.  When a == 0 (mod m), mont(a) == 0 and
     * the fixed-window loop yields 0 for any non-zero exponent.
     */
    if (a->dsize <= m->dsize) {
        if (!OSSL_FXN_mont_reduce(am, a, mont, ctx)
            || !OSSL_FXN_to_mont_quick(am, am, mont, ctx))
            goto err;
    } else if (!OSSL_FXN_to_mont(am, a, mont, ctx)) {
        goto err;
    }

    size_t window0, wmask, wvalue;

#if defined(OPENSSL_BN_ASM_MONT5)
    /*
     * Accelerated path: |bn_mul_mont_gather5|, |bn_scatter5|, |bn_gather5|
     * and |bn_power5| implement the same fixed-window, cache-line-uniform
     * table access as the portable path below, using ideas from
     * https://eprint.iacr.org/2011/239 -- cache-timing attack
     * countermeasures, pre-computation optimization, and Almost Montgomery
     * Multiplication.
     *
     * |bn_mul_mont_gather5| and |bn_power5| implement the "almost"
     * reduction variant, so the values here may not be fully reduced.
     * They are bounded by R (i.e. they fit in |ml| limbs), not |m|.
     * Additionally, we pass these "almost" reduced inputs into
     * |bn_mul_mont|, which implements the normal reduction variant.
     * Given those inputs, |bn_mul_mont| may not give reduced
     * output, but it will still produce "almost" reduced output.
     */
    if (mod_exp_mont_asm5(window, ml)) {
        void bn_mul_mont_gather5(BN_ULONG *rp, const BN_ULONG *ap,
            const void *table, const BN_ULONG *np,
            const BN_ULONG *n0, int num, int power);
        void bn_scatter5(const BN_ULONG *inp, size_t num,
            void *table, size_t power);
        void bn_gather5(BN_ULONG *out, size_t num, void *table, size_t power);
        void bn_power5(BN_ULONG *rp, const BN_ULONG *ap,
            const void *table, const BN_ULONG *np,
            const BN_ULONG *n0, int num, int power);
        int bn_get_bits5(const BN_ULONG *ap, int off);

        OSSL_FXN_ULONG *np = powerbuf + numpowers * ml;
        int j;

        /* copy N's limbs right after the table to improve cache locality */
        for (i = 0; i < ml; i++)
            np[i] = mont->N->d[i];

        bn_scatter5(tmp->d, ml, powerbuf, 0);
        bn_scatter5(am->d, ml, powerbuf, 1);
        bn_mul_mont(tmp->d, am->d, am->d, np, mont->n0, (int)ml);
        bn_scatter5(tmp->d, ml, powerbuf, 2);

        /* same as a straight i-loop, but uses squaring for 1/2 of the ops */
        for (i = 4; i < 32; i *= 2) {
            bn_mul_mont(tmp->d, tmp->d, tmp->d, np, mont->n0, (int)ml);
            bn_scatter5(tmp->d, ml, powerbuf, i);
        }
        for (i = 3; i < 8; i += 2) {
            bn_mul_mont_gather5(tmp->d, am->d, powerbuf, np, mont->n0,
                (int)ml, (int)i - 1);
            bn_scatter5(tmp->d, ml, powerbuf, i);
            for (j = 2 * (int)i; j < 32; j *= 2) {
                bn_mul_mont(tmp->d, tmp->d, tmp->d, np, mont->n0, (int)ml);
                bn_scatter5(tmp->d, ml, powerbuf, (size_t)j);
            }
        }
        for (; i < 16; i += 2) {
            bn_mul_mont_gather5(tmp->d, am->d, powerbuf, np, mont->n0,
                (int)ml, (int)i - 1);
            bn_scatter5(tmp->d, ml, powerbuf, i);
            bn_mul_mont(tmp->d, tmp->d, tmp->d, np, mont->n0, (int)ml);
            bn_scatter5(tmp->d, ml, powerbuf, 2 * i);
        }
        for (; i < 32; i += 2) {
            bn_mul_mont_gather5(tmp->d, am->d, powerbuf, np, mont->n0,
                (int)ml, (int)i - 1);
            bn_scatter5(tmp->d, ml, powerbuf, i);
        }

        /*
         * The exponent may not have a whole number of fixed-size windows.
         * To simplify the main loop, the initial window has between 1 and
         * full-window-size bits such that what remains is always a whole
         * number of windows.
         */
        window0 = (bits - 1) % 5 + 1;
        wmask = ((size_t)1 << window0) - 1;
        bits -= window0;
        wvalue = fxn_get_bits(p, bits) & wmask;
        bn_gather5(tmp->d, ml, powerbuf, wvalue);

        /*
         * Scan the exponent one window at a time starting from the most
         * significant bits.
         */
        if (ml & 7) {
            while (bits > 0) {
                bn_mul_mont(tmp->d, tmp->d, tmp->d, np, mont->n0, (int)ml);
                bn_mul_mont(tmp->d, tmp->d, tmp->d, np, mont->n0, (int)ml);
                bn_mul_mont(tmp->d, tmp->d, tmp->d, np, mont->n0, (int)ml);
                bn_mul_mont(tmp->d, tmp->d, tmp->d, np, mont->n0, (int)ml);
                bn_mul_mont(tmp->d, tmp->d, tmp->d, np, mont->n0, (int)ml);
                bn_mul_mont_gather5(tmp->d, tmp->d, powerbuf, np, mont->n0,
                    (int)ml, bn_get_bits5(p->d, (int)(bits -= 5)));
            }
        } else {
            while (bits > 0) {
                bn_power5(tmp->d, tmp->d, powerbuf, np, mont->n0, (int)ml,
                    bn_get_bits5(p->d, (int)(bits -= 5)));
            }
        }
    } else
#endif
    {
        mod_exp_ctime_copy_to_prebuf(tmp, powerbuf, 0, numpowers);
        mod_exp_ctime_copy_to_prebuf(am, powerbuf, 1, numpowers);

        /* a^i = a^(i-1) * a for i = 2..numpowers-1 */
        if (window > 1) {
            if (!OSSL_FXN_mul_mont_quick(tmp, am, am, mont, ctx))
                goto err;
            mod_exp_ctime_copy_to_prebuf(tmp, powerbuf, 2, numpowers);
            for (i = 3; i < numpowers; i++) {
                if (!OSSL_FXN_mul_mont_quick(tmp, am, tmp, mont, ctx))
                    goto err;
                mod_exp_ctime_copy_to_prebuf(tmp, powerbuf, i, numpowers);
            }
        }

        /*
         * The exponent may not have a whole number of fixed-size windows.
         * To simplify the main loop, the initial window has between 1 and
         * full-window-size bits such that what remains is always a whole
         * number of windows.
         */
        window0 = (bits - 1) % window + 1;
        wmask = ((size_t)1 << window0) - 1;

        bits -= window0;
        wvalue = fxn_get_bits(p, bits) & wmask;

        mod_exp_ctime_copy_from_prebuf(tmp, powerbuf, wvalue, window, ml);

        wmask = ((size_t)1 << window) - 1;
        /*
         * Scan the exponent one window at a time starting from the most
         * significant bits.
         */
        while (bits > 0) {
            /* Square the result window-size times */
            for (i = 0; i < window; i++) {
                if (!OSSL_FXN_mul_mont_quick(tmp, tmp, tmp, mont, ctx))
                    goto err;
            }

            /*
             * Get a window's worth of bits from the exponent, at fixed
             * offsets, rather than testing bit by bit (each per-bit test
             * would make that bit individually vulnerable to EM-style
             * side-channel attacks).
             */
            bits -= window;
            wvalue = fxn_get_bits(p, bits) & wmask;

            /* Fetch the appropriate pre-computed power from the table */
            mod_exp_ctime_copy_from_prebuf(am, powerbuf, wvalue, window, ml);

            /* Multiply the result into the intermediate result */
            if (!OSSL_FXN_mul_mont_quick(tmp, tmp, am, mont, ctx))
                goto err;
        }
    }

    /* from_mont needs an ml-limb destination; reuse |am| and copy-truncate to |r|. */
    if (!OSSL_FXN_from_mont(am, tmp, mont, ctx))
        goto err;
    if (OSSL_FXN_copy_truncate(r, am) == NULL)
        goto err;
    ret = 1;

err:
    /* The table holds powers of a possibly secret base; cleanse it. */
    if (powerbuf != NULL)
        OPENSSL_cleanse(powerbuf, table_limbs * OSSL_FXN_BYTES);
    if (in_mont == NULL)
        OSSL_FXN_MONT_CTX_free(mont);
    OSSL_FXN_CTX_end(ctx, token);
    return ret;
}

#ifdef RSAZ_ENABLED
/**
 * Calculate  r1 = a1^p1 mod m1  and  r2 = a2^p2 mod m2  at once with the
 * dual RSAZ kernel: the body of OSSL_FXN_mod_exp_mont_x2() for operands
 * that pass mod_exp_rsaz_x2(), which the caller has checked.  The kernel
 * allows each result to alias its base, so ml-limb temporaries carry the
 * reduced bases in and the results out, and the results are copied out
 * last.
 *
 * @param[out]  r1        The first result, of any width (truncated or
 *                        zero-padded).  May alias any input but |r2|,
 *                        |m1| and |m2|.
 * @param[in]   a1        The first base, of any width.
 * @param[in]   p1        The first exponent.
 * @param[in]   m1        The first modulus.
 * @param[in]   in_mont1  A reusable Montgomery context for |m1|, or NULL
 *                        to build and free a temporary one.  When non-NULL
 *                        it is borrowed and its modulus must be |m1|.
 * @param[out]  r2        The second result, as for |r1|.  May alias any
 *                        input but |r1|, |m1| and |m2|.
 * @param[in]   a2        The second base.
 * @param[in]   p2        The second exponent.
 * @param[in]   m2        The second modulus.
 * @param[in]   in_mont2  A reusable Montgomery context for |m2|, or NULL,
 *                        as for |in_mont1|.
 * @param[in]   ctx       A context to get temporary OSSL_FXN instances
 *                        from, sized per
 *                        OSSL_FXN_mod_exp_mont_x2_ctx_size_from_sizes().
 * @returns               1 on success, 0 on error.
 */
static int mod_exp_mont_x2_rsaz(OSSL_FXN *r1, const OSSL_FXN *a1,
    const OSSL_FXN *p1, const OSSL_FXN *m1, OSSL_FXN_MONT_CTX *in_mont1,
    OSSL_FXN *r2, const OSSL_FXN *a2, const OSSL_FXN *p2, const OSSL_FXN *m2,
    OSSL_FXN_MONT_CTX *in_mont2, OSSL_FXN_CTX *ctx)
{
    const void *token = OSSL_FXN_CTX_start(ctx);
    OSSL_FXN_MONT_CTX *mont1 = in_mont1, *mont2 = in_mont2;
    OSSL_FXN *b1, *b2, *tmp;
    size_t ml = (size_t)m1->dsize;
    int ret = 0;

    if (token == NULL)
        return 0;

    if (r1 == r2 || r1 == m1 || r1 == m2 || r2 == m1 || r2 == m2) {
        ERR_raise(ERR_LIB_OSSL_FXN, ERR_R_PASSED_INVALID_ARGUMENT);
        goto err;
    }

    b1 = OSSL_FXN_CTX_get_limbs(ctx, token, ml);
    b2 = OSSL_FXN_CTX_get_limbs(ctx, token, ml);
    tmp = OSSL_FXN_CTX_get_limbs(ctx, token, ml);
    if (b1 == NULL || b2 == NULL || tmp == NULL)
        goto err;

    /* As in OSSL_FXN_mod_exp_mont(), a borrowed context must be for |m|. */
    if (in_mont1 != NULL) {
        if (m1->dsize != in_mont1->N->dsize
            || OSSL_FXN_cmp(m1, in_mont1->N) != 0) {
            ERR_raise(ERR_LIB_OSSL_FXN, ERR_R_PASSED_INVALID_ARGUMENT);
            goto err;
        }
    } else if ((mont1 = OSSL_FXN_MONT_CTX_new(m1)) == NULL) {
        goto err;
    }
    if (in_mont2 != NULL) {
        if (m2->dsize != in_mont2->N->dsize
            || OSSL_FXN_cmp(m2, in_mont2->N) != 0) {
            ERR_raise(ERR_LIB_OSSL_FXN, ERR_R_PASSED_INVALID_ARGUMENT);
            goto err;
        }
    } else if ((mont2 = OSSL_FXN_MONT_CTX_new(m2)) == NULL) {
        goto err;
    }

    if (!mod_exp_reduce_base(b1, tmp, a1, mont1, ctx)
        || !mod_exp_reduce_base(b2, tmp, a2, mont2, ctx)
        || !ossl_rsaz_mod_exp_avx512_x2(b1->d, b1->d, p1->d, mont1->N->d,
            mont1->RR->d, mont1->n0[0],
            b2->d, b2->d, p2->d, mont2->N->d,
            mont2->RR->d, mont2->n0[0],
            (int)(ml * OSSL_FXN_BITS))
        || OSSL_FXN_copy_truncate(r1, b1) == NULL
        || OSSL_FXN_copy_truncate(r2, b2) == NULL)
        goto err;
    ret = 1;

err:
    if (in_mont1 == NULL)
        OSSL_FXN_MONT_CTX_free(mont1);
    if (in_mont2 == NULL)
        OSSL_FXN_MONT_CTX_free(mont2);
    OSSL_FXN_CTX_end(ctx, token);
    return ret;
}
#endif

/*-
 * OSSL_FXN_mod_exp_mont_x2() -- two independent Montgomery exponentiations,
 * the counterpart of BN_mod_exp_mont_consttime_x2().  Where the dual RSAZ
 * kernel applies (equal moduli widths of 1024, 1536 or 2048 bits, full-width
 * exponents, AVX512_IFMA or AVX-IFMA), it computes both at once, which is
 * what an RSA CRT private-key operation needs; otherwise this is
 * OSSL_FXN_mod_exp_mont() twice.
 *
 * Constant-time profile: as for OSSL_FXN_mod_exp_mont().  The path
 * selection depends on the operand widths, the moduli's top bits and the
 * processor only, so, as there, whether each modulus fills its width may
 * leak.
 */
int OSSL_FXN_mod_exp_mont_x2(OSSL_FXN *r1, const OSSL_FXN *a1,
    const OSSL_FXN *p1, const OSSL_FXN *m1, OSSL_FXN_MONT_CTX *in_mont1,
    OSSL_FXN *r2, const OSSL_FXN *a2, const OSSL_FXN *p2, const OSSL_FXN *m2,
    OSSL_FXN_MONT_CTX *in_mont2, OSSL_FXN_CTX *ctx)
{
    if (ossl_unlikely(r1 == NULL || a1 == NULL || p1 == NULL || m1 == NULL
            || r2 == NULL || a2 == NULL || p2 == NULL || m2 == NULL)) {
        ERR_raise(ERR_LIB_OSSL_FXN, ERR_R_PASSED_NULL_PARAMETER);
        return 0;
    }

#ifdef RSAZ_ENABLED
    if (mod_exp_rsaz_x2(p1, m1, p2, m2))
        return mod_exp_mont_x2_rsaz(r1, a1, p1, m1, in_mont1,
            r2, a2, p2, m2, in_mont2, ctx);
#endif

    return OSSL_FXN_mod_exp_mont(r1, a1, p1, m1, ctx, in_mont1)
        && OSSL_FXN_mod_exp_mont(r2, a2, p2, m2, ctx, in_mont2);
}

/*-
 * OSSL_FXN_mod_exp() -- dispatcher.
 *
 * Pick among Montgomery (odd modulus), reciprocal-based (even modulus),
 * and a simple fallback, gated by the MONT_MUL_MOD / RECP_MUL_MOD
 * preprocessor symbols.
 */
#ifdef RECP_MUL_MOD
static int ossl_fxn_mod_exp_recp(OSSL_FXN *r, const OSSL_FXN *a, const OSSL_FXN *p,
    const OSSL_FXN *m, OSSL_FXN_CTX *ctx)
{
    ERR_raise(ERR_LIB_OSSL_FXN, ERR_R_SHOULD_NOT_HAVE_BEEN_CALLED);
    return 0;
}
#endif

int OSSL_FXN_mod_exp(OSSL_FXN *r, const OSSL_FXN *a, const OSSL_FXN *p,
    const OSSL_FXN *m, OSSL_FXN_CTX *ctx)
{
    if (ossl_unlikely(r == NULL || a == NULL || p == NULL || m == NULL)) {
        ERR_raise(ERR_LIB_OSSL_FXN, ERR_R_PASSED_NULL_PARAMETER);
        return 0;
    }

#ifdef MONT_MUL_MOD
    if (m->dsize > 0 && (m->d[0] & OSSL_FXN_ULONG_C(1))) {
        return OSSL_FXN_mod_exp_mont(r, a, p, m, ctx, NULL);
    } else
#endif
#ifdef RECP_MUL_MOD
    {
        return ossl_fxn_mod_exp_recp(r, a, p, m, ctx);
    }
#else
    {
        return OSSL_FXN_mod_exp_simple(r, a, p, m, ctx);
    }
#endif
}
