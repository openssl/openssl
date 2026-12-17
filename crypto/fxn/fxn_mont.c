/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

/*
 * Details about Montgomery multiplication algorithms can be found at
 * http://security.ece.orst.edu/publications.html, e.g.
 * http://security.ece.orst.edu/koc/papers/j37acmon.pdf and
 * sections 3.8 and 4.2 in http://security.ece.orst.edu/koc/papers/r01rsasw.pdf
 */

#include "crypto/fxn.h"
#include "crypto/fxnerr.h"
#include "internal/safe_math.h"
#include "fxn_local.h"
#include "../bn/bn_local.h"
#include <openssl/crypto.h>
#include <openssl/err.h>

OSSL_SAFE_MATH_ADDU(size_t, size_t, OSSL_SAFE_MATH_MAXU(size_t))
OSSL_SAFE_MATH_MULU(size_t, size_t, OSSL_SAFE_MATH_MAXU(size_t))
OSSL_SAFE_MATH_MULS(int, int, OSSL_SAFE_MATH_MINS(int), OSSL_SAFE_MATH_MAXS(int))

/**
 * Calculate the arena payload size that mont_set_rr() needs.
 *
 * @param[in]   mod_dsize  The width of the modulus, in limbs
 * @returns                The arena payload size, in bytes.
 * @retval      0          on arithmetic overflow or invalid input.
 */
static size_t mont_set_rr_ctx_size(size_t mod_dsize)
{
    /* The numerator 2^(2 * ri) needs one limb above 2 * mod_dsize */
    size_t nl = 2 * mod_dsize + 1;

    if (mod_dsize == 0 || nl < mod_dsize)
        return 0;
    return ossl_fxn_ctx_add_size(OSSL_FXN_CTX_size(1, 1, nl),
        OSSL_FXN_mod_ctx_size_from_sizes(mod_dsize, nl, mod_dsize));
}

/**
 * Compute RR = 2^(2 * ri) mod N for a Montgomery context, by one division.
 *
 * @param[out]  RR    The result, at @p mod's width.
 * @param[in]   mod   The modulus, greater than 1.
 * @param[in]   ri    The Montgomery radix exponent: the width of @p mod in
 *                    bits.
 * @param[in]   ctx   A context to get temporary OSSL_FXN instances from,
 *                    sized with mont_set_rr_ctx_size().
 * @returns           1 on success, 0 on error.
 *
 * @note The division branches only on the number of significant limbs of
 *       @p mod and on the bit length of its top limb, as BN_div() does for
 *       BN_MONT_CTX_set(); nothing else depends on the value of @p mod.
 */
static int mont_set_rr(OSSL_FXN *RR, const OSSL_FXN *mod, size_t ri,
    OSSL_FXN_CTX *ctx)
{
    const void *token = OSSL_FXN_CTX_start(ctx);
    OSSL_FXN *num;
    int ret;

    if (token == NULL)
        return 0;
    /* Arena numbers come zeroed, so setting one bit makes 2^(2 * ri) */
    num = OSSL_FXN_CTX_get_limbs(ctx, token, 2 * mod->dsize + 1);
    ret = num != NULL
        && OSSL_FXN_set_bit(num, 2 * ri)
        && OSSL_FXN_mod(RR, num, mod, ctx);
    if (!OSSL_FXN_CTX_end(ctx, token))
        ret = 0;
    return ret;
}

/*-
 * Precompute the Montgomery context (N, n0, RR) for a modulus.
 *
 * The modulus may be secret, as an RSA prime or a prime candidate is, so the
 * setup must not branch on its value beyond what the Montgomery arithmetic
 * itself reveals.
 *
 * Constant-time profile:
 *   - The parity guard (mod->d[0] & 1) and the mod_len <= 1 early return
 *     branch on the value; both only reject or short-cut invalid moduli.
 *   - n0 comes from a fixed 6 iterations of Hensel lifting on the low
 *     word(s) of mod: constant time.
 *   - RR comes from one OSSL_FXN_mod() of 2^(2 * ri) by mod, which branches
 *     only on mod's significant limb count and the bit length of its top
 *     limb (the normalising shift): both public for a modulus of a known
 *     size.  The quotient digit estimation is the same as BN_div()'s.
 *   - The division needs scratch, so a temporary OSSL_FXN_CTX is allocated
 *     here, in secure memory when mod is.
 */
OSSL_FXN_MONT_CTX *OSSL_FXN_MONT_CTX_new(const OSSL_FXN *mod)
{
    size_t i;
    int err = 0;

    if (ossl_unlikely(mod == NULL)) {
        ERR_raise(ERR_LIB_OSSL_FXN, ERR_R_PASSED_NULL_PARAMETER);
        return NULL;
    }
    if (mod->dsize <= 0 || (mod->d[0] & OSSL_FXN_ULONG_C(1)) == 0) {
        ERR_raise(ERR_LIB_OSSL_FXN, ERR_R_PASSED_INVALID_ARGUMENT);
        return NULL;
    }

    size_t mod_size = safe_mul_size_t(mod->dsize, sizeof(OSSL_FXN_ULONG), &err);
    mod_size = safe_add_size_t(mod_size, sizeof(OSSL_FXN), &err);
    size_t ctx_size = safe_mul_size_t(2, mod_size, &err);
    ctx_size = safe_add_size_t(ctx_size, sizeof(OSSL_FXN_MONT_CTX), &err);
    int ri = safe_mul_int(mod->dsize, OSSL_FXN_BITS, &err);
    if (err) {
        ERR_raise(ERR_LIB_OSSL_FXN, OSSL_FXN_R_OVERFLOW);
        return NULL;
    }
    OSSL_FXN_MONT_CTX *ctx;
    if (mod->is_securely_allocated)
        ctx = OPENSSL_secure_zalloc(ctx_size);
    else
        ctx = OPENSSL_zalloc(ctx_size);
    if (ctx == NULL)
        return NULL;
    ctx->is_securely_allocated = mod->is_securely_allocated;

    /*
     * OSSL_FXN embeds a flexible array member of type OSSL_FXN_ULONG, so its
     * alignment is at least alignof(OSSL_FXN_ULONG) and sizeof(OSSL_FXN) is
     * therefore a multiple of sizeof(OSSL_FXN_ULONG).
     * Hence mod_size is an exact multiple of sizeof(OSSL_FXN_ULONG),
     * so the RR offset below (mod_size / sizeof(OSSL_FXN_ULONG)) divides evenly
     * and the N and RR sub-blocks never overlap.
     */
    OSSL_FXN *N = (OSSL_FXN *)ctx->memory;
    OSSL_FXN *RR = (OSSL_FXN *)(ctx->memory + mod_size / sizeof(OSSL_FXN_ULONG));
    N->dsize = RR->dsize = mod->dsize;
    ctx->N = N;
    ctx->RR = RR;

    ctx->ri = ri;

    uint64_t tmod; /* The lower 64 bits of the modulus */
    if (ossl_unlikely(mod->dsize == 1))
        tmod = mod->d[0];
    else
#if OSSL_FXN_BYTES == 4
        tmod = (uint64_t)mod->d[1] << 32 | (uint64_t)mod->d[0];
#elif OSSL_FXN_BYTES == 8
        tmod = mod->d[0];
#else
#error "OpenSSL doesn't support large numbers on this platform"
#endif

    /* Solve the equation tmod * n0 = -1 (mod 2^64) using Hensel's lifting */
    uint64_t inv = 1;
    for (i = 0; i < 6; i++)
        inv *= 2 - tmod * inv;
#if OSSL_FXN_BYTES == 4
    inv = 0 - inv;
    ctx->n0[0] = (OSSL_FXN_ULONG)(inv & 0xFFFFFFFF);
    ctx->n0[1] = (OSSL_FXN_ULONG)(inv >> 32);
#elif OSSL_FXN_BYTES == 8
    ctx->n0[0] = 0 - inv;
    ctx->n0[1] = 0;
#else
#error "OpenSSL doesn't support large numbers on this platform"
#endif

    /*
     * There is no need to use safe_mul_size_t() here,
     * the absence of overflow was checked when calculating mod_size.
     */
    memcpy(N->d, mod->d, mod->dsize * sizeof(OSSL_FXN_ULONG));

    size_t mod_len = OSSL_FXN_num_bits(mod);
    if (ossl_unlikely(mod_len <= 1))
        return ctx;

    size_t fxn_size = mont_set_rr_ctx_size(mod->dsize);
    OSSL_FXN_CTX *fxn_ctx = mod->is_securely_allocated
        ? OSSL_FXN_CTX_secure_new_size(NULL, fxn_size)
        : OSSL_FXN_CTX_new_size(NULL, fxn_size);

    if (fxn_ctx == NULL || !mont_set_rr(RR, mod, (size_t)ctx->ri, fxn_ctx)) {
        OSSL_FXN_CTX_free(fxn_ctx);
        OSSL_FXN_MONT_CTX_free(ctx);
        return NULL;
    }
    OSSL_FXN_CTX_free(fxn_ctx);

    return ctx;
}

/*
 * Thread-safe lazy initialization of a shared Montgomery context cache.
 * The context construction runs outside the lock, so concurrent lazy
 * inits on the same slot duplicate the work rather than serialize on it;
 * the loser of the publication race discards its context and returns the
 * winner's.
 *
 * Constant-time profile:
 *   - The control flow branches on the cache state (*pmont == NULL or
 *     not) and on lock acquisition, not on the modulus value.
 *   - What leaks: whether the cache was already populated, and the leak
 *     profile of OSSL_FXN_MONT_CTX_new() when a new context is built
 *     (essentially the modulus value, which is expected to be public).
 */
OSSL_FXN_MONT_CTX *OSSL_FXN_MONT_CTX_set_locked(OSSL_FXN_MONT_CTX **pmont,
    CRYPTO_RWLOCK *lock, const OSSL_FXN *mod)
{
    OSSL_FXN_MONT_CTX *ret = NULL, *newctx = NULL;
    int lock_failed = 0;

    if (ossl_unlikely(pmont == NULL || mod == NULL)) {
        ERR_raise(ERR_LIB_OSSL_FXN, ERR_R_PASSED_NULL_PARAMETER);
        return NULL;
    }

    if (!CRYPTO_atomic_load_ptr((void **)pmont, (void **)&ret, lock))
        return NULL;
    if (ret != NULL)
        return ret;

    newctx = OSSL_FXN_MONT_CTX_new(mod);
    if (newctx == NULL)
        return NULL;

    /*
     * The compare-and-set publication, after the local work is done.  If
     * the exchange fails, |ret| receives the winning context and the loser
     * |newctx| is discarded; if it failed because of the lock, there is no
     * winner and NULL is returned.
     */
    if (CRYPTO_atomic_cmp_exch_ptr((void **)pmont, (void **)&ret, newctx,
            lock, &lock_failed)) {
        ret = newctx;
    } else {
        OSSL_FXN_MONT_CTX_free(newctx);
        if (lock_failed)
            ret = NULL;
    }
    return ret;
}

/*
 * Free a Montgomery context.
 *
 * Constant-time profile:
 *   - There is no value-dependent control flow. The branch on
 *     is_securely_allocated is on the allocation strategy, not on anything
 *     derived from N.
 *   - What leaks: nothing about the modulus value.  The only value-dependent
 *     timing is that OPENSSL_secure_clear_free() zeroizes ctx_size bytes, so
 *     the free's duration scales with the buffer size -- a function of the
 *     public width N->dsize (read from the field, not computed from the limb
 *     values).  No limb value is inspected.
 */
void OSSL_FXN_MONT_CTX_free(OSSL_FXN_MONT_CTX *ctx)
{
    if (ctx == NULL)
        return;

    if (ctx->is_securely_allocated) {
        size_t mod_size = sizeof(OSSL_FXN) + ctx->N->dsize * sizeof(OSSL_FXN_ULONG);
        size_t ctx_size = sizeof(OSSL_FXN_MONT_CTX) + 2 * mod_size;
        OPENSSL_secure_clear_free(ctx, ctx_size);
    } else {
        OPENSSL_free(ctx);
    }
}

/*
 * Duplicate a Montgomery context.
 *
 * Constant-time profile:
 *   - There is no value-dependent control flow.
 *   - What leaks: nothing about the modulus value. The only value-dependent
 *     timing is that memcpy copies ctx_size bytes, so the duration scales with
 *     the buffer size -- a function of the public width N->dsize. The bytes
 *     are copied regardless of the limb values, so the modulus value does not
 *     leak.
 */
OSSL_FXN_MONT_CTX *OSSL_FXN_MONT_CTX_dup(OSSL_FXN_MONT_CTX *ctx)
{
    if (ctx == NULL)
        return NULL;
    size_t mod_size = sizeof(OSSL_FXN) + ctx->N->dsize * sizeof(OSSL_FXN_ULONG);
    size_t ctx_size = sizeof(OSSL_FXN_MONT_CTX) + 2 * mod_size;
    OSSL_FXN_MONT_CTX *ret;
    if (ctx->is_securely_allocated)
        ret = OPENSSL_secure_malloc(ctx_size);
    else
        ret = OPENSSL_malloc(ctx_size);
    if (ret == NULL)
        return NULL;
    memcpy(ret, ctx, ctx_size);
    ret->N = (OSSL_FXN *)ret->memory;
    ret->RR = (OSSL_FXN *)(ret->memory + mod_size / sizeof(OSSL_FXN_ULONG));
    return ret;
}

const OSSL_FXN *OSSL_FXN_MONT_CTX_get0_modulus(const OSSL_FXN_MONT_CTX *mont)
{
    if (ossl_unlikely(mont == NULL)) {
        ERR_raise(ERR_LIB_OSSL_FXN, ERR_R_PASSED_NULL_PARAMETER);
        return NULL;
    }
    return mont->N;
}

/*
 * Arena payload size needed by OSSL_FXN_mul_mont_quick().
 *
 * Constant-time profile:
 *   - What leaks: nothing.  The function is straight-line and inspects no
 *     limb values; N->dsize is a public width and the returned size is the
 *     function's declared output, not a side channel.
 */
size_t OSSL_FXN_mul_mont_quick_ctx_size_from_sizes(size_t r_dsize,
    size_t a_dsize, size_t b_dsize, size_t n_dsize)
{
    size_t limbs;
    int err = 0;

    limbs = safe_add_size_t(n_dsize, 2, &err);
    return err == 0 ? OSSL_FXN_CTX_size(1, 1, limbs) : 0;
}

size_t OSSL_FXN_mul_mont_quick_ctx_size_from_nums(OSSL_FXN *r, const OSSL_FXN *a,
    const OSSL_FXN *b, OSSL_FXN_MONT_CTX *mont)
{
    if (mont == NULL)
        return 0;

    return OSSL_FXN_mul_mont_quick_ctx_size_from_sizes(OSSL_FXN_size_limbs(r),
        OSSL_FXN_size_limbs(a), OSSL_FXN_size_limbs(b), mont->N->dsize);
}

/*
 * Montgomery multiplication r = (a*b)/(2^mont->ri) mod mont->N.
 * r, a, b, and mont->N must be of the same size,
 * a and b must be less than mont->N.
 *
 * Constant-time profile:
 *   - A masked conditional select is used: the final reduction
 *     is an unconditional bn_sub_words() followed by the masked select
 *     r->d[i] = (carry & T->d[i]) | (~carry & r->d[i]), so whether the
 *     subtraction was actually needed does not leak.  The CIOS loop rotates
 *     nothing by value; its carries propagate branchlessly.
 *   - What leaks: only public widths -- the limb count len drives the loop
 *     trip counts, the buffer size, and the len > 1 test that selects the
 *     bn_mul_mont() assembly path.  No branch or memory access depends on the
 *     values of a, b, N, n0, or the intermediate T.
 *   - The primitives used (bn_mul_add_words, bn_sub_words) scan all len limbs
 *     regardless of value, and the OPENSSL_BN_ASM_MONT path (bn_mul_mont) is
 *     likewise constant-time in the operand values.
 */
int OSSL_FXN_mul_mont_quick(OSSL_FXN *r, const OSSL_FXN *a, const OSSL_FXN *b,
    OSSL_FXN_MONT_CTX *mont, OSSL_FXN_CTX *ctx)
{
    if (ossl_unlikely(r == NULL || a == NULL || b == NULL || mont == NULL)) {
        ERR_raise(ERR_LIB_OSSL_FXN, ERR_R_PASSED_NULL_PARAMETER);
        return 0;
    }

    OSSL_FXN_ULONG m, carry = 0;
    int i, j, ret = 0;
    int len = mont->N->dsize;
    if (!ossl_assert(r->dsize == len) || !ossl_assert(a->dsize == len)
        || !ossl_assert(b->dsize == len)) {
        ERR_raise(ERR_LIB_OSSL_FXN, ERR_R_PASSED_INVALID_ARGUMENT);
        return 0;
    }

#if defined(OPENSSL_BN_ASM_MONT)
    if (len > 1 && len <= BN_SOFT_LIMIT)
        if (bn_mul_mont(r->d, a->d, b->d, mont->N->d, mont->n0, len) != 0)
            return 1;
#endif

    const void *token = OSSL_FXN_CTX_start(ctx);
    if (token == NULL)
        return 0;

    OSSL_FXN *T = OSSL_FXN_CTX_get_limbs(ctx, token, (size_t)len + 2);
    if (T == NULL)
        goto end;
    OSSL_FXN_clear(T);

    /*
     * CIOS Montgomery multiplication.  T->d[len] and T->d[len + 1] are two
     * guard words; the carries into them are propagated without any
     * data-dependent branch (each "(T->d[len] < carry)" test evaluates to 0/1
     * and only ever feeds arithmetic), following the style of
     * bn_from_montgomery_word().
     */
    for (i = 0; i < len; i++) {
        carry = bn_mul_add_words(T->d, a->d, len, b->d[i]);
        T->d[len] += carry;
        T->d[len + 1] += (T->d[len] < carry);
        m = T->d[0] * mont->n0[0];
        carry = bn_mul_add_words(T->d, mont->N->d, len, m);
        T->d[len] += carry;
        T->d[len + 1] += (T->d[len] < carry);
        for (j = 0; j <= len; j++)
            T->d[j] = T->d[j + 1];
        T->d[len + 1] = 0;
    }

    /*
     * With a, b < N the reduction guarantees the accumulated value is < 2N.
     * Since N occupies len limbs (N < 2^(len * OSSL_FXN_BITS2)), a value < 2N
     * needs at most one extra bit beyond len limbs, so the result is held in
     * T->d[0 .. len - 1] with a carry of 0 or 1 in T->d[len] (T->d[len + 1] is
     * already 0).  Reduce it into [0, N) with an unconditional subtraction and
     * a constant-time masked select, exactly as bn_from_montgomery_word() does,
     * so that whether or not the subtraction was needed does not leak.
     */
    carry = T->d[len];
    carry -= bn_sub_words(r->d, T->d, mont->N->d, len);
    /*
     * carry is now all-ones if the subtraction was not needed, or zero if it
     * was; it cannot be 1.  Use it directly as a select mask.
     */
    for (i = 0; i < len; i++)
        r->d[i] = (carry & T->d[i]) | (~carry & r->d[i]);

    ret = 1;
end:
    OSSL_FXN_CTX_end(ctx, token);
    return ret;
}

/*
 * Arena payload size needed by OSSL_FXN_mul_mont().
 *
 * The runtime canonicalises each operand into [0, N) when needed, a test
 * that branches on operand values.  Sizing inspects widths only, so the
 * canonicalisation scratch numbers and their OSSL_FXN_mod frames are
 * budgeted unconditionally; the arena may therefore be slightly larger
 * than a particular call needs.
 *
 * Constant-time profile:
 *   - This function is constant-time.  It branches only on public widths
 *     (operand dsize vs the modulus width), and the returned size depends
 *     on widths alone.
 */
size_t OSSL_FXN_mul_mont_ctx_size_from_sizes(size_t r_dsize, size_t a_dsize,
    size_t b_dsize, size_t n_dsize)
{
    /* a and b each get a canonicalisation budget; see above. */
    size_t num = 2;
    size_t limbs, own_size, nested_size;
    int err = 0;

    /* An absent |r| (r_dsize == 0) needs no result temporary. */
    if (r_dsize != 0 && r_dsize != n_dsize)
        num++;

    limbs = safe_mul_size_t(num, n_dsize, &err);
    if (err != 0)
        return 0;
    own_size = OSSL_FXN_CTX_size(1, num, limbs);
    nested_size = ossl_fxn_ctx_max_size(
        ossl_fxn_ctx_max_size(
            OSSL_FXN_mod_ctx_size_from_sizes(0, a_dsize, n_dsize),
            OSSL_FXN_mod_ctx_size_from_sizes(0, b_dsize, n_dsize)),
        OSSL_FXN_mul_mont_quick_ctx_size_from_sizes(0, 0, 0, n_dsize));

    return ossl_fxn_ctx_add_size(own_size, nested_size);
}

size_t OSSL_FXN_mul_mont_ctx_size_from_nums(OSSL_FXN *r, const OSSL_FXN *a,
    const OSSL_FXN *b, OSSL_FXN_MONT_CTX *mont)
{
    if (a == NULL || b == NULL || mont == NULL)
        return 0;

    return OSSL_FXN_mul_mont_ctx_size_from_sizes(OSSL_FXN_size_limbs(r),
        a->dsize, b->dsize, mont->N->dsize);
}

/*
 * Montgomery multiplication that first canonicalises a and b into [0, N).
 *
 * This function is NOT constant-time when operands need canonicalising
 * (see below); the constant-time core is OSSL_FXN_mul_mont_quick().
 *
 * Constant-time profile:
 *   - What leaks: whether each operand is already reduced -- the
 *     a->dsize != len || OSSL_FXN_cmp(a, N) >= 0 test (and the same for b)
 *     selects whether the operand is first reduced with OSSL_FXN_mod.  When
 *     that branch is taken, OSSL_FXN_mod / OSSL_FXN_div scans the denominator
 *     N's significant limbs and is NOT constant-time, leaking N and the
 *     operand.  For already-reduced, correctly-sized inputs the branch is not
 *     taken, the only value-dependent work is the constant-time OSSL_FXN_cmp,
 *     and the rest reduces to the constant-time mul_mont_quick.
 *   - The primitives used branch only on public widths, except OSSL_FXN_cmp
 *     (a value comparison) and OSSL_FXN_mod / OSSL_FXN_div (scans the
 *     denominator's significant limbs; see OSSL_FXN_div).
 */
int OSSL_FXN_mul_mont(OSSL_FXN *r, const OSSL_FXN *a, const OSSL_FXN *b,
    OSSL_FXN_MONT_CTX *mont, OSSL_FXN_CTX *ctx)
{
    if (ossl_unlikely(r == NULL || a == NULL || b == NULL || mont == NULL)) {
        ERR_raise(ERR_LIB_OSSL_FXN, ERR_R_PASSED_NULL_PARAMETER);
        return 0;
    }

    int len = mont->N->dsize;
    const OSSL_FXN *aa = a;
    const OSSL_FXN *bb = b;
    OSSL_FXN *rr = r;
    OSSL_FXN *tmp;
    int ret = 0;

    const void *token = OSSL_FXN_CTX_start(ctx);
    if (token == NULL)
        return 0;

    if (a->dsize != len || OSSL_FXN_cmp(a, mont->N) >= 0) {
        tmp = OSSL_FXN_CTX_get_limbs(ctx, token, len);
        if (tmp == NULL)
            goto end;
        if (OSSL_FXN_mod(tmp, a, mont->N, ctx) == 0)
            goto end;
        aa = tmp;
    }

    if (b->dsize != len || OSSL_FXN_cmp(b, mont->N) >= 0) {
        tmp = OSSL_FXN_CTX_get_limbs(ctx, token, len);
        if (tmp == NULL)
            goto end;
        if (OSSL_FXN_mod(tmp, b, mont->N, ctx) == 0)
            goto end;
        bb = tmp;
    }

    if (r->dsize != len) {
        rr = OSSL_FXN_CTX_get_limbs(ctx, token, len);
        if (rr == NULL)
            goto end;
    }

    ret = OSSL_FXN_mul_mont_quick(rr, aa, bb, mont, ctx);

    if (r != rr)
        ret &= (OSSL_FXN_copy_truncate(r, rr) != NULL);

end:
    OSSL_FXN_CTX_end(ctx, token);
    return ret;
}

/*
 * Arena payload size needed by OSSL_FXN_to_mont().
 *
 * The runtime canonicalises a into [0, N) when needed, a test that
 * branches on the operand value.  Sizing inspects widths only, so the
 * canonicalisation scratch number and its OSSL_FXN_mod frame are budgeted
 * unconditionally; the arena may therefore be slightly larger than a
 * particular call needs.
 *
 * Constant-time profile:
 *   - This function is constant-time.  It branches only on public widths
 *     (operand dsize vs the modulus width), and the returned size depends
 *     on widths alone.
 */
size_t OSSL_FXN_to_mont_ctx_size_from_sizes(size_t r_dsize, size_t a_dsize,
    size_t n_dsize)
{
    /* a gets a canonicalisation budget; see above. */
    size_t num = 1;
    size_t limbs, own_size, nested_size;
    int err = 0;

    if (r_dsize != 0 && r_dsize != n_dsize)
        num++;

    limbs = safe_mul_size_t(num, n_dsize, &err);
    if (err != 0)
        return 0;
    own_size = OSSL_FXN_CTX_size(1, num, limbs);
    nested_size = ossl_fxn_ctx_max_size(
        OSSL_FXN_mod_ctx_size_from_sizes(0, a_dsize, n_dsize),
        OSSL_FXN_mul_mont_quick_ctx_size_from_sizes(0, 0, 0, n_dsize));

    return ossl_fxn_ctx_add_size(own_size, nested_size);
}

size_t OSSL_FXN_to_mont_ctx_size_from_nums(OSSL_FXN *r, const OSSL_FXN *a,
    OSSL_FXN_MONT_CTX *mont)
{
    if (a == NULL || mont == NULL)
        return 0;

    return OSSL_FXN_to_mont_ctx_size_from_sizes(OSSL_FXN_size_limbs(r), a->dsize,
        mont->N->dsize);
}

/*
 * Convert a into Montgomery form: r = a * R mod N, via mul_mont(a, RR).
 *
 * This function is NOT constant-time when an operand needs canonicalising,
 * since it inherits the OSSL_FXN_mul_mont profile below.
 *
 * Constant-time profile:
 *   - What leaks: this forwards to OSSL_FXN_mul_mont(r, a, mont->RR), so it
 *     inherits that profile -- the canonicalisation test on a may invoke the
 *     non-constant-time OSSL_FXN_mod (leaking a and N).  RR is precomputed and
 *     already reduced, so its own test never triggers a reduction.  The
 *     r->dsize != N->dsize condition check is on public widths.
 *   - See OSSL_FXN_mul_mont for the primitives' constant-time behaviour.
 */
int OSSL_FXN_to_mont(OSSL_FXN *r, const OSSL_FXN *a,
    OSSL_FXN_MONT_CTX *mont, OSSL_FXN_CTX *ctx)
{
    if (ossl_unlikely(r == NULL || a == NULL || mont == NULL)) {
        ERR_raise(ERR_LIB_OSSL_FXN, ERR_R_PASSED_NULL_PARAMETER);
        return 0;
    }
    if (ossl_unlikely(r->dsize != mont->N->dsize)) {
        ERR_raise(ERR_LIB_OSSL_FXN, ERR_R_PASSED_INVALID_ARGUMENT);
        return 0;
    }
    return OSSL_FXN_mul_mont(r, a, mont->RR, mont, ctx);
}

/*
 * Arena payload size needed by OSSL_FXN_to_mont_quick().
 *
 * Constant-time profile:
 *   - This function is constant-time; it depends on the public modulus
 *     width only.
 */
size_t OSSL_FXN_to_mont_quick_ctx_size_from_sizes(size_t r_dsize,
    size_t a_dsize, size_t n_dsize)
{
    return OSSL_FXN_mul_mont_quick_ctx_size_from_sizes(r_dsize, a_dsize, 0,
        n_dsize);
}

size_t OSSL_FXN_to_mont_quick_ctx_size_from_nums(OSSL_FXN *r, const OSSL_FXN *a,
    OSSL_FXN_MONT_CTX *mont)
{
    if (mont == NULL)
        return 0;

    return OSSL_FXN_to_mont_quick_ctx_size_from_sizes(OSSL_FXN_size_limbs(r),
        OSSL_FXN_size_limbs(a), mont->N->dsize);
}

/*
 * Convert a into Montgomery form: r = a * R mod N, as
 * OSSL_FXN_mul_mont_quick(a, RR).  r and a must have the width of N, and a
 * must be less than N.
 *
 * Constant-time profile:
 *   - What leaks: only public widths.  Unlike OSSL_FXN_to_mont() there is no
 *     canonicalisation test on a; the profile is that of
 *     OSSL_FXN_mul_mont_quick().
 */
int OSSL_FXN_to_mont_quick(OSSL_FXN *r, const OSSL_FXN *a,
    OSSL_FXN_MONT_CTX *mont, OSSL_FXN_CTX *ctx)
{
    if (ossl_unlikely(r == NULL || a == NULL || mont == NULL)) {
        ERR_raise(ERR_LIB_OSSL_FXN, ERR_R_PASSED_NULL_PARAMETER);
        return 0;
    }
    return OSSL_FXN_mul_mont_quick(r, a, mont->RR, mont, ctx);
}

/*
 * Arena payload size needed by OSSL_FXN_from_mont().
 *
 * Constant-time profile:
 *   - This function is constant-time.
 *   - What leaks: nothing.  The function is straight-line and inspects no
 *     limb values; N->dsize is a public width and the returned size is the
 *     function's declared output, not a side channel.
 */
size_t OSSL_FXN_from_mont_ctx_size_from_sizes(size_t r_dsize, size_t a_dsize,
    size_t n_dsize)
{
    size_t limbs;
    int err = 0;

    /* A wider |a| is reduced in a copy of itself; see from_mont_wide() */
    if (a_dsize > n_dsize) {
        /* from_mont_wide() accepts an |a| at most twice as wide as N */
        if (a_dsize - n_dsize > n_dsize)
            return 0;
        limbs = safe_mul_size_t(2, n_dsize, &err);
    } else {
        /*
         * from_mont is mul_mont_quick specialised to b == 1, so it uses the
         * same len + 2 scratch buffer (len limbs plus the two CIOS guard
         * words).
         */
        limbs = safe_add_size_t(n_dsize, 2, &err);
    }

    return err == 0 ? OSSL_FXN_CTX_size(1, 1, limbs) : 0;
}

size_t OSSL_FXN_from_mont_ctx_size_from_nums(OSSL_FXN *r, const OSSL_FXN *a,
    OSSL_FXN_MONT_CTX *mont)
{
    if (mont == NULL)
        return 0;

    return OSSL_FXN_from_mont_ctx_size_from_sizes(OSSL_FXN_size_limbs(r),
        OSSL_FXN_size_limbs(a), mont->N->dsize);
}

/*
 * OSSL_FXN_from_mont() for an |a| wider than N but at most twice its width,
 * where a < N * R.  This is bn_from_montgomery_word(): one reduction step
 * per limb of N runs in place over a copy of a, each adding a multiple of N
 * that clears the lowest remaining limb.
 *
 * Constant-time profile: as OSSL_FXN_from_mont().  The carry out of each step
 * is folded with comparisons that only feed arithmetic, and the final
 * subtraction is a masked select.
 */
static int from_mont_wide(OSSL_FXN *r, const OSSL_FXN *a,
    OSSL_FXN_MONT_CTX *mont, OSSL_FXN_CTX *ctx)
{
    int len = mont->N->dsize;
    const OSSL_FXN_ULONG *np = mont->N->d;
    OSSL_FXN_ULONG *tp, *ap, v, carry = 0;
    int i, ret = 0;

    if (!ossl_assert(a->dsize <= 2 * len)) {
        ERR_raise(ERR_LIB_OSSL_FXN, ERR_R_PASSED_INVALID_ARGUMENT);
        return 0;
    }

    const void *token = OSSL_FXN_CTX_start(ctx);
    if (token == NULL)
        return 0;

    OSSL_FXN *T = OSSL_FXN_CTX_get_limbs(ctx, token, 2 * (size_t)len);
    if (T == NULL || OSSL_FXN_copy(T, a) == NULL)
        goto end;

    tp = T->d;
    for (i = 0; i < len; i++, tp++) {
        v = bn_mul_add_words(tp, np, len, tp[0] * mont->n0[0]);
        v = (v + carry + tp[len]) & OSSL_FXN_MASK;
        carry |= (v != tp[len]);
        carry &= (v <= tp[len]);
        tp[len] = v;
    }

    /* The value is now < 2N, in T->d[len .. 2 * len - 1] plus carry */
    ap = T->d + len;
    carry -= bn_sub_words(r->d, ap, np, len);
    for (i = 0; i < len; i++)
        r->d[i] = (carry & ap[i]) | (~carry & r->d[i]);

    ret = 1;
end:
    OSSL_FXN_CTX_end(ctx, token);
    return ret;
}

/*
 * Convert a out of Montgomery form: r = a * R^-1 mod N.  This is
 * OSSL_FXN_mul_mont_quick() specialised to b == 1 (see the body).
 *
 * Constant-time profile:
 *   - A masked conditional select is used: the final reduction
 *     is an unconditional bn_sub_words() followed by the masked select
 *     r->d[i] = (carry & T->d[i]) | (~carry & r->d[i]), so whether the
 *     subtraction was needed does not leak.  The reduction loop rotates
 *     nothing by value; its carries propagate branchlessly.
 *   - What leaks: only public widths -- the limb count len drives the loop
 *     trip count and the buffer size, and a wider |a| selects
 *     from_mont_wide().  No branch or memory access depends on the values
 *     of a, N, n0, or the intermediate T.
 *   - The primitives used (bn_mul_add_words, bn_sub_words) scan all len limbs
 *     regardless of value, and OSSL_FXN_copy copies a fixed len limbs.
 */
int OSSL_FXN_from_mont(OSSL_FXN *r, const OSSL_FXN *a,
    OSSL_FXN_MONT_CTX *mont, OSSL_FXN_CTX *ctx)
{
    OSSL_FXN_ULONG m, carry = 0;
    int i, j, ret = 0;

    if (ossl_unlikely(r == NULL || a == NULL || mont == NULL)) {
        ERR_raise(ERR_LIB_OSSL_FXN, ERR_R_PASSED_NULL_PARAMETER);
        return 0;
    }
    int len = mont->N->dsize;
    if (!ossl_assert(r->dsize == len) || !ossl_assert(a->dsize >= len)) {
        ERR_raise(ERR_LIB_OSSL_FXN, ERR_R_PASSED_INVALID_ARGUMENT);
        return 0;
    }
    if (a->dsize > len)
        return from_mont_wide(r, a, mont, ctx);

    const void *token = OSSL_FXN_CTX_start(ctx);
    if (token == NULL)
        return 0;

    OSSL_FXN *T = OSSL_FXN_CTX_get_limbs(ctx, token, (size_t)len + 2);
    if (T == NULL)
        goto end;

    /*
     * from_mont(a) = a * R^-1 mod N is exactly OSSL_FXN_mul_mont_quick(a, 1):
     * with b == 1 the only nonzero b digit is the lowest, so rather than a
     * per-iteration a * b[i] step we load a once (into T->d[0 .. len - 1]) and
     * then run len Montgomery reduction steps.  No full 2 * len product is ever
     * formed, so the same len + 2 scratch buffer as mul_mont_quick suffices.
     * T->d[len] and T->d[len + 1] are the two guard words; the carries into
     * them are propagated branchlessly (each "(T->d[len] < carry)" test is
     * 0/1).
     */
    if (OSSL_FXN_copy(T, a) == NULL)
        goto end;

    for (i = 0; i < len; i++) {
        m = T->d[0] * mont->n0[0];
        carry = bn_mul_add_words(T->d, mont->N->d, len, m);
        T->d[len] += carry;
        T->d[len + 1] += (T->d[len] < carry);
        for (j = 0; j <= len; j++)
            T->d[j] = T->d[j + 1];
        T->d[len + 1] = 0;
    }

    /*
     * With a < R the reduction leaves a value < 2N in T->d[0 .. len - 1] plus a
     * carry of 0 or 1 in T->d[len] (N occupies len limbs, so a value < 2N needs
     * at most one extra bit).  Reduce it into [0, N) with an unconditional
     * subtraction and a constant-time masked select, so that whether or not the
     * subtraction was needed does not leak.
     */
    carry = T->d[len];
    carry -= bn_sub_words(r->d, T->d, mont->N->d, len);
    /*
     * carry is now all-ones if T - N underflowed (i.e. no reduction was
     * needed) or zero otherwise; it cannot be 1, since at most one subtraction
     * is ever required.  Use it directly as a select mask.
     */
    for (i = 0; i < len; i++)
        r->d[i] = (carry & T->d[i]) | (~carry & r->d[i]);

    ret = 1;
end:
    OSSL_FXN_CTX_end(ctx, token);
    return ret;
}

/*
 * Arena payload size needed by OSSL_FXN_mont_reduce().
 *
 * Constant-time profile:
 *   - This function is constant-time; it depends on public widths only.
 */
size_t OSSL_FXN_mont_reduce_ctx_size_from_sizes(size_t r_dsize, size_t a_dsize,
    size_t n_dsize)
{
    size_t src_dsize, own_size, nested_size;

    if (a_dsize < n_dsize) {
        /* A narrower |a| is first copied into an N-wide temporary */
        own_size = OSSL_FXN_CTX_size(1, 1, n_dsize);
        src_dsize = n_dsize;
    } else {
        /* Otherwise |a| is used as is, in a frame of its own */
        own_size = OSSL_FXN_CTX_size(1, 0, 0);
        src_dsize = a_dsize;
    }

    /* from_mont(r, src), then to_mont_quick(r, r) */
    nested_size = ossl_fxn_ctx_max_size(
        OSSL_FXN_from_mont_ctx_size_from_sizes(r_dsize, src_dsize, n_dsize),
        OSSL_FXN_to_mont_quick_ctx_size_from_sizes(r_dsize, r_dsize, n_dsize));
    return ossl_fxn_ctx_add_size(own_size, nested_size);
}

size_t OSSL_FXN_mont_reduce_ctx_size_from_nums(OSSL_FXN *r, const OSSL_FXN *a,
    OSSL_FXN_MONT_CTX *mont)
{
    if (a == NULL || mont == NULL)
        return 0;

    return OSSL_FXN_mont_reduce_ctx_size_from_sizes(OSSL_FXN_size_limbs(r),
        a->dsize, mont->N->dsize);
}

/*
 * r = a mod N, as to_mont_quick(from_mont(a)).  r must have the width of N.
 * a may be narrower than N, or up to twice as wide provided a < N * R.
 *
 * Constant-time profile:
 *   - What leaks: only public widths.  Both steps are Montgomery reductions
 *     with masked final subtractions; no division takes place.
 */
int OSSL_FXN_mont_reduce(OSSL_FXN *r, const OSSL_FXN *a,
    OSSL_FXN_MONT_CTX *mont, OSSL_FXN_CTX *ctx)
{
    if (ossl_unlikely(r == NULL || a == NULL || mont == NULL)) {
        ERR_raise(ERR_LIB_OSSL_FXN, ERR_R_PASSED_NULL_PARAMETER);
        return 0;
    }

    const OSSL_FXN *src = a;
    int ret = 0;

    const void *token = OSSL_FXN_CTX_start(ctx);
    if (token == NULL)
        return 0;

    if (a->dsize < mont->N->dsize) {
        OSSL_FXN *t = OSSL_FXN_CTX_get_limbs(ctx, token, (size_t)mont->N->dsize);

        if (t == NULL || OSSL_FXN_copy(t, a) == NULL)
            goto end;
        src = t;
    }
    ret = OSSL_FXN_from_mont(r, src, mont, ctx)
        && OSSL_FXN_to_mont_quick(r, r, mont, ctx);
end:
    OSSL_FXN_CTX_end(ctx, token);
    return ret;
}
