/*
 * Copyright 2024-2026 The OpenSSL Project Authors. All Rights Reserved.
 * Copyright (c) 2026 Intel Corporation. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */
#if !defined(OSSL_LIBCRYPTO_ML_DSA_ML_DSA_POLY_H)
#define OSSL_LIBCRYPTO_ML_DSA_ML_DSA_POLY_H

#include <openssl/crypto.h>

#include "internal/common.h"
#include "ml_dsa_local.h"

#define ML_DSA_NUM_POLY_COEFFICIENTS 256

/*
 * Polynomial object with 256 coefficients.  The coefficients are unsigned
 * 32-bit integers.
 *
 * ALIGN16 is applied unconditionally on s390x builds that include the VX
 * vector object (OPENSSL_ML_DSA_S390X && __s390x__).  This matches the guard
 * used in ml_dsa_local.h and ml_dsa_ntt.c so that every translation unit
 * (including ml_dsa_matrix.c) sees _Alignof(POLY) == 16 and allocates stack
 * objects (e.g. the local `product` in ossl_ml_dsa_matrix_mult_vector) with
 * the correct 16-byte alignment required by ossl_poly_ntt_mult_scalar_vec128.
 *
 * Using VX_COMPILER_SUPPORT_VEC128 here was incorrect: that macro is only
 * defined inside ml_dsa_ntt_vec128.c (a separate translation unit compiled
 * with -march=z13), so baseline TUs would see _Alignof(POLY) == 4 and pass
 * misaligned pointers to the vector implementation.
 */
struct poly_st {
#if defined(OPENSSL_ML_DSA_S390X) && defined(__s390x__)
    ALIGN16 uint32_t coeff[ML_DSA_NUM_POLY_COEFFICIENTS];
#elif defined(_ARCH_PPC64)
    ALIGN16 uint32_t coeff[ML_DSA_NUM_POLY_COEFFICIENTS];
#else
    uint32_t coeff[ML_DSA_NUM_POLY_COEFFICIENTS];
#endif
};

/*
 * AVX2 polynomial kernels (asm/ml_dsa_poly-x86_64.pl). They are emitted
 * under the same assembler check as the AVX2 NTT, so the NTT capability
 * check also guards them.
 */
#if !defined(OPENSSL_NO_ASM) && (defined(__x86_64) || defined(__x86_64__) || defined(_M_AMD64) || defined(_M_X64))
#define ML_DSA_X86_ASM

/**
 * @brief Report whether the AVX2 NTT and polynomial kernels are available.
 *
 * @returns Nonzero if the kernels were built and the CPU supports AVX2,
 *          or 0 otherwise.
 */
int ossl_ml_dsa_x86_avx2_capable(void);

/**
 * @brief Check the infinity norm of a canonical polynomial using AVX2.
 *
 * Magnitudes follow abs_mod_prime(), including its historical mapping of
 * (ML_DSA_Q - 1)/2 to (ML_DSA_Q + 1)/2.
 * All 256 coefficients are scanned, regardless of the result.
 *
 * @pre ossl_ml_dsa_x86_avx2_capable() must return nonzero.
 * @param p Input buffer of 256 uint32_t coefficients in [0, ML_DSA_Q).
 * @param bound Exclusive upper bound on the computed magnitudes.
 * @returns 1 if any magnitude is greater than or equal to bound, or 0 otherwise.
 */
uint32_t ossl_ml_dsa_poly_chknorm_avx2(const uint32_t *p, uint32_t bound);

/**
 * @brief Check the infinity norm of a signed polynomial using AVX2.
 *
 * All 256 coefficients are scanned, regardless of the result.
 * The magnitude of INT32_MIN is handled as the unsigned value 2^31.
 *
 * @pre ossl_ml_dsa_x86_avx2_capable() must return nonzero.
 * @param p Input buffer of 256 signed 32-bit coefficients, stored as
 *          two's-complement bit patterns in uint32_t elements.
 * @param bound Exclusive upper bound on the absolute coefficient values.
 * @returns 1 if any absolute value is greater than or equal to bound,
 *          or 0 otherwise.
 */
uint32_t ossl_ml_dsa_poly_chknorm_signed_avx2(const uint32_t *p, uint32_t bound);

/**
 * @brief Compute HighBits with gamma2 = (ML_DSA_Q - 1)/32 using AVX2.
 *
 * Implements FIPS 204, Algorithm 37, coefficient-wise.
 * out may equal in for in-place use; partial overlap is not supported.
 *
 * @pre ossl_ml_dsa_x86_avx2_capable() must return nonzero.
 * @param in Input buffer of 256 uint32_t coefficients in [0, ML_DSA_Q).
 * @param out Output buffer of 256 uint32_t high parts in [0, 15].
 */
void ossl_ml_dsa_poly_high_bits_32_avx2(const uint32_t *in, uint32_t *out);

/**
 * @brief Compute HighBits with gamma2 = (ML_DSA_Q - 1)/88 using AVX2.
 *
 * Implements FIPS 204, Algorithm 37, coefficient-wise.
 * out may equal in for in-place use; partial overlap is not supported.
 *
 * @pre ossl_ml_dsa_x86_avx2_capable() must return nonzero.
 * @param in Input buffer of 256 uint32_t coefficients in [0, ML_DSA_Q).
 * @param out Output buffer of 256 uint32_t high parts in [0, 43].
 */
void ossl_ml_dsa_poly_high_bits_88_avx2(const uint32_t *in, uint32_t *out);

/**
 * @brief Compute LowBits with gamma2 = (ML_DSA_Q - 1)/32 using AVX2.
 *
 * Implements FIPS 204, Algorithm 38, coefficient-wise.
 * out may equal in for in-place use; partial overlap is not supported.
 *
 * @pre ossl_ml_dsa_x86_avx2_capable() must return nonzero.
 * @param in Input buffer of 256 uint32_t coefficients in [0, ML_DSA_Q).
 * @param out Output buffer of 256 signed low parts in [-gamma2, gamma2],
 *            stored as two's-complement bit patterns in uint32_t elements.
 */
void ossl_ml_dsa_poly_low_bits_32_avx2(const uint32_t *in, uint32_t *out);

/**
 * @brief Compute LowBits with gamma2 = (ML_DSA_Q - 1)/88 using AVX2.
 *
 * Implements FIPS 204, Algorithm 38, coefficient-wise.
 * out may equal in for in-place use; partial overlap is not supported.
 *
 * @pre ossl_ml_dsa_x86_avx2_capable() must return nonzero.
 * @param in Input buffer of 256 uint32_t coefficients in [0, ML_DSA_Q).
 * @param out Output buffer of 256 signed low parts in [-gamma2, gamma2],
 *            stored as two's-complement bit patterns in uint32_t elements.
 */
void ossl_ml_dsa_poly_low_bits_88_avx2(const uint32_t *in, uint32_t *out);

/**
 * @brief Compute MakeHint with gamma2 = (ML_DSA_Q - 1)/32 using AVX2.
 *
 * Implements FIPS 204, Algorithm 39, as the coefficient-wise comparison
 * HighBits(w - cs2) != HighBits(w - cs2 + ct0), with arithmetic modulo ML_DSA_Q.
 * out may equal any input buffer, but must not partially overlap an input.
 *
 * @pre ossl_ml_dsa_x86_avx2_capable() must return nonzero.
 * @param ct0 Input c*t0 buffer of 256 uint32_t coefficients in [0, ML_DSA_Q).
 * @param cs2 Input c*s2 buffer of 256 uint32_t coefficients in [0, ML_DSA_Q).
 * @param w Input w buffer of 256 uint32_t coefficients in [0, ML_DSA_Q).
 * @param out Output buffer of 256 uint32_t hints, each either 0 or 1.
 */
void ossl_ml_dsa_poly_make_hint_32_avx2(const uint32_t *ct0, const uint32_t *cs2,
    const uint32_t *w, uint32_t *out);

/**
 * @brief Compute MakeHint with gamma2 = (ML_DSA_Q - 1)/88 using AVX2.
 *
 * Implements FIPS 204, Algorithm 39, as the coefficient-wise comparison
 * HighBits(w - cs2) != HighBits(w - cs2 + ct0), with arithmetic modulo ML_DSA_Q.
 * out may equal any input buffer, but must not partially overlap an input.
 *
 * @pre ossl_ml_dsa_x86_avx2_capable() must return nonzero.
 * @param ct0 Input c*t0 buffer of 256 uint32_t coefficients in [0, ML_DSA_Q).
 * @param cs2 Input c*s2 buffer of 256 uint32_t coefficients in [0, ML_DSA_Q).
 * @param w Input w buffer of 256 uint32_t coefficients in [0, ML_DSA_Q).
 * @param out Output buffer of 256 uint32_t hints, each either 0 or 1.
 */
void ossl_ml_dsa_poly_make_hint_88_avx2(const uint32_t *ct0, const uint32_t *cs2,
    const uint32_t *w, uint32_t *out);
#endif

/**
 * @brief Compute HighBits of each polynomial coefficient.
 *
 * Implements FIPS 204, Algorithm 37, coefficient-wise, dispatching to the
 * fastest available implementation for the given gamma2.
 *
 * @param in Input polynomial with coefficients in [0, ML_DSA_Q).
 * @param gamma2 Either (ML_DSA_Q - 1)/32 or (ML_DSA_Q - 1)/88.
 * @param out Output polynomial of high parts. May equal in.
 */
void ossl_ml_dsa_poly_high_bits(const POLY *in, uint32_t gamma2, POLY *out);

/**
 * @brief Compute LowBits of each polynomial coefficient.
 *
 * Implements FIPS 204, Algorithm 38, coefficient-wise, dispatching to the
 * fastest available implementation for the given gamma2.
 *
 * @param in Input polynomial with coefficients in [0, ML_DSA_Q).
 * @param gamma2 Either (ML_DSA_Q - 1)/32 or (ML_DSA_Q - 1)/88.
 * @param out Output polynomial of signed low parts in [-gamma2, gamma2],
 *            stored as two's-complement bit patterns. May equal in.
 */
void ossl_ml_dsa_poly_low_bits(const POLY *in, uint32_t gamma2, POLY *out);

/**
 * @brief Compute MakeHint for each polynomial coefficient.
 *
 * Implements FIPS 204, Algorithm 39, as the coefficient-wise comparison
 * HighBits(w - cs2) != HighBits(w - cs2 + ct0), dispatching to the fastest
 * available implementation for the given gamma2.
 *
 * @param ct0 Input c*t0 polynomial with coefficients in [0, ML_DSA_Q).
 * @param cs2 Input c*s2 polynomial with coefficients in [0, ML_DSA_Q).
 * @param w Input w polynomial with coefficients in [0, ML_DSA_Q).
 * @param gamma2 Either (ML_DSA_Q - 1)/32 or (ML_DSA_Q - 1)/88.
 * @param out Output polynomial of hints, each either 0 or 1.
 */
void ossl_ml_dsa_poly_make_hint(const POLY *ct0, const POLY *cs2,
    const POLY *w, uint32_t gamma2, POLY *out);

/**
 * @brief Check the infinity norm of a canonical polynomial.
 *
 * Magnitudes follow abs_mod_prime(). All coefficients are scanned,
 * regardless of the result.
 *
 * @param p Input polynomial with coefficients in [0, ML_DSA_Q).
 * @param bound Exclusive upper bound on the computed magnitudes.
 * @returns 1 if any magnitude is greater than or equal to bound, or 0 otherwise.
 */
uint32_t ossl_ml_dsa_poly_chknorm(const POLY *p, uint32_t bound);

/**
 * @brief Check the infinity norm of a signed polynomial.
 *
 * All coefficients are scanned, regardless of the result.
 *
 * @param p Input polynomial of signed coefficients, stored as
 *          two's-complement bit patterns.
 * @param bound Exclusive norm bound; the magnitude of INT32_MIN is 2^31.
 * @returns 1 if any magnitude is greater than or equal to bound, or 0 otherwise.
 */
uint32_t ossl_ml_dsa_poly_chknorm_signed(const POLY *p, uint32_t bound);

static ossl_inline void
poly_zero(POLY *p)
{
    memset(p->coeff, 0, sizeof(*p));
}

/**
 * @brief Polynomial addition.
 *
 * @param lhs A polynomial with coefficients in the range (0..q-1)
 * @param rhs A polynomial with coefficients in the range (0..q-1) to add
 *            to the 'lhs'.
 * @param out The returned addition result with the coefficients all in the
 *            range 0..q-1
 */
static ossl_inline void
poly_add(const POLY *lhs, const POLY *rhs, POLY *out)
{
    int i;

    for (i = 0; i < ML_DSA_NUM_POLY_COEFFICIENTS; i++)
        out->coeff[i] = reduce_once(lhs->coeff[i] + rhs->coeff[i]);
}

/**
 * @brief Polynomial subtraction.
 *
 * @param lhs A polynomial with coefficients in the range (0..q-1)
 * @param rhs A polynomial with coefficients in the range (0..q-1) to subtract
 *            from the 'lhs'.
 * @param out The returned subtraction result with the coefficients all in the
 *            range 0..q-1
 */
static ossl_inline void
poly_sub(const POLY *lhs, const POLY *rhs, POLY *out)
{
    int i;

    for (i = 0; i < ML_DSA_NUM_POLY_COEFFICIENTS; i++)
        out->coeff[i] = mod_sub(lhs->coeff[i], rhs->coeff[i]);
}

/* @returns 1 if the polynomials are equal, or 0 otherwise */
static ossl_inline int
poly_equal(const POLY *a, const POLY *b)
{
    return CRYPTO_memcmp(a, b, sizeof(*a)) == 0;
}

static ossl_inline void
poly_ntt(POLY *p)
{
    ossl_ml_dsa_poly_ntt(p);
}

static ossl_inline int
poly_sample_in_ball_ntt(POLY *out, const uint8_t *seed, int seed_len,
    EVP_MD_CTX *h_ctx, const EVP_MD *md, uint32_t tau)
{
    if (!ossl_ml_dsa_poly_sample_in_ball(out, seed, seed_len, h_ctx, md, tau))
        return 0;
    poly_ntt(out);
    return 1;
}

static ossl_inline int
poly_expand_mask(POLY *out, const uint8_t *seed, size_t seed_len,
    uint32_t gamma1, EVP_MD_CTX *h_ctx, const EVP_MD *md)
{
    return ossl_ml_dsa_poly_expand_mask(out, seed, seed_len, gamma1, h_ctx, md);
}

/**
 * @brief Decompose the coefficients of a polynomial into (r1, r0) such that
 * coeff[i] == t1[i] * 2^13 + t0[i] mod q
 * See FIPS 204, Algorithm 35, Power2Round()
 *
 * @param t A polynomial containing coefficients in the range 0..q-1
 * @param t1 The returned polynomial containing coefficients that represent
 *           the top 10 MSB of each coefficient in t (i.e each ranging from 0..1023)
 * @param t0 The remainder coefficients of t in the range (0..4096 or q-4095..q-1)
 *           Each t0 coefficient has an effective range of 8192 (i.e. 13 bits).
 */
static ossl_inline void
poly_power2_round(const POLY *t, POLY *t1, POLY *t0)
{
    int i;

    for (i = 0; i < ML_DSA_NUM_POLY_COEFFICIENTS; i++)
        ossl_ml_dsa_key_compress_power2_round(t->coeff[i],
            t1->coeff + i, t0->coeff + i);
}

static ossl_inline void
poly_scale_power2_round(POLY *in, POLY *out)
{
    int i;

    for (i = 0; i < ML_DSA_NUM_POLY_COEFFICIENTS; i++)
        out->coeff[i] = (in->coeff[i] << ML_DSA_D_BITS);
}

/**
 * @brief Scalar HighBits with gamma2 = (ML_DSA_Q - 1)/32.
 *
 * @param in Input buffer of 256 uint32_t coefficients in [0, ML_DSA_Q).
 * @param out Output buffer of 256 uint32_t high parts in [0, 15].
 *            May equal in; partial overlap is not supported.
 */
static ossl_inline void
ml_dsa_poly_high_bits_32_scalar(const uint32_t *in, uint32_t *out)
{
    int i;

    for (i = 0; i < ML_DSA_NUM_POLY_COEFFICIENTS; i++)
        out[i] = ossl_ml_dsa_key_compress_high_bits(in[i],
            ML_DSA_GAMMA2_Q_MINUS1_DIV32);
}

/**
 * @brief Scalar HighBits with gamma2 = (ML_DSA_Q - 1)/88.
 *
 * @param in Input buffer of 256 uint32_t coefficients in [0, ML_DSA_Q).
 * @param out Output buffer of 256 uint32_t high parts in [0, 43].
 *            May equal in; partial overlap is not supported.
 */
static ossl_inline void
ml_dsa_poly_high_bits_88_scalar(const uint32_t *in, uint32_t *out)
{
    int i;

    for (i = 0; i < ML_DSA_NUM_POLY_COEFFICIENTS; i++)
        out[i] = ossl_ml_dsa_key_compress_high_bits(in[i],
            ML_DSA_GAMMA2_Q_MINUS1_DIV88);
}

/**
 * @brief Scalar LowBits with gamma2 = (ML_DSA_Q - 1)/32.
 *
 * @param in Input buffer of 256 uint32_t coefficients in [0, ML_DSA_Q).
 * @param out Output buffer of 256 signed low parts in [-gamma2, gamma2],
 *            stored as two's-complement bit patterns in uint32_t elements.
 *            May equal in; partial overlap is not supported.
 */
static ossl_inline void
ml_dsa_poly_low_bits_32_scalar(const uint32_t *in, uint32_t *out)
{
    int i;

    for (i = 0; i < ML_DSA_NUM_POLY_COEFFICIENTS; i++)
        out[i] = ossl_ml_dsa_key_compress_low_bits(in[i],
            ML_DSA_GAMMA2_Q_MINUS1_DIV32);
}

/**
 * @brief Scalar LowBits with gamma2 = (ML_DSA_Q - 1)/88.
 *
 * @param in Input buffer of 256 uint32_t coefficients in [0, ML_DSA_Q).
 * @param out Output buffer of 256 signed low parts in [-gamma2, gamma2],
 *            stored as two's-complement bit patterns in uint32_t elements.
 *            May equal in; partial overlap is not supported.
 */
static ossl_inline void
ml_dsa_poly_low_bits_88_scalar(const uint32_t *in, uint32_t *out)
{
    int i;

    for (i = 0; i < ML_DSA_NUM_POLY_COEFFICIENTS; i++)
        out[i] = ossl_ml_dsa_key_compress_low_bits(in[i],
            ML_DSA_GAMMA2_Q_MINUS1_DIV88);
}

/**
 * @brief Scalar MakeHint with gamma2 = (ML_DSA_Q - 1)/32.
 *
 * @param ct0 Input c*t0 buffer of 256 uint32_t coefficients in [0, ML_DSA_Q).
 * @param cs2 Input c*s2 buffer of 256 uint32_t coefficients in [0, ML_DSA_Q).
 * @param w Input w buffer of 256 uint32_t coefficients in [0, ML_DSA_Q).
 * @param out Output buffer of 256 uint32_t hints, each either 0 or 1.
 *            May equal any input, but must not partially overlap an input.
 */
static ossl_inline void
ml_dsa_poly_make_hint_32_scalar(const uint32_t *ct0,
    const uint32_t *cs2, const uint32_t *w, uint32_t *out)
{
    int i;

    for (i = 0; i < ML_DSA_NUM_POLY_COEFFICIENTS; i++)
        out[i] = ossl_ml_dsa_key_compress_make_hint(ct0[i], cs2[i],
            ML_DSA_GAMMA2_Q_MINUS1_DIV32, w[i]);
}

/**
 * @brief Scalar MakeHint with gamma2 = (ML_DSA_Q - 1)/88.
 *
 * @param ct0 Input c*t0 buffer of 256 uint32_t coefficients in [0, ML_DSA_Q).
 * @param cs2 Input c*s2 buffer of 256 uint32_t coefficients in [0, ML_DSA_Q).
 * @param w Input w buffer of 256 uint32_t coefficients in [0, ML_DSA_Q).
 * @param out Output buffer of 256 uint32_t hints, each either 0 or 1.
 *            May equal any input, but must not partially overlap an input.
 */
static ossl_inline void
ml_dsa_poly_make_hint_88_scalar(const uint32_t *ct0,
    const uint32_t *cs2, const uint32_t *w, uint32_t *out)
{
    int i;

    for (i = 0; i < ML_DSA_NUM_POLY_COEFFICIENTS; i++)
        out[i] = ossl_ml_dsa_key_compress_make_hint(ct0[i], cs2[i],
            ML_DSA_GAMMA2_Q_MINUS1_DIV88, w[i]);
}

/**
 * @brief Scalar infinity norm check using abs_mod_prime() magnitudes.
 *
 * @param p Input buffer of 256 uint32_t coefficients in [0, ML_DSA_Q).
 * @param bound Exclusive norm bound.
 * @returns 1 if any magnitude is greater than or equal to bound, or 0 otherwise.
 */
static ossl_inline uint32_t
ml_dsa_poly_chknorm_scalar(const uint32_t *p, uint32_t bound)
{
    int i;
    uint32_t bad = 0;

    for (i = 0; i < ML_DSA_NUM_POLY_COEFFICIENTS; i++)
        bad |= constant_time_ge(abs_mod_prime(p[i]), bound);
    return bad & 1;
}

/**
 * @brief Scalar infinity norm check of signed coefficients.
 *
 * @param p Input buffer of 256 signed 32-bit coefficients, stored as
 *          two's-complement bit patterns in uint32_t elements.
 * @param bound Exclusive norm bound; the magnitude of INT32_MIN is 2^31.
 * @returns 1 if any magnitude is greater than or equal to bound, or 0 otherwise.
 */
static ossl_inline uint32_t
ml_dsa_poly_chknorm_signed_scalar(const uint32_t *p, uint32_t bound)
{
    int i;
    uint32_t bad = 0;

    for (i = 0; i < ML_DSA_NUM_POLY_COEFFICIENTS; i++)
        bad |= constant_time_ge(abs_signed(p[i]), bound);
    return bad & 1;
}

static ossl_inline void
poly_high_bits(const POLY *in, uint32_t gamma2, POLY *out)
{
    ossl_ml_dsa_poly_high_bits(in, gamma2, out);
}

static ossl_inline void
poly_low_bits(const POLY *in, uint32_t gamma2, POLY *out)
{
    ossl_ml_dsa_poly_low_bits(in, gamma2, out);
}

static ossl_inline void
poly_make_hint(const POLY *ct0, const POLY *cs2, const POLY *w, uint32_t gamma2,
    POLY *out)
{
    ossl_ml_dsa_poly_make_hint(ct0, cs2, w, gamma2, out);
}

static ossl_inline void
poly_use_hint(const POLY *h, const POLY *r, uint32_t gamma2, POLY *out)
{
    int i;

    for (i = 0; i < ML_DSA_NUM_POLY_COEFFICIENTS; i++)
        out->coeff[i] = ossl_ml_dsa_key_compress_use_hint(h->coeff[i],
            r->coeff[i], gamma2);
}

/**
 * @brief Infinity norm check of a polynomial (FIPS 204, Algorithm 7).
 * The whole polynomial is always scanned.
 *
 * @param p A polynomial with coefficients in the range 0..q-1
 * @param bound The norm bound
 * @returns 1 if any |coeff| mod q >= bound, or 0 otherwise
 */
static ossl_inline uint32_t
poly_chknorm(const POLY *p, uint32_t bound)
{
    return ossl_ml_dsa_poly_chknorm(p, bound);
}

/**
 * @brief Infinity norm check of a polynomial with signed coefficients.
 * The whole polynomial is always scanned.
 *
 * @param p A polynomial with signed 32-bit coefficients
 * @param bound The norm bound
 * @returns 1 if any |coeff| >= bound, or 0 otherwise
 */
static ossl_inline uint32_t
poly_chknorm_signed(const POLY *p, uint32_t bound)
{
    return ossl_ml_dsa_poly_chknorm_signed(p, bound);
}

#endif /* !defined(OSSL_LIBCRYPTO_ML_DSA_ML_DSA_POLY_H) */
