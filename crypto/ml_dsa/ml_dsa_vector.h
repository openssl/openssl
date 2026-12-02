/*
 * Copyright 2024-2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#if !defined(OSSL_LIBCRYPTO_ML_DSA_ML_DSA_VECTOR_H)
#define OSSL_LIBCRYPTO_ML_DSA_ML_DSA_VECTOR_H

#include <assert.h>
#include "ml_dsa_poly.h"

struct vector_st {
    POLY *poly;
    size_t num_poly;
};

#define CONSTTIME_SECRET_VECTOR(v) \
    CONSTTIME_SECRET(v.poly, v.num_poly * sizeof(POLY));
#define CONSTTIME_DECLASSIFY_VECTOR(v) \
    CONSTTIME_DECLASSIFY(v.poly, v.num_poly * sizeof(POLY));

/**
 * @brief Initialize a Vector object.
 *
 * @param v The vector to initialize.
 * @param polys Preallocated storage for an array of Polynomials blocks. |v|
 *              does not own/free this.
 * @param num_polys The number of |polys| blocks (k or l)
 */
static ossl_inline ossl_unused void vector_init(VECTOR *v, POLY *polys, size_t num_polys)
{
    v->poly = polys;
    v->num_poly = num_polys;
}

/*
 * Aligned allocation helpers for POLY arrays.
 *
 * On s390x with VX support the POLY type carries ALIGN16, but both
 * OPENSSL_malloc and OPENSSL_secure_malloc may return only 8-byte-aligned
 * storage on that platform.  A self-describing header-word technique is used
 * to guarantee 16-byte alignment without adding a freeptr field to VECTOR:
 *
 *   - Over-allocate by sizeof(void *) + (POLY_ALIGN - 1) bytes.
 *   - Advance the base pointer to the next POLY_ALIGN boundary that is at
 *     least sizeof(void *) bytes past the raw allocation, so there is always
 *     room for a void * header even when raw is already aligned.
 *   - Store the original raw pointer in the sizeof(void *) slack bytes
 *     immediately before the aligned pointer.
 *   - To free: read back the raw pointer from that header slot.
 *
 * This is safe because sizeof(void *) <= 8 <= POLY_ALIGN = 16 on all
 * supported platforms.  No raw-pointer field is needed in VECTOR, so the
 * struct layout is identical regardless of whether VX support is compiled in.
 *
 * On non-s390x builds POLY_ALIGN is 4 (sizeof(uint32_t)), which is always
 * satisfied by the platform allocator, so the plain malloc/free path is used.
 */
#if defined(OPENSSL_ML_DSA_S390X)
#define POLY_ALIGN 16

static ossl_inline ossl_unused int vector_alloc(VECTOR *v, size_t num_polys)
{
    size_t bytes = num_polys * sizeof(POLY) + sizeof(void *) + (POLY_ALIGN - 1);
    uint8_t *raw = OPENSSL_malloc(bytes);
    uintptr_t addr;

    if (raw == NULL)
        return 0;
    addr = ((uintptr_t)raw + sizeof(void *) + (POLY_ALIGN - 1))
        & ~(uintptr_t)(POLY_ALIGN - 1);
    *(void **)((uint8_t *)(void *)addr - sizeof(void *)) = raw;
    v->poly = (POLY *)(void *)addr;
    v->num_poly = num_polys;
    return 1;
}

static ossl_inline ossl_unused int vector_secure_alloc(VECTOR *v, size_t num_polys)
{
    size_t bytes = num_polys * sizeof(POLY) + sizeof(void *) + (POLY_ALIGN - 1);
    uint8_t *raw = OPENSSL_secure_malloc(bytes);
    uintptr_t addr;

    if (raw == NULL)
        return 0;
    addr = ((uintptr_t)raw + sizeof(void *) + (POLY_ALIGN - 1))
        & ~(uintptr_t)(POLY_ALIGN - 1);
    *(void **)((uint8_t *)(void *)addr - sizeof(void *)) = raw;
    v->poly = (POLY *)(void *)addr;
    v->num_poly = num_polys;
    return 1;
}

static ossl_inline ossl_unused void vector_free(VECTOR *v)
{
    if (v->poly != NULL)
        OPENSSL_free(*(void **)((uint8_t *)v->poly - sizeof(void *)));
    v->poly = NULL;
    v->num_poly = 0;
}

static ossl_inline ossl_unused void vector_secure_free(VECTOR *v, size_t rank)
{
    size_t bytes = rank * sizeof(POLY) + sizeof(void *) + (POLY_ALIGN - 1);

    if (v->poly != NULL)
        OPENSSL_secure_clear_free(*(void **)((uint8_t *)v->poly - sizeof(void *)),
            bytes);
    v->poly = NULL;
    v->num_poly = 0;
}

#undef POLY_ALIGN

#else /* !OPENSSL_ML_DSA_S390X */

static ossl_inline ossl_unused int vector_alloc(VECTOR *v, size_t num_polys)
{
    v->poly = OPENSSL_malloc_array(num_polys, sizeof(POLY));
    if (v->poly == NULL)
        return 0;
    v->num_poly = num_polys;
    return 1;
}

static ossl_inline ossl_unused int vector_secure_alloc(VECTOR *v, size_t num_polys)
{
    v->poly = OPENSSL_secure_malloc_array(num_polys, sizeof(POLY));
    if (v->poly == NULL)
        return 0;
    v->num_poly = num_polys;
    return 1;
}

static ossl_inline ossl_unused void vector_free(VECTOR *v)
{
    OPENSSL_free(v->poly);
    v->poly = NULL;
    v->num_poly = 0;
}

static ossl_inline ossl_unused void vector_secure_free(VECTOR *v, size_t rank)
{
    OPENSSL_secure_clear_free(v->poly, rank * sizeof(POLY));
    v->poly = NULL;
    v->num_poly = 0;
}

#endif /* OPENSSL_ML_DSA_S390X */

/* @brief zeroize a vectors polynomial coefficients */
static ossl_inline ossl_unused void vector_zero(VECTOR *va)
{
    if (va->poly != NULL)
        memset(va->poly, 0, va->num_poly * sizeof(va->poly[0]));
}

/*
 * @brief copy a vector
 * The assumption is that |dst| has already been initialized
 */
static ossl_inline ossl_unused void
vector_copy(VECTOR *dst, const VECTOR *src)
{
    assert(dst->num_poly == src->num_poly);
    memcpy(dst->poly, src->poly, src->num_poly * sizeof(src->poly[0]));
}

/* @brief return 1 if 2 vectors are equal, or 0 otherwise */
static ossl_inline ossl_unused int
vector_equal(const VECTOR *a, const VECTOR *b)
{
    size_t i, num_poly = a->num_poly;
    const POLY *a_poly = a->poly;
    const POLY *b_poly = b->poly;

    if (num_poly != b->num_poly)
        return 0;
    for (i = 0; i < num_poly; ++i) {
        if (!poly_equal(a_poly + i, b_poly + i))
            return 0;
    }
    return 1;
}

/* @brief add 2 vectors */
static ossl_inline ossl_unused void
vector_add(const VECTOR *lhs, const VECTOR *rhs, VECTOR *out)
{
    size_t i, num_poly = lhs->num_poly;
    const POLY *lhs_poly = lhs->poly;
    const POLY *rhs_poly = rhs->poly;
    POLY *out_poly = out->poly;

    for (i = 0; i < num_poly; i++)
        poly_add(lhs_poly + i, rhs_poly + i, out_poly + i);
}

/* @brief subtract 2 vectors */
static ossl_inline ossl_unused void
vector_sub(const VECTOR *lhs, const VECTOR *rhs, VECTOR *out)
{
    size_t i, num_poly = lhs->num_poly;
    const POLY *lhs_poly = lhs->poly;
    const POLY *rhs_poly = rhs->poly;
    POLY *out_poly = out->poly;

    for (i = 0; i < num_poly; i++)
        poly_sub(lhs_poly + i, rhs_poly + i, out_poly + i);
}

/* @brief convert a vector in place into NTT form */
static ossl_inline ossl_unused void
vector_ntt(VECTOR *va)
{
    size_t i, num_poly = va->num_poly;
    POLY *poly = va->poly;

    for (i = 0; i < num_poly; i++)
        ossl_ml_dsa_poly_ntt(poly + i);
}

/* @brief convert a vector in place into inverse NTT form */
static ossl_inline ossl_unused void
vector_ntt_inverse(VECTOR *va)
{
    size_t i, num_poly = va->num_poly;
    POLY *poly = va->poly;

    for (i = 0; i < num_poly; i++)
        ossl_ml_dsa_poly_ntt_inverse(poly + i);
}

/* @brief multiply a vector by a SCALAR polynomial */
static ossl_inline ossl_unused void
vector_mult_scalar(const VECTOR *lhs, const POLY *rhs, VECTOR *out)
{
    size_t i, num_poly = lhs->num_poly;
    const POLY *lhs_poly = lhs->poly;
    POLY *out_poly = out->poly;

    for (i = 0; i < num_poly; i++)
        ossl_ml_dsa_poly_ntt_mult(lhs_poly + i, rhs, out_poly + i);
}

/* Scale back previously rounded value */
static ossl_inline ossl_unused void
vector_scale_power2_round_ntt(const VECTOR *in, VECTOR *out)
{
    size_t i, num_poly = in->num_poly;
    POLY *in_poly = in->poly;
    POLY *out_poly = out->poly;

    for (i = 0; i < num_poly; i++)
        poly_scale_power2_round(in_poly + i, out_poly + i);
    vector_ntt(out);
}

/*
 * @brief Decompose all polynomial coefficients of a vector into (t1, t0) such
 * that coeff[i] == t1[i] * 2^13 + t0[i] mod q.
 * See FIPS 204, Algorithm 35, Power2Round()
 */
static ossl_inline ossl_unused void
vector_power2_round(const VECTOR *t, VECTOR *t1, VECTOR *t0)
{
    size_t i, num_poly = t->num_poly;
    const POLY *t_poly = t->poly;
    POLY *t1_poly = t1->poly;
    POLY *t0_poly = t0->poly;

    for (i = 0; i < num_poly; i++)
        poly_power2_round(t_poly + i, t1_poly + i, t0_poly + i);
}

static ossl_inline ossl_unused void
vector_high_bits(const VECTOR *in, uint32_t gamma2, VECTOR *out)
{
    size_t i, num_poly = out->num_poly;
    const POLY *in_poly = in->poly;
    POLY *out_poly = out->poly;

    for (i = 0; i < num_poly; i++)
        poly_high_bits(in_poly + i, gamma2, out_poly + i);
}

static ossl_inline ossl_unused void
vector_low_bits(const VECTOR *in, uint32_t gamma2, VECTOR *out)
{
    size_t i, num_poly = out->num_poly;
    const POLY *in_poly = in->poly;
    POLY *out_poly = out->poly;

    for (i = 0; i < num_poly; i++)
        poly_low_bits(in_poly + i, gamma2, out_poly + i);
}

static ossl_inline ossl_unused uint32_t
vector_max(const VECTOR *v)
{
    size_t i, num_poly = v->num_poly;
    const POLY *poly = v->poly;
    uint32_t mx = 0;

    for (i = 0; i < num_poly; i++)
        poly_max(poly + i, &mx);
    return mx;
}

static ossl_inline ossl_unused uint32_t
vector_max_signed(const VECTOR *v)
{
    size_t i, num_poly = v->num_poly;
    const POLY *poly = v->poly;
    uint32_t mx = 0;

    for (i = 0; i < num_poly; i++)
        poly_max_signed(poly + i, &mx);
    return mx;
}

static ossl_inline ossl_unused size_t
vector_count_ones(const VECTOR *v)
{
    int j;
    size_t i, num_poly = v->num_poly, count = 0;
    const POLY *poly = v->poly;

    for (i = 0; i < num_poly; i++)
        for (j = 0; j < ML_DSA_NUM_POLY_COEFFICIENTS; j++)
            count += poly[i].coeff[j];
    return count;
}

static ossl_inline ossl_unused void
vector_make_hint(const VECTOR *ct0, const VECTOR *cs2, const VECTOR *w,
    uint32_t gamma2, VECTOR *out)
{
    size_t i, num_poly = out->num_poly;
    const POLY *ct0_poly = ct0->poly;
    const POLY *cs2_poly = cs2->poly;
    const POLY *w_poly = w->poly;
    POLY *out_poly = out->poly;

    for (i = 0; i < num_poly; i++)
        poly_make_hint(ct0_poly + i, cs2_poly + i, w_poly + i, gamma2,
            out_poly + i);
}

static ossl_inline ossl_unused void
vector_use_hint(const VECTOR *h, const VECTOR *r, uint32_t gamma2, VECTOR *out)
{
    size_t i, num_poly = out->num_poly;
    const POLY *h_poly = h->poly;
    const POLY *r_poly = r->poly;
    POLY *out_poly = out->poly;

    for (i = 0; i < num_poly; i++)
        poly_use_hint(h_poly + i, r_poly + i, gamma2, out_poly + i);
}

#endif /* !defined(OSSL_LIBCRYPTO_ML_DSA_ML_DSA_VECTOR_H) */
