/*
 * Copyright 2001-2026 The OpenSSL Project Authors. All Rights Reserved.
 * Copyright (c) 2002, Oracle and/or its affiliates. All rights reserved
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#if !defined(OSSL_LIBCRYPTO_EC_EC_LOCAL_H)
#define OSSL_LIBCRYPTO_EC_EC_LOCAL_H

#include <stdlib.h>

#include <openssl/obj_mac.h>
#include <openssl/ec.h>
#include <openssl/bn.h>
#include "internal/refcount.h"
#include "crypto/ec.h"

#if defined(__SUNPRO_C)
#if __SUNPRO_C >= 0x520
#pragma error_messages(off, E_ARRAY_OF_INCOMPLETE_NONAME, E_ARRAY_OF_INCOMPLETE)
#endif
#endif

/* Use default functions for poin2oct, oct2point and compressed coordinates */
#define EC_FLAGS_DEFAULT_OCT 0x1

/* Use custom formats for EC_GROUP, EC_POINT and EC_KEY */
#define EC_FLAGS_CUSTOM_CURVE 0x2

/* Curve does not support signing operations */
#define EC_FLAGS_NO_SIGN 0x4

#ifdef OPENSSL_NO_DEPRECATED_3_0
typedef struct ec_method_st EC_METHOD;
#endif

/*
 * Structure details are not part of the exported interface, so all this may
 * change in future versions.
 */

struct ec_method_st {
    /* Various method flags */
    int flags;
    /* used by EC_METHOD_get_field_type: */
    int field_type; /* a NID */
    /*
     * used by EC_GROUP_new, EC_GROUP_free, EC_GROUP_clear_free,
     * EC_GROUP_copy:
     */
    int (*group_init)(EC_GROUP *);
    void (*group_finish)(EC_GROUP *);
    void (*group_clear_finish)(EC_GROUP *);
    int (*group_copy)(EC_GROUP *, const EC_GROUP *);
    /* used by EC_GROUP_set_curve, EC_GROUP_get_curve: */
    int (*group_set_curve)(EC_GROUP *, const BIGNUM *p, const BIGNUM *a,
        const BIGNUM *b, BN_CTX *);
    int (*group_get_curve)(const EC_GROUP *, BIGNUM *p, BIGNUM *a, BIGNUM *b,
        BN_CTX *);
    /* used by EC_GROUP_get_degree: */
    int (*group_get_degree)(const EC_GROUP *);
    int (*group_order_bits)(const EC_GROUP *);
    /* used by EC_GROUP_check: */
    int (*group_check_discriminant)(const EC_GROUP *, BN_CTX *);
    /*
     * used by EC_POINT_new, EC_POINT_free, EC_POINT_clear_free,
     * EC_POINT_copy:
     */
    int (*point_init)(EC_POINT *);
    void (*point_finish)(EC_POINT *);
    void (*point_clear_finish)(EC_POINT *);
    int (*point_copy)(EC_POINT *, const EC_POINT *);
    /*-
     * used by EC_POINT_set_to_infinity,
     * EC_POINT_set_Jprojective_coordinates_GFp,
     * EC_POINT_get_Jprojective_coordinates_GFp,
     * EC_POINT_set_affine_coordinates,
     * EC_POINT_get_affine_coordinates,
     * EC_POINT_set_compressed_coordinates:
     */
    int (*point_set_to_infinity)(const EC_GROUP *, EC_POINT *);
    int (*point_set_affine_coordinates)(const EC_GROUP *, EC_POINT *,
        const BIGNUM *x, const BIGNUM *y,
        BN_CTX *);
    int (*point_get_affine_coordinates)(const EC_GROUP *, const EC_POINT *,
        BIGNUM *x, BIGNUM *y, BN_CTX *);
    int (*point_set_compressed_coordinates)(const EC_GROUP *, EC_POINT *,
        const BIGNUM *x, int y_bit,
        BN_CTX *);
    /* used by EC_POINT_point2oct, EC_POINT_oct2point: */
    size_t (*point2oct)(const EC_GROUP *, const EC_POINT *,
        point_conversion_form_t form, unsigned char *buf,
        size_t len, BN_CTX *);
    int (*oct2point)(const EC_GROUP *, EC_POINT *, const unsigned char *buf,
        size_t len, BN_CTX *);
    /* used by EC_POINT_add, EC_POINT_dbl, ECP_POINT_invert: */
    int (*add)(const EC_GROUP *, EC_POINT *r, const EC_POINT *a,
        const EC_POINT *b, BN_CTX *);
    int (*dbl)(const EC_GROUP *, EC_POINT *r, const EC_POINT *a, BN_CTX *);
    int (*invert)(const EC_GROUP *, EC_POINT *, BN_CTX *);
    /*
     * used by EC_POINT_is_at_infinity, EC_POINT_is_on_curve, EC_POINT_cmp:
     */
    int (*is_at_infinity)(const EC_GROUP *, const EC_POINT *);
    int (*is_on_curve)(const EC_GROUP *, const EC_POINT *, BN_CTX *);
    int (*point_cmp)(const EC_GROUP *, const EC_POINT *a, const EC_POINT *b,
        BN_CTX *);
    /* used by EC_POINT_make_affine, EC_POINTs_make_affine: */
    int (*make_affine)(const EC_GROUP *, EC_POINT *, BN_CTX *);
    int (*points_make_affine)(const EC_GROUP *, size_t num, EC_POINT *[],
        BN_CTX *);
    /*
     * used by EC_POINTs_mul, EC_POINT_mul, EC_POINT_precompute_mult,
     * EC_POINT_have_precompute_mult (default implementations are used if the
     * 'mul' pointer is 0):
     */
    /*-
     * mul() calculates the value
     *
     *   r := generator * scalar
     *        + points[0] * scalars[0]
     *        + ...
     *        + points[num-1] * scalars[num-1].
     *
     * For a fixed point multiplication (scalar != NULL, num == 0)
     * or a variable point multiplication (scalar == NULL, num == 1),
     * mul() must use a constant time algorithm: in both cases callers
     * should provide an input scalar (either scalar or scalars[0])
     * in the range [0, ec_group_order); for robustness, implementers
     * should handle the case when the scalar has not been reduced, but
     * may treat it as an unusual input, without any constant-timeness
     * guarantee.
     */
    int (*mul)(const EC_GROUP *group, EC_POINT *r, const BIGNUM *scalar,
        size_t num, const EC_POINT *points[], const BIGNUM *scalars[],
        BN_CTX *);
    int (*precompute_mult)(EC_GROUP *group, BN_CTX *);
    int (*have_precompute_mult)(const EC_GROUP *group);
    /* internal functions */
    /*
     * 'field_mul', 'field_sqr', and 'field_div' can be used by 'add' and
     * 'dbl' so that the same implementations of point operations can be used
     * with different optimized implementations of expensive field
     * operations:
     */
    int (*field_mul)(const EC_GROUP *, BIGNUM *r, const BIGNUM *a,
        const BIGNUM *b, BN_CTX *);
    int (*field_sqr)(const EC_GROUP *, BIGNUM *r, const BIGNUM *a, BN_CTX *);
    int (*field_div)(const EC_GROUP *, BIGNUM *r, const BIGNUM *a,
        const BIGNUM *b, BN_CTX *);
    /*-
     * 'field_inv' computes the multiplicative inverse of a in the field,
     * storing the result in r.
     *
     * If 'a' is zero (or equivalent), you'll get an EC_R_CANNOT_INVERT error.
     */
    int (*field_inv)(const EC_GROUP *, BIGNUM *r, const BIGNUM *a, BN_CTX *);
    /* e.g. to Montgomery */
    int (*field_encode)(const EC_GROUP *, BIGNUM *r, const BIGNUM *a,
        BN_CTX *);
    /* e.g. from Montgomery */
    int (*field_decode)(const EC_GROUP *, BIGNUM *r, const BIGNUM *a,
        BN_CTX *);
    int (*field_set_to_one)(const EC_GROUP *, BIGNUM *r, BN_CTX *);
    /* private key operations */
    size_t (*priv2oct)(const EC_KEY *eckey, unsigned char *buf, size_t len);
    int (*oct2priv)(EC_KEY *eckey, const unsigned char *buf, size_t len);
    int (*set_private)(EC_KEY *eckey, const BIGNUM *priv_key);
    int (*keygen)(EC_KEY *eckey);
    int (*keycheck)(const EC_KEY *eckey);
    int (*keygenpub)(EC_KEY *eckey);
    int (*keycopy)(EC_KEY *dst, const EC_KEY *src);
    void (*keyfinish)(EC_KEY *eckey);
    /* custom ECDH operation */
    int (*ecdh_compute_key)(unsigned char **pout, size_t *poutlen,
        const EC_POINT *pub_key, const EC_KEY *ecdh);
    /* custom ECDSA */
    int (*ecdsa_sign_setup)(EC_KEY *eckey, BN_CTX *ctx, BIGNUM **kinvp,
        BIGNUM **rp);
    ECDSA_SIG *(*ecdsa_sign_sig)(const unsigned char *dgst, int dgstlen,
        const BIGNUM *kinv, const BIGNUM *r,
        EC_KEY *eckey);
    int (*ecdsa_verify_sig)(const unsigned char *dgst, int dgstlen,
        const ECDSA_SIG *sig, EC_KEY *eckey);
    /* Inverse modulo order */
    int (*field_inverse_mod_ord)(const EC_GROUP *, BIGNUM *r,
        const BIGNUM *x, BN_CTX *);
    int (*blind_coordinates)(const EC_GROUP *group, EC_POINT *p, BN_CTX *ctx);
    int (*ladder_pre)(const EC_GROUP *group,
        EC_POINT *r, EC_POINT *s,
        EC_POINT *p, BN_CTX *ctx);
    int (*ladder_step)(const EC_GROUP *group,
        EC_POINT *r, EC_POINT *s,
        EC_POINT *p, BN_CTX *ctx);
    int (*ladder_post)(const EC_GROUP *group,
        EC_POINT *r, EC_POINT *s,
        EC_POINT *p, BN_CTX *ctx);
    int (*group_full_init)(EC_GROUP *group, const unsigned char *data);
    /*-
     * The OSSL_FXN counterpart of 'mul', used by EC_POINT_mul_fxn() when the
     * scalar is secret and must never be materialised as a BIGNUM.
     *
     * Unlike 'mul' this takes a single scalar: a secret scalar always goes
     * through a constant-time single-point multiplication, so the
     * multi-scalar sum that 'mul' supports has no secret-scalar counterpart.
     * Computes scalar * point, or scalar * generator when point is NULL.
     *
     * The scalar is guaranteed to fit the cardinality's bit length on entry,
     * i.e. num_bits(scalar) <= BN_num_bits(cardinality): EC_POINT_mul_fxn()
     * reduces a wider scalar mod cardinality once (see there).  A scalar in
     * [cardinality, 2^bits(cardinality)) is NOT reduced and reaches the method
     * as is; it still yields scalar * point (as cardinality * point is the
     * identity), so implementations must accept that range too.  They may keep
     * a cheap width check only as a safety net.
     *
     * Methods with no OSSL_FXN implementation leave this NULL, and
     * EC_POINT_mul_fxn() falls back to ossl_ec_scalar_mul_ladder_fxn().
     */
    int (*mul_fxn)(const EC_GROUP *group, EC_POINT *r, const OSSL_FXN *scalar,
        const EC_POINT *point, OSSL_FXN_CTX *ctx);
    /*
     * Arena size that 'mul_fxn' needs, so EC_POINT_mul_fxn() can size the
     * OSSL_FXN_CTX it allocates on the caller's behalf.  Follows the OSSL_FXN
     * _ctx_size convention: 0 on error, OSSL_FXN_CTX_SIZE_NONE if 'mul_fxn'
     * needs no context.  Present iff 'mul_fxn' is.
     */
    size_t (*mul_fxn_ctx_size)(const EC_GROUP *group, EC_POINT *r,
        const OSSL_FXN *scalar, const EC_POINT *point);
    /*-
     * Write the affine coordinates of 'point' as fixed-width big-endian byte
     * strings, in constant time.  'x' and/or 'y' may be NULL to skip that
     * coordinate; each non-NULL buffer holds 'len' bytes, the caller's field
     * width.  Unlike point_get_affine_coordinates() the result never passes
     * through a BIGNUM, so it leaks nothing about the coordinates' magnitude -
     * this is the path for a secret point (an ECDH shared point, an SM2 kP).
     *
     * Returns 0 if 'point' is at infinity, mirroring
     * point_get_affine_coordinates().  Methods with no constant-time byte
     * extraction leave this NULL.
     */
    int (*point_get_affine_coords_bytes)(const EC_GROUP *group,
        const EC_POINT *point, unsigned char *x, unsigned char *y, size_t len);
    /*-
     * Inverse modulo the order for OSSL_FXN operands: the OSSL_FXN counterpart
     * of field_inverse_mod_ord.  Used by the constant-time ECDSA nonce inverse
     * so the secret operand never becomes a BIGNUM.  A method with a dedicated
     * constant-time order inverse (e.g. nistz256's assembly addition chain)
     * sets this; the rest leave it NULL and ossl_ec_group_do_inverse_ord_fxn()
     * falls back to OSSL_FXN_mod_inverse_prime() with the group's cached order
     * Montgomery context.
     */
    int (*field_inverse_mod_ord_fxn)(const EC_GROUP *group, OSSL_FXN *r,
        const OSSL_FXN *a, OSSL_FXN_CTX *ctx);
};

/*
 * Types and functions to manipulate pre-computed values.
 */
typedef struct nistp224_pre_comp_st NISTP224_PRE_COMP;
typedef struct nistp256_pre_comp_st NISTP256_PRE_COMP;
typedef struct nistp384_pre_comp_st NISTP384_PRE_COMP;
typedef struct nistp521_pre_comp_st NISTP521_PRE_COMP;
typedef struct nistz256_pre_comp_st NISTZ256_PRE_COMP;
typedef struct ec_pre_comp_st EC_PRE_COMP;

struct ec_group_st {
    const EC_METHOD *meth;
    EC_POINT *generator; /* optional */
    BIGNUM *order, *cofactor;
    /*
     * Cardinality of the curve, i.e. order * cofactor.  A public, immutable
     * group attribute, precomputed by EC_GROUP_set_generator() so the
     * scalar-multiplication path need not recompute it.
     */
    BIGNUM *cardinality;
    int curve_name; /* optional NID for named curve */
    int asn1_flag; /* flag to control the asn1 encoding */
    int decoded_from_explicit_params; /* set if decoded from explicit
                                       * curve parameters encoding */
    point_conversion_form_t asn1_form;
    unsigned char *seed; /* optional seed for parameters (appears in
                          * ASN1) */
    size_t seed_len;
    /*
     * The following members are handled by the method functions, even if
     * they appear generic
     */
    /*
     * Field specification. For curves over GF(p), this is the modulus; for
     * curves over GF(2^m), this is the irreducible polynomial defining the
     * field.
     */
    BIGNUM *field;
    /*
     * Field specification for curves over GF(2^m). The irreducible f(t) is
     * then of the form: t^poly[0] + t^poly[1] + ... + t^poly[k] where m =
     * poly[0] > poly[1] > ... > poly[k] = 0. The array is terminated with
     * poly[k+1]=-1. All elliptic curve irreducibles have at most 5 non-zero
     * terms.
     */
    int poly[6];
    /*
     * Curve coefficients. (Here the assumption is that BIGNUMs can be used
     * or abused for all kinds of fields, not just GF(p).) For characteristic
     * > 3, the curve is defined by a Weierstrass equation of the form y^2 =
     * x^3 + a*x + b. For characteristic 2, the curve is defined by an
     * equation of the form y^2 + x*y = x^3 + a*x^2 + b.
     */
    BIGNUM *a, *b;
    /* enable optimized point arithmetic for special case */
    int a_is_minus3;
    /* method-specific (e.g., Montgomery structure) */
    void *field_data1;
    /* method-specific */
    void *field_data2;
    /* method-specific */
    int (*field_mod_func)(BIGNUM *, const BIGNUM *, const BIGNUM *,
        BN_CTX *);
    /*
     * Montgomery context for the field modulus, in OSSL_FXN form.  Built by
     * EC_GROUP_set_curve() for prime-field (GF(p)) groups and shared by the
     * constant-time OSSL_FXN point arithmetic; NULL for GF(2^m) groups.  Unlike
     * the method-specific field_data1 (a BN_MONT_CTX used by the BIGNUM field
     * ops) this is generic and owned by the EC layer.  It is built whatever
     * the coordinate representation, so whether coordinates are in Montgomery
     * form is told by meth->field_encode, not by this being set.
     */
    OSSL_FXN_MONT_CTX *fxn_mont_ctx;
    /*
     * The field modulus as a significant-width OSSL_FXN, built by
     * EC_GROUP_set_curve() alongside fxn_mont_ctx and used as the modulus (and
     * the width source) throughout the constant-time OSSL_FXN point arithmetic.
     * It is a tight copy of group->field: its width equals group->field's
     * significant-word count, not the (possibly larger) allocation width of
     * the BIGNUM's OSSL_FXN view.  The ladder needs a width that matches
     * fxn_mont_ctx (OSSL_FXN_mul_mont_quick() asserts the operand widths equal
     * the modulus width), so it uses this rather than
     * bn_get_ossl_fxn(group->field), whose width can exceed the modulus.
     * NULL until the curve is set and for GF(2^m) groups.
     */
    OSSL_FXN *field_fxn;
    /* data for ECDSA inverse */
    BN_MONT_CTX *mont_data;
    /*
     * Montgomery context for the group order, in OSSL_FXN form: the OSSL_FXN
     * counterpart of mont_data.  Built alongside mont_data (in
     * ec_precompute_mont_data() and the nistz256 full initialiser) and passed
     * to OSSL_FXN_mod_inverse_prime() so the constant-time ECDSA nonce inverse
     * reuses one cached context instead of rebuilding it per signature.  NULL
     * when the order is absent or has no OSSL_FXN view.
     */
    OSSL_FXN_MONT_CTX *fxn_mont_ctx_ord;

    /*
     * Precomputed values for speed. The PCT_xxx names match the
     * pre_comp.xxx union names; see the SETPRECOMP and HAVEPRECOMP
     * macros, below.
     */
    enum {
        PCT_none,
        PCT_nistp224,
        PCT_nistp256,
        PCT_nistp384,
        PCT_nistp521,
        PCT_nistz256,
        PCT_ec
    } pre_comp_type;
    union {
        NISTP224_PRE_COMP *nistp224;
        NISTP256_PRE_COMP *nistp256;
        NISTP384_PRE_COMP *nistp384;
        NISTP521_PRE_COMP *nistp521;
        NISTZ256_PRE_COMP *nistz256;
        EC_PRE_COMP *ec;
    } pre_comp;

    OSSL_LIB_CTX *libctx;
    char *propq;
};

#define SETPRECOMP(g, type, pre) \
    g->pre_comp_type = PCT_##type, g->pre_comp.type = pre
#define HAVEPRECOMP(g, type) \
    g->pre_comp_type == PCT_##type && g->pre_comp.type != NULL

struct ec_key_st {
    const EC_KEY_METHOD *meth;
    int version;
    EC_GROUP *group;
    EC_POINT *pub_key;
    BIGNUM *priv_key;
    unsigned int enc_flag;
    CRYPTO_REF_COUNT references;
    int flags;
#ifndef FIPS_MODULE
    CRYPTO_EX_DATA ex_data;
#endif
    OSSL_LIB_CTX *libctx;
    char *propq;

    /* Provider data */
    size_t dirty_cnt; /* If any key material changes, increment this */
};

struct ec_point_st {
    const EC_METHOD *meth;
    /* NID for the curve if known */
    int curve_name;
    /*
     * All members except 'meth' are handled by the method functions, even if
     * they appear generic
     */
    BIGNUM *X;
    BIGNUM *Y;
    BIGNUM *Z; /* Jacobian projective coordinates: * (X, Y,
                * Z) represents (X/Z^2, Y/Z^3) if Z != 0 */
    int Z_is_one; /* enable optimized point arithmetic for
                   * special case */
};

static ossl_inline int ec_point_is_compat(const EC_POINT *point,
    const EC_GROUP *group)
{
    return group->meth == point->meth
        && (group->curve_name == 0
            || point->curve_name == 0
            || group->curve_name == point->curve_name);
}

NISTP224_PRE_COMP *EC_nistp224_pre_comp_dup(NISTP224_PRE_COMP *);
NISTP256_PRE_COMP *EC_nistp256_pre_comp_dup(NISTP256_PRE_COMP *);
NISTP384_PRE_COMP *ossl_ec_nistp384_pre_comp_dup(NISTP384_PRE_COMP *);
NISTP521_PRE_COMP *EC_nistp521_pre_comp_dup(NISTP521_PRE_COMP *);
NISTZ256_PRE_COMP *EC_nistz256_pre_comp_dup(NISTZ256_PRE_COMP *);
NISTP256_PRE_COMP *EC_nistp256_pre_comp_dup(NISTP256_PRE_COMP *);
EC_PRE_COMP *EC_ec_pre_comp_dup(EC_PRE_COMP *);

void EC_pre_comp_free(EC_GROUP *group);
void EC_nistp224_pre_comp_free(NISTP224_PRE_COMP *);
void EC_nistp256_pre_comp_free(NISTP256_PRE_COMP *);
void ossl_ec_nistp384_pre_comp_free(NISTP384_PRE_COMP *);
void EC_nistp521_pre_comp_free(NISTP521_PRE_COMP *);
void EC_nistz256_pre_comp_free(NISTZ256_PRE_COMP *);
void EC_ec_pre_comp_free(EC_PRE_COMP *);

/*
 * method functions in ec_mult.c (ec_lib.c uses these as defaults if
 * group->method->mul is 0)
 */
int ossl_ec_wNAF_mul(const EC_GROUP *group, EC_POINT *r, const BIGNUM *scalar,
    size_t num, const EC_POINT *points[],
    const BIGNUM *scalars[], BN_CTX *);
int ossl_ec_wNAF_precompute_mult(EC_GROUP *group, BN_CTX *);
int ossl_ec_wNAF_have_precompute_mult(const EC_GROUP *group);

/* method functions in ecp_smpl.c */
int ossl_ec_GFp_simple_group_init(EC_GROUP *);
void ossl_ec_GFp_simple_group_finish(EC_GROUP *);
void ossl_ec_GFp_simple_group_clear_finish(EC_GROUP *);
int ossl_ec_GFp_simple_group_copy(EC_GROUP *, const EC_GROUP *);
int ossl_ec_GFp_simple_group_set_curve(EC_GROUP *, const BIGNUM *p,
    const BIGNUM *a, const BIGNUM *b,
    BN_CTX *);
int ossl_ec_GFp_simple_group_get_curve(const EC_GROUP *, BIGNUM *p, BIGNUM *a,
    BIGNUM *b, BN_CTX *);
int ossl_ec_GFp_simple_group_get_degree(const EC_GROUP *);
int ossl_ec_GFp_simple_group_check_discriminant(const EC_GROUP *, BN_CTX *);
int ossl_ec_GFp_simple_point_init(EC_POINT *);
void ossl_ec_GFp_simple_point_finish(EC_POINT *);
void ossl_ec_GFp_simple_point_clear_finish(EC_POINT *);
int ossl_ec_GFp_simple_point_copy(EC_POINT *, const EC_POINT *);
int ossl_ec_GFp_simple_point_set_to_infinity(const EC_GROUP *, EC_POINT *);
int ossl_ec_GFp_simple_set_Jprojective_coordinates_GFp(const EC_GROUP *,
    EC_POINT *,
    const BIGNUM *x,
    const BIGNUM *y,
    const BIGNUM *z,
    BN_CTX *);
int ossl_ec_GFp_simple_get_Jprojective_coordinates_GFp(const EC_GROUP *,
    const EC_POINT *,
    BIGNUM *x,
    BIGNUM *y, BIGNUM *z,
    BN_CTX *);
int ossl_ec_GFp_simple_point_set_affine_coordinates(const EC_GROUP *, EC_POINT *,
    const BIGNUM *x,
    const BIGNUM *y, BN_CTX *);
int ossl_ec_GFp_simple_point_get_affine_coordinates(const EC_GROUP *,
    const EC_POINT *, BIGNUM *x,
    BIGNUM *y, BN_CTX *);
/**
 * Get the affine coordinates of a point as fixed-width big-endian byte
 * strings, without giving them BIGNUM form.  x and/or y may be NULL to
 * skip that coordinate; each non-NULL buffer is len bytes wide.
 *
 * @param[in]   group   the group the point belongs to.
 * @param[in]   point   the point to extract from (unnamed in the prototype).
 * @param[out]  x       buffer for the x coordinate, or NULL.
 * @param[out]  y       buffer for the y coordinate, or NULL.
 * @param[in]   len     the width of each non-NULL buffer, in bytes.
 * @returns             1 on success, 0 on failure or if the point is at
 *                      infinity.
 */
int ossl_ec_GFp_simple_point_get_affine_coords_bytes(const EC_GROUP *,
    const EC_POINT *, unsigned char *x,
    unsigned char *y, size_t len);
int ossl_ec_GFp_simple_set_compressed_coordinates(const EC_GROUP *, EC_POINT *,
    const BIGNUM *x, int y_bit,
    BN_CTX *);
size_t ossl_ec_GFp_simple_point2oct(const EC_GROUP *, const EC_POINT *,
    point_conversion_form_t form,
    unsigned char *buf, size_t len, BN_CTX *);
int ossl_ec_GFp_simple_oct2point(const EC_GROUP *, EC_POINT *,
    const unsigned char *buf, size_t len, BN_CTX *);
int ossl_ec_GFp_simple_add(const EC_GROUP *, EC_POINT *r, const EC_POINT *a,
    const EC_POINT *b, BN_CTX *);
int ossl_ec_GFp_simple_dbl(const EC_GROUP *, EC_POINT *r, const EC_POINT *a,
    BN_CTX *);
int ossl_ec_GFp_simple_invert(const EC_GROUP *, EC_POINT *, BN_CTX *);
int ossl_ec_GFp_simple_is_at_infinity(const EC_GROUP *, const EC_POINT *);
int ossl_ec_GFp_simple_is_on_curve(const EC_GROUP *, const EC_POINT *, BN_CTX *);
int ossl_ec_GFp_simple_cmp(const EC_GROUP *, const EC_POINT *a,
    const EC_POINT *b, BN_CTX *);
int ossl_ec_GFp_simple_make_affine(const EC_GROUP *, EC_POINT *, BN_CTX *);
int ossl_ec_GFp_simple_points_make_affine(const EC_GROUP *, size_t num,
    EC_POINT *[], BN_CTX *);
int ossl_ec_GFp_simple_field_mul(const EC_GROUP *, BIGNUM *r, const BIGNUM *a,
    const BIGNUM *b, BN_CTX *);
int ossl_ec_GFp_simple_field_sqr(const EC_GROUP *, BIGNUM *r, const BIGNUM *a,
    BN_CTX *);
int ossl_ec_GFp_simple_field_inv(const EC_GROUP *, BIGNUM *r, const BIGNUM *a,
    BN_CTX *);
int ossl_ec_GFp_simple_blind_coordinates(const EC_GROUP *group, EC_POINT *p,
    BN_CTX *ctx);
int ossl_ec_GFp_simple_ladder_pre(const EC_GROUP *group,
    EC_POINT *r, EC_POINT *s,
    EC_POINT *p, BN_CTX *ctx);
int ossl_ec_GFp_simple_ladder_step(const EC_GROUP *group,
    EC_POINT *r, EC_POINT *s,
    EC_POINT *p, BN_CTX *ctx);
int ossl_ec_GFp_simple_ladder_post(const EC_GROUP *group,
    EC_POINT *r, EC_POINT *s,
    EC_POINT *p, BN_CTX *ctx);

/* method functions in ecp_mont.c */
int ossl_ec_GFp_mont_group_init(EC_GROUP *);
int ossl_ec_GFp_mont_group_set_curve(EC_GROUP *, const BIGNUM *p,
    const BIGNUM *a,
    const BIGNUM *b, BN_CTX *);
void ossl_ec_GFp_mont_group_finish(EC_GROUP *);
void ossl_ec_GFp_mont_group_clear_finish(EC_GROUP *);
int ossl_ec_GFp_mont_group_copy(EC_GROUP *, const EC_GROUP *);
int ossl_ec_GFp_mont_field_mul(const EC_GROUP *, BIGNUM *r, const BIGNUM *a,
    const BIGNUM *b, BN_CTX *);
int ossl_ec_GFp_mont_field_sqr(const EC_GROUP *, BIGNUM *r, const BIGNUM *a,
    BN_CTX *);
int ossl_ec_GFp_mont_field_inv(const EC_GROUP *, BIGNUM *r, const BIGNUM *a,
    BN_CTX *);
int ossl_ec_GFp_mont_field_encode(const EC_GROUP *, BIGNUM *r, const BIGNUM *a,
    BN_CTX *);
int ossl_ec_GFp_mont_field_decode(const EC_GROUP *, BIGNUM *r, const BIGNUM *a,
    BN_CTX *);
int ossl_ec_GFp_mont_field_set_to_one(const EC_GROUP *, BIGNUM *r, BN_CTX *);

/**
 * Copy a BIGNUM field element (a coordinate or a curve coefficient) into 'dst'
 * at fixed width, reading a zero value's NULL OSSL_FXN view as the value zero.
 * bn_get_ossl_fxn() keeps no limbs for a value of zero and so hands back NULL,
 * which is how a == 0 is held on curves like secp256k1, and how a zero
 * coordinate is held on any curve; treat NULL as 0 rather than dereferencing it.
 *
 * @param[out]  dst     the fixed-width destination.
 * @param[in]   src     the field element to copy.
 * @returns             1 on success, 0 on error.
 */
int ossl_ec_fxn_read(OSSL_FXN *dst, const BIGNUM *src);

/**
 * Tell whether a scalar has more than a given number of significant bits.
 * The result is public: a reduced secret scalar never does.
 *
 * @param[in]   scalar  the scalar.
 * @param[in]   bits    the maximum number of significant bits.
 * @returns             1 if the scalar is wider than that, 0 otherwise.
 */
int ossl_ec_fxn_scalar_too_wide(const OSSL_FXN *scalar, size_t bits);

/**
 * Tell whether a secret value is zero, for values whose zeroness is public,
 * such as whether a point's Z is zero.  Use bn_get_ossl_fxn() for a BIGNUM,
 * rather than its top, which may have been set from secret limbs.
 *
 * @param[in]   a       the value.
 * @returns             1 if |a| is zero, 0 otherwise.
 */
int ossl_ec_fxn_is_zero_public(const OSSL_FXN *a);

/**
 * OSSL_FXN counterpart of ossl_ec_GFp_simple_ladder_step(), used by
 * ossl_ec_scalar_mul_ladder_fxn() for any prime-field (GF(p)) group.
 *
 * This is the x-only (differential) ladder step: a fixed, branchless sequence
 * of field operations on r's and s's X/Z coordinates (with p affine), done
 * through the coordinates' OSSL_FXN view (no BIGNUM copy, no reallocation).  It
 * has no value-dependent control flow, so it is genuinely constant-time.
 *
 * r, s and p must be distinct.  The helper widens r's and s's coordinates in
 * place and copies the public base coordinate p->X together with group->a /
 * group->b into field-width temporaries, so no operand needs to be pre-"cleaned"
 * to the field width.  @p ctx is sized per the *_ctx_size companion.
 *
 * @param[in]      group  the group to compute in.
 * @param[in,out]  r      first ladder point (X/Z only).
 * @param[in,out]  s      second ladder point (X/Z only).
 * @param[in]      p      the affine base point.
 * @param[in]      ctx    the OSSL_FXN_CTX arena for scratch.
 * @returns               1 on success, 0 on error.
 */
int ossl_ec_point_ladder_step_fxn(const EC_GROUP *group, EC_POINT *r,
    EC_POINT *s, EC_POINT *p, OSSL_FXN_CTX *ctx);
/**
 * Calculate the OSSL_FXN_CTX arena size that ossl_ec_point_ladder_step_fxn()
 * needs.  The points act as width-only models.
 *
 * @param[in]   group   the group to size for.
 * @param[in]   r       a model for the first ladder point.
 * @param[in]   s       a model for the second ladder point.
 * @param[in]   p       a model for the base point.
 * @returns             the arena size in bytes, 0 on error.
 */
size_t ossl_ec_point_ladder_step_fxn_ctx_size(const EC_GROUP *group,
    EC_POINT *r, EC_POINT *s, EC_POINT *p);

/**
 * OSSL_FXN counterpart of ossl_ec_GFp_simple_ladder_pre(): initialises the
 * ladder state to (r := 2p, s := p) in x-only projective coordinates and
 * applies coordinate blinding (random, via OSSL_FXN_priv_rand_range()).  Works
 * on the coordinates' OSSL_FXN view; @p p must be affine (p->Z_is_one).  As in
 * the step, p->X and group->a / group->b are copied into field-width
 * temporaries, so no operand needs pre-"cleaning".  The only branch is on the
 * public p->Z_is_one.
 *
 * @param[in]   group   the group to compute in.
 * @param[out]  r       receives 2p in x-only projective form.
 * @param[out]  s       receives p in x-only projective form.
 * @param[in]   p       the affine base point.
 * @param[in]   ctx     the OSSL_FXN_CTX arena for scratch.
 * @returns             1 on success, 0 on error.
 */
int ossl_ec_point_ladder_pre_fxn(const EC_GROUP *group, EC_POINT *r,
    EC_POINT *s, EC_POINT *p, OSSL_FXN_CTX *ctx);
/**
 * Calculate the OSSL_FXN_CTX arena size that ossl_ec_point_ladder_pre_fxn()
 * needs.  The points act as width-only models.
 *
 * @param[in]   group   the group to size for.
 * @param[in]   r       a model for the first ladder point.
 * @param[in]   s       a model for the second ladder point.
 * @param[in]   p       a model for the base point.
 * @returns             the arena size in bytes, 0 on error.
 */
size_t ossl_ec_point_ladder_pre_fxn_ctx_size(const EC_GROUP *group,
    EC_POINT *r, EC_POINT *s, EC_POINT *p);

/**
 * OSSL_FXN counterpart of ossl_ec_GFp_simple_ladder_post(): recovers the affine
 * coordinates of r from the final x-only ladder state (r, s) and the affine
 * base p.  The single field inversion uses Fermat's little theorem with the
 * public exponent field-2 (via OSSL_FXN_mod_exp_mont()), preserving the
 * constant-time profile of the BIGNUM original.  The two early returns
 * (r->Z == 0 -> infinity, s->Z == 0 -> -p) branch on the public result, again
 * exactly as the original does.
 *
 * @param[in]      group  the group to compute in.
 * @param[in,out]  r      the ladder point to normalise to affine.
 * @param[in]      s      the other final ladder point.
 * @param[in]      p      the affine base point.
 * @param[in]      ctx    the OSSL_FXN_CTX arena for scratch.
 * @returns               1 on success, 0 on error.
 */
int ossl_ec_point_ladder_post_fxn(const EC_GROUP *group, EC_POINT *r,
    EC_POINT *s, EC_POINT *p, OSSL_FXN_CTX *ctx);
/**
 * Calculate the OSSL_FXN_CTX arena size that ossl_ec_point_ladder_post_fxn()
 * needs.  The points act as width-only models.
 *
 * @param[in]   group   the group to size for.
 * @param[in]   r       a model for the first ladder point.
 * @param[in]   s       a model for the second ladder point.
 * @param[in]   p       a model for the base point.
 * @returns             the arena size in bytes, 0 on error.
 */
size_t ossl_ec_point_ladder_post_fxn_ctx_size(const EC_GROUP *group,
    EC_POINT *r, EC_POINT *s, EC_POINT *p);

/* method functions in ecp_nist.c */
int ossl_ec_GFp_nist_group_copy(EC_GROUP *dest, const EC_GROUP *src);
int ossl_ec_GFp_nist_group_set_curve(EC_GROUP *, const BIGNUM *p,
    const BIGNUM *a, const BIGNUM *b, BN_CTX *);
int ossl_ec_GFp_nist_field_mul(const EC_GROUP *, BIGNUM *r, const BIGNUM *a,
    const BIGNUM *b, BN_CTX *);
int ossl_ec_GFp_nist_field_sqr(const EC_GROUP *, BIGNUM *r, const BIGNUM *a,
    BN_CTX *);

/* method functions in ec2_smpl.c */
int ossl_ec_GF2m_simple_group_init(EC_GROUP *);
void ossl_ec_GF2m_simple_group_finish(EC_GROUP *);
void ossl_ec_GF2m_simple_group_clear_finish(EC_GROUP *);
int ossl_ec_GF2m_simple_group_copy(EC_GROUP *, const EC_GROUP *);
int ossl_ec_GF2m_simple_group_set_curve(EC_GROUP *, const BIGNUM *p,
    const BIGNUM *a, const BIGNUM *b,
    BN_CTX *);
int ossl_ec_GF2m_simple_group_get_curve(const EC_GROUP *, BIGNUM *p, BIGNUM *a,
    BIGNUM *b, BN_CTX *);
int ossl_ec_GF2m_simple_group_get_degree(const EC_GROUP *);
int ossl_ec_GF2m_simple_group_check_discriminant(const EC_GROUP *, BN_CTX *);
int ossl_ec_GF2m_simple_point_init(EC_POINT *);
void ossl_ec_GF2m_simple_point_finish(EC_POINT *);
void ossl_ec_GF2m_simple_point_clear_finish(EC_POINT *);
int ossl_ec_GF2m_simple_point_copy(EC_POINT *, const EC_POINT *);
int ossl_ec_GF2m_simple_point_set_to_infinity(const EC_GROUP *, EC_POINT *);
int ossl_ec_GF2m_simple_point_set_affine_coordinates(const EC_GROUP *,
    EC_POINT *,
    const BIGNUM *x,
    const BIGNUM *y, BN_CTX *);
int ossl_ec_GF2m_simple_point_get_affine_coordinates(const EC_GROUP *,
    const EC_POINT *, BIGNUM *x,
    BIGNUM *y, BN_CTX *);
int ossl_ec_GF2m_simple_set_compressed_coordinates(const EC_GROUP *, EC_POINT *,
    const BIGNUM *x, int y_bit,
    BN_CTX *);
size_t ossl_ec_GF2m_simple_point2oct(const EC_GROUP *, const EC_POINT *,
    point_conversion_form_t form,
    unsigned char *buf, size_t len, BN_CTX *);
int ossl_ec_GF2m_simple_oct2point(const EC_GROUP *, EC_POINT *,
    const unsigned char *buf, size_t len, BN_CTX *);
int ossl_ec_GF2m_simple_add(const EC_GROUP *, EC_POINT *r, const EC_POINT *a,
    const EC_POINT *b, BN_CTX *);
int ossl_ec_GF2m_simple_dbl(const EC_GROUP *, EC_POINT *r, const EC_POINT *a,
    BN_CTX *);
int ossl_ec_GF2m_simple_invert(const EC_GROUP *, EC_POINT *, BN_CTX *);
int ossl_ec_GF2m_simple_is_at_infinity(const EC_GROUP *, const EC_POINT *);
int ossl_ec_GF2m_simple_is_on_curve(const EC_GROUP *, const EC_POINT *, BN_CTX *);
int ossl_ec_GF2m_simple_cmp(const EC_GROUP *, const EC_POINT *a,
    const EC_POINT *b, BN_CTX *);
int ossl_ec_GF2m_simple_make_affine(const EC_GROUP *, EC_POINT *, BN_CTX *);
int ossl_ec_GF2m_simple_points_make_affine(const EC_GROUP *, size_t num,
    EC_POINT *[], BN_CTX *);
int ossl_ec_GF2m_simple_field_mul(const EC_GROUP *, BIGNUM *r, const BIGNUM *a,
    const BIGNUM *b, BN_CTX *);
int ossl_ec_GF2m_simple_field_sqr(const EC_GROUP *, BIGNUM *r, const BIGNUM *a,
    BN_CTX *);
int ossl_ec_GF2m_simple_field_div(const EC_GROUP *, BIGNUM *r, const BIGNUM *a,
    const BIGNUM *b, BN_CTX *);

#ifndef OPENSSL_NO_EC_NISTP_64_GCC_128
#ifdef B_ENDIAN
#error "Can not enable ec_nistp_64_gcc_128 on big-endian systems"
#endif

/* method functions in ecp_nistp224.c */
int ossl_ec_GFp_nistp224_group_init(EC_GROUP *group);
int ossl_ec_GFp_nistp224_group_set_curve(EC_GROUP *group, const BIGNUM *p,
    const BIGNUM *a, const BIGNUM *n,
    BN_CTX *);
int ossl_ec_GFp_nistp224_point_get_affine_coordinates(const EC_GROUP *group,
    const EC_POINT *point,
    BIGNUM *x, BIGNUM *y,
    BN_CTX *ctx);
int ossl_ec_GFp_nistp224_mul(const EC_GROUP *group, EC_POINT *r,
    const BIGNUM *scalar, size_t num,
    const EC_POINT *points[], const BIGNUM *scalars[],
    BN_CTX *);
int ossl_ec_GFp_nistp224_points_mul(const EC_GROUP *group, EC_POINT *r,
    const BIGNUM *scalar, size_t num,
    const EC_POINT *points[],
    const BIGNUM *scalars[], BN_CTX *ctx);
int ossl_ec_GFp_nistp224_precompute_mult(EC_GROUP *group, BN_CTX *ctx);
int ossl_ec_GFp_nistp224_have_precompute_mult(const EC_GROUP *group);

/* method functions in ecp_nistp256.c */
int ossl_ec_GFp_nistp256_group_init(EC_GROUP *group);
int ossl_ec_GFp_nistp256_group_set_curve(EC_GROUP *group, const BIGNUM *p,
    const BIGNUM *a, const BIGNUM *n,
    BN_CTX *);
int ossl_ec_GFp_nistp256_point_get_affine_coordinates(const EC_GROUP *group,
    const EC_POINT *point,
    BIGNUM *x, BIGNUM *y,
    BN_CTX *ctx);
int ossl_ec_GFp_nistp256_mul(const EC_GROUP *group, EC_POINT *r,
    const BIGNUM *scalar, size_t num,
    const EC_POINT *points[], const BIGNUM *scalars[],
    BN_CTX *);
int ossl_ec_GFp_nistp256_points_mul(const EC_GROUP *group, EC_POINT *r,
    const BIGNUM *scalar, size_t num,
    const EC_POINT *points[],
    const BIGNUM *scalars[], BN_CTX *ctx);
int ossl_ec_GFp_nistp256_precompute_mult(EC_GROUP *group, BN_CTX *ctx);
int ossl_ec_GFp_nistp256_have_precompute_mult(const EC_GROUP *group);

/* method functions in ecp_nistp384.c */
int ossl_ec_GFp_nistp384_group_init(EC_GROUP *group);
int ossl_ec_GFp_nistp384_group_set_curve(EC_GROUP *group, const BIGNUM *p,
    const BIGNUM *a, const BIGNUM *n,
    BN_CTX *);
int ossl_ec_GFp_nistp384_point_get_affine_coordinates(const EC_GROUP *group,
    const EC_POINT *point,
    BIGNUM *x, BIGNUM *y,
    BN_CTX *ctx);
int ossl_ec_GFp_nistp384_mul(const EC_GROUP *group, EC_POINT *r,
    const BIGNUM *scalar, size_t num,
    const EC_POINT *points[], const BIGNUM *scalars[],
    BN_CTX *);
int ossl_ec_GFp_nistp384_points_mul(const EC_GROUP *group, EC_POINT *r,
    const BIGNUM *scalar, size_t num,
    const EC_POINT *points[],
    const BIGNUM *scalars[], BN_CTX *ctx);
int ossl_ec_GFp_nistp384_precompute_mult(EC_GROUP *group, BN_CTX *ctx);
int ossl_ec_GFp_nistp384_have_precompute_mult(const EC_GROUP *group);
const EC_METHOD *ossl_ec_GFp_nistp384_method(void);

/* method functions in ecp_nistp521.c */
int ossl_ec_GFp_nistp521_group_init(EC_GROUP *group);
int ossl_ec_GFp_nistp521_group_set_curve(EC_GROUP *group, const BIGNUM *p,
    const BIGNUM *a, const BIGNUM *n,
    BN_CTX *);
int ossl_ec_GFp_nistp521_point_get_affine_coordinates(const EC_GROUP *group,
    const EC_POINT *point,
    BIGNUM *x, BIGNUM *y,
    BN_CTX *ctx);
int ossl_ec_GFp_nistp521_mul(const EC_GROUP *group, EC_POINT *r,
    const BIGNUM *scalar, size_t num,
    const EC_POINT *points[], const BIGNUM *scalars[],
    BN_CTX *);
int ossl_ec_GFp_nistp521_points_mul(const EC_GROUP *group, EC_POINT *r,
    const BIGNUM *scalar, size_t num,
    const EC_POINT *points[],
    const BIGNUM *scalars[], BN_CTX *ctx);
int ossl_ec_GFp_nistp521_precompute_mult(EC_GROUP *group, BN_CTX *ctx);
int ossl_ec_GFp_nistp521_have_precompute_mult(const EC_GROUP *group);

/* utility functions in ecp_nistputil.c */
void ossl_ec_GFp_nistp_points_make_affine_internal(size_t num, void *point_array,
    size_t felem_size,
    void *tmp_felems,
    void (*felem_one)(void *out),
    int (*felem_is_zero)(const void *in),
    void (*felem_assign)(void *out, const void *in),
    void (*felem_square)(void *out, const void *in),
    void (*felem_mul)(void *out,
        const void *in1,
        const void *in2),
    void (*felem_inv)(void *out, const void *in),
    void (*felem_contract)(void *out, const void *in));
/**
 * Write a scalar as a fixed-width little-endian byte string.
 *
 * @param[out]  out     the destination buffer.
 * @param[in]   len     the width of out, in bytes.
 * @param[in]   scalar  the scalar to serialise.
 * @returns             1 on success, 0 on error.
 */
int ossl_ec_GFp_nistp_fxn_scalar_bytes(unsigned char *out, size_t len,
    const OSSL_FXN *scalar);
/**
 * Store a point computed by an ecp_nistp* implementation in Jacobian
 * projective coordinates, without reducing them or deriving anything from
 * their values but whether Z is one, which is declassified.  The point may be
 * secret (an ECDH shared point), so unlike
 * ossl_ec_GFp_simple_set_Jprojective_coordinates_GFp() this never builds a
 * variable-width BIGNUM or divides by the field modulus.
 *
 * @param[out]  r       the point.
 * @param[in]   x       X, as len big-endian bytes, fully reduced.
 * @param[in]   y       Y, likewise.
 * @param[in]   z       Z, likewise.
 * @param[in]   len     the width of each coordinate, in bytes.
 * @returns             1 on success, 0 on error.
 */
int ossl_ec_GFp_nistp_set_Jprojective_bytes(EC_POINT *r,
    const unsigned char *x, const unsigned char *y, const unsigned char *z,
    size_t len);
void ossl_ec_GFp_nistp_recode_scalar_bits(unsigned char *sign,
    unsigned char *digit,
    unsigned char in);
#endif
int ossl_ec_group_simple_order_bits(const EC_GROUP *group);

/**
 *  Creates a new EC_GROUP object
 *  \param   libctx The associated library context or NULL for the default
 *                  library context
 *  \param   propq  Any property query string
 *  \param   meth   EC_METHOD to use
 *  \return  newly created EC_GROUP object or NULL in case of an error.
 */
EC_GROUP *ossl_ec_group_new_ex(OSSL_LIB_CTX *libctx, const char *propq,
    const EC_METHOD *meth);

#ifdef ECP_NISTZ256_ASM
/** Returns GFp methods using montgomery multiplication, with x86-64 optimized
 * P256. See http://eprint.iacr.org/2013/816.
 *  \return  EC_METHOD object
 */
const EC_METHOD *EC_GFp_nistz256_method(void);
#endif
#ifdef S390X_EC_ASM
const EC_METHOD *EC_GFp_s390x_nistp256_method(void);
const EC_METHOD *EC_GFp_s390x_nistp384_method(void);
const EC_METHOD *EC_GFp_s390x_nistp521_method(void);
#endif

size_t ossl_ec_key_simple_priv2oct(const EC_KEY *eckey,
    unsigned char *buf, size_t len);
int ossl_ec_key_simple_oct2priv(EC_KEY *eckey, const unsigned char *buf,
    size_t len);
int ossl_ec_key_simple_generate_key(EC_KEY *eckey);
int ossl_ec_key_simple_generate_public_key(EC_KEY *eckey);
int ossl_ec_key_simple_check_key(const EC_KEY *eckey);

#ifdef ECP_SM2P256_ASM
/* Returns optimized methods for SM2 */
const EC_METHOD *EC_GFp_sm2p256_method(void);
#endif

int ossl_ec_curve_nid_from_params(const EC_GROUP *group, BN_CTX *ctx);

/* EC_METHOD definitions */

struct ec_key_method_st {
    const char *name;
    int32_t flags;
    int (*init)(EC_KEY *key);
    void (*finish)(EC_KEY *key);
    int (*copy)(EC_KEY *dest, const EC_KEY *src);
    int (*set_group)(EC_KEY *key, const EC_GROUP *grp);
    int (*set_private)(EC_KEY *key, const BIGNUM *priv_key);
    int (*set_public)(EC_KEY *key, const EC_POINT *pub_key);
    int (*keygen)(EC_KEY *key);
    int (*compute_key)(unsigned char **pout, size_t *poutlen,
        const EC_POINT *pub_key, const EC_KEY *ecdh);
    int (*sign)(int type, const unsigned char *dgst, int dlen, unsigned char *sig, unsigned int *siglen, const BIGNUM *kinv,
        const BIGNUM *r, EC_KEY *eckey);
    int (*sign_setup)(EC_KEY *eckey, BN_CTX *ctx_in, BIGNUM **kinvp,
        BIGNUM **rp);
    ECDSA_SIG *(*sign_sig)(const unsigned char *dgst, int dgst_len,
        const BIGNUM *in_kinv, const BIGNUM *in_r,
        EC_KEY *eckey);

    int (*verify)(int type, const unsigned char *dgst, int dgst_len,
        const unsigned char *sigbuf, int sig_len, EC_KEY *eckey);
    int (*verify_sig)(const unsigned char *dgst, int dgst_len,
        const ECDSA_SIG *sig, EC_KEY *eckey);
};

#define EC_KEY_METHOD_DYNAMIC 1

EC_KEY *ossl_ec_key_new_method_int(OSSL_LIB_CTX *libctx, const char *propq);

int ossl_ec_key_gen(EC_KEY *eckey);
int ossl_ecdh_compute_key(unsigned char **pout, size_t *poutlen,
    const EC_POINT *pub_key, const EC_KEY *ecdh);
int ossl_ecdh_simple_compute_key(unsigned char **pout, size_t *poutlen,
    const EC_POINT *pub_key, const EC_KEY *ecdh);

struct ECDSA_SIG_st {
    BIGNUM *r;
    BIGNUM *s;
};

int ossl_ecdsa_sign_setup(EC_KEY *eckey, BN_CTX *ctx_in, BIGNUM **kinvp,
    BIGNUM **rp);
int ossl_ecdsa_sign(int type, const unsigned char *dgst, int dlen,
    unsigned char *sig, unsigned int *siglen,
    const BIGNUM *kinv, const BIGNUM *r, EC_KEY *eckey);
ECDSA_SIG *ossl_ecdsa_sign_sig(const unsigned char *dgst, int dgst_len,
    const BIGNUM *in_kinv, const BIGNUM *in_r,
    EC_KEY *eckey);
int ossl_ecdsa_verify(int type, const unsigned char *dgst, int dgst_len,
    const unsigned char *sigbuf, int sig_len, EC_KEY *eckey);
int ossl_ecdsa_verify_sig(const unsigned char *dgst, int dgst_len,
    const ECDSA_SIG *sig, EC_KEY *eckey);
int ossl_ecdsa_simple_sign_setup(EC_KEY *eckey, BN_CTX *ctx_in, BIGNUM **kinvp,
    BIGNUM **rp);
ECDSA_SIG *ossl_ecdsa_simple_sign_sig(const unsigned char *dgst, int dgst_len,
    const BIGNUM *in_kinv, const BIGNUM *in_r,
    EC_KEY *eckey);
int ossl_ecdsa_simple_verify_sig(const unsigned char *dgst, int dgst_len,
    const ECDSA_SIG *sig, EC_KEY *eckey);

/*-
 * This functions computes a single point multiplication over the EC group,
 * using, at a high level, a Montgomery ladder with conditional swaps, with
 * various timing attack defenses.
 *
 * It performs either a fixed point multiplication
 *          (scalar * generator)
 * when point is NULL, or a variable point multiplication
 *          (scalar * point)
 * when point is not NULL.
 *
 * `scalar` cannot be NULL and should be in the range [0,n) otherwise all
 * constant time bets are off (where n is the cardinality of the EC group).
 *
 * This function expects `group->order` and `group->cardinality` to be well
 * defined and non-zero: it fails with an error code otherwise.
 *
 * NB: This says nothing about the constant-timeness of the ladder step
 * implementation (i.e., the default implementation is based on EC_POINT_add and
 * EC_POINT_dbl, which of course are not constant time themselves) or the
 * underlying multiprecision arithmetic.
 *
 * The product is stored in `r`.
 *
 * This is an internal function: callers are in charge of ensuring that the
 * input parameters `group`, `r`, `scalar` and `ctx` are not NULL.
 *
 * Returns 1 on success, 0 otherwise.
 */
int ossl_ec_scalar_mul_ladder(const EC_GROUP *group, EC_POINT *r,
    const BIGNUM *scalar, const EC_POINT *point,
    BN_CTX *ctx);

/**
 * The OSSL_FXN counterpart of ossl_ec_scalar_mul_ladder(): the same Montgomery
 * ladder with the same timing-attack defenses, driven by an OSSL_FXN scalar
 * that is never materialised as a BIGNUM.
 *
 * This is the fallback EC_POINT_mul_fxn() uses for methods that do not
 * implement 'mul_fxn'.  Pre-conditions are as for the BIGNUM version, except
 * that @p fxnctx is a caller-owned OSSL_FXN_CTX sized by the companion
 * ossl_ec_scalar_mul_ladder_fxn_ctx_size() and must not be NULL.
 *
 * @param[in]   group   the group to compute in.
 * @param[out]  r       the result point.
 * @param[in]   scalar  the scalar to multiply by.
 * @param[in]   point   the point to multiply, or NULL for the generator.
 * @param[in]   fxnctx   the OSSL_FXN_CTX arena for scratch; must not be NULL.
 * @returns             1 on success, 0 otherwise.
 */
int ossl_ec_scalar_mul_ladder_fxn(const EC_GROUP *group, EC_POINT *r,
    const OSSL_FXN *scalar, const EC_POINT *point,
    OSSL_FXN_CTX *fxnctx);
/**
 * Calculate the OSSL_FXN_CTX arena size that ossl_ec_scalar_mul_ladder_fxn()
 * needs.  The point and scalar act as width-only models.
 *
 * @param[in]   group   the group to size for.
 * @param[in]   r       a model for the result point.
 * @param[in]   scalar  a model for the scalar (width only).
 * @param[in]   point   a model for the point, or NULL.
 * @returns             the arena size in bytes, 0 on error.
 */
size_t ossl_ec_scalar_mul_ladder_fxn_ctx_size(const EC_GROUP *group,
    EC_POINT *r, const OSSL_FXN *scalar, const EC_POINT *point);

int ossl_ec_point_blind_coordinates(const EC_GROUP *group, EC_POINT *p,
    BN_CTX *ctx);

static ossl_inline int ec_point_ladder_pre(const EC_GROUP *group,
    EC_POINT *r, EC_POINT *s,
    EC_POINT *p, BN_CTX *ctx)
{
    if (group->meth->ladder_pre != NULL)
        return group->meth->ladder_pre(group, r, s, p, ctx);

    if (!EC_POINT_copy(s, p)
        || !EC_POINT_dbl(group, r, s, ctx))
        return 0;

    return 1;
}

static ossl_inline int ec_point_ladder_step(const EC_GROUP *group,
    EC_POINT *r, EC_POINT *s,
    EC_POINT *p, BN_CTX *ctx)
{
    if (group->meth->ladder_step != NULL)
        return group->meth->ladder_step(group, r, s, p, ctx);

    if (!EC_POINT_add(group, s, r, s, ctx)
        || !EC_POINT_dbl(group, r, r, ctx))
        return 0;

    return 1;
}

static ossl_inline int ec_point_ladder_post(const EC_GROUP *group,
    EC_POINT *r, EC_POINT *s,
    EC_POINT *p, BN_CTX *ctx)
{
    if (group->meth->ladder_post != NULL)
        return group->meth->ladder_post(group, r, s, p, ctx);

    return 1;
}

#endif /* !defined(OSSL_LIBCRYPTO_EC_EC_LOCAL_H) */
