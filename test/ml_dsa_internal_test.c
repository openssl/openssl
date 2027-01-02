/*
 * Copyright 2024-2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

/*
 * Internal ML-DSA test exercising the low-level sign/verify path directly.
 *
 * Primary purpose: constant-time validation.  When the library is built with
 * enable-ct-validation and the test is run under Valgrind, any control-flow
 * branch or memory index that depends on secret key material (other than the
 * explicitly declassified rejection decisions) will be reported as an error.
 *
 * Secondary purpose: a quick sanity check that sign→verify round-trips for
 * all three parameter sets using a fully deterministic key and message.
 */

#include <string.h>
#include <openssl/evp.h>
#include "crypto/ml_dsa.h"
#include "testutil.h"

#if defined(OPENSSL_ML_DSA_S390X) || defined(OPENSSL_ML_DSA_X86_64)
/*
 * ml_dsa_local.h and ml_dsa_poly.h are internal headers from crypto/ml_dsa/.
 * test/build.info adds ../crypto/ml_dsa to the include path for the
 * architectures that exercise internal polynomial kernels.
 */
#include "ml_dsa_local.h"
#include "ml_dsa_poly.h"

/*
 * Minimal xorshift32 PRNG.
 * Period: 2^32 - 1.  Seed must be non-zero.
 */
static uint32_t xorshift32(uint32_t *state)
{
    uint32_t x = *state;

    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    return *state = x;
}
#endif

#if defined(OPENSSL_ML_DSA_S390X)
/*
 * Verify that ossl_ml_dsa_poly_ntt_vec128 produces the same output as the
 * scalar forward NTT on 2^16 random polynomials with coefficients in [0, q).
 *
 * The test is compiled only when OPENSSL_ML_DSA_S390X is defined (i.e., when
 * ml_dsa_ntt_vec128.c is compiled in).  It skips at runtime when the CPU
 * does not support the VX facility so the binary can run on any s390x host.
 */
static int test_poly_ntt_vec128(void)
{
    /* xorshift32 seed */
    uint32_t rng = 31929;
    int i, j;
    POLY scalar_copy, vec128_copy;

    if (!S390X_VX_CAPABLE)
        return TEST_skip("S390X VX not available at runtime");

    for (i = 0; i < (1 << 16); i++) {
        /* Fill both copies with the same random polynomial in [0, q). */
        for (j = 0; j < ML_DSA_NUM_POLY_COEFFICIENTS; j++) {
            uint32_t c = xorshift32(&rng) % ML_DSA_Q;

            scalar_copy.coeff[j] = c;
            vec128_copy.coeff[j] = c;
        }

        ossl_ml_dsa_poly_ntt_scalar(&scalar_copy);
        ossl_ml_dsa_poly_ntt_vec128(&vec128_copy);

        for (j = 0; j < ML_DSA_NUM_POLY_COEFFICIENTS; j++) {
            if (!TEST_uint_eq(vec128_copy.coeff[j], scalar_copy.coeff[j]))
                return 0;
        }
    }
    return 1;
}
#endif /* OPENSSL_ML_DSA_S390X */

#if defined(OPENSSL_ML_DSA_X86_64)
/*
 * Preserve the historical scalar midpoint convention through dispatch,
 * including on systems where AVX2 is unavailable.
 */
static int test_poly_chknorm_midpoint(void)
{
    POLY p = { 0 };

    p.coeff[0] = ML_DSA_Q_MINUS1_DIV2;
    return TEST_uint_eq(
               ml_dsa_poly_chknorm_scalar(p.coeff, ML_DSA_Q_MINUS1_DIV2 + 1), 1)
        && TEST_uint_eq(
            ossl_ml_dsa_poly_chknorm(&p, ML_DSA_Q_MINUS1_DIV2 + 1), 1);
}

/*
 * Compare the canonical and signed AVX2 infinity-norm kernels with their
 * scalar references.  Each coefficient position is tested independently,
 * with positive and negative signed values, canonical q-1 values and
 * midpoint boundaries.
 */
static int test_poly_chknorm_avx2(void)
{
    POLY p = { 0 };
    POLY signed_p = { 0 };
    static const uint32_t bounds[] = {
        10, 11, 12, ML_DSA_Q_MINUS1_DIV2 - 1, ML_DSA_Q_MINUS1_DIV2,
        ML_DSA_Q_MINUS1_DIV2 + 1, ML_DSA_Q_MINUS1_DIV2 + 2
    };
    static const uint32_t values[] = {
        10, 11, 12, ML_DSA_Q_MINUS1_DIV2 - 1, ML_DSA_Q_MINUS1_DIV2,
        ML_DSA_Q_MINUS1_DIV2 + 1, ML_DSA_Q - 1
    };
    size_t i, j;

    if (!ossl_ml_dsa_x86_avx2_capable())
        return TEST_skip("AVX2 not available at runtime");

    p.coeff[0] = ML_DSA_Q_MINUS1_DIV2;
    if (!TEST_uint_eq(
            ossl_ml_dsa_poly_chknorm_avx2(p.coeff, ML_DSA_Q_MINUS1_DIV2 + 1), 1))
        return 0;

    for (i = 0; i < ML_DSA_NUM_POLY_COEFFICIENTS; i++) {
        for (j = 0; j < sizeof(values) / sizeof(values[0]); j++) {
            size_t k;

            memset(&p, 0, sizeof(p));
            memset(&signed_p, 0, sizeof(signed_p));
            p.coeff[i] = values[j];
            signed_p.coeff[i] = values[j];

            for (k = 0; k < sizeof(bounds) / sizeof(bounds[0]); k++) {
                if (!TEST_uint_eq(
                        ossl_ml_dsa_poly_chknorm_avx2(p.coeff, bounds[k]),
                        ml_dsa_poly_chknorm_scalar(p.coeff, bounds[k]))
                    || !TEST_uint_eq(
                        ossl_ml_dsa_poly_chknorm_signed_avx2(
                            signed_p.coeff, bounds[k]),
                        ml_dsa_poly_chknorm_signed_scalar(
                            signed_p.coeff, bounds[k])))
                    return 0;
            }

            signed_p.coeff[i] = 0u - values[j];
            for (k = 0; k < sizeof(bounds) / sizeof(bounds[0]); k++) {
                if (!TEST_uint_eq(
                        ossl_ml_dsa_poly_chknorm_signed_avx2(
                            signed_p.coeff, bounds[k]),
                        ml_dsa_poly_chknorm_signed_scalar(
                            signed_p.coeff, bounds[k])))
                    return 0;
            }
        }
    }

    memset(&signed_p, 0, sizeof(signed_p));
    signed_p.coeff[ML_DSA_NUM_POLY_COEFFICIENTS - 1] = 0x80000000u;
    if (!TEST_uint_eq(
            ossl_ml_dsa_poly_chknorm_signed_avx2(signed_p.coeff, 0x80000000u),
            ml_dsa_poly_chknorm_signed_scalar(signed_p.coeff, 0x80000000u)))
        return 0;

    return 1;
}

/*
 * Exhaustively compare in-place AVX2 HighBits and LowBits results with the
 * scalar implementations for every coefficient in [0, q), for both gamma2
 * values. The final polynomial is padded with zeros.
 */
static int test_poly_rounding_avx2(void)
{
    POLY in = { 0 }, expected, actual;
    uint32_t gamma2s[] = {
        ML_DSA_GAMMA2_Q_MINUS1_DIV32,
        ML_DSA_GAMMA2_Q_MINUS1_DIV88
    };
    size_t g, i;

    if (!ossl_ml_dsa_x86_avx2_capable())
        return TEST_skip("AVX2 not available at runtime");

    for (g = 0; g < sizeof(gamma2s) / sizeof(gamma2s[0]); g++) {
        uint32_t gamma2 = gamma2s[g];
        uint32_t base;

        for (base = 0; base < ML_DSA_Q;
            base += ML_DSA_NUM_POLY_COEFFICIENTS) {
            for (i = 0; i < ML_DSA_NUM_POLY_COEFFICIENTS; i++) {
                uint32_t value = base + (uint32_t)i;

                in.coeff[i] = value < ML_DSA_Q ? value : 0;
            }
            actual = in;
            if (gamma2 == ML_DSA_GAMMA2_Q_MINUS1_DIV32) {
                ml_dsa_poly_high_bits_32_scalar(in.coeff, expected.coeff);
                ossl_ml_dsa_poly_high_bits_32_avx2(actual.coeff, actual.coeff);
            } else {
                ml_dsa_poly_high_bits_88_scalar(in.coeff, expected.coeff);
                ossl_ml_dsa_poly_high_bits_88_avx2(actual.coeff, actual.coeff);
            }
            for (i = 0; i < ML_DSA_NUM_POLY_COEFFICIENTS; i++)
                if (!TEST_uint_eq(actual.coeff[i], expected.coeff[i]))
                    return 0;

            actual = in;
            if (gamma2 == ML_DSA_GAMMA2_Q_MINUS1_DIV32) {
                ml_dsa_poly_low_bits_32_scalar(in.coeff, expected.coeff);
                ossl_ml_dsa_poly_low_bits_32_avx2(actual.coeff, actual.coeff);
            } else {
                ml_dsa_poly_low_bits_88_scalar(in.coeff, expected.coeff);
                ossl_ml_dsa_poly_low_bits_88_avx2(actual.coeff, actual.coeff);
            }
            for (i = 0; i < ML_DSA_NUM_POLY_COEFFICIENTS; i++)
                if (!TEST_uint_eq(actual.coeff[i], expected.coeff[i]))
                    return 0;
        }
    }

    return 1;
}

/*
 * Compare AVX2 MakeHint output with the scalar implementation for both
 * gamma2 values. Boundary cases produce both zero and one hint bits, while
 * fixed-seed random polynomials in [0, q) exercise the modular reductions.
 */
static int test_poly_make_hint_avx2(void)
{
    POLY ct0, cs2, w, expected, actual;
    uint32_t gamma2s[] = {
        ML_DSA_GAMMA2_Q_MINUS1_DIV32,
        ML_DSA_GAMMA2_Q_MINUS1_DIV88
    };
    uint32_t rng = 31929;
    size_t g, i, iteration;

    if (!ossl_ml_dsa_x86_avx2_capable())
        return TEST_skip("AVX2 not available at runtime");

    for (g = 0; g < sizeof(gamma2s) / sizeof(gamma2s[0]); g++) {
        uint32_t gamma2 = gamma2s[g];
        uint32_t step = 2 * gamma2;
        size_t ones = 0;

        for (i = 0; i < ML_DSA_NUM_POLY_COEFFICIENTS; i++) {
            int64_t value = (int64_t)((i / 3) * step + gamma2) % ML_DSA_Q
                + (int)(i % 3) - 1;

            if (value < 0)
                value = 0;
            else if (value >= ML_DSA_Q)
                value = ML_DSA_Q - 1;
            w.coeff[i] = (uint32_t)value;
            ct0.coeff[i] = (i % 3 == 0) ? 0
                                        : ((i % 3 == 1) ? 1 : ML_DSA_Q - 1);
            cs2.coeff[i] = (i % 5 == 0) ? 0
                                        : ((i % 5 == 1) ? 1 : ML_DSA_Q - 1);
        }

        for (iteration = 0; iteration <= 256; iteration++) {
            for (i = 0; i < ML_DSA_NUM_POLY_COEFFICIENTS; i++) {
                if (iteration != 0) {
                    ct0.coeff[i] = xorshift32(&rng) % ML_DSA_Q;
                    cs2.coeff[i] = xorshift32(&rng) % ML_DSA_Q;
                    w.coeff[i] = xorshift32(&rng) % ML_DSA_Q;
                }
            }

            if (gamma2 == ML_DSA_GAMMA2_Q_MINUS1_DIV32) {
                ml_dsa_poly_make_hint_32_scalar(ct0.coeff, cs2.coeff, w.coeff,
                    expected.coeff);
                ossl_ml_dsa_poly_make_hint_32_avx2(ct0.coeff, cs2.coeff, w.coeff,
                    actual.coeff);
            } else {
                ml_dsa_poly_make_hint_88_scalar(ct0.coeff, cs2.coeff, w.coeff,
                    expected.coeff);
                ossl_ml_dsa_poly_make_hint_88_avx2(ct0.coeff, cs2.coeff, w.coeff,
                    actual.coeff);
            }
            ones = 0;
            for (i = 0; i < ML_DSA_NUM_POLY_COEFFICIENTS; i++) {
                if (!TEST_uint_eq(actual.coeff[i], expected.coeff[i]))
                    return 0;
                ones += expected.coeff[i] != 0;
            }
            if (iteration == 0
                && !TEST_true(ones > 0 && ones < ML_DSA_NUM_POLY_COEFFICIENTS))
                return 0;
        }
    }
    return 1;
}
#endif /* OPENSSL_ML_DSA_X86_64 */

/* Fixed 32-byte seed used for all three parameter-set tests. */
static const uint8_t test_seed[ML_DSA_SEED_BYTES] = {
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
    0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
    0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
    0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20
};

/* A short, fixed test message. */
static const uint8_t test_msg[] = "ML-DSA constant-time validation test";

/*
 * Exercise keygen + sign + verify for one ML-DSA parameter set.
 *
 * The sign call uses rnd=NULL (deterministic mode) so the output is fully
 * determined by the seed and message.  Correctness against ACVP test vectors
 * is verified separately in ml_dsa_test.c; here we only check that the
 * round-trip succeeds, giving Valgrind something to instrument.
 */
static int test_sign_verify(int evp_type)
{
    ML_DSA_KEY *key = NULL;
    uint8_t *sig = NULL;
    size_t sig_len = 0;
    const ML_DSA_PARAMS *params;
    int ret = 0;

    if (!TEST_ptr(key = ossl_ml_dsa_key_new(NULL, NULL, evp_type)))
        goto err;
    if (!TEST_true(ossl_ml_dsa_key_fetch_digests(key, NULL)))
        goto err;
    if (!TEST_ptr(params = ossl_ml_dsa_key_params(key)))
        goto err;

    /* Load the fixed seed and expand into a full key pair. */
    if (!TEST_true(ossl_ml_dsa_set_prekey(key, ML_DSA_KEY_PREFER_SEED,
            0, test_seed, sizeof(test_seed),
            NULL, 0)))
        goto err;
    if (!TEST_true(ossl_ml_dsa_generate_key(key)))
        goto err;

    sig_len = params->sig_len;
    if (!TEST_ptr(sig = OPENSSL_malloc(sig_len)))
        goto err;

    /*
     * Sign deterministically (rnd=NULL).  This exercises the rejection loop
     * under Valgrind without relying on external randomness.
     */
    if (!TEST_true(ossl_ml_dsa_sign(key,
            0 /* msg_is_mu */,
            test_msg, sizeof(test_msg) - 1,
            NULL, 0 /* no context */,
            NULL, 0 /* deterministic */,
            1 /* encode */,
            sig, &sig_len, params->sig_len)))
        goto err;
    if (!TEST_size_t_eq(sig_len, params->sig_len))
        goto err;

    /* Verify the signature we just produced. */
    if (!TEST_true(ossl_ml_dsa_verify(key,
            0 /* msg_is_mu */,
            test_msg, sizeof(test_msg) - 1,
            NULL, 0 /* no context */,
            1 /* encode */,
            sig, sig_len)))
        goto err;

    ret = 1;
err:
    ossl_ml_dsa_key_free(key);
    OPENSSL_free(sig);
    return ret;
}

static int test_ml_dsa_44(void) { return test_sign_verify(EVP_PKEY_ML_DSA_44); }
static int test_ml_dsa_65(void) { return test_sign_verify(EVP_PKEY_ML_DSA_65); }
static int test_ml_dsa_87(void) { return test_sign_verify(EVP_PKEY_ML_DSA_87); }

int setup_tests(void)
{
    ADD_TEST(test_ml_dsa_44);
    ADD_TEST(test_ml_dsa_65);
    ADD_TEST(test_ml_dsa_87);
#if defined(OPENSSL_ML_DSA_S390X)
    ADD_TEST(test_poly_ntt_vec128);
#endif
#if defined(OPENSSL_ML_DSA_X86_64)
    ADD_TEST(test_poly_chknorm_midpoint);
    ADD_TEST(test_poly_chknorm_avx2);
    ADD_TEST(test_poly_rounding_avx2);
    ADD_TEST(test_poly_make_hint_avx2);
#endif
    return 1;
}
