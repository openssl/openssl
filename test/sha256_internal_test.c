/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

/* Keep the low-level SHA API available in no-deprecated builds. */
#include "internal/deprecated.h"

#include <string.h>
#include <openssl/sha.h>
#include "internal/cryptlib.h"
#include "testutil.h"

#if defined(OPENSSL_CPUID_OBJ) && !defined(OPENSSL_NO_ASM) \
    && (defined(__x86_64) || defined(__x86_64__)           \
        || defined(_M_AMD64) || defined(_M_X64))
#define SHA256_DISPATCH_TEST

#define SSSE3_CAP_BIT (1u << 9)
#define SHA_CAP_BIT (1u << 29)

/* Known answers from recipes/30-test_evp_data/evpmd_sha.txt. */
static const unsigned char expected_sha224[][SHA224_DIGEST_LENGTH] = {
    { 0x23, 0x09, 0x7d, 0x22, 0x34, 0x05, 0xd8, 0x22,
        0x86, 0x42, 0xa4, 0x77, 0xbd, 0xa2, 0x55, 0xb3,
        0x2a, 0xad, 0xbc, 0xe4, 0xbd, 0xa0, 0xb3, 0xf7,
        0xe3, 0x6c, 0x9d, 0xa7 },
    { 0x75, 0x38, 0x8b, 0x16, 0x51, 0x27, 0x76, 0xcc,
        0x5d, 0xba, 0x5d, 0xa1, 0xfd, 0x89, 0x01, 0x50,
        0xb0, 0xc6, 0x45, 0x5c, 0xb4, 0xf5, 0x8b, 0x19,
        0x52, 0x52, 0x25, 0x25 },
    { 0x20, 0x79, 0x46, 0x55, 0x98, 0x0c, 0x91, 0xd8,
        0xbb, 0xb4, 0xc1, 0xea, 0x97, 0x61, 0x8a, 0x4b,
        0xf0, 0x3f, 0x42, 0x58, 0x19, 0x48, 0xb2, 0xee,
        0x4e, 0xe7, 0xad, 0x67 }
};

static const unsigned char expected_sha256[][SHA256_DIGEST_LENGTH] = {
    { 0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea,
        0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
        0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
        0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad },
    { 0x24, 0x8d, 0x6a, 0x61, 0xd2, 0x06, 0x38, 0xb8,
        0xe5, 0xc0, 0x26, 0x93, 0x0c, 0x3e, 0x60, 0x39,
        0xa3, 0x3c, 0xe4, 0x59, 0x64, 0xff, 0x21, 0x67,
        0xf6, 0xec, 0xed, 0xd4, 0x19, 0xdb, 0x06, 0xc1 },
    { 0xcd, 0xc7, 0x6e, 0x5c, 0x99, 0x14, 0xfb, 0x92,
        0x81, 0xa1, 0xc7, 0xe2, 0x84, 0xd7, 0x3e, 0x67,
        0xf1, 0x80, 0x9a, 0x48, 0xa4, 0x97, 0x20, 0x0e,
        0x04, 0x6d, 0x39, 0xcc, 0xc7, 0x11, 0x2c, 0xd0 }
};

/**
 * @brief Hash repeated message pieces with split SHA-224 or SHA-256 updates.
 * @param sha224 Nonzero selects SHA-224; zero selects SHA-256.
 * @param input Message piece containing at least len bytes.
 * @param len Length of each piece in bytes; must be positive.
 * @param count Number of times to repeat the message piece.
 * @param output Buffer for at least SHA224_DIGEST_LENGTH or SHA256_DIGEST_LENGTH
 * bytes, according to sha224.
 * @returns 1 on success, or 0 if initialization, an update or finalization fails.
 */
static int digest(int sha224, const unsigned char *input, size_t len,
    size_t count, unsigned char *output)
{
    SHA256_CTX ctx;
    size_t i;
    int (*init)(SHA256_CTX *) = sha224 ? SHA224_Init : SHA256_Init;
    int (*update)(SHA256_CTX *, const void *, size_t) = sha224 ? SHA224_Update : SHA256_Update;
    int (*final)(unsigned char *, SHA256_CTX *) = sha224 ? SHA224_Final : SHA256_Final;

    if (!init(&ctx))
        return 0;
    for (i = 0; i < count; i++) {
        /* Split each piece to exercise buffering and multi-block updates. */
        if (!update(&ctx, input, 1)
            || !update(&ctx, input + 1, len - 1))
            return 0;
    }
    return final(output, &ctx);
}

/**
 * @brief Check one digest and capability configuration against known answers.
 * @param idx Index from 0 to 5. Even indices select SHA-256 and odd indices
 * select SHA-224. The quotient idx / 2 selects both capabilities disabled,
 * SHA alone, or SHA with SSSE3, respectively.
 * @returns 1 on success, 0 on failure, or the result of TEST_skip() if the
 * accelerated case is unavailable.
 */
static int test_sha256_dispatch(int idx)
{
    static const unsigned char abc[] = "abc";
    static const unsigned char two_blocks[] = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    unsigned int saved[OPENSSL_IA32CAP_P_MAX_INDEXES];
    unsigned char repeated[1000];
    unsigned char output[3][SHA256_DIGEST_LENGTH];
    int cap_case = idx / 2;
    int sha224 = idx % 2;
    size_t digest_len = sha224 ? SHA224_DIGEST_LENGTH : SHA256_DIGEST_LENGTH;
    int ok, i;

    memcpy(saved, OPENSSL_ia32cap_P, sizeof(saved));
    if (cap_case == 2
        && ((saved[1] & SSSE3_CAP_BIT) == 0
            || (saved[2] & SHA_CAP_BIT) == 0))
        return TEST_skip("SHA and SSSE3 are required for the accelerated case");

    memset(repeated, 'a', sizeof(repeated));
    memset(OPENSSL_ia32cap_P, 0, sizeof(saved));
    if (cap_case != 0)
        OPENSSL_ia32cap_P[2] = SHA_CAP_BIT;
    if (cap_case == 2)
        OPENSSL_ia32cap_P[1] = SSSE3_CAP_BIT;

    /*
     * Case 1 deliberately advertises SHA without SSSE3. It must use the
     * scalar fallback even if the CPU has no SHA instructions. Under an
     * emulator with SHA enabled and SSSE3 disabled, incorrect dispatch to
     * the SHA implementation raises SIGILL at its SSSE3 instructions.
     */
    ok = digest(sha224, abc, sizeof(abc) - 1, 1, output[0])
        && digest(sha224, two_blocks, sizeof(two_blocks) - 1, 1, output[1])
        && digest(sha224, repeated, sizeof(repeated), 1000, output[2]);
    memcpy(OPENSSL_ia32cap_P, saved, sizeof(saved));

    if (!TEST_true(ok))
        return 0;
    for (i = 0; i < 3; i++) {
        const unsigned char *expected = sha224
            ? expected_sha224[i]
            : expected_sha256[i];

        if (!TEST_mem_eq(output[i], digest_len, expected, digest_len))
            return 0;
    }
    return 1;
}
#endif /* defined(OPENSSL_CPUID_OBJ) && !defined(OPENSSL_NO_ASM) \
        * && (defined(__x86_64) || defined(__x86_64__)           \
        *     || defined(_M_AMD64) || defined(_M_X64)) */

int setup_tests(void)
{
#ifdef SHA256_DISPATCH_TEST
    OPENSSL_cpuid_setup();
    ADD_ALL_TESTS(test_sha256_dispatch, 6);
    return 1;
#else
    return TEST_skip("x86-64 SHA assembly dispatch is not available");
#endif /* defined(SHA256_DISPATCH_TEST) */
}
