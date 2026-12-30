/*
 * Copyright 2015-2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include <string.h>
#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/rand.h>

#include "testutil.h"
#include "internal/e_os.h"

static int test_sec_mem(void)
{
#ifndef OPENSSL_NO_SECURE_MEMORY
    int testresult = 0;
    char *p = NULL, *q = NULL, *r = NULL, *s = NULL;

    TEST_info("Secure memory is implemented.");

    s = OPENSSL_secure_malloc(20);
    /* s = non-secure 20 */
    if (!TEST_ptr(s)
        || !TEST_false(CRYPTO_secure_allocated(s)))
        goto end;
    r = OPENSSL_secure_malloc(20);
    /* r = non-secure 20, s = non-secure 20 */
    if (!TEST_ptr(r)
        || !TEST_true(CRYPTO_secure_malloc_init(4096, 32))
        || !TEST_false(CRYPTO_secure_allocated(r)))
        goto end;
    p = OPENSSL_secure_malloc(20);
    if (!TEST_ptr(p)
        /* r = non-secure 20, p = secure 20, s = non-secure 20 */
        || !TEST_true(CRYPTO_secure_allocated(p))
        /* 20 secure -> 32-byte minimum allocation unit */
        || !TEST_size_t_eq(CRYPTO_secure_used(), 32))
        goto end;
    q = OPENSSL_malloc(20);
    if (!TEST_ptr(q))
        goto end;
    /* r = non-secure 20, p = secure 20, q = non-secure 20, s = non-secure 20 */
    if (!TEST_false(CRYPTO_secure_allocated(q)))
        goto end;
    OPENSSL_secure_clear_free(s, 20);
    s = OPENSSL_secure_malloc(20);
    if (!TEST_ptr(s)
        /* r = non-secure 20, p = secure 20, q = non-secure 20, s = secure 20 */
        || !TEST_true(CRYPTO_secure_allocated(s))
        /* 2 * 20 secure -> 64 bytes allocated */
        || !TEST_size_t_eq(CRYPTO_secure_used(), 64))
        goto end;
    OPENSSL_secure_clear_free(p, 20);
    p = NULL;
    /* 20 secure -> 32 bytes allocated */
    if (!TEST_size_t_eq(CRYPTO_secure_used(), 32))
        goto end;
    OPENSSL_free(q);
    q = NULL;
    /* should not complete, as secure memory is still allocated */
    if (!TEST_false(CRYPTO_secure_malloc_done())
        || !TEST_true(CRYPTO_secure_malloc_initialized()))
        goto end;
    OPENSSL_secure_free(s);
    s = NULL;
    /* secure memory should now be 0, so done should complete */
    if (!TEST_size_t_eq(CRYPTO_secure_used(), 0)
        || !TEST_true(CRYPTO_secure_malloc_done())
        || !TEST_false(CRYPTO_secure_malloc_initialized()))
        goto end;

    TEST_info("Possible infinite loop: allocate more than available");
    if (!TEST_true(CRYPTO_secure_malloc_init(32768, 16)))
        goto end;
    TEST_ptr_null(OPENSSL_secure_malloc((size_t)-1));
    TEST_true(CRYPTO_secure_malloc_done());

    /*
     * If init fails, then initialized should be false, if not, this
     * could cause an infinite loop secure_malloc, but we don't test it
     */
    if (!TEST_true(CRYPTO_secure_malloc_init(16, 16)) && !TEST_false(CRYPTO_secure_malloc_initialized())) {
        TEST_true(CRYPTO_secure_malloc_done());
        goto end;
    }

    /*-
     * There was also a possible infinite loop when the number of
     * elements was 1<<31, as |int i| was set to that, which is a
     * negative number. However, it requires minimum input values:
     *
     * CRYPTO_secure_malloc_init((size_t)1<<34, 1<<4);
     *
     * Which really only works on 64-bit systems, since it took 16 GB
     * secure memory arena to trigger the problem. It naturally takes
     * corresponding amount of available virtual and physical memory
     * for test to be feasible/representative. Since we can't assume
     * that every system is equipped with that much memory, the test
     * remains disabled. If the reader of this comment really wants
     * to make sure that infinite loop is fixed, they can enable the
     * code below.
     */
#if 0
    /*-
     * On Linux and BSD this test has a chance to complete in minimal
     * time and with minimum side effects, because mlock is likely to
     * fail because of RLIMIT_MEMLOCK, which is customarily [much]
     * smaller than 16GB. In other words Linux and BSD users can be
     * limited by virtual space alone...
     */
    if (sizeof(size_t) > 4) {
        TEST_info("Possible infinite loop: 1<<31 limit");
        if (TEST_true(CRYPTO_secure_malloc_init((size_t)1<<34, 1<<4) != 0))
            TEST_true(CRYPTO_secure_malloc_done());
    }
#endif

    /* this can complete - it was not really secure */
    testresult = 1;
end:
    OPENSSL_secure_free(p);
    OPENSSL_free(q);
    OPENSSL_secure_free(r);
    OPENSSL_secure_free(s);
    return testresult;
#else
    TEST_info("Secure memory is *not* implemented.");
    /* Should fail. */
    return TEST_false(CRYPTO_secure_malloc_init(4096, 32));
#endif
}

static int test_sec_mem_clear(void)
{
#ifndef OPENSSL_NO_SECURE_MEMORY
    const int size = 64;
    unsigned char *p = NULL;
    int i, res = 0;

    if (!TEST_true(CRYPTO_secure_malloc_init(4096, 32))
        || !TEST_ptr(p = OPENSSL_secure_malloc(size)))
        goto err;

    for (i = 0; i < size; i++)
        if (!TEST_uchar_eq(p[i], 0))
            goto err;

    for (i = 0; i < size; i++)
        p[i] = (unsigned char)(i + ' ' + 1);

    OPENSSL_secure_free(p);

    /*
     * A deliberate use after free here to verify that the memory has been
     * cleared properly.  Since secure free doesn't return the memory to
     * libc's memory pool, it technically isn't freed.  However, the header
     * bytes have to be skipped and these consist of two pointers in the
     * current implementation.
     */
    for (i = sizeof(void *) * 2; i < size; i++)
        if (!TEST_uchar_eq(p[i], 0))
            return 0;

    res = 1;
    p = NULL;
err:
    OPENSSL_secure_free(p);
    CRYPTO_secure_malloc_done();
    return res;
#else
    return 1;
#endif
}

/* Inspect the temporary allocation while it is still live. */
static size_t bn_rand_expected_used;
static int bn_rand_expected_secure;
static int bn_rand_calls;
static int bn_rand_fail;
static int bn_rand_checks_ok;

static int bn_rand_check_temp(unsigned char *out, size_t outlen,
    ossl_unused const char *name, ossl_unused EVP_RAND_CTX *randctx)
{
    ++bn_rand_calls;
    if (!TEST_size_t_eq(CRYPTO_secure_used(), bn_rand_expected_used)
        || !TEST_int_eq(CRYPTO_secure_allocated(out), bn_rand_expected_secure)) {
        bn_rand_checks_ok = 0;
        return 0;
    }

    /* Synthetic random data, generated only in the isolated test context. */
    memset(out, 0x5a, outlen);
    return !bn_rand_fail;
}

static int bn_rand_generate(int operation, BIGNUM *out, const BIGNUM *range,
    const BIGNUM *priv, BN_CTX *ctx)
{
    static const unsigned char message[] = "test message";

    switch (operation) {
    case 0:
        return BN_rand_range_ex(out, range, 0, ctx);
    case 1:
        return BN_priv_rand_range_ex(out, range, 0, ctx);
    default:
        return BN_generate_dsa_nonce(out, range, priv, message,
            sizeof(message) - 1, ctx);
    }
}

static int test_bn_rand_temp(int idx)
{
    const int operation = idx % 3;
    const int secure = (idx / 3) % 2;
    const int use_heap = idx / 6;
    OSSL_LIB_CTX *libctx = NULL;
    OSSL_PROVIDER *fake_rand = NULL;
    BN_CTX *ctx = NULL;
    BIGNUM *out = NULL, *range = NULL, *priv = NULL;
    size_t initial_used;
    int heap_initialized = 0, ret = 0;

    /* Initialize the fake provider before creating the secure heap. */
    if (!TEST_ptr(libctx = OSSL_LIB_CTX_new())
        || !TEST_ptr(fake_rand = fake_rand_start(libctx))
        || !TEST_ptr(ctx = BN_CTX_new_ex(libctx))
        || !TEST_ptr(range = BN_new())
        || !TEST_ptr(priv = BN_new())
        || !TEST_true(BN_set_bit(range, 128))
        || !TEST_true(BN_sub_word(range, 1))
        || !TEST_true(BN_set_word(priv, 123)))
        goto end;

    if (use_heap) {
        if (!TEST_true(CRYPTO_secure_malloc_init(4096, 32)))
            goto end;
        heap_initialized = 1;
    }

    /* Preallocate the destination's limbs before measuring heap usage. */
    if (!TEST_ptr(out = secure ? BN_secure_new() : BN_new())
        || !TEST_true(BN_set_bit(out, 255)))
        goto end;

    initial_used = CRYPTO_secure_used();
    /*
     * Both the 16-byte random buffer and the 17-byte nonce buffer consume
     * one 32-byte secure-heap slot. The nonce's RAND output is on the stack,
     * so its allocation is checked via the live heap usage instead.
     */
    bn_rand_expected_used = initial_used + (secure && use_heap ? 32 : 0);
    bn_rand_expected_secure = secure && use_heap && operation != 2;
    fake_rand_set_public_private_callbacks(libctx, bn_rand_check_temp);

    bn_rand_calls = 0;
    bn_rand_checks_ok = 1;
    bn_rand_fail = 0;
    if (!TEST_true(bn_rand_generate(operation, out, range, priv, ctx))
        || !TEST_int_gt(bn_rand_calls, 0)
        || !TEST_true(bn_rand_checks_ok)
        || !TEST_BN_ge_zero(out)
        || !TEST_BN_lt(out, range)
        || !TEST_size_t_eq(CRYPTO_secure_used(), initial_used))
        goto end;

    /* The failure path must also release the temporary allocation. */
    bn_rand_calls = 0;
    bn_rand_checks_ok = 1;
    bn_rand_fail = 1;
    if (!TEST_false(bn_rand_generate(operation, out, range, priv, ctx))
        || !TEST_int_gt(bn_rand_calls, 0)
        || !TEST_true(bn_rand_checks_ok)
        || !TEST_size_t_eq(CRYPTO_secure_used(), initial_used))
        goto end;
    ERR_clear_error();
    ret = 1;
end:
    BN_free(out);
    BN_free(range);
    BN_free(priv);
    BN_CTX_free(ctx);
    if (fake_rand != NULL)
        fake_rand_finish(fake_rand);
    OSSL_LIB_CTX_free(libctx);
    if (heap_initialized && (!TEST_size_t_eq(CRYPTO_secure_used(), 0)
            || !TEST_true(CRYPTO_secure_malloc_done())))
        ret = 0;
    return ret;
}

int setup_tests(void)
{
    ADD_TEST(test_sec_mem);
    ADD_TEST(test_sec_mem_clear);
#ifndef OPENSSL_NO_SECURE_MEMORY
    ADD_ALL_TESTS(test_bn_rand_temp, 12);
#else
    ADD_ALL_TESTS(test_bn_rand_temp, 6);
#endif
    return 1;
}
