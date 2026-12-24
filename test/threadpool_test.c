/*
 * Copyright 2022-2025 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include <string.h>
#include <internal/cryptlib.h>
#include <internal/thread_arch.h>
#include <internal/thread.h>
#include <openssl/thread.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/core_names.h>
#include "testutil.h"

static int test_thread_reported_flags(void)
{
    uint32_t flags = OSSL_get_thread_support_flags();

#if !defined(OPENSSL_THREADS)
    if (!TEST_int_eq(flags, 0))
        return 0;
#endif

#if defined(OPENSSL_NO_THREAD_POOL)
    if (!TEST_int_eq(flags & OSSL_THREAD_SUPPORT_FLAG_THREAD_POOL, 0))
        return 0;
#else
    if (!TEST_int_eq(flags & OSSL_THREAD_SUPPORT_FLAG_THREAD_POOL,
            OSSL_THREAD_SUPPORT_FLAG_THREAD_POOL))
        return 0;
#endif

#if defined(OPENSSL_NO_DEFAULT_THREAD_POOL)
    if (!TEST_int_eq(flags & OSSL_THREAD_SUPPORT_FLAG_DEFAULT_SPAWN, 0))
        return 0;
#else
    if (!TEST_int_eq(flags & OSSL_THREAD_SUPPORT_FLAG_DEFAULT_SPAWN,
            OSSL_THREAD_SUPPORT_FLAG_DEFAULT_SPAWN))
        return 0;
#endif

    return 1;
}

#ifndef OPENSSL_NO_THREAD_POOL

#define TEST_THREAD_NATIVE_FN_SET_VALUE 1
static uint32_t test_thread_native_fn(void *data)
{
    uint32_t *ldata = (uint32_t *)data;
    *ldata = *ldata + 1;
    return *ldata - 1;
}
/* Tests of native threads */

static int test_thread_native(void)
{
    uint32_t retval;
    uint32_t local;
    CRYPTO_THREAD *t;

    /* thread spawn, join */

    local = 1;
    t = ossl_crypto_thread_native_start(test_thread_native_fn, &local, 1);
    if (!TEST_ptr(t))
        return 0;

    /*
     * pthread_join results in undefined behaviour if called on a joined
     * thread. We do not impose such restrictions, so it's up to us to
     * ensure that this does not happen (thread sanitizer will warn us
     * if we do).
     */
    if (!TEST_int_eq(ossl_crypto_thread_native_join(t, &retval), 1))
        return 0;
    if (!TEST_int_eq(ossl_crypto_thread_native_join(t, &retval), 1))
        return 0;

    if (!TEST_int_eq(retval, 1) || !TEST_int_eq(local, 2))
        return 0;

    if (!TEST_int_eq(ossl_crypto_thread_native_clean(t), 1))
        return 0;
    t = NULL;

    if (!TEST_int_eq(ossl_crypto_thread_native_clean(t), 0))
        return 0;

    return 1;
}

#if !defined(OPENSSL_NO_DEFAULT_THREAD_POOL)
static int test_thread_internal(void)
{
    uint32_t retval[3];
    uint32_t local[3] = { 0 };
    uint32_t threads_supported;
    uint32_t i;
    void *t[3];
    int status = 0;
    OSSL_LIB_CTX *cust_ctx = OSSL_LIB_CTX_new();

    threads_supported = OSSL_get_thread_support_flags();
    threads_supported &= OSSL_THREAD_SUPPORT_FLAG_DEFAULT_SPAWN;

    if (threads_supported == 0) {
        if (!TEST_uint64_t_eq(OSSL_get_max_threads(NULL), 0))
            goto cleanup;
        if (!TEST_uint64_t_eq(OSSL_get_max_threads(cust_ctx), 0))
            goto cleanup;

        if (!TEST_int_eq(OSSL_set_max_threads(NULL, 1), 0))
            goto cleanup;
        if (!TEST_int_eq(OSSL_set_max_threads(cust_ctx, 1), 0))
            goto cleanup;

        if (!TEST_uint64_t_eq(OSSL_get_max_threads(NULL), 0))
            goto cleanup;
        if (!TEST_uint64_t_eq(OSSL_get_max_threads(cust_ctx), 0))
            goto cleanup;

        t[0] = ossl_crypto_thread_start(NULL, test_thread_native_fn, &local[0]);
        if (!TEST_ptr_null(t[0]))
            goto cleanup;

        status = 1;
        goto cleanup;
    }

    /* fail when not allowed to use threads */

    if (!TEST_uint64_t_eq(OSSL_get_max_threads(NULL), 0))
        goto cleanup;
    t[0] = ossl_crypto_thread_start(NULL, test_thread_native_fn, &local[0]);
    if (!TEST_ptr_null(t[0]))
        goto cleanup;

    /* fail when enabled on a different context */
    if (!TEST_uint64_t_eq(OSSL_get_max_threads(cust_ctx), 0))
        goto cleanup;
    if (!TEST_int_eq(OSSL_set_max_threads(cust_ctx, 1), 1))
        goto cleanup;
    if (!TEST_uint64_t_eq(OSSL_get_max_threads(NULL), 0))
        goto cleanup;
    if (!TEST_uint64_t_eq(OSSL_get_max_threads(cust_ctx), 1))
        goto cleanup;
    t[0] = ossl_crypto_thread_start(NULL, test_thread_native_fn, &local[0]);
    if (!TEST_ptr_null(t[0]))
        goto cleanup;
    if (!TEST_int_eq(OSSL_set_max_threads(cust_ctx, 0), 1))
        goto cleanup;

    /* sequential startup */

    if (!TEST_int_eq(OSSL_set_max_threads(NULL, 1), 1))
        goto cleanup;
    if (!TEST_uint64_t_eq(OSSL_get_max_threads(NULL), 1))
        goto cleanup;
    if (!TEST_uint64_t_eq(OSSL_get_max_threads(cust_ctx), 0))
        goto cleanup;

    for (i = 0; i < OSSL_NELEM(t); ++i) {
        local[0] = i + 1;

        t[i] = ossl_crypto_thread_start(NULL, test_thread_native_fn, &local[0]);
        if (!TEST_ptr(t[i]))
            goto cleanup;

        /*
         * pthread_join results in undefined behaviour if called on a joined
         * thread. We do not impose such restrictions, so it's up to us to
         * ensure that this does not happen (thread sanitizer will warn us
         * if we do).
         */
        if (!TEST_int_eq(ossl_crypto_thread_join(t[i], &retval[0]), 1))
            goto cleanup;
        if (!TEST_int_eq(ossl_crypto_thread_join(t[i], &retval[0]), 1))
            goto cleanup;

        if (!TEST_uint_eq(retval[0], i + 1) || !TEST_uint_eq(local[0], i + 2))
            goto cleanup;

        if (!TEST_int_eq(ossl_crypto_thread_clean(t[i]), 1))
            goto cleanup;
        t[i] = NULL;

        if (!TEST_int_eq(ossl_crypto_thread_clean(t[i]), 0))
            goto cleanup;
    }

    /* parallel startup */

    if (!TEST_int_eq(OSSL_set_max_threads(NULL, OSSL_NELEM(t)), 1))
        goto cleanup;

    for (i = 0; i < OSSL_NELEM(t); ++i) {
        local[i] = i + 1;
        t[i] = ossl_crypto_thread_start(NULL, test_thread_native_fn, &local[i]);
        if (!TEST_ptr(t[i]))
            goto cleanup;
    }
    for (i = 0; i < OSSL_NELEM(t); ++i) {
        if (!TEST_int_eq(ossl_crypto_thread_join(t[i], &retval[i]), 1))
            goto cleanup;
    }
    for (i = 0; i < OSSL_NELEM(t); ++i) {
        if (!TEST_uint_eq(retval[i], i + 1) || !TEST_uint_eq(local[i], i + 2))
            goto cleanup;
        if (!TEST_int_eq(ossl_crypto_thread_clean(t[i]), 1))
            goto cleanup;
    }

    /* parallel startup, bottleneck */

    if (!TEST_int_eq(OSSL_set_max_threads(NULL, OSSL_NELEM(t) - 1), 1))
        goto cleanup;

    for (i = 0; i < OSSL_NELEM(t); ++i) {
        local[i] = i + 1;
        t[i] = ossl_crypto_thread_start(NULL, test_thread_native_fn, &local[i]);
        if (!TEST_ptr(t[i]))
            goto cleanup;
    }
    for (i = 0; i < OSSL_NELEM(t); ++i) {
        if (!TEST_int_eq(ossl_crypto_thread_join(t[i], &retval[i]), 1))
            goto cleanup;
    }
    for (i = 0; i < OSSL_NELEM(t); ++i) {
        if (!TEST_uint_eq(retval[i], i + 1) || !TEST_uint_eq(local[i], i + 2))
            goto cleanup;
        if (!TEST_int_eq(ossl_crypto_thread_clean(t[i]), 1))
            goto cleanup;
    }

    if (!TEST_int_eq(OSSL_set_max_threads(NULL, 0), 1))
        goto cleanup;

    status = 1;
cleanup:
    OSSL_LIB_CTX_free(cust_ctx);
    return status;
}

/*
 * Release flag for the try_start worker, read by the worker thread and
 * written by the main thread.  This must use CRYPTO_atomic_load/store_int()
 * rather than a plain (or volatile) int: volatile does not synchronize,
 * and ThreadSanitizer reports the unsynchronized accesses as a data race.
 */
static int try_start_release;
static CRYPTO_RWLOCK *try_start_lock;

static uint32_t test_thread_try_start_fn(void *data)
{
    uint32_t *ldata = (uint32_t *)data;
    int release = 0;

    *ldata = *ldata + 1;
    while (!release) {
        if (!CRYPTO_atomic_load_int(&try_start_release, &release,
                try_start_lock))
            return 1;
        if (!release)
            OSSL_sleep(1);
    }
    return 0;
}

static int test_thread_internal_try_start(void)
{
    uint32_t local = 0;
    void *t0 = NULL, *t1 = NULL;
    OSSL_LIB_CTX *libctx = NULL;
    int status = 0;

    /* use a fresh context so the pool accounting starts from zero */
    libctx = OSSL_LIB_CTX_new();
    if (!TEST_ptr(libctx))
        goto cleanup;

    if (!TEST_int_eq(OSSL_set_max_threads(libctx, 1), 1))
        goto cleanup;

    try_start_lock = CRYPTO_THREAD_lock_new();
    if (!TEST_ptr(try_start_lock))
        goto cleanup;

    /* occupy the only pool slot with a worker that blocks until released */
    if (!TEST_true(CRYPTO_atomic_store_int(&try_start_release, 0,
            try_start_lock)))
        goto cleanup;
    t0 = ossl_crypto_thread_try_start(libctx, test_thread_try_start_fn,
        &local);
    if (!TEST_ptr(t0))
        goto cleanup;

    /* the pool is full: try_start must return NULL rather than wait */
    t1 = ossl_crypto_thread_try_start(libctx, test_thread_try_start_fn,
        &local);
    if (!TEST_ptr_null(t1))
        goto cleanup;

    /* release the worker and join it: a slot becomes available again */
    if (!TEST_true(CRYPTO_atomic_store_int(&try_start_release, 1,
            try_start_lock)))
        goto cleanup;
    if (!TEST_int_eq(ossl_crypto_thread_join(t0, NULL), 1))
        goto cleanup;
    if (!TEST_int_eq(ossl_crypto_thread_clean(t0), 1))
        goto cleanup;
    t0 = NULL;

    t1 = ossl_crypto_thread_try_start(libctx, test_thread_try_start_fn,
        &local);
    if (!TEST_ptr(t1))
        goto cleanup;
    if (!TEST_int_eq(ossl_crypto_thread_join(t1, NULL), 1))
        goto cleanup;
    if (!TEST_int_eq(ossl_crypto_thread_clean(t1), 1))
        goto cleanup;
    t1 = NULL;

    if (!TEST_uint_eq(local, 2))
        goto cleanup;

    status = 1;
cleanup:
    /* best effort: unblock a worker that may still be waiting */
    (void)CRYPTO_atomic_store_int(&try_start_release, 1, try_start_lock);
    if (t0 != NULL) {
        ossl_crypto_thread_join(t0, NULL);
        ossl_crypto_thread_clean(t0);
    }
    if (t1 != NULL) {
        ossl_crypto_thread_join(t1, NULL);
        ossl_crypto_thread_clean(t1);
    }
    CRYPTO_THREAD_lock_free(try_start_lock);
    try_start_lock = NULL;
    if (libctx != NULL) {
        OSSL_set_max_threads(libctx, 0);
        OSSL_LIB_CTX_free(libctx);
    }
    return status;
}

static int test_thread_internal_try_start_shrunk_pool(void)
{
    uint32_t local[3] = { 0, 0, 0 };
    void *t[3] = { NULL, NULL, NULL };
    OSSL_LIB_CTX *libctx = NULL;
    int status = 0;
    size_t i;

    /* use a fresh context so the pool accounting starts from zero */
    libctx = OSSL_LIB_CTX_new();
    if (!TEST_ptr(libctx))
        goto cleanup;

    if (!TEST_int_eq(OSSL_set_max_threads(libctx, 2), 1))
        goto cleanup;

    try_start_lock = CRYPTO_THREAD_lock_new();
    if (!TEST_ptr(try_start_lock))
        goto cleanup;

    /* occupy both pool slots with workers that block until released */
    if (!TEST_true(CRYPTO_atomic_store_int(&try_start_release, 0,
            try_start_lock)))
        goto cleanup;
    for (i = 0; i < 2; i++) {
        t[i] = ossl_crypto_thread_try_start(libctx,
            test_thread_try_start_fn, &local[i]);
        if (!TEST_ptr(t[i]))
            goto cleanup;
    }

    /*
     * Lower the configured maximum below the number of outstanding
     * workers: the pool is over its limit, so try_start must still
     * treat it as full and return NULL.  The unsigned availability
     * count (max - active) wraps in this situation and would
     * otherwise wrongly suggest that slots are free.
     */
    if (!TEST_int_eq(OSSL_set_max_threads(libctx, 1), 1))
        goto cleanup;
    t[2] = ossl_crypto_thread_try_start(libctx, test_thread_try_start_fn,
        &local[2]);
    if (!TEST_ptr_null(t[2]))
        goto cleanup;

    /* release the workers and join them: slots become available again */
    if (!TEST_true(CRYPTO_atomic_store_int(&try_start_release, 1,
            try_start_lock)))
        goto cleanup;
    for (i = 0; i < 2; i++) {
        if (!TEST_int_eq(ossl_crypto_thread_join(t[i], NULL), 1))
            goto cleanup;
        if (!TEST_int_eq(ossl_crypto_thread_clean(t[i]), 1))
            goto cleanup;
        t[i] = NULL;
    }

    /* with the pool drained, try_start succeeds again under the new limit */
    t[2] = ossl_crypto_thread_try_start(libctx, test_thread_try_start_fn,
        &local[2]);
    if (!TEST_ptr(t[2]))
        goto cleanup;
    if (!TEST_int_eq(ossl_crypto_thread_join(t[2], NULL), 1))
        goto cleanup;
    if (!TEST_int_eq(ossl_crypto_thread_clean(t[2]), 1))
        goto cleanup;
    t[2] = NULL;

    for (i = 0; i < OSSL_NELEM(local); i++) {
        if (!TEST_uint_eq(local[i], 1))
            goto cleanup;
    }

    status = 1;
cleanup:
    /* best effort: unblock any worker that may still be waiting */
    (void)CRYPTO_atomic_store_int(&try_start_release, 1, try_start_lock);
    for (i = 0; i < OSSL_NELEM(t); i++) {
        if (t[i] != NULL) {
            ossl_crypto_thread_join(t[i], NULL);
            ossl_crypto_thread_clean(t[i]);
        }
    }
    CRYPTO_THREAD_lock_free(try_start_lock);
    try_start_lock = NULL;
    if (libctx != NULL) {
        OSSL_set_max_threads(libctx, 0);
        OSSL_LIB_CTX_free(libctx);
    }
    return status;
}
#if !defined(OPENSSL_NO_ARGON2)
/*
 * Regression test for the concurrent Argon2 deadlock (#34133): two
 * derivations with lanes = threads = pool size running at the same time
 * must both complete (degrading to fewer workers if needed) and produce
 * the same output as a sequential derivation.  Before the fix this
 * deadlocked in most runs and was spuriously rejected in the rest.
 * A timeout guards the wait so a regression fails the test instead of
 * hanging the whole suite.
 */
#define ARGON2_CONC_OUTLEN 32
#define ARGON2_CONC_TIMEOUT_MS 30000

struct argon2_conc_arg {
    OSSL_LIB_CTX *libctx;
    EVP_KDF *kdf;
    unsigned char out[ARGON2_CONC_OUTLEN];
    int result;
};

static int argon2_conc_derive(struct argon2_conc_arg *arg)
{
    uint32_t iter = 3, threads = 4, lanes = 4, memcost = 1024;
    EVP_KDF_CTX *kctx = EVP_KDF_CTX_new(arg->kdf);
    OSSL_PARAM params[8], *p = params;
    int ret = 0;

    if (kctx == NULL)
        return 0;
    *p++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_PASSWORD,
        "password", 8);
    *p++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT,
        "saltsaltsaltsalt", 16);
    *p++ = OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ITER, &iter);
    *p++ = OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_THREADS, &threads);
    *p++ = OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ARGON2_LANES, &lanes);
    *p++ = OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ARGON2_MEMCOST,
        &memcost);
    *p = OSSL_PARAM_construct_end();
    ret = EVP_KDF_derive(kctx, arg->out, sizeof(arg->out), params);
    EVP_KDF_CTX_free(kctx);
    return ret;
}

static int argon2_conc_ready;
static int argon2_conc_go;
static int argon2_conc_done;
static CRYPTO_RWLOCK *argon2_conc_lock;

static int argon2_conc_atomic_add(int *counter, int delta)
{
    int value;

    if (!CRYPTO_atomic_add(counter, delta, &value, argon2_conc_lock))
        return -1;
    return value;
}

static uint32_t argon2_conc_fn(void *data)
{
    struct argon2_conc_arg *arg = data;
    int go = 0;

    if (argon2_conc_atomic_add(&argon2_conc_ready, 1) < 0)
        return 1;
    while (!go) {
        if (!CRYPTO_atomic_load_int(&argon2_conc_go, &go, argon2_conc_lock))
            return 1;
        if (!go)
            OSSL_sleep(1);
    }
    arg->result = argon2_conc_derive(arg);
    if (argon2_conc_atomic_add(&argon2_conc_done, 1) < 0)
        return 1;
    return 0;
}

static int test_kdf_argon2_concurrent(void)
{
    OSSL_LIB_CTX *libctx = NULL;
    OSSL_PROVIDER *deflt = NULL;
    EVP_KDF *kdf = NULL;
    struct argon2_conc_arg ref = { NULL, NULL, { 0 }, 0 };
    struct argon2_conc_arg args[2] = {
        { NULL, NULL, { 0 }, 0 },
        { NULL, NULL, { 0 }, 0 }
    };
    CRYPTO_THREAD *t[2] = { NULL, NULL };
    uint32_t retval;
    int i, value = 0, waited;
    int ret = 0;

    if (!TEST_ptr(libctx = OSSL_LIB_CTX_new())
        || !TEST_ptr(deflt = OSSL_PROVIDER_load(libctx, "default"))
        || !TEST_int_eq(OSSL_set_max_threads(libctx, 4), 1)
        || !TEST_ptr(kdf = EVP_KDF_fetch(libctx, "ARGON2ID", NULL))
        || !TEST_ptr(argon2_conc_lock = CRYPTO_THREAD_lock_new()))
        goto err;
    if (!TEST_true(CRYPTO_atomic_store_int(&argon2_conc_ready, 0,
            argon2_conc_lock))
        || !TEST_true(CRYPTO_atomic_store_int(&argon2_conc_go, 0,
            argon2_conc_lock))
        || !TEST_true(CRYPTO_atomic_store_int(&argon2_conc_done, 0,
            argon2_conc_lock)))
        goto err;

    /* Sequential reference output. */
    ref.libctx = libctx;
    ref.kdf = kdf;
    if (!TEST_int_eq(argon2_conc_derive(&ref), 1))
        goto err;

    for (i = 0; i < 2; i++) {
        args[i].libctx = libctx;
        args[i].kdf = kdf;
        t[i] = ossl_crypto_thread_native_start(argon2_conc_fn, &args[i], 1);
        if (!TEST_ptr(t[i]))
            goto err;
    }

    /* Release both derivations at the same time. */
    for (waited = 0; value < 2 && waited < ARGON2_CONC_TIMEOUT_MS;
        waited += 10) {
        if (!TEST_true(CRYPTO_atomic_load_int(&argon2_conc_ready, &value,
                argon2_conc_lock)))
            goto err;
        if (value < 2)
            OSSL_sleep(10);
    }
    if (!TEST_int_eq(value, 2))
        goto err;
    if (!TEST_true(CRYPTO_atomic_store_int(&argon2_conc_go, 1,
            argon2_conc_lock)))
        goto err;

    value = 0;
    for (waited = 0; value < 2 && waited < ARGON2_CONC_TIMEOUT_MS;
        waited += 10) {
        if (!TEST_true(CRYPTO_atomic_load_int(&argon2_conc_done, &value,
                argon2_conc_lock)))
            goto err;
        if (value < 2)
            OSSL_sleep(10);
    }
    if (!TEST_int_eq(value, 2)) {
        /*
         * The derivations are deadlocked.  Do not join the threads or
         * free the context they are using; just fail the test and let
         * the process exit.
         */
        TEST_error("concurrent Argon2 derivations did not complete");
        return 0;
    }

    for (i = 0; i < 2; i++) {
        if (!TEST_int_eq(ossl_crypto_thread_native_join(t[i], &retval), 1)
            || !TEST_int_eq(ossl_crypto_thread_native_clean(t[i]), 1))
            goto err;
        t[i] = NULL;
        if (!TEST_int_eq(args[i].result, 1)
            || !TEST_mem_eq(args[i].out, sizeof(args[i].out),
                ref.out, sizeof(ref.out)))
            goto err;
    }
    ret = 1;
err:
    (void)CRYPTO_atomic_store_int(&argon2_conc_go, 1, argon2_conc_lock);
    for (i = 0; i < 2; i++) {
        if (t[i] != NULL) {
            ossl_crypto_thread_native_join(t[i], NULL);
            ossl_crypto_thread_native_clean(t[i]);
        }
    }
    CRYPTO_THREAD_lock_free(argon2_conc_lock);
    argon2_conc_lock = NULL;
    EVP_KDF_free(kdf);
    OSSL_PROVIDER_unload(deflt);
    OSSL_LIB_CTX_free(libctx);
    return ret;
}
#endif /* !defined(OPENSSL_NO_ARGON2) */
#endif

static uint32_t test_thread_native_multiple_joins_fn1(void *data)
{
    return 0;
}

static uint32_t test_thread_native_multiple_joins_fn2(void *data)
{
    ossl_crypto_thread_native_join((CRYPTO_THREAD *)data, NULL);
    return 0;
}

static uint32_t test_thread_native_multiple_joins_fn3(void *data)
{
    ossl_crypto_thread_native_join((CRYPTO_THREAD *)data, NULL);
    return 0;
}

static int test_thread_native_multiple_joins(void)
{
    CRYPTO_THREAD *t, *t1, *t2;

    t = ossl_crypto_thread_native_start(test_thread_native_multiple_joins_fn1, NULL, 1);
    t1 = ossl_crypto_thread_native_start(test_thread_native_multiple_joins_fn2, t, 1);
    t2 = ossl_crypto_thread_native_start(test_thread_native_multiple_joins_fn3, t, 1);

    if (!TEST_ptr(t) || !TEST_ptr(t1) || !TEST_ptr(t2))
        return 0;

    if (!TEST_int_eq(ossl_crypto_thread_native_join(t2, NULL), 1))
        return 0;
    if (!TEST_int_eq(ossl_crypto_thread_native_join(t1, NULL), 1))
        return 0;

    if (!TEST_int_eq(ossl_crypto_thread_native_clean(t2), 1))
        return 0;

    if (!TEST_int_eq(ossl_crypto_thread_native_clean(t1), 1))
        return 0;

    if (!TEST_int_eq(ossl_crypto_thread_native_clean(t), 1))
        return 0;

    return 1;
}

#endif

int setup_tests(void)
{
    ADD_TEST(test_thread_reported_flags);
#if !defined(OPENSSL_NO_THREAD_POOL)
    ADD_TEST(test_thread_native);
    ADD_TEST(test_thread_native_multiple_joins);
#if !defined(OPENSSL_NO_DEFAULT_THREAD_POOL)
    ADD_TEST(test_thread_internal);
    ADD_TEST(test_thread_internal_try_start);
    ADD_TEST(test_thread_internal_try_start_shrunk_pool);
#if !defined(OPENSSL_NO_ARGON2)
    ADD_TEST(test_kdf_argon2_concurrent);
#endif
#endif
#endif

    return 1;
}
