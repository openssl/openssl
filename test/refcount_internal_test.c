/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include <limits.h>
#include "internal/refcount.h"
#include "testutil.h"
#include "threadstest.h"

static int test_up_ref_limit(void)
{
    CRYPTO_REF_COUNT refcnt;
    int ret = 0, testresult = 0;

    if (!TEST_true(CRYPTO_NEW_REF(&refcnt, INT_MAX - 1)))
        return 0;

    /* The last increment below the limit succeeds */
    if (!TEST_true(CRYPTO_UP_REF(&refcnt, &ret))
        || !TEST_int_eq(ret, INT_MAX))
        goto err;

    /* At the limit, the increment fails and the count stays at INT_MAX */
    if (!TEST_false(CRYPTO_UP_REF(&refcnt, &ret))
        || !TEST_true(CRYPTO_DOWN_REF(&refcnt, &ret))
        || !TEST_int_eq(ret, INT_MAX - 1))
        goto err;

    /* Below the limit again, the increment succeeds */
    if (!TEST_true(CRYPTO_UP_REF(&refcnt, &ret))
        || !TEST_int_eq(ret, INT_MAX))
        goto err;

    testresult = 1;
err:
    CRYPTO_FREE_REF(&refcnt);
    return testresult;
}

#define THREAD_COUNT 4
#define INCREMENTS_PER_THREAD 1000
#define HEADROOM 100

static CRYPTO_REF_COUNT shared_refcnt;
static int successes[THREAD_COUNT];
static int completed[THREAD_COUNT];
static int next_thread;
static CRYPTO_RWLOCK *next_thread_lock;

static void up_ref_worker(void)
{
    int i, me, ret;

    if (!CRYPTO_atomic_add(&next_thread, 1, &me, next_thread_lock))
        return;
    me--;
    for (i = 0; i < INCREMENTS_PER_THREAD; i++)
        if (CRYPTO_UP_REF(&shared_refcnt, &ret))
            successes[me]++;
    completed[me] = 1;
}

/*
 * Threads race to increment a count that starts HEADROOM below INT_MAX.
 * Exactly HEADROOM increments succeed, and the count ends at INT_MAX.
 */
static int test_up_ref_limit_threads(void)
{
    thread_t t[THREAD_COUNT] = { 0 };
    int i, started = 0, joined = 1, total = 0, ret = 0, testresult = 0;

    next_thread = 0;
    memset(successes, 0, sizeof(successes));
    memset(completed, 0, sizeof(completed));
    if (!TEST_ptr(next_thread_lock = CRYPTO_THREAD_lock_new()))
        return 0;
    if (!TEST_true(CRYPTO_NEW_REF(&shared_refcnt, INT_MAX - HEADROOM))) {
        CRYPTO_THREAD_lock_free(next_thread_lock);
        return 0;
    }

    for (started = 0; started < THREAD_COUNT; started++)
        if (!TEST_true(run_thread(&t[started], up_ref_worker)))
            break;
    for (i = 0; i < started; i++)
        if (!TEST_true(wait_for_thread(t[i])))
            joined = 0;
    /* If a thread could not be joined, it may still use the shared state */
    if (!joined)
        return 0;
    if (started != THREAD_COUNT || !TEST_int_eq(next_thread, THREAD_COUNT))
        goto err;

    for (i = 0; i < THREAD_COUNT; i++) {
        if (!TEST_true(completed[i]))
            goto err;
        total += successes[i];
    }
    if (!TEST_int_eq(total, HEADROOM)
        || !TEST_false(CRYPTO_UP_REF(&shared_refcnt, &ret))
        || !TEST_true(CRYPTO_DOWN_REF(&shared_refcnt, &ret))
        || !TEST_int_eq(ret, INT_MAX - 1))
        goto err;

    testresult = 1;
err:
    CRYPTO_FREE_REF(&shared_refcnt);
    CRYPTO_THREAD_lock_free(next_thread_lock);
    return testresult;
}

int setup_tests(void)
{
    ADD_TEST(test_up_ref_limit);
    ADD_TEST(test_up_ref_limit_threads);
    return 1;
}
