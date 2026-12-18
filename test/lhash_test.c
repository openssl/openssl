/*
 * Copyright 2017-2026 The OpenSSL Project Authors. All Rights Reserved.
 * Copyright (c) 2017, Oracle and/or its affiliates.  All rights reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include <stdio.h>
#include <string.h>

#include <openssl/opensslconf.h>
#include <openssl/lhash.h>
#include <openssl/err.h>
#include <openssl/rand.h>
#include <openssl/crypto.h>

#include "internal/hashfunc.h"
#include "internal/nelem.h"
#include "crypto/lhash.h"
#include "../crypto/lhash/lhash_local.h"
#include "testutil.h"

/*
 * The macros below generate unused functions which error out one of the clang
 * builds.  We disable this check here.
 */
#ifdef __clang__
#pragma clang diagnostic ignored "-Wunused-function"
#endif

DEFINE_LHASH_OF_EX(int);

static int int_tests[] = { 65537, 13, 1, 3, -5, 6, 7, 4, -10, -12, -14, 22, 9,
    -17, 16, 17, -23, 35, 37, 173, 11 };
static const size_t n_int_tests = OSSL_NELEM(int_tests);
static short int_found[OSSL_NELEM(int_tests)];
static short int_not_found;

static unsigned long int int_hash(const int *p)
{
    return 3 & *p; /* To force collisions */
}

static int int_cmp(const int *p, const int *q)
{
    return *p != *q;
}

static int int_find(int n)
{
    unsigned int i;

    for (i = 0; i < n_int_tests; i++)
        if (int_tests[i] == n)
            return i;
    return -1;
}

static void int_doall(int *v)
{
    const int n = int_find(*v);

    if (n < 0)
        int_not_found++;
    else
        int_found[n]++;
}

static void int_doall_arg(int *p, short *f)
{
    const int n = int_find(*p);

    if (n < 0)
        int_not_found++;
    else
        f[n]++;
}

IMPLEMENT_LHASH_DOALL_ARG(int, short);

/*
 * The low 16 bits are always zero, so without keying every item of a table
 * with fewer than 2^16 buckets lands in bucket 0.
 */
static unsigned long int int_shift_hash(const int *p)
{
    return (unsigned long)*p << 16;
}

/* The length of the longest bucket chain in @lh. */
static unsigned long lh_max_chain(const OPENSSL_LHASH *lh)
{
    unsigned long max = 0, len;
    const OPENSSL_LH_NODE *n;
    unsigned int i;

    for (i = 0; i < lh->num_nodes; i++) {
        for (len = 0, n = lh->b[i]; n != NULL; n = n->next)
            len++;
        if (len > max)
            max = len;
    }
    return max;
}

#define N_KEYED 2048

/*
 * Insert N_KEYED items whose hashes agree in their low bits. Unkeyed, they
 * all share one chain; keyed, ossl_lh_set_key() spreads them out. Either
 * way every item must be found and deleted.
 */
static int test_keyed_lhash(int keyed)
{
    static const unsigned char key[OSSL_SIPHASH24_KEY_SIZE] = { 1, 2, 3 };
    static int vals[N_KEYED];
    LHASH_OF(int) *h = lh_int_new(&int_shift_hash, &int_cmp);
    OPENSSL_LHASH *lh = (OPENSSL_LHASH *)h;
    int i, testresult = 0;

    if (!TEST_ptr(h))
        goto end;
    for (i = 0; i < N_KEYED; i++)
        vals[i] = i;

    if (keyed && !TEST_true(ossl_lh_set_key(lh, key, ossl_siphash24_u64)))
        goto end;

    for (i = 0; i < N_KEYED; i++)
        if (!TEST_ptr_null(lh_int_insert(h, vals + i))
            || !TEST_false(lh_int_error(h)))
            goto end;

    if (keyed) {
        /* Only an empty table can be keyed. */
        if (!TEST_false(ossl_lh_set_key(lh, key, ossl_siphash24_u64)))
            goto end;
        /*
         * Over 1000 buckets at a load of at most 2: a chain of 32 is all but
         * impossible for a random key.
         */
        if (!TEST_ulong_le(lh_max_chain(lh), 32))
            goto end;
    } else if (!TEST_ulong_eq(lh_max_chain(lh), N_KEYED)) {
        goto end;
    }

    for (i = 0; i < N_KEYED; i++)
        if (!TEST_ptr_eq(lh_int_retrieve(h, vals + i), vals + i))
            goto end;
    for (i = 0; i < N_KEYED; i++)
        if (!TEST_ptr_eq(lh_int_delete(h, vals + i), vals + i))
            goto end;
    if (!TEST_ulong_eq(lh_int_num_items(h), 0)
        || !TEST_ptr_null(lh_int_retrieve(h, vals)))
        goto end;

    testresult = 1;
end:
    lh_int_free(h);
    return testresult;
}

static int test_int_lhash(void)
{
    static struct {
        int data;
        int null;
    } dels[] = {
        { 65537, 0 },
        { 173, 0 },
        { 999, 1 },
        { 37, 0 },
        { 1, 0 },
        { 34, 1 }
    };
    const unsigned int n_dels = OSSL_NELEM(dels);
    LHASH_OF(int) *h = lh_int_new(&int_hash, &int_cmp);
    unsigned int i;
    int testresult = 0, j, *p;

    if (!TEST_ptr(h))
        goto end;

    /* insert */
    for (i = 0; i < n_int_tests; i++)
        if (!TEST_ptr_null(lh_int_insert(h, int_tests + i))) {
            TEST_info("int insert %d", i);
            goto end;
        }

    /* num_items */
    if (!TEST_size_t_eq((size_t)lh_int_num_items(h), n_int_tests))
        goto end;

    /* retrieve */
    for (i = 0; i < n_int_tests; i++)
        if (!TEST_int_eq(*lh_int_retrieve(h, int_tests + i), int_tests[i])) {
            TEST_info("lhash int retrieve value %d", i);
            goto end;
        }
    for (i = 0; i < n_int_tests; i++)
        if (!TEST_ptr_eq(lh_int_retrieve(h, int_tests + i), int_tests + i)) {
            TEST_info("lhash int retrieve address %d", i);
            goto end;
        }
    j = 1;
    if (!TEST_ptr_eq(lh_int_retrieve(h, &j), int_tests + 2))
        goto end;

    /* replace */
    j = 13;
    if (!TEST_ptr(p = lh_int_insert(h, &j)))
        goto end;
    if (!TEST_ptr_eq(p, int_tests + 1))
        goto end;
    if (!TEST_ptr_eq(lh_int_retrieve(h, int_tests + 1), &j))
        goto end;

    /* do_all */
    memset(int_found, 0, sizeof(int_found));
    int_not_found = 0;
    lh_int_doall(h, &int_doall);
    if (!TEST_int_eq(int_not_found, 0)) {
        TEST_info("lhash int doall encountered a not found condition");
        goto end;
    }
    for (i = 0; i < n_int_tests; i++)
        if (!TEST_int_eq(int_found[i], 1)) {
            TEST_info("lhash int doall %d", i);
            goto end;
        }

    /* do_all_arg */
    memset(int_found, 0, sizeof(int_found));
    int_not_found = 0;
    lh_int_doall_short(h, int_doall_arg, int_found);
    if (!TEST_int_eq(int_not_found, 0)) {
        TEST_info("lhash int doall arg encountered a not found condition");
        goto end;
    }
    for (i = 0; i < n_int_tests; i++)
        if (!TEST_int_eq(int_found[i], 1)) {
            TEST_info("lhash int doall arg %d", i);
            goto end;
        }

    /* delete */
    for (i = 0; i < n_dels; i++) {
        const int b = lh_int_delete(h, &dels[i].data) == NULL;
        if (!TEST_int_eq(b ^ dels[i].null, 0)) {
            TEST_info("lhash int delete %d", i);
            goto end;
        }
    }

    /* error */
    if (!TEST_int_eq(lh_int_error(h), 0))
        goto end;

    testresult = 1;
end:
    lh_int_free(h);
    return testresult;
}

/*
 * A table created with the raw OPENSSL_LH_new() API has no thunk functions
 * installed (those are only set up by the type-specific lh_TYPE_new() macro),
 * so OPENSSL_LH_doall() and OPENSSL_LH_doall_arg() must fall back to calling
 * the caller supplied function directly instead of dereferencing the NULL
 * thunk pointers.
 */
static unsigned long raw_int_hash(const void *p)
{
    return int_hash(p);
}

static int raw_int_cmp(const void *p, const void *q)
{
    return int_cmp(p, q);
}

static void raw_int_doall(void *v)
{
    int_doall(v);
}

static void raw_int_doall_arg(void *p, void *arg)
{
    int_doall_arg(p, arg);
}

static int test_raw_lhash_doall(void)
{
    OPENSSL_LHASH *h = OPENSSL_LH_new(&raw_int_hash, &raw_int_cmp);
    size_t i;
    int testresult = 0;

    if (!TEST_ptr(h))
        goto end;

    for (i = 0; i < n_int_tests; i++)
        if (!TEST_ptr_null(OPENSSL_LH_insert(h, int_tests + i))) {
            TEST_info("raw int insert %zu", i);
            goto end;
        }

    if (!TEST_size_t_eq((size_t)OPENSSL_LH_num_items(h), n_int_tests))
        goto end;

    memset(int_found, 0, sizeof(int_found));
    int_not_found = 0;
    OPENSSL_LH_doall(h, &raw_int_doall);
    if (!TEST_int_eq(int_not_found, 0)) {
        TEST_info("raw lhash doall encountered a not found condition");
        goto end;
    }
    for (i = 0; i < n_int_tests; i++)
        if (!TEST_int_eq(int_found[i], 1)) {
            TEST_info("raw lhash doall %zu", i);
            goto end;
        }

    memset(int_found, 0, sizeof(int_found));
    int_not_found = 0;
    OPENSSL_LH_doall_arg(h, &raw_int_doall_arg, int_found);
    if (!TEST_int_eq(int_not_found, 0)) {
        TEST_info("raw lhash doall arg encountered a not found condition");
        goto end;
    }
    for (i = 0; i < n_int_tests; i++)
        if (!TEST_int_eq(int_found[i], 1)) {
            TEST_info("raw lhash doall arg %zu", i);
            goto end;
        }

    testresult = 1;
end:
    OPENSSL_LH_free(h);
    return testresult;
}

static unsigned long int stress_hash(const int *p)
{
    return *p;
}

#ifdef MEASURE_HASH_PERFORMANCE
static int
timeval_subtract(struct timeval *result, struct timeval *x, struct timeval *y)
{
    /* Perform the carry for the later subtraction by updating y. */
    if (x->tv_usec < y->tv_usec) {
        int nsec = (y->tv_usec - x->tv_usec) / 1000000 + 1;
        y->tv_usec -= 1000000 * nsec;
        y->tv_sec += nsec;
    }
    if (x->tv_usec - y->tv_usec > 1000000) {
        int nsec = (x->tv_usec - y->tv_usec) / 1000000;
        y->tv_usec += 1000000 * nsec;
        y->tv_sec -= nsec;
    }

    /*
     * Compute the time remaining to wait.
     * tv_usec is certainly positive.
     */
    result->tv_sec = x->tv_sec - y->tv_sec;
    result->tv_usec = x->tv_usec - y->tv_usec;

    /* Return 1 if result is negative. */
    return x->tv_sec < y->tv_sec;
}
#endif

static int test_stress(void)
{
    LHASH_OF(int) *h = lh_int_new(&stress_hash, &int_cmp);
    const unsigned int n = 2500000;
    unsigned int i;
    int testresult = 0, *p;
#ifdef MEASURE_HASH_PERFORMANCE
    struct timeval start, end, delta;
#endif

    if (!TEST_ptr(h))
        goto end;
#ifdef MEASURE_HASH_PERFORMANCE
    gettimeofday(&start, NULL);
#endif
    /* insert */
    for (i = 0; i < n; i++) {
        p = OPENSSL_malloc(sizeof(i));
        if (!TEST_ptr(p)) {
            TEST_info("lhash stress out of memory %d", i);
            goto end;
        }
        *p = 3 * i + 1;
        lh_int_insert(h, p);
    }

    /* num_items */
    if (!TEST_int_eq(lh_int_num_items(h), n))
        goto end;

    /* delete in a different order */
    for (i = 0; i < n; i++) {
        const int j = (7 * i + 4) % n * 3 + 1;

        if (!TEST_ptr(p = lh_int_delete(h, &j))) {
            TEST_info("lhash stress delete %d\n", i);
            goto end;
        }
        if (!TEST_int_eq(*p, j)) {
            TEST_info("lhash stress bad value %d", i);
            goto end;
        }
        OPENSSL_free(p);
    }

    testresult = 1;
end:
#ifdef MEASURE_HASH_PERFORMANCE
    gettimeofday(&end, NULL);
    timeval_subtract(&delta, &end, &start);
    TEST_info("lhash stress runs in %ld.%ld seconds", delta.tv_sec, delta.tv_usec);
#endif
    lh_int_free(h);
    return testresult;
}

int setup_tests(void)
{
    ADD_TEST(test_int_lhash);
    ADD_TEST(test_raw_lhash_doall);
    ADD_ALL_TESTS(test_keyed_lhash, 2);
    ADD_TEST(test_stress);
    return 1;
}
