/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include <stddef.h>
#include <openssl/bio.h>
#include <openssl/conf.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/provider.h>
#include "testutil.h"

static CRYPTO_malloc_fn orig_malloc;
static CRYPTO_realloc_fn orig_realloc;
static CRYPTO_free_fn orig_free;

static int count_allocs = 0;
static size_t alloc_count = 0;
static int fail_enabled = 0;
static size_t fail_after = 0;
static int fail_triggered = 0;

static void *oom_malloc(size_t num, const char *file, int line)
{
    if (count_allocs)
        alloc_count++;
    if (fail_enabled && !fail_triggered) {
        if (fail_after == 0) {
            fail_triggered = 1;
            return NULL;
        }
        fail_after--;
    }
    return orig_malloc(num, file, line);
}

static void *oom_realloc(void *addr, size_t num, const char *file, int line)
{
    if (count_allocs)
        alloc_count++;
    if (fail_enabled && !fail_triggered) {
        if (fail_after == 0) {
            fail_triggered = 1;
            return NULL;
        }
        fail_after--;
    }
    return orig_realloc(addr, num, file, line);
}

static void oom_free(void *addr, const char *file, int line)
{
    orig_free(addr, file, line);
}

static const char conf_data[] =
    "openssl_conf = openssl_init\n"
    "[openssl_init]\n"
    "providers = provider_sect\n"
    "[provider_sect]\n"
    "default = default_sect\n"
    "[default_sect]\n"
    "activate = 1\n";

static int run_conf_load(int inject_oom, size_t fail_idx, size_t *out_allocs)
{
    OSSL_LIB_CTX *libctx = NULL;
    BIO *bio = NULL;
    CONF *cnf = NULL;
    int ret = 0;
    int load_rc;

    if (!TEST_ptr(libctx = OSSL_LIB_CTX_new()))
        goto err;
    if (!TEST_ptr(bio = BIO_new_mem_buf(conf_data, -1)))
        goto err;
    if (!TEST_ptr(cnf = NCONF_new_ex(libctx, NULL)))
        goto err;
    if (!TEST_true(NCONF_load_bio(cnf, bio, NULL)))
        goto err;

    if (inject_oom) {
        fail_after = fail_idx;
        fail_triggered = 0;
        fail_enabled = 1;
    } else if (out_allocs != NULL) {
        alloc_count = 0;
        count_allocs = 1;
    }

    load_rc = CONF_modules_load(cnf, NULL, 0);

    fail_enabled = 0;
    count_allocs = 0;

    if (!inject_oom) {
        if (!TEST_int_eq(load_rc, 1))
            goto err;
        if (!TEST_true(OSSL_PROVIDER_available(libctx, "default")))
            goto err;
        if (out_allocs != NULL)
            *out_allocs = alloc_count;
    }

    ret = 1;
err:
    fail_enabled = 0;
    count_allocs = 0;
    ERR_clear_error();
    NCONF_free(cnf);
    BIO_free(bio);
    OSSL_LIB_CTX_free(libctx);
    return ret;
}

static int test_provider_conf_oom(void)
{
    size_t total_allocs = 0;
    size_t i;

    if (!TEST_true(run_conf_load(0, 0, &total_allocs)))
        return 0;
    if (!TEST_size_t_gt(total_allocs, 0))
        return 0;

    for (i = 0; i < total_allocs; i++) {
        if (!TEST_true(run_conf_load(1, i, NULL)))
            return 0;
    }

    return 1;
}

int global_init(void)
{
    CRYPTO_get_mem_functions(&orig_malloc, &orig_realloc, &orig_free);
    if (!CRYPTO_set_mem_functions(oom_malloc, oom_realloc, oom_free))
        return 0;
    return 1;
}

int setup_tests(void)
{
    ADD_TEST(test_provider_conf_oom);
    return 1;
}
