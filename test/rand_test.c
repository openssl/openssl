/*
 * Copyright 2021-2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the >License>).  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#ifdef _WIN32
#include <windows.h>
#endif

#include <openssl/evp.h>
#include <openssl/async.h>
#include <openssl/conf.h>
#include <openssl/core.h>
#include <openssl/core_dispatch.h>
#include <openssl/err.h>
#include <openssl/provider.h>
#include <openssl/rand.h>
#include <openssl/bio.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <openssl/proverr.h>
#include "internal/provider.h"
#include "crypto/rand.h"
#include "internal/nelem.h"
#include "testutil.h"

static char *configfile;
static char *strictconfigfile;

static int test_rand(void)
{
    EVP_RAND_CTX *privctx;
    const OSSL_PROVIDER *prov;
    int indicator = 1;
    OSSL_PARAM params[2], *p = params;
    unsigned char entropy1[] = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05 };
    unsigned char entropy2[] = { 0xff, 0xfe, 0xfd };
    unsigned char nonce[] = { 0x00, 0x01, 0x02, 0x03, 0x04 };
    unsigned char outbuf[3];

    *p++ = OSSL_PARAM_construct_octet_string(OSSL_RAND_PARAM_TEST_ENTROPY,
        entropy1, sizeof(entropy1));
    *p = OSSL_PARAM_construct_end();

    if (!TEST_ptr(privctx = RAND_get0_private(NULL))
        || !TEST_true(EVP_RAND_CTX_set_params(privctx, params))
        || !TEST_int_gt(RAND_priv_bytes(outbuf, sizeof(outbuf)), 0)
        || !TEST_mem_eq(outbuf, sizeof(outbuf), entropy1, sizeof(outbuf))
        || !TEST_int_le(RAND_priv_bytes(outbuf, sizeof(outbuf) + 1), 0)
        || !TEST_int_gt(RAND_priv_bytes(outbuf, sizeof(outbuf)), 0)
        || !TEST_mem_eq(outbuf, sizeof(outbuf),
            entropy1 + sizeof(outbuf), sizeof(outbuf)))
        return 0;

    *params = OSSL_PARAM_construct_octet_string(OSSL_RAND_PARAM_TEST_ENTROPY,
        entropy2, sizeof(entropy2));
    if (!TEST_true(EVP_RAND_CTX_set_params(privctx, params))
        || !TEST_int_gt(RAND_priv_bytes(outbuf, sizeof(outbuf)), 0)
        || !TEST_mem_eq(outbuf, sizeof(outbuf), entropy2, sizeof(outbuf)))
        return 0;

    *params = OSSL_PARAM_construct_octet_string(OSSL_RAND_PARAM_TEST_NONCE,
        nonce, sizeof(nonce));
    if (!TEST_true(EVP_RAND_CTX_set_params(privctx, params))
        || !TEST_true(EVP_RAND_nonce(privctx, outbuf, sizeof(outbuf)))
        || !TEST_mem_eq(outbuf, sizeof(outbuf), nonce, sizeof(outbuf)))
        return 0;

    if (fips_provider_version_lt(NULL, 3, 4, 0)) {
        /* Skip the rest and pass the test */
        return 1;
    }
    /* Verify that the FIPS indicator can be read and is false */
    prov = EVP_RAND_get0_provider(EVP_RAND_CTX_get0_rand(privctx));
    if (prov != NULL
        && strcmp(OSSL_PROVIDER_get0_name(prov), "fips") == 0) {
        params[0] = OSSL_PARAM_construct_int(OSSL_RAND_PARAM_FIPS_APPROVED_INDICATOR,
            &indicator);
        if (!TEST_true(EVP_RAND_CTX_get_params(privctx, params))
            || !TEST_int_eq(indicator, 0))
            return 0;
    }
    return 1;
}

#ifndef OPENSSL_NO_FIPS_JITTER
static int test_jitter_fips_indicator(void)
{
    EVP_RAND *rand = NULL;
    EVP_RAND_CTX *ctx = NULL;
    const OSSL_PROVIDER *prov;
    const OSSL_PARAM *gettables;
    OSSL_PARAM params[2] = { OSSL_PARAM_END, OSSL_PARAM_END };
    int indicator = 0;
    int ret = 0;

    if (!TEST_ptr(rand = EVP_RAND_fetch(NULL, "JITTER", NULL)))
        goto err;

    prov = EVP_RAND_get0_provider(rand);
    if (prov == NULL || strcmp(OSSL_PROVIDER_get0_name(prov), "fips") != 0) {
        ret = 1;
        goto err;
    }

    if (!TEST_ptr(ctx = EVP_RAND_CTX_new(rand, NULL))
        || !TEST_ptr(gettables = EVP_RAND_CTX_gettable_params(ctx))
        || !TEST_ptr(OSSL_PARAM_locate_const(gettables,
            OSSL_RAND_PARAM_FIPS_APPROVED_INDICATOR)))
        goto err;

    params[0] = OSSL_PARAM_construct_int(OSSL_RAND_PARAM_FIPS_APPROVED_INDICATOR,
        &indicator);
    if (!TEST_true(EVP_RAND_CTX_get_params(ctx, params))
        || !TEST_true(OSSL_PARAM_modified(params))
        || !TEST_int_eq(indicator, 1))
        goto err;

    ret = 1;
err:
    EVP_RAND_CTX_free(ctx);
    EVP_RAND_free(rand);
    return ret;
}
#endif

static int test_rand_uniform(void)
{
    uint32_t x, i, j;
    int err = 0, res = 0;
    OSSL_LIB_CTX *ctx;

    if (!test_get_libctx(&ctx, NULL, NULL, NULL, NULL))
        goto err;

    for (i = 1; i < 100; i += 13) {
        x = ossl_rand_uniform_uint32(ctx, i, &err);
        if (!TEST_int_eq(err, 0)
            || !TEST_uint_ge(x, 0)
            || !TEST_uint_lt(x, i))
            return 0;
    }
    for (i = 1; i < 100; i += 17)
        for (j = i + 1; j < 150; j += 11) {
            x = ossl_rand_range_uint32(ctx, i, j, &err);
            if (!TEST_int_eq(err, 0)
                || !TEST_uint_ge(x, i)
                || !TEST_uint_lt(x, j))
                return 0;
        }

    res = 1;
err:
    OSSL_LIB_CTX_free(ctx);
    return res;
}

/*
 * ossl_rand_hash_salt() must hand out a salt from each of its sources and
 * leave no errors behind:
 *
 * idx 0: a fresh library context, served by RAND_bytes_ex().
 * idx 1: only the null provider is loaded, so RAND is unavailable and the
 *        salt comes from the operating system entropy sources. With strict
 *        seeding, which enable-fips-jitter builds force, those are skipped
 *        and this covers the fallback of idx 2 instead.
 * idx 2: strict seeding from a TEST-RAND seed source that has no entropy,
 *        so RAND fails, the operating system sources must not stand in for
 *        the seed source, and the salt comes from the time, counter, process
 *        and thread id fallback. Not run in enable-fips-jitter builds, which
 *        force the JITTER seed source.
 */
static int test_rand_hash_salt(int idx)
{
    static const size_t lens[] = { 1, 8, 16, 17, 40 };
    OSSL_LIB_CTX *ctx = NULL;
    OSSL_PROVIDER *nullprov = NULL;
    unsigned char a[40], b[40];
    size_t i;
    int ok, res = 0;
    ERR_HANDLE *hdl = ERR_HANDLE_INITIALIZER;

    if (!TEST_ptr(ctx = OSSL_LIB_CTX_new()))
        goto err;
    if (idx == 1 && !TEST_ptr(nullprov = OSSL_PROVIDER_load(ctx, "null")))
        goto err;
    if (idx == 2 && !TEST_true(OSSL_LIB_CTX_load_config(ctx, strictconfigfile)))
        goto err;

    /* Make sure each case gets the source it is about */
    if (idx > 0) {
        ERR_HANDLE_set_mark(&hdl);
        ok = RAND_bytes_ex(ctx, a, sizeof(a), 0) <= 0;
#ifndef OPENSSL_RAND_SEED_NONE
        /* Without strict seeding the operating system sources serve it */
        if (idx == 1 && !ossl_rand_seed_source_strict(ctx)) {
            unsigned char *seed = NULL;
            size_t seed_len = ossl_rand_get_entropy(ctx, &seed, 8 * 16, 16, 16);

            ok = ok && seed_len == 16;
            ossl_rand_cleanup_entropy(ctx, seed, seed_len);
        }
#endif
        /* Strict seeding keeps the operating system sources out */
        if (idx == 2)
            ok = ok && ossl_rand_seed_source_strict(ctx);
        ERR_HANDLE_pop_to_mark(&hdl);
        if (!TEST_true(ok))
            goto err;
    }

    /* Only errors raised by ossl_rand_hash_salt() itself count below */
    ERR_clear_error();
    if (!TEST_true(ossl_rand_hash_salt(ctx, a, 0)))
        goto err;
    for (i = 0; i < OSSL_NELEM(lens); i++)
        if (!TEST_true(ossl_rand_hash_salt(ctx, a, lens[i]))
            || !TEST_ulong_eq(ERR_peek_error(), 0))
            goto err;

    /* Consecutive salts must differ */
    if (!TEST_true(ossl_rand_hash_salt(ctx, a, sizeof(a)))
        || !TEST_true(ossl_rand_hash_salt(ctx, b, sizeof(b)))
        || !TEST_mem_ne(a, sizeof(a), b, sizeof(b)))
        goto err;

    res = 1;
err:
    OSSL_PROVIDER_unload(nullprov);
    OSSL_LIB_CTX_free(ctx);
    return res;
}

/*
 * Check that creating the primary DRBG creates the seed source and
 * stores it in the library context: later users must keep getting the
 * same instance and no replacement may be created.
 */
static int test_rand_primary_seed_stored(void)
{
    ERR_HANDLE *hdl = ERR_HANDLE_INITIALIZER;
    OSSL_LIB_CTX *ctx = NULL;
    EVP_RAND_CTX *seed;
    unsigned char buf[16];
    int ok, res = 0;

    if (!TEST_ptr(ctx = OSSL_LIB_CTX_new())
        || !TEST_ptr_null(ossl_rand_get0_seed_noncreating(ctx)))
        goto err;

    /* The default seed source may be unavailable in some configurations */
    ERR_HANDLE_set_mark(&hdl);
    ok = RAND_bytes_ex(ctx, buf, sizeof(buf), 0) > 0;
    ERR_HANDLE_pop_to_mark(&hdl);
    if (!ok) {
        TEST_info("skipped: cannot instantiate the primary DRBG");
        res = 1;
        goto err;
    }

    seed = ossl_rand_get0_seed_noncreating(ctx);
    if (seed == NULL) {
        /* The seed source silently fell back to operating system entropy */
        TEST_info("skipped: no seed source was created");
        res = 1;
        goto err;
    }

    if (!TEST_int_gt(RAND_bytes_ex(ctx, buf, sizeof(buf), 0), 0)
        || !TEST_ptr_eq(ossl_rand_get0_seed_noncreating(ctx), seed))
        goto err;

    res = 1;
err:
    OSSL_LIB_CTX_free(ctx);
    return res;
}

/* Test the FIPS health tests */
static int fips_health_test_one(const uint8_t *buf, size_t n, size_t gen)
{
    ERR_HANDLE *hdl = ERR_HANDLE_INITIALIZER;
    int res = 0;
    EVP_RAND *crngt_alg = NULL, *parent_alg = NULL;
    EVP_RAND_CTX *crngt = NULL, *parent = NULL;
    OSSL_PARAM p[2];
    uint8_t out[1000];
    int indicator = -1;

    p[0] = OSSL_PARAM_construct_octet_string(OSSL_RAND_PARAM_TEST_ENTROPY,
        (void *)buf, n);
    p[1] = OSSL_PARAM_construct_end();

    if (!TEST_ptr(parent_alg = EVP_RAND_fetch(NULL, "TEST-RAND", "-fips"))
        || !TEST_ptr(crngt_alg = EVP_RAND_fetch(NULL, "CRNG-TEST", "-fips"))
        || !TEST_ptr(parent = EVP_RAND_CTX_new(parent_alg, NULL))
        || !TEST_ptr(crngt = EVP_RAND_CTX_new(crngt_alg, parent))
        || !TEST_true(EVP_RAND_instantiate(parent, 0, 0,
            (unsigned char *)"abc", 3, p))
        || !TEST_true(EVP_RAND_instantiate(crngt, 0, 0,
            (unsigned char *)"def", 3, NULL))
        || !TEST_size_t_le(gen, sizeof(out)))
        goto err;

    /* Verify that the FIPS indicator is negative */
    p[0] = OSSL_PARAM_construct_int(OSSL_RAND_PARAM_FIPS_APPROVED_INDICATOR,
        &indicator);
    if (!TEST_true(EVP_RAND_CTX_get_params(crngt, p))
        || !TEST_int_le(indicator, 0))
        goto err;

    ERR_HANDLE_set_mark(&hdl);
    res = EVP_RAND_generate(crngt, out, gen, 0, 0, NULL, 0);
    ERR_HANDLE_pop_to_mark(&hdl);
err:
    EVP_RAND_CTX_free(crngt);
    EVP_RAND_CTX_free(parent);
    EVP_RAND_free(crngt_alg);
    EVP_RAND_free(parent_alg);
    return res;
}

static int fips_health_tests(void)
{
    /*
     * openssl-3.5.9 does not contain commit 59675bdd7cee "fips: update
     * continuous RNG test critical values", so it has lower cutoffs for RCT
     * and APT, that correspond to 2**-20 type I error probability,
     * and not 2**-40.
     */
    const unsigned rct_cutoff = fips_provider_version_ge(NULL, 3, 5, 10) ? 8 : 5;
    const unsigned apt_cutoff = fips_provider_version_ge(NULL, 3, 5, 10) ? 35 : 25;
    uint8_t buf[1000];
    size_t i;

    /* Verify tests can pass */
    for (i = 0; i < sizeof(buf); i++)
        buf[i] = 0xff & i;
    if (!TEST_true(fips_health_test_one(buf, i, i)))
        return 0;

    /* Verify RCT accepts seven equal bytes and rejects eight */
    memset(buf, 200, 8);
    if (!TEST_true(fips_health_test_one(buf, rct_cutoff - 1, rct_cutoff - 1))
        || !TEST_false(fips_health_test_one(buf, rct_cutoff, rct_cutoff)))
        return 0;

    /*
     * Verify APT accepts 34 anchor occurrences in a 512-byte window,
     * including the first byte.  Space them apart to avoid an RCT failure.
     */
    for (i = 0; i < 512; i++)
        buf[i] = 1 + i % 255;
    for (i = 0; i < apt_cutoff - 1; i++)
        buf[15 * i] = 0;
    if (!TEST_true(fips_health_test_one(buf, 512, 512)))
        return 0;

    /* A 35th anchor occurrence at the end of the window must fail */
    buf[511] = 0;
    if (!TEST_false(fips_health_test_one(buf, 512, 512)))
        return 0;
    return 1;
}

typedef struct r_test_ctx {
    const OSSL_CORE_HANDLE *handle;
} R_TEST_CTX;

static void r_teardown(void *provctx)
{
    R_TEST_CTX *ctx = (R_TEST_CTX *)provctx;

    free(ctx);
}

static int r_random_bytes(ossl_unused void *vprov, ossl_unused int which,
    void *buf, size_t n, ossl_unused unsigned int strength)
{
    while (n-- > 0)
        ((unsigned char *)buf)[n] = 0xff & n;
    return 1;
}

static const OSSL_DISPATCH r_test_table[] = {
    { OSSL_FUNC_PROVIDER_RANDOM_BYTES, (void (*)(void))r_random_bytes },
    { OSSL_FUNC_PROVIDER_TEARDOWN, (void (*)(void))r_teardown },
    OSSL_DISPATCH_END
};

static int r_init(const OSSL_CORE_HANDLE *handle,
    ossl_unused const OSSL_DISPATCH *oin,
    const OSSL_DISPATCH **out,
    void **provctx)
{
    R_TEST_CTX *ctx;

    ctx = malloc(sizeof(*ctx));
    if (ctx == NULL)
        return 0;
    ctx->handle = handle;

    *provctx = (void *)ctx;
    *out = r_test_table;
    return 1;
}

static int test_rand_random_provider(void)
{
    OSSL_LIB_CTX *ctx = NULL;
    OSSL_PROVIDER *prov = NULL;
    int res = 0;
    static const unsigned char data[] = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10 };
    unsigned char buf[sizeof(data)], privbuf[sizeof(data)];

    memset(buf, 255, sizeof(buf));
    memset(privbuf, 255, sizeof(privbuf));

    if (!test_get_libctx(&ctx, NULL, NULL, NULL, NULL)
        || !TEST_true(OSSL_PROVIDER_add_builtin(ctx, "r_prov", &r_init))
        || !TEST_ptr(prov = OSSL_PROVIDER_try_load(ctx, "r_prov", 1))
        || !TEST_true(RAND_set1_random_provider(ctx, prov))
        || !RAND_bytes_ex(ctx, buf, sizeof(buf), 256)
        || !TEST_mem_eq(buf, sizeof(buf), data, sizeof(data))
        || !RAND_priv_bytes_ex(ctx, privbuf, sizeof(privbuf), 256)
        || !TEST_mem_eq(privbuf, sizeof(privbuf), data, sizeof(data)))
        goto err;

    /* Test we can revert to not using the provider based randomness */
    if (!TEST_true(RAND_set1_random_provider(ctx, NULL))
        || !RAND_bytes_ex(ctx, buf, sizeof(buf), 256)
        || !TEST_mem_ne(buf, sizeof(buf), data, sizeof(data)))
        goto err;

    /* And back to the provided randomness */
    if (!TEST_true(RAND_set1_random_provider(ctx, prov))
        || !RAND_bytes_ex(ctx, buf, sizeof(buf), 256)
        || !TEST_mem_eq(buf, sizeof(buf), data, sizeof(data)))
        goto err;

    res = 1;
err:
    OSSL_PROVIDER_unload(prov);
    OSSL_LIB_CTX_free(ctx);
    return res;
}

static int load_mem_config(OSSL_LIB_CTX *ctx, const char *cfg_text)
{
    CONF *conf = NULL;
    BIO *bio = NULL;
    int ok = 0;

    if ((conf = NCONF_new_ex(ctx, NULL)) == NULL
        || (bio = BIO_new_mem_buf(cfg_text, -1)) == NULL
        || NCONF_load_bio(conf, bio, NULL) <= 0
        || CONF_modules_load(conf, NULL, 0) <= 0)
        goto err;
    ok = 1;
err:
    BIO_free(bio);
    NCONF_free(conf);
    return ok;
}

static int r2_random_bytes(ossl_unused void *vprov, ossl_unused int which,
    void *buf, size_t n, ossl_unused unsigned int strength)
{
    memset(buf, 0x5A, n);
    return 1;
}

static const OSSL_DISPATCH r2_test_table[] = {
    { OSSL_FUNC_PROVIDER_RANDOM_BYTES, (void (*)(void))r2_random_bytes },
    OSSL_DISPATCH_END
};

static int r2_init(ossl_unused const OSSL_CORE_HANDLE *handle,
    ossl_unused const OSSL_DISPATCH *oin,
    const OSSL_DISPATCH **out,
    void **provctx)
{
    *provctx = (void *)0x1;
    *out = r2_test_table;
    return 1;
}

/*
 * Verify random_provider handle/activation ownership and setter validation:
 *  - unloading another random provider or a second handle to the same provider
 *    must not clear random_provider while the first handle is still active;
 *  - final unload clears random_provider, an inactive handle is rejected by
 *    RAND_set1_random_provider(), and subsequent reload re-hooks it;
 *  - RAND_set1_random_provider() rejects providers without random_bytes or
 *    belonging to a different OSSL_LIB_CTX.
 */
static int test_rand_random_provider_lifecycle(void)
{
    OSSL_LIB_CTX *ctx = NULL, *ctx2 = NULL;
    OSSL_PROVIDER *p1 = NULL, *p2 = NULL, *p3 = NULL, *def = NULL;
    OSSL_PROVIDER *prov2 = NULL, *inactive = NULL;
    static const unsigned char data[] = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10 };
    unsigned char buf[sizeof(data)], privbuf[sizeof(data)];
    int res = 0;

    if (!TEST_ptr(ctx = OSSL_LIB_CTX_new())
        || !TEST_true(OSSL_PROVIDER_add_builtin(ctx, "r_prov", &r_init))
        || !TEST_true(OSSL_PROVIDER_add_builtin(ctx, "r_prov2", &r2_init))
        || !TEST_ptr(def = OSSL_PROVIDER_try_load(ctx, "default", 1))
        || !TEST_ptr(p1 = OSSL_PROVIDER_try_load(ctx, "r_prov", 1))
        || !TEST_true(RAND_set1_random_provider(ctx, p1)))
        goto err;

    /* Unloading another provider that has random_bytes must keep p1 wired */
    if (!TEST_ptr(p2 = OSSL_PROVIDER_try_load(ctx, "r_prov2", 1))
        || !TEST_true(OSSL_PROVIDER_unload(p2)))
        goto err;
    p2 = NULL;

    /* Independent load + unload of a second handle must keep p1 wired */
    if (!TEST_ptr(p2 = OSSL_PROVIDER_try_load(ctx, "r_prov", 1))
        || !TEST_true(OSSL_PROVIDER_unload(p2)))
        goto err;
    p2 = NULL;

    memset(buf, 0xFF, sizeof(buf));
    memset(privbuf, 0xFF, sizeof(privbuf));
    if (!TEST_true(OSSL_PROVIDER_available(ctx, "r_prov"))
        || !TEST_true(RAND_bytes_ex(ctx, buf, sizeof(buf), 256))
        || !TEST_mem_eq(buf, sizeof(buf), data, sizeof(data))
        || !TEST_true(RAND_priv_bytes_ex(ctx, privbuf, sizeof(privbuf), 256))
        || !TEST_mem_eq(privbuf, sizeof(privbuf), data, sizeof(data)))
        goto err;

    /* Final unload reverts to built-in DRBGs */
    if (!TEST_true(OSSL_PROVIDER_unload(p1)))
        goto err;
    p1 = NULL;
    if (!TEST_false(OSSL_PROVIDER_available(ctx, "r_prov"))
        || !TEST_true(RAND_bytes_ex(ctx, buf, sizeof(buf), 256))
        || !TEST_mem_ne(buf, sizeof(buf), data, sizeof(data)))
        goto err;

    /* An inactive provider in the store must be rejected by the setter */
    ERR_clear_error();
    if (!TEST_ptr(inactive = ossl_provider_find(ctx, "r_prov", 1))
        || !TEST_false(RAND_set1_random_provider(ctx, inactive))
        || !TEST_int_eq(ERR_GET_REASON(ERR_peek_last_error()),
            ERR_R_PASSED_INVALID_ARGUMENT))
        goto err;
    ERR_clear_error();
    ossl_provider_free(inactive);
    inactive = NULL;

    /* Reloading the named provider re-hooks it automatically */
    if (!TEST_ptr(p3 = OSSL_PROVIDER_try_load(ctx, "r_prov", 1))
        || !TEST_true(RAND_bytes_ex(ctx, buf, sizeof(buf), 256))
        || !TEST_mem_eq(buf, sizeof(buf), data, sizeof(data)))
        goto err;

    /* Provider lacking random_bytes must be rejected with ERR_R_UNSUPPORTED */
    ERR_clear_error();
    if (!TEST_false(RAND_set1_random_provider(ctx, def))
        || !TEST_int_eq(ERR_GET_REASON(ERR_peek_last_error()), ERR_R_UNSUPPORTED))
        goto err;
    ERR_clear_error();

    /* Provider belonging to a different OSSL_LIB_CTX must be rejected */
    if (!TEST_ptr(ctx2 = OSSL_LIB_CTX_new())
        || !TEST_true(OSSL_PROVIDER_add_builtin(ctx2, "r_prov", &r_init))
        || !TEST_ptr(prov2 = OSSL_PROVIDER_try_load(ctx2, "r_prov", 1))
        || !TEST_false(RAND_set1_random_provider(ctx, prov2))
        || !TEST_int_eq(ERR_GET_REASON(ERR_peek_last_error()),
            ERR_R_PASSED_INVALID_ARGUMENT))
        goto err;
    ERR_clear_error();

    /* Freeing ctx2 must not affect ctx */
    OSSL_PROVIDER_unload(prov2);
    prov2 = NULL;
    OSSL_LIB_CTX_free(ctx2);
    ctx2 = NULL;

    if (!TEST_true(RAND_bytes_ex(ctx, buf, sizeof(buf), 256))
        || !TEST_mem_eq(buf, sizeof(buf), data, sizeof(data)))
        goto err;

    res = 1;
err:
    ossl_provider_free(inactive);
    OSSL_PROVIDER_unload(prov2);
    OSSL_LIB_CTX_free(ctx2);
    OSSL_PROVIDER_unload(p3);
    OSSL_PROVIDER_unload(p2);
    OSSL_PROVIDER_unload(p1);
    OSSL_PROVIDER_unload(def);
    OSSL_LIB_CTX_free(ctx);
    return res;
}

/*
 * Verify that a provider loaded via NULL (thread-default context) stays bound
 * to its concrete owning OSSL_LIB_CTX across OSSL_LIB_CTX_set0_default()
 * switches.
 */
static int test_rand_random_provider_default_ctx_switch(void)
{
    static const char cfg_b[] = "openssl_conf = openssl_init\n"
                                "[openssl_init]\n"
                                "random = random_sect\n"
                                "[random_sect]\n"
                                "random_provider = r_prov\n";
    static const unsigned char data[] = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10 };
    unsigned char buf[sizeof(data)], privbuf[sizeof(data)];
    OSSL_LIB_CTX *ctx_a = NULL, *ctx_b = NULL, *saved = NULL;
    OSSL_PROVIDER *def_a = NULL, *def_b = NULL, *prov = NULL;
    int switched = 0, res = 0;

    if (!TEST_ptr(ctx_a = OSSL_LIB_CTX_new())
        || !TEST_ptr(ctx_b = OSSL_LIB_CTX_new())
        || !TEST_true(OSSL_PROVIDER_add_builtin(ctx_a, "r_prov", &r_init))
        || !TEST_ptr(def_a = OSSL_PROVIDER_try_load(ctx_a, "default", 1))
        || !TEST_ptr(def_b = OSSL_PROVIDER_try_load(ctx_b, "default", 1))
        || !TEST_true(load_mem_config(ctx_b, cfg_b)))
        goto err;

    saved = OSSL_LIB_CTX_set0_default(ctx_a);
    if (!TEST_ptr(saved))
        goto err;
    switched = 1;

    /* Load through NULL while ctx_a is the thread default */
    if (!TEST_ptr(prov = OSSL_PROVIDER_try_load(NULL, "r_prov", 1))
        || !TEST_true(RAND_set1_random_provider(ctx_a, prov))
        || !TEST_true(RAND_bytes_ex(ctx_a, buf, sizeof(buf), 256))
        || !TEST_mem_eq(buf, sizeof(buf), data, sizeof(data)))
        goto err;

    /* Switch thread default to ctx_b and unload ctx_a's handle */
    if (!TEST_ptr_eq(OSSL_LIB_CTX_set0_default(ctx_b), ctx_a)
        || !TEST_true(OSSL_PROVIDER_unload(prov)))
        goto err;
    prov = NULL;

    /* ctx_a must have cleared its random_provider */
    if (!TEST_false(OSSL_PROVIDER_available(ctx_a, "r_prov"))
        || !TEST_true(RAND_bytes_ex(ctx_a, buf, sizeof(buf), 256))
        || !TEST_mem_ne(buf, sizeof(buf), data, sizeof(data))
        || !TEST_true(RAND_priv_bytes_ex(ctx_a, privbuf, sizeof(privbuf), 256))
        || !TEST_mem_ne(privbuf, sizeof(privbuf), data, sizeof(data)))
        goto err;

    /*
     * Explicitly reload in ctx_a while ctx_b is still thread default:
     * ctx_a must re-hook its provider and ctx_b must NOT receive ctx_a's.
     */
    if (!TEST_ptr(prov = OSSL_PROVIDER_try_load(ctx_a, "r_prov", 1))
        || !TEST_true(RAND_bytes_ex(ctx_a, buf, sizeof(buf), 256))
        || !TEST_mem_eq(buf, sizeof(buf), data, sizeof(data))
        || !TEST_true(RAND_bytes_ex(ctx_b, buf, sizeof(buf), 256))
        || !TEST_mem_ne(buf, sizeof(buf), data, sizeof(data))
        || !TEST_true(RAND_priv_bytes_ex(ctx_b, privbuf, sizeof(privbuf), 256))
        || !TEST_mem_ne(privbuf, sizeof(privbuf), data, sizeof(data)))
        goto err;

    res = 1;
err:
    if (switched)
        OSSL_LIB_CTX_set0_default(saved);
    OSSL_PROVIDER_unload(prov);
    OSSL_PROVIDER_unload(def_b);
    OSSL_PROVIDER_unload(def_a);
    OSSL_LIB_CTX_free(ctx_b);
    OSSL_LIB_CTX_free(ctx_a);
    return res;
}

/*
 * Verify [random] random_provider configuration handling:
 *  - setting random_provider for an already-activated provider keeps it
 *    activated and wired (does not call OSSL_PROVIDER_unload);
 *  - a configured name differing only in case keeps the existing selection
 *    both before and after the provider activates;
 *  - setting random_provider to a not-yet-loaded provider clears the previous
 *    provider and hooks the new one when loaded;
 *  - setting random_provider to a provider lacking random_bytes behaves
 *    consistently in either section order, keeping the provider active and
 *    falling back to built-in DRBGs.
 */
static int test_rand_random_provider_config(void)
{
    static const char cfg_active[] = "openssl_conf = openssl_init\n"
                                     "[openssl_init]\n"
                                     "providers = provider_sect\n"
                                     "random = random_sect\n"
                                     "[provider_sect]\n"
                                     "r_prov = r_prov_sect\n"
                                     "default = default_sect\n"
                                     "[r_prov_sect]\n"
                                     "activate = 1\n"
                                     "[default_sect]\n"
                                     "activate = 1\n"
                                     "[random_sect]\n"
                                     "random_provider = r_prov\n";
    static const char cfg_case[] = "openssl_conf = openssl_init\n"
                                   "[openssl_init]\n"
                                   "random = random_sect\n"
                                   "[random_sect]\n"
                                   "random_provider = R_PROV\n";
    static const char cfg_preload[] = "openssl_conf = openssl_init\n"
                                      "[openssl_init]\n"
                                      "random = random_sect\n"
                                      "[random_sect]\n"
                                      "random_provider = r_prov\n";
    static const char cfg_switch[] = "openssl_conf = openssl_init\n"
                                     "[openssl_init]\n"
                                     "random = random_sect\n"
                                     "[random_sect]\n"
                                     "random_provider = r_prov2\n";
    static const char cfg_no_rand_prov_first[] = "openssl_conf = openssl_init\n"
                                                 "[openssl_init]\n"
                                                 "providers = provider_sect\n"
                                                 "random = random_sect\n"
                                                 "[provider_sect]\n"
                                                 "default = default_sect\n"
                                                 "[default_sect]\n"
                                                 "activate = 1\n"
                                                 "[random_sect]\n"
                                                 "random_provider = default\n";
    static const char cfg_no_rand_rand_first[] = "openssl_conf = openssl_init\n"
                                                 "[openssl_init]\n"
                                                 "random = random_sect\n"
                                                 "providers = provider_sect\n"
                                                 "[provider_sect]\n"
                                                 "default = default_sect\n"
                                                 "[default_sect]\n"
                                                 "activate = 1\n"
                                                 "[random_sect]\n"
                                                 "random_provider = default\n";
    static const unsigned char data1[] = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10 };
    static const unsigned char data2[] = {
        0x5A, 0x5A, 0x5A, 0x5A, 0x5A, 0x5A, 0x5A, 0x5A, 0x5A, 0x5A, 0x5A
    };
    unsigned char buf[sizeof(data1)], privbuf[sizeof(data1)];
    OSSL_LIB_CTX *ctx = NULL, *ctx_case = NULL, *ctx_pf = NULL, *ctx_rf = NULL;
    OSSL_PROVIDER *p1 = NULL, *p2 = NULL;
    int res = 0;

    if (!TEST_ptr(ctx = OSSL_LIB_CTX_new())
        || !TEST_true(OSSL_PROVIDER_add_builtin(ctx, "r_prov", &r_init))
        || !TEST_true(OSSL_PROVIDER_add_builtin(ctx, "r_prov2", &r2_init))
        || !TEST_true(load_mem_config(ctx, cfg_active))
        || !TEST_true(OSSL_PROVIDER_available(ctx, "r_prov"))
        || !TEST_true(RAND_bytes_ex(ctx, buf, sizeof(buf), 256))
        || !TEST_mem_eq(buf, sizeof(buf), data1, sizeof(data1))
        || !TEST_true(RAND_priv_bytes_ex(ctx, privbuf, sizeof(privbuf), 256))
        || !TEST_mem_eq(privbuf, sizeof(privbuf), data1, sizeof(data1)))
        goto err;

    /* A name differing only in case keeps the active provider selected */
    if (!TEST_true(load_mem_config(ctx, cfg_case))
        || !TEST_true(RAND_bytes_ex(ctx, buf, sizeof(buf), 256))
        || !TEST_mem_eq(buf, sizeof(buf), data1, sizeof(data1)))
        goto err;

    /* Case-only config before the provider loads preserves the original name */
    if (!TEST_ptr(ctx_case = OSSL_LIB_CTX_new())
        || !TEST_true(OSSL_PROVIDER_add_builtin(ctx_case, "r_prov", &r_init))
        || !TEST_true(load_mem_config(ctx_case, cfg_preload))
        || !TEST_true(load_mem_config(ctx_case, cfg_case))
        || !TEST_ptr(p1 = OSSL_PROVIDER_try_load(ctx_case, "r_prov", 1))
        || !TEST_true(RAND_bytes_ex(ctx_case, buf, sizeof(buf), 256))
        || !TEST_mem_eq(buf, sizeof(buf), data1, sizeof(data1)))
        goto err;

    /* Switching to an unloaded provider clears the old one and hooks on load */
    if (!TEST_true(load_mem_config(ctx, cfg_switch))
        || !TEST_true(RAND_bytes_ex(ctx, buf, sizeof(buf), 256))
        || !TEST_mem_ne(buf, sizeof(buf), data1, sizeof(data1))
        || !TEST_ptr(p2 = OSSL_PROVIDER_try_load(ctx, "r_prov2", 1))
        || !TEST_true(RAND_bytes_ex(ctx, buf, sizeof(buf), 256))
        || !TEST_mem_eq(buf, sizeof(buf), data2, sizeof(data2)))
        goto err;

    /* Provider lacking random_bytes falls back consistently in both orders */
    if (!TEST_ptr(ctx_pf = OSSL_LIB_CTX_new())
        || !TEST_true(load_mem_config(ctx_pf, cfg_no_rand_prov_first))
        || !TEST_true(OSSL_PROVIDER_available(ctx_pf, "default"))
        || !TEST_true(RAND_bytes_ex(ctx_pf, buf, sizeof(buf), 256))
        || !TEST_true(RAND_priv_bytes_ex(ctx_pf, privbuf, sizeof(privbuf), 256)))
        goto err;

    if (!TEST_ptr(ctx_rf = OSSL_LIB_CTX_new())
        || !TEST_true(load_mem_config(ctx_rf, cfg_no_rand_rand_first))
        || !TEST_true(OSSL_PROVIDER_available(ctx_rf, "default"))
        || !TEST_true(RAND_bytes_ex(ctx_rf, buf, sizeof(buf), 256))
        || !TEST_true(RAND_priv_bytes_ex(ctx_rf, privbuf, sizeof(privbuf), 256)))
        goto err;

    res = 1;
err:
    OSSL_LIB_CTX_free(ctx_rf);
    OSSL_LIB_CTX_free(ctx_pf);
    OSSL_PROVIDER_unload(p1);
    OSSL_LIB_CTX_free(ctx_case);
    OSSL_PROVIDER_unload(p2);
    OSSL_LIB_CTX_free(ctx);
    return res;
}

typedef struct {
    const OSSL_CORE_HANDLE *handle;
    OSSL_FUNC_provider_deregister_child_cb_fn *c_deregister;
    OSSL_FUNC_provider_name_fn *c_prov_name;
} WATCHER_CTX;

static int watcher_removed_rprov;

static int watcher_create_cb(ossl_unused const OSSL_CORE_HANDLE *prov,
    ossl_unused void *cbdata)
{
    return 1;
}

static int watcher_remove_cb(const OSSL_CORE_HANDLE *prov, void *cbdata)
{
    WATCHER_CTX *w = cbdata;

    if (strcmp(w->c_prov_name(prov), "a_rprov") == 0)
        watcher_removed_rprov++;
    return 1;
}

static int watcher_global_props_cb(ossl_unused const char *props,
    ossl_unused void *cbdata)
{
    return 1;
}

static void watcher_teardown(void *vctx)
{
    WATCHER_CTX *w = vctx;

    if (w != NULL) {
        if (w->c_deregister != NULL)
            w->c_deregister(w->handle);
        OPENSSL_free(w);
    }
}

static const OSSL_DISPATCH watcher_table[] = {
    { OSSL_FUNC_PROVIDER_TEARDOWN, (void (*)(void))watcher_teardown },
    OSSL_DISPATCH_END
};

static int watcher_init(const OSSL_CORE_HANDLE *handle,
    const OSSL_DISPATCH *in, const OSSL_DISPATCH **out, void **provctx)
{
    OSSL_FUNC_provider_register_child_cb_fn *c_register = NULL;
    WATCHER_CTX *w = OPENSSL_zalloc(sizeof(*w));

    if (w == NULL)
        return 0;
    w->handle = handle;
    for (; in->function_id != 0; in++) {
        switch (in->function_id) {
        case OSSL_FUNC_PROVIDER_REGISTER_CHILD_CB:
            c_register = OSSL_FUNC_provider_register_child_cb(in);
            break;
        case OSSL_FUNC_PROVIDER_DEREGISTER_CHILD_CB:
            w->c_deregister = OSSL_FUNC_provider_deregister_child_cb(in);
            break;
        case OSSL_FUNC_PROVIDER_NAME:
            w->c_prov_name = OSSL_FUNC_provider_name(in);
            break;
        default:
            break;
        }
    }
    if (c_register == NULL || w->c_deregister == NULL || w->c_prov_name == NULL
        || !c_register(handle, watcher_create_cb, watcher_remove_cb,
            watcher_global_props_cb, w)) {
        OPENSSL_free(w);
        return 0;
    }
    *provctx = w;
    *out = watcher_table;
    return 1;
}

/*
 * During OSSL_LIB_CTX_free(), ctx->drbg is freed before ctx->provider_store.
 * Verify that provider_deactivate() still completes (notifying child remove_cb)
 * for an active random provider when ctx->drbg is already NULL.
 */
static int test_rand_random_provider_teardown(void)
{
    static const char cfg_teardown[] = "openssl_conf = openssl_init\n"
                                       "[openssl_init]\n"
                                       "providers = provider_sect\n"
                                       "[provider_sect]\n"
                                       "a_rprov = a_rprov_sect\n"
                                       "z_watcher = z_watcher_sect\n"
                                       "[a_rprov_sect]\n"
                                       "activate = 1\n"
                                       "[z_watcher_sect]\n"
                                       "activate = 1\n";
    OSSL_LIB_CTX *ctx = NULL;

    watcher_removed_rprov = 0;
    if (!TEST_ptr(ctx = OSSL_LIB_CTX_new())
        || !TEST_true(OSSL_PROVIDER_add_builtin(ctx, "a_rprov", &r_init))
        || !TEST_true(OSSL_PROVIDER_add_builtin(ctx, "z_watcher", &watcher_init))
        || !TEST_true(load_mem_config(ctx, cfg_teardown))) {
        OSSL_LIB_CTX_free(ctx);
        return 0;
    }

    OSSL_LIB_CTX_free(ctx);
    return TEST_int_eq(watcher_removed_rprov, 1);
}

static int test_rand_get0_primary(void)
{
    OSSL_LIB_CTX *ctx = OSSL_LIB_CTX_new();
    int res = 0;

    if (!TEST_ptr(ctx))
        return 0;

    if (!TEST_true(OSSL_LIB_CTX_load_config(ctx, configfile)))
        goto err;

    /* We simply test that we get a valid primary */
    if (!TEST_ptr(RAND_get0_primary(ctx)))
        goto err;

    res = 1;
err:
    OSSL_LIB_CTX_free(ctx);
    return res;
}

/*
 * Create a parentless DRBG in a provider: instantiating it requests
 * seeding material through the core's get_user_entropy and
 * get_user_nonce callbacks, the same path the FIPS provider uses.
 */
static EVP_RAND_CTX *provider_side_drbg(OSSL_LIB_CTX *ctx)
{
    EVP_RAND *rand;
    EVP_RAND_CTX *rctx;

    if (!TEST_ptr(rand = EVP_RAND_fetch(ctx, "CTR-DRBG", NULL)))
        return NULL;
    rctx = EVP_RAND_CTX_new(rand, NULL);
    EVP_RAND_free(rand);
    return rctx;
}

static int provider_side_drbg_instantiate(EVP_RAND_CTX *rctx)
{
    OSSL_PARAM params[2];

    params[0] = OSSL_PARAM_construct_utf8_string(OSSL_DRBG_PARAM_CIPHER,
        (char *)"AES-256-CTR", 0);
    params[1] = OSSL_PARAM_construct_end();
    return EVP_RAND_instantiate(rctx, 0, 0, NULL, 0, params);
}

/*
 * With strict seeding the configured seed source must be instantiated on
 * demand and used when a provider requests seeding material before
 * anything else created it (#25941).
 */
static int test_rand_seed_source_strict(void)
{
#ifndef OPENSSL_NO_FIPS_JITTER
    TEST_info("skipped: enable-fips-jitter forces the JITTER seed source");
    return 1;
#else
    OSSL_LIB_CTX *ctx = NULL;
    EVP_RAND_CTX *drbg = NULL, *seed;
    unsigned char entropy[64], buf[16];
    OSSL_PARAM params[3];
    int generate = 1, res = 0;
    size_t i;
    ERR_HANDLE *hdl = ERR_HANDLE_INITIALIZER;

    for (i = 0; i < sizeof(entropy); i++)
        entropy[i] = 0xff & (i + 1);

    /* The config configures TEST-RAND as the seed source and seed_strict */
    if (!TEST_ptr(ctx = OSSL_LIB_CTX_new())
        || !TEST_true(OSSL_LIB_CTX_load_config(ctx, strictconfigfile)))
        goto err;

    /*
     * The first seeding request must fail: the configured TEST-RAND has
     * no entropy to hand out yet and falling back to the operating
     * system sources would defeat the configuration.
     */
    if (!TEST_ptr(drbg = provider_side_drbg(ctx)))
        goto err;
    ERR_HANDLE_set_mark(&hdl);
    if (!TEST_false(provider_side_drbg_instantiate(drbg))) {
        ERR_HANDLE_clear_last_mark(&hdl);
        goto err;
    }
    ERR_HANDLE_pop_to_mark(&hdl);
    EVP_RAND_CTX_free(drbg);
    drbg = NULL;

    /* The request must have instantiated the configured seed source */
    if (!TEST_ptr(seed = ossl_rand_get0_seed_noncreating(ctx))
        || !TEST_str_eq(EVP_RAND_get0_name(EVP_RAND_CTX_get0_rand(seed)),
            "TEST-RAND"))
        goto err;

    /* Provision the seed source and check that it feeds the DRBG */
    params[0] = OSSL_PARAM_construct_octet_string(OSSL_RAND_PARAM_TEST_ENTROPY,
        entropy, sizeof(entropy));
    params[1] = OSSL_PARAM_construct_int(OSSL_RAND_PARAM_GENERATE, &generate);
    params[2] = OSSL_PARAM_construct_end();
    if (!TEST_true(EVP_RAND_CTX_set_params(seed, params))
        || !TEST_ptr(drbg = provider_side_drbg(ctx))
        || !TEST_true(provider_side_drbg_instantiate(drbg))
        || !TEST_true(EVP_RAND_generate(drbg, buf, sizeof(buf), 0, 0,
            NULL, 0)))
        goto err;

    res = 1;
err:
    EVP_RAND_CTX_free(drbg);
    OSSL_LIB_CTX_free(ctx);
    return res;
#endif /* OPENSSL_NO_FIPS_JITTER */
}

/*
 * Verify that a provider requesting seeding material keeps the fallback
 * behaviour without strict seeding: the request falls back to the
 * operating system sources without instantiating the seed source, even
 * when one was configured, so a later RAND_set_seed_source_type() call
 * still succeeds.  In enable-fips-jitter builds seeding is always
 * strict and the request instantiates the seed source instead.
 */
static int test_rand_seed_source_nonstrict(void)
{
    OSSL_LIB_CTX *ctx = NULL;
    EVP_RAND_CTX *drbg = NULL;
    int ok, res = 0;
    ERR_HANDLE *hdl = ERR_HANDLE_INITIALIZER;

    if (!TEST_ptr(ctx = OSSL_LIB_CTX_new()))
        goto err;

    if (ossl_rand_seed_source_strict(ctx)) {
        /* enable-fips-jitter build: the JITTER seed source is hard-wired */
        if (!TEST_ptr(drbg = provider_side_drbg(ctx)))
            goto err;
        ERR_HANDLE_set_mark(&hdl);
        ok = provider_side_drbg_instantiate(drbg);
        ERR_HANDLE_pop_to_mark(&hdl);
        /* The seed source may be unusable in this configuration */
        if (ok
            && (!TEST_ptr(ossl_rand_get0_seed_noncreating(ctx))
                || !TEST_false(RAND_set_seed_source_type(ctx, "TEST-RAND",
                    NULL))))
            goto err;
    } else {
#ifdef OPENSSL_RAND_SEED_NONE
        TEST_info("skipped: no operating system entropy sources");
#else
        /* Strict seeding is implied when the JITTER source is selected */
        if (!TEST_true(RAND_set_seed_source_type(ctx, "JITTER", NULL))
            || !TEST_true(ossl_rand_seed_source_strict(ctx))
            || !TEST_true(RAND_set_seed_source_type(ctx, NULL, NULL))
            || !TEST_false(ossl_rand_seed_source_strict(ctx)))
            goto err;

        if (!TEST_ptr(drbg = provider_side_drbg(ctx))
            || !TEST_true(provider_side_drbg_instantiate(drbg))
            || !TEST_ptr_null(ossl_rand_get0_seed_noncreating(ctx))
            || !TEST_true(RAND_set_seed_source_type(ctx, "TEST-RAND", NULL)))
            goto err;
        EVP_RAND_CTX_free(drbg);
        drbg = NULL;

        /* A configured but non-strict seed source still falls back */
        if (!TEST_ptr(drbg = provider_side_drbg(ctx))
            || !TEST_true(provider_side_drbg_instantiate(drbg))
            || !TEST_ptr_null(ossl_rand_get0_seed_noncreating(ctx)))
            goto err;
#endif /* OPENSSL_RAND_SEED_NONE */
    }

    res = 1;
err:
    EVP_RAND_CTX_free(drbg);
    OSSL_LIB_CTX_free(ctx);
    return res;
}

#ifdef OPENSSL_NO_FIPS_JITTER
typedef struct {
    const OSSL_CORE_HANDLE *handle;
    OSSL_LIB_CTX *libctx;
    OSSL_FUNC_get_user_entropy_fn *entropy;
    OSSL_FUNC_cleanup_user_entropy_fn *clear_entropy;
    int pause_instances;
    int recurse_instance;
    int direct_recurse;
    int started;
    int completed;
    int seed_calls;
    int good_seed_calls;
    int clear_calls;
    int recursive_error;
} ASYNC_SEED_PROBE;

typedef struct {
    ASYNC_SEED_PROBE *probe;
    int instance;
    int ready;
} ASYNC_SEED;

static ASYNC_SEED_PROBE *async_seed_probe;

static size_t async_seed_request_entropy(ASYNC_SEED_PROBE *probe)
{
    unsigned char sentinel, *out = &sentinel;
    size_t len;

    len = probe->entropy(probe->handle, &out, 128, 16, 32);
    if (len > 0 && out != NULL && out != &sentinel)
        probe->clear_entropy(probe->handle, out, len);
    return len;
}

static void *async_seed_newctx(void *vprobe, void *parent,
    const OSSL_DISPATCH *dispatch)
{
    ASYNC_SEED *seed = OPENSSL_zalloc(sizeof(*seed));

    if (seed != NULL)
        seed->probe = vprobe;
    return seed;
}

static void async_seed_freectx(void *vseed)
{
    OPENSSL_free(vseed);
}

static int async_seed_instantiate(void *vseed, unsigned int strength,
    int prediction_resistance, const unsigned char *personalisation,
    size_t personalisation_len, const OSSL_PARAM params[])
{
    ASYNC_SEED *seed = vseed;
    ASYNC_SEED_PROBE *probe = seed->probe;
    size_t len;

    seed->instance = ++probe->started;
    if (seed->instance <= probe->pause_instances) {
        if (!ASYNC_pause_job())
            return 0;
    }

    if (seed->instance == probe->recurse_instance) {
        ERR_clear_error();
        if (probe->direct_recurse) {
            probe->recursive_error = ossl_rand_get0_seed(probe->libctx) == NULL
                && ERR_GET_LIB(ERR_peek_error()) == ERR_LIB_RAND;
        } else {
            len = async_seed_request_entropy(probe);
            probe->recursive_error = len == 0
                && ERR_GET_LIB(ERR_peek_error()) == ERR_LIB_RAND;
        }
        return 0;
    }

    seed->ready = 1;
    probe->completed++;
    return 1;
}

static int async_seed_uninstantiate(void *vseed)
{
    ((ASYNC_SEED *)vseed)->ready = 0;
    return 1;
}

static int async_seed_generate(void *vseed, unsigned char *out, size_t len,
    unsigned int strength, int prediction_resistance,
    const unsigned char *additional_input, size_t additional_input_len)
{
    if (!((ASYNC_SEED *)vseed)->ready)
        return 0;
    memset(out, 0x5a, len);
    return 1;
}

static int async_seed_get_ctx_params(void *vseed, OSSL_PARAM params[])
{
    ASYNC_SEED *seed = vseed;
    OSSL_PARAM *p;
    int state;

    p = OSSL_PARAM_locate(params, OSSL_RAND_PARAM_STRENGTH);
    if (p != NULL && !OSSL_PARAM_set_uint(p, 256))
        return 0;
    p = OSSL_PARAM_locate(params, OSSL_RAND_PARAM_STATE);
    state = seed->ready ? EVP_RAND_STATE_READY : EVP_RAND_STATE_UNINITIALISED;
    if (p != NULL && !OSSL_PARAM_set_int(p, state))
        return 0;
    p = OSSL_PARAM_locate(params, OSSL_RAND_PARAM_MAX_REQUEST);
    if (p != NULL && !OSSL_PARAM_set_size_t(p, 65536))
        return 0;
    p = OSSL_PARAM_locate(params, OSSL_DRBG_PARAM_RESEED_COUNTER);
    if (p != NULL && !OSSL_PARAM_set_uint(p, 1))
        return 0;
    return 1;
}

static size_t async_seed_get_seed(void *vseed, unsigned char **out,
    int entropy, size_t min_len, size_t max_len,
    int prediction_resistance, const unsigned char *additional_input,
    size_t additional_input_len)
{
    ASYNC_SEED *seed = vseed;
    size_t i, len = (entropy + 7) / 8;

    if (len < min_len)
        len = min_len;
    if (!seed->ready || len > max_len
        || (*out = OPENSSL_malloc(len)) == NULL)
        return 0;
    /* Distinct bytes pass the health tests, the constant byte fails them */
    if (++seed->probe->seed_calls <= seed->probe->good_seed_calls)
        for (i = 0; i < len; i++)
            (*out)[i] = (unsigned char)(0x9d * i + 0x3b);
    else
        memset(*out, 0x5a, len);
    return len;
}

static void async_seed_clear_seed(void *vseed, unsigned char *out, size_t len)
{
    /* Count the seed material handed back, a NULL hands nothing back */
    if (out != NULL)
        ((ASYNC_SEED *)vseed)->probe->clear_calls++;
    OPENSSL_clear_free(out, len);
}

static const OSSL_DISPATCH async_seed_rand_functions[] = {
    { OSSL_FUNC_RAND_NEWCTX, (void (*)(void))async_seed_newctx },
    { OSSL_FUNC_RAND_FREECTX, (void (*)(void))async_seed_freectx },
    { OSSL_FUNC_RAND_INSTANTIATE, (void (*)(void))async_seed_instantiate },
    { OSSL_FUNC_RAND_UNINSTANTIATE,
        (void (*)(void))async_seed_uninstantiate },
    { OSSL_FUNC_RAND_GENERATE, (void (*)(void))async_seed_generate },
    { OSSL_FUNC_RAND_GET_CTX_PARAMS,
        (void (*)(void))async_seed_get_ctx_params },
    { OSSL_FUNC_RAND_GET_SEED, (void (*)(void))async_seed_get_seed },
    { OSSL_FUNC_RAND_CLEAR_SEED, (void (*)(void))async_seed_clear_seed },
    OSSL_DISPATCH_END
};

static const OSSL_ALGORITHM async_seed_algorithms[] = {
    { "ASYNC-SEED:JITTER", "provider=async-seed-probe",
        async_seed_rand_functions, "ASYNC seed source test" },
    { NULL, NULL, NULL, NULL }
};

static const OSSL_ALGORITHM *async_seed_query(void *vprobe, int operation,
    int *no_cache)
{
    *no_cache = 0;
    return operation == OSSL_OP_RAND ? async_seed_algorithms : NULL;
}

static const OSSL_DISPATCH async_seed_provider_functions[] = {
    { OSSL_FUNC_PROVIDER_QUERY_OPERATION, (void (*)(void))async_seed_query },
    OSSL_DISPATCH_END
};

static int async_seed_provider_init(const OSSL_CORE_HANDLE *handle,
    const OSSL_DISPATCH *in, const OSSL_DISPATCH **out, void **vprobe)
{
    ASYNC_SEED_PROBE *probe = async_seed_probe;

    probe->handle = handle;
    for (; in->function_id != 0; in++) {
        switch (in->function_id) {
        case OSSL_FUNC_GET_USER_ENTROPY:
            probe->entropy = OSSL_FUNC_get_user_entropy(in);
            break;
        case OSSL_FUNC_CLEANUP_USER_ENTROPY:
            probe->clear_entropy = OSSL_FUNC_cleanup_user_entropy(in);
            break;
        }
    }
    *vprobe = probe;
    *out = async_seed_provider_functions;
    return probe->entropy != NULL && probe->clear_entropy != NULL;
}

static int async_seed_rand_job(void *vctx)
{
    OSSL_LIB_CTX *ctx = *(OSSL_LIB_CTX **)vctx;

    return RAND_get0_primary(ctx) != NULL;
}

/*
 * A paused ASYNC job must not make an independent job, or code running
 * outside ASYNC on the same thread, look like recursive seed construction.
 * If two jobs pause, each construction marker must survive until its own job
 * resumes; a real recursive request by either job must still be rejected.
 */
static int test_rand_seed_source_async(int idx)
{
    ASYNC_SEED_PROBE probe = { 0 };
    OSSL_LIB_CTX *ctx = NULL;
    OSSL_PROVIDER *custom = NULL, *def = NULL;
    ASYNC_JOB *a = NULL, *b = NULL;
    ASYNC_WAIT_CTX *wa = NULL, *wb = NULL;
    unsigned char out;
    int ra = -1, rb = -1, sa = ASYNC_ERR, sb = ASYNC_ERR;
    int async_started = 0, res = 0;

    probe.pause_instances = idx == 2 ? 2 : 1;
    probe.recurse_instance = idx == 2 ? 1 : 0;
    async_seed_probe = &probe;
    if (!TEST_ptr(ctx = OSSL_LIB_CTX_new())
        || !TEST_true(OSSL_PROVIDER_add_builtin(ctx, "async-seed-probe",
            async_seed_provider_init))
        || !TEST_ptr(custom = OSSL_PROVIDER_load(ctx, "async-seed-probe"))
        || !TEST_ptr(def = OSSL_PROVIDER_load(ctx, "default"))
        || !TEST_true(RAND_set_seed_source_type(ctx,
            idx == 1 ? "ASYNC-SEED" : "JITTER",
            "provider=async-seed-probe")))
        goto err;
    if (!ASYNC_is_capable()) {
        TEST_info("skipped: ASYNC jobs are unavailable");
        res = 1;
        goto err;
    }
    if (!TEST_true(ASYNC_init_thread(2, 2)))
        goto err;
    async_started = 1;
    if (!TEST_ptr(wa = ASYNC_WAIT_CTX_new())
        || !TEST_ptr(wb = ASYNC_WAIT_CTX_new()))
        goto err;

    ERR_clear_error();
    sa = ASYNC_start_job(&a, wa, &ra, async_seed_rand_job, &ctx, sizeof(ctx));
    if (!TEST_int_eq(sa, ASYNC_PAUSE)
        || !TEST_int_eq(probe.started, 1)
        || !TEST_int_eq(probe.completed, 0))
        goto err;

    if (idx == 3) {
        if (!TEST_true(RAND_bytes_ex(ctx, &out, sizeof(out), 0))
            || !TEST_int_eq(probe.started, 2)
            || !TEST_int_eq(probe.completed, 1)
            || !TEST_int_gt(probe.seed_calls, 0))
            goto err;
    } else {
        sb = ASYNC_start_job(&b, wb, &rb, async_seed_rand_job, &ctx,
            sizeof(ctx));
        if (!TEST_int_eq(sb, idx == 2 ? ASYNC_PAUSE : ASYNC_FINISH)
            || !TEST_int_eq(probe.started, 2))
            goto err;
        if (idx != 2
            && (!TEST_int_eq(rb, 1)
                || !TEST_int_eq(probe.completed, 1)
                || !TEST_int_gt(probe.seed_calls, 0)))
            goto err;
    }

    sa = ASYNC_start_job(&a, wa, &ra, async_seed_rand_job, &ctx, sizeof(ctx));
    if (!TEST_int_eq(sa, ASYNC_FINISH))
        goto err;
    if (idx == 2) {
        if (!TEST_int_eq(ra, 0)
            || !TEST_true(probe.recursive_error)
            || !TEST_int_eq(probe.started, 2)
            || !TEST_int_eq(probe.completed, 0))
            goto err;
        ERR_clear_error();
        sb = ASYNC_start_job(&b, wb, &rb, async_seed_rand_job, &ctx,
            sizeof(ctx));
        if (!TEST_int_eq(sb, ASYNC_FINISH)
            || !TEST_int_eq(rb, 1)
            || !TEST_int_eq(probe.started, 2)
            || !TEST_int_eq(probe.completed, 1)
            || !TEST_int_gt(probe.seed_calls, 0))
            goto err;
    } else if (!TEST_int_eq(ra, 1)
        || !TEST_int_eq(probe.started, 2)
        || !TEST_int_eq(probe.completed, 2)) {
        goto err;
    }

    res = 1;
err:
    if (a != NULL)
        ASYNC_start_job(&a, wa, &ra, async_seed_rand_job, &ctx, sizeof(ctx));
    if (b != NULL)
        ASYNC_start_job(&b, wb, &rb, async_seed_rand_job, &ctx, sizeof(ctx));
    ASYNC_WAIT_CTX_free(wa);
    ASYNC_WAIT_CTX_free(wb);
    if (async_started)
        ASYNC_cleanup_thread();
    OSSL_PROVIDER_unload(def);
    OSSL_PROVIDER_unload(custom);
    OSSL_LIB_CTX_free(ctx);
    async_seed_probe = NULL;
    return res;
}

/*
 * Entropy handed out through the core's get_user_entropy() must be freed
 * correctly by its cleanup_user_entropy(), whether it came from the operating
 * system sources or from the seed source, and even when the seed source was
 * created in between. Entropy from the seed source must go back to its
 * clear_seed() straight away and never escape to the caller.
 *
 * Without the secure heap both allocators end up in malloc(), so freeing with
 * the wrong one goes unnoticed. Count the clear_seed() calls instead.
 */
static int test_rand_user_entropy_cleanup(void)
{
#ifdef OPENSSL_RAND_SEED_NONE
    TEST_info("skipped: no operating system entropy sources");
    return 1;
#else
    ASYNC_SEED_PROBE probe = { 0 };
    OSSL_LIB_CTX *ctx = NULL;
    OSSL_PROVIDER *custom = NULL;
    unsigned char *buf = NULL;
    size_t len = 0;
    int res = 0;

    async_seed_probe = &probe;
    if (!TEST_ptr(ctx = OSSL_LIB_CTX_new())
        || !TEST_true(OSSL_PROVIDER_add_builtin(ctx, "async-seed-probe",
            async_seed_provider_init))
        || !TEST_ptr(custom = OSSL_PROVIDER_load(ctx, "async-seed-probe"))
        || !TEST_true(RAND_set_seed_source_type(ctx, "ASYNC-SEED",
            "provider=async-seed-probe")))
        goto err;

    /* No seed source yet, so this comes from the operating system */
    if (!TEST_size_t_eq(len = probe.entropy(probe.handle, &buf, 128, 16, 16),
            16)
        || !TEST_int_eq(probe.seed_calls, 0))
        goto err;

    /* Someone else creates the seed source before the cleanup */
    if (!TEST_ptr(ossl_rand_get0_seed(ctx)))
        goto err;
    probe.clear_entropy(probe.handle, buf, len);
    buf = NULL;
    if (!TEST_int_eq(probe.clear_calls, 0))
        goto err;

    /* Now the seed source is used, and gets its buffer back at once */
    if (!TEST_size_t_eq(len = probe.entropy(probe.handle, &buf, 128, 16, 16),
            16)
        || !TEST_int_eq(probe.seed_calls, 1)
        || !TEST_int_eq(probe.clear_calls, 1))
        goto err;
    probe.clear_entropy(probe.handle, buf, len);
    buf = NULL;
    if (!TEST_int_eq(probe.clear_calls, 1))
        goto err;

    res = 1;
err:
    if (buf != NULL)
        probe.clear_entropy(probe.handle, buf, len);
    OSSL_PROVIDER_unload(custom);
    OSSL_LIB_CTX_free(ctx);
    async_seed_probe = NULL;
    return res;
#endif /* OPENSSL_RAND_SEED_NONE */
}

/*
 * A CRNG-TEST hands seed material that fails the health tests back to where
 * it came from.  It must then not leave its caller a pointer to that memory:
 * a child DRBG releases whatever the pointer holds when its reseed fails,
 * which would free the material a second time.  Nor may the material be
 * left for the caller to release, since the child DRBG releases nothing
 * when its instantiation fails.  Cover both of the CRNG-TEST's sources, the
 * core's get_user_entropy() up-call that the FIPS provider's primary relies
 * on, and an explicit parent.  The seed source produces acceptable bytes
 * for the requests that must succeed and a constant byte afterwards, which
 * fails the repetition count test.
 */
static int test_rand_crngt_entropy_failure(int idx)
{
    ASYNC_SEED_PROBE probe = { 0 };
    OSSL_LIB_CTX *ctx = NULL;
    OSSL_PROVIDER *custom = NULL;
    EVP_RAND *crngt_alg = NULL, *drbg_alg = NULL;
    EVP_RAND_CTX *seed, *crngt = NULL, *drbg = NULL;
    OSSL_PARAM params[2];
    unsigned char out[16];
    int parent = idx & 1, reseed = idx & 2, res = 0;

    params[0] = OSSL_PARAM_construct_utf8_string(OSSL_DRBG_PARAM_CIPHER,
        (char *)"AES-256-CTR", 0);
    params[1] = OSSL_PARAM_construct_end();

    /* The seed material for the instantiation passes, the next does not */
    probe.good_seed_calls = reseed ? 1 : 0;
    async_seed_probe = &probe;
    if (!TEST_ptr(ctx = OSSL_LIB_CTX_new())
        || !TEST_true(OSSL_LIB_CTX_load_config(ctx, configfile))
        || !TEST_true(OSSL_PROVIDER_add_builtin(ctx, "async-seed-probe",
            async_seed_provider_init))
        || !TEST_ptr(custom = OSSL_PROVIDER_load(ctx, "async-seed-probe"))
        || !TEST_true(RAND_set_seed_source_type(ctx, "ASYNC-SEED",
            "provider=async-seed-probe,-fips"))
        || !TEST_ptr(seed = ossl_rand_get0_seed(ctx))
        || !TEST_ptr(crngt_alg = EVP_RAND_fetch(ctx, "CRNG-TEST", "-fips"))
        || !TEST_ptr(drbg_alg = EVP_RAND_fetch(ctx, "CTR-DRBG", NULL))
        || !TEST_ptr(crngt = EVP_RAND_CTX_new(crngt_alg, parent ? seed : NULL))
        || !TEST_true(EVP_RAND_instantiate(crngt, 0, 0, NULL, 0, NULL))
        || !TEST_ptr(drbg = EVP_RAND_CTX_new(drbg_alg, crngt)))
        goto err;

    if (reseed
        && (!TEST_true(EVP_RAND_instantiate(drbg, 0, 0, NULL, 0, params))
            || !TEST_int_eq(probe.seed_calls, 1)
            || !TEST_int_eq(probe.clear_calls, 1)))
        goto err;

    ERR_clear_error();
    if (reseed) {
        if (!TEST_false(EVP_RAND_reseed(drbg, 0, NULL, 0, NULL, 0)))
            goto err;
    } else if (!TEST_false(EVP_RAND_instantiate(drbg, 0, 0, NULL, 0,
                   params))) {
        goto err;
    }
    /* The rejected seed material went back to its source exactly once */
    if (!TEST_int_eq(ERR_GET_REASON(ERR_peek_error()),
            PROV_R_ENTROPY_SOURCE_FAILED_RCT_CONTINUOUS_TEST)
        || !TEST_int_eq(probe.seed_calls, probe.good_seed_calls + 1)
        || !TEST_int_eq(probe.clear_calls, probe.good_seed_calls + 1)
        || !TEST_int_eq(EVP_RAND_get_state(drbg), EVP_RAND_STATE_ERROR))
        goto err;
    ERR_clear_error();

    /* Recovering from the error state requests seed material once more */
    if (!TEST_false(EVP_RAND_generate(drbg, out, sizeof(out), 0, 0, NULL, 0))
        || !TEST_int_eq(probe.seed_calls, probe.good_seed_calls + 2)
        || !TEST_int_eq(probe.clear_calls, probe.good_seed_calls + 2))
        goto err;
    ERR_clear_error();

    res = 1;
err:
    EVP_RAND_CTX_free(drbg);
    EVP_RAND_CTX_free(crngt);
    EVP_RAND_free(drbg_alg);
    EVP_RAND_free(crngt_alg);
    OSSL_PROVIDER_unload(custom);
    OSSL_LIB_CTX_free(ctx);
    async_seed_probe = NULL;
    return res;
}

static int test_rand_seed_source_recursive_error(void)
{
    ASYNC_SEED_PROBE probe = { 0 };
    OSSL_LIB_CTX *ctx = NULL;
    OSSL_PROVIDER *custom = NULL, *def = NULL;
    unsigned char out;
    int res = 0;

    probe.recurse_instance = 1;
    probe.direct_recurse = 1;
    async_seed_probe = &probe;
    if (!TEST_ptr(ctx = OSSL_LIB_CTX_new()))
        goto err;
    probe.libctx = ctx;
    if (!TEST_true(OSSL_PROVIDER_add_builtin(ctx, "async-seed-probe",
            async_seed_provider_init))
        || !TEST_ptr(custom = OSSL_PROVIDER_load(ctx, "async-seed-probe"))
        || !TEST_ptr(def = OSSL_PROVIDER_load(ctx, "default"))
        || !TEST_true(RAND_set_seed_source_type(ctx, "ASYNC-SEED",
            "provider=async-seed-probe")))
        goto err;

    ERR_clear_error();
    if (!TEST_false(RAND_bytes_ex(ctx, &out, sizeof(out), 0))
        || !TEST_true(probe.recursive_error)
        || !TEST_int_eq(probe.started, 1)
        || !TEST_int_eq(probe.completed, 0)
        || !TEST_ulong_ne(ERR_peek_error(), 0))
        goto err;

    res = 1;
err:
    OSSL_PROVIDER_unload(def);
    OSSL_PROVIDER_unload(custom);
    OSSL_LIB_CTX_free(ctx);
    async_seed_probe = NULL;
    return res;
}
#endif /* OPENSSL_NO_FIPS_JITTER */

/* Warm up the DRBG cipher fetch caches outside the mfail injection window */
static int rand_drbg_fetch_warmup(EVP_RAND *drbg_alg)
{
    EVP_RAND_CTX *warm;
    OSSL_PARAM params[3];
    int ret;

    params[0] = OSSL_PARAM_construct_utf8_string(OSSL_DRBG_PARAM_CIPHER,
        (char *)"AES-256-CTR", 0);
    params[1] = OSSL_PARAM_construct_utf8_string(OSSL_PROV_PARAM_CORE_PROV_NAME,
        (char *)"default", 0);
    params[2] = OSSL_PARAM_construct_end();

    if (!TEST_ptr(warm = EVP_RAND_CTX_new(drbg_alg, NULL)))
        return 0;
    ret = TEST_true(EVP_RAND_CTX_set_params(warm, params));
    EVP_RAND_CTX_free(warm);
    return ret;
}

/*
 * Memory-failure coverage for the whole random generation stack on a fresh
 * library context: the seed source and DRBG chain creation and seeding.
 */
static int test_rand_bytes_mfail(int idx)
{
    ERR_HANDLE *hdl = ERR_HANDLE_INITIALIZER;
    OSSL_LIB_CTX *ctx = NULL;
    EVP_RAND *drbg = NULL, *seed = NULL;
    unsigned char buf[16];
    int rc = -1;

    if (!TEST_ptr(ctx = OSSL_LIB_CTX_new())
        || !TEST_ptr(drbg = EVP_RAND_fetch(ctx, "CTR-DRBG", NULL))
        || !rand_drbg_fetch_warmup(drbg))
        goto end;
    /* The default seed source may be unavailable in some configurations */
    ERR_HANDLE_set_mark(&hdl);
    seed = EVP_RAND_fetch(ctx, OPENSSL_SEED_SRC_NAME, NULL);
    ERR_HANDLE_pop_to_mark(&hdl);

    MFAIL_start();
    rc = (idx == 0 ? RAND_bytes_ex(ctx, buf, sizeof(buf), 0)
                   : RAND_priv_bytes_ex(ctx, buf, sizeof(buf), 0))
        > 0;
    MFAIL_end();

end:
    EVP_RAND_free(seed);
    EVP_RAND_free(drbg);
    OSSL_LIB_CTX_free(ctx);
    return rc;
}

/* Memory-failure coverage for the seed source entropy acquisition. */
static int test_rand_seed_src_mfail(void)
{
    OSSL_LIB_CTX *ctx = NULL;
    EVP_RAND *rand = NULL;
    EVP_RAND_CTX *seed = NULL;
    unsigned char buf[64];
    int rc = -1;

    if (!TEST_ptr(ctx = OSSL_LIB_CTX_new())
        || !TEST_ptr(rand = EVP_RAND_fetch(ctx, OPENSSL_SEED_SRC_NAME, NULL)))
        goto end;

    MFAIL_start();
    rc = (seed = EVP_RAND_CTX_new(rand, NULL)) != NULL
        && EVP_RAND_instantiate(seed, 0, 0, NULL, 0, NULL)
        && EVP_RAND_generate(seed, buf, sizeof(buf), 0, 0, NULL, 0);
    MFAIL_end();

end:
    EVP_RAND_CTX_free(seed);
    EVP_RAND_free(rand);
    OSSL_LIB_CTX_free(ctx);
    return rc;
}

/* Memory-failure coverage for the DRBG operations with a TEST-RAND parent */
static int test_rand_drbg_mfail(void)
{
    OSSL_LIB_CTX *ctx = NULL;
    EVP_RAND *parent_alg = NULL, *drbg_alg = NULL;
    EVP_RAND_CTX *parent = NULL, *drbg = NULL;
    unsigned int strength = 256, generate = 1;
    unsigned char entropy[128];
    unsigned char buf[32];
    OSSL_PARAM parent_params[4], drbg_params[3];
    size_t i;
    int rc = -1;

    for (i = 0; i < sizeof(entropy); i++)
        entropy[i] = 0xff & i;
    parent_params[0] = OSSL_PARAM_construct_uint(OSSL_RAND_PARAM_STRENGTH,
        &strength);
    parent_params[1] = OSSL_PARAM_construct_uint(OSSL_RAND_PARAM_GENERATE,
        &generate);
    parent_params[2] = OSSL_PARAM_construct_octet_string(
        OSSL_RAND_PARAM_TEST_ENTROPY, entropy, sizeof(entropy));
    parent_params[3] = OSSL_PARAM_construct_end();

    drbg_params[0] = OSSL_PARAM_construct_utf8_string(OSSL_DRBG_PARAM_CIPHER,
        (char *)"AES-256-CTR", 0);
    drbg_params[1] = OSSL_PARAM_construct_utf8_string(
        OSSL_PROV_PARAM_CORE_PROV_NAME, (char *)"default", 0);
    drbg_params[2] = OSSL_PARAM_construct_end();

    if (!TEST_ptr(ctx = OSSL_LIB_CTX_new())
        || !TEST_ptr(parent_alg = EVP_RAND_fetch(ctx, "TEST-RAND", NULL))
        || !TEST_ptr(drbg_alg = EVP_RAND_fetch(ctx, "CTR-DRBG", NULL))
        || !rand_drbg_fetch_warmup(drbg_alg)
        || !TEST_ptr(parent = EVP_RAND_CTX_new(parent_alg, NULL))
        || !TEST_true(EVP_RAND_instantiate(parent, 0, 0, NULL, 0,
            parent_params)))
        goto end;

    MFAIL_start();
    rc = (drbg = EVP_RAND_CTX_new(drbg_alg, parent)) != NULL
        && EVP_RAND_instantiate(drbg, 0, 0, (unsigned char *)"abc", 3,
            drbg_params)
        && EVP_RAND_generate(drbg, buf, sizeof(buf), 0, 0, NULL, 0)
        && EVP_RAND_reseed(drbg, 0, NULL, 0, (unsigned char *)"xyz", 3)
        && EVP_RAND_generate(drbg, buf, sizeof(buf), 0, 0,
            (unsigned char *)"adin", 4);
    MFAIL_end();

end:
    EVP_RAND_CTX_free(drbg);
    EVP_RAND_CTX_free(parent);
    EVP_RAND_free(parent_alg);
    EVP_RAND_free(drbg_alg);
    OSSL_LIB_CTX_free(ctx);
    return rc;
}

int setup_tests(void)
{
    if (!test_skip_common_options()) {
        TEST_error("Error parsing test options\n");
        return 0;
    }

    if (!TEST_ptr(configfile = test_get_argument(0))
        || !TEST_ptr(strictconfigfile = test_get_argument(1))
        || !TEST_true(RAND_set_DRBG_type(NULL, "TEST-RAND", "fips=no",
            NULL, NULL))
        /*
         * test_rand() exercises the libcrypto DRBG configured above rather
         * than the FIPS random provider bypass.
         */
        || !TEST_true(RAND_set1_random_provider(NULL, NULL))
        || (fips_provider_version_ge(NULL, 3, 0, 8)
            && !TEST_true(OSSL_LIB_CTX_load_config(NULL, configfile))))
        return 0;

    ADD_TEST(test_rand);
#ifndef OPENSSL_NO_FIPS_JITTER
    ADD_TEST(test_jitter_fips_indicator);
#endif
    ADD_TEST(test_rand_uniform);
#ifdef OPENSSL_NO_FIPS_JITTER
    ADD_ALL_TESTS(test_rand_hash_salt, 3);
#else
    ADD_ALL_TESTS(test_rand_hash_salt, 2);
#endif
    ADD_TEST(test_rand_primary_seed_stored);

    if (OSSL_PROVIDER_available(NULL, "fips")
        && fips_provider_version_ge(NULL, 3, 4, 0))
        ADD_TEST(fips_health_tests);

    ADD_TEST(test_rand_random_provider);
    ADD_TEST(test_rand_random_provider_lifecycle);
    ADD_TEST(test_rand_random_provider_default_ctx_switch);
    ADD_TEST(test_rand_random_provider_config);
    ADD_TEST(test_rand_random_provider_teardown);

    if (!OSSL_PROVIDER_available(NULL, "fips")
        || fips_provider_version_ge(NULL, 3, 5, 1))
        ADD_TEST(test_rand_get0_primary);

    ADD_TEST(test_rand_seed_source_strict);
    ADD_TEST(test_rand_seed_source_nonstrict);
#ifdef OPENSSL_NO_FIPS_JITTER
    ADD_ALL_TESTS(test_rand_seed_source_async, 4);
    ADD_TEST(test_rand_seed_source_recursive_error);
    ADD_TEST(test_rand_user_entropy_cleanup);
    if (OSSL_PROVIDER_available(NULL, "fips")
        && fips_provider_version_ge(NULL, 4, 1, 0))
        ADD_ALL_TESTS(test_rand_crngt_entropy_failure, 4);
#endif

    ADD_MFAIL_ALL_TESTS(test_rand_bytes_mfail, 2);
    ADD_MFAIL_TEST(test_rand_seed_src_mfail);
    ADD_MFAIL_TEST(test_rand_drbg_mfail);
    return 1;
}
