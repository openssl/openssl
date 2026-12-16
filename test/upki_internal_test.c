/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

/* Internal tests for the UPKI configuration module */

#include <openssl/conf.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include "internal/upki.h"
#include "testutil.h"

static char *good_cnf = NULL;
static char *bad_cnf = NULL;
static char *badpath_cnf = NULL;
static char *badactivate_cnf = NULL;
static char *toml = NULL;

/*
 * With no OpenSSL configuration loaded and no upki section, a library
 * context still ends up with the configuration libupki finds for itself,
 * which is sought on first use.
 */
static int test_upki_default_without_section(void)
{
    OSSL_LIB_CTX *libctx = NULL;
    char *path = NULL;
    int ret;

    ret = TEST_ptr(libctx = OSSL_LIB_CTX_new())
        && TEST_true(ossl_upki_has_config(libctx))
        && TEST_ptr_null(path = ossl_upki_get1_config_path(libctx));

    OPENSSL_free(path);
    OSSL_LIB_CTX_free(libctx);
    return ret;
}

/* Loading the config parses the UPKI configuration file there and then */
static int test_upki_config_loaded(void)
{
    OSSL_LIB_CTX *libctx = NULL;
    char *path = NULL;
    int ret;

    ret = TEST_ptr(libctx = OSSL_LIB_CTX_new())
        && TEST_int_eq(OSSL_LIB_CTX_load_config(libctx, good_cnf), 1)
        && TEST_true(ossl_upki_has_config(libctx))
        && TEST_ptr(path = ossl_upki_get1_config_path(libctx))
        && TEST_str_eq(path, toml);

    OPENSSL_free(path);
    OSSL_LIB_CTX_free(libctx);
    return ret;
}

/* Each library context has its own UPKI configuration */
static int test_upki_config_is_per_libctx(void)
{
    OSSL_LIB_CTX *libctx = NULL, *other = NULL;
    char *path = NULL, *otherpath = NULL;
    int ret;

    ret = TEST_ptr(libctx = OSSL_LIB_CTX_new())
        && TEST_ptr(other = OSSL_LIB_CTX_new())
        && TEST_int_eq(OSSL_LIB_CTX_load_config(libctx, good_cnf), 1)
        && TEST_true(ossl_upki_has_config(libctx))
        && TEST_true(ossl_upki_has_config(other))
        /* the configured path tells the two apart */
        && TEST_ptr(path = ossl_upki_get1_config_path(libctx))
        && TEST_str_eq(path, toml)
        /* the other one still has what libupki found for itself */
        && TEST_ptr_null(otherpath = ossl_upki_get1_config_path(other));

    OPENSSL_free(path);
    OPENSSL_free(otherpath);
    OSSL_LIB_CTX_free(other);
    OSSL_LIB_CTX_free(libctx);
    return ret;
}

/* An unrecognised name in the upki section is an error */
static int test_upki_unknown_name(void)
{
    OSSL_LIB_CTX *libctx = NULL;
    char *path = NULL;
    int ret;

    ret = TEST_ptr(libctx = OSSL_LIB_CTX_new())
        && TEST_int_eq(OSSL_LIB_CTX_load_config(libctx, bad_cnf), 0)
        /* the default configuration is still in place */
        && TEST_true(ossl_upki_has_config(libctx))
        && TEST_true(ossl_upki_get_activate(libctx))
        && TEST_ptr_null(path = ossl_upki_get1_config_path(libctx));

    ERR_clear_error();
    OPENSSL_free(path);
    OSSL_LIB_CTX_free(libctx);
    return ret;
}

/* An activate setting that is not a boolean is an error */
static int test_upki_bad_activate(void)
{
    OSSL_LIB_CTX *libctx = NULL;
    char *path = NULL;
    int ret;

    ret = TEST_ptr(libctx = OSSL_LIB_CTX_new())
        && TEST_int_eq(OSSL_LIB_CTX_load_config(libctx, badactivate_cnf), 0)
        /* the default configuration is still in place */
        && TEST_true(ossl_upki_has_config(libctx))
        && TEST_true(ossl_upki_get_activate(libctx))
        && TEST_ptr_null(path = ossl_upki_get1_config_path(libctx));

    ERR_clear_error();
    OPENSSL_free(path);
    OSSL_LIB_CTX_free(libctx);
    return ret;
}

/* Without a section of its own a library context has UPKI activated */
static int test_upki_activate_defaults_on(void)
{
    OSSL_LIB_CTX *libctx = NULL;
    int ret;

    ret = TEST_ptr(libctx = OSSL_LIB_CTX_new())
        && TEST_true(ossl_upki_get_activate(libctx))
        /* a configuration file that says nothing about it leaves it on */
        && TEST_int_eq(OSSL_LIB_CTX_load_config(libctx, good_cnf), 1)
        && TEST_true(ossl_upki_get_activate(libctx));

    OSSL_LIB_CTX_free(libctx);
    return ret;
}

/* A configuration file that cannot be loaded is an error */
static int test_upki_unloadable_config(void)
{
    OSSL_LIB_CTX *libctx = NULL;
    char *path = NULL;
    int ret;

    ret = TEST_ptr(libctx = OSSL_LIB_CTX_new())
        && TEST_int_eq(OSSL_LIB_CTX_load_config(libctx, badpath_cnf), 0)
        /* the default configuration is still in place */
        && TEST_true(ossl_upki_has_config(libctx))
        && TEST_ptr_null(path = ossl_upki_get1_config_path(libctx));

    ERR_clear_error();
    OPENSSL_free(path);
    OSSL_LIB_CTX_free(libctx);
    return ret;
}

/* A NULL path lets libupki pick the configuration file itself */
static int test_upki_default_config(void)
{
    OSSL_LIB_CTX *libctx = NULL;
    char *path = NULL;
    int ret;

    ret = TEST_ptr(libctx = OSSL_LIB_CTX_new())
        && TEST_true(ossl_upki_set1_config(libctx, NULL))
        && TEST_true(ossl_upki_has_config(libctx))
        && TEST_ptr_null(path = ossl_upki_get1_config_path(libctx));

    OPENSSL_free(path);
    OSSL_LIB_CTX_free(libctx);
    return ret;
}

/* A failed reconfiguration leaves the previous configuration in place */
static int test_upki_failed_set_keeps_config(void)
{
    OSSL_LIB_CTX *libctx = NULL;
    char *path = NULL;
    int ret;

    ret = TEST_ptr(libctx = OSSL_LIB_CTX_new())
        && TEST_true(ossl_upki_set1_config(libctx, toml))
        && TEST_false(ossl_upki_set1_config(libctx, "/nonexistent/upki.toml"))
        && TEST_true(ossl_upki_has_config(libctx))
        && TEST_ptr(path = ossl_upki_get1_config_path(libctx))
        && TEST_str_eq(path, toml);

    ERR_clear_error();
    OPENSSL_free(path);
    OSSL_LIB_CTX_free(libctx);
    return ret;
}

int setup_tests(void)
{
    if (!TEST_ptr(good_cnf = test_get_argument(0))
        || !TEST_ptr(bad_cnf = test_get_argument(1))
        || !TEST_ptr(badpath_cnf = test_get_argument(2))
        || !TEST_ptr(badactivate_cnf = test_get_argument(3))
        || !TEST_ptr(toml = test_get_argument(4)))
        return 0;

    ADD_TEST(test_upki_default_without_section);
    ADD_TEST(test_upki_config_loaded);
    ADD_TEST(test_upki_config_is_per_libctx);
    ADD_TEST(test_upki_unknown_name);
    ADD_TEST(test_upki_bad_activate);
    ADD_TEST(test_upki_activate_defaults_on);
    ADD_TEST(test_upki_unloadable_config);
    ADD_TEST(test_upki_default_config);
    ADD_TEST(test_upki_failed_set_keeps_config);
    return 1;
}
