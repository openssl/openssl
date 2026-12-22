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
static char *toml = NULL;

/*
 * Load an OpenSSL configuration held in a string into @libctx, so that
 * a case does not need a file of its own for every setting it tries.
 *
 * Returns 1 on success, 0 on failure, as OSSL_LIB_CTX_load_config()
 * does.
 */
static int upki_load_config_string(OSSL_LIB_CTX *libctx, const char *text)
{
    CONF *conf = NCONF_new_ex(libctx, NULL);
    BIO *bio = BIO_new_mem_buf(text, -1);
    int ret = 0;

    if (conf != NULL && bio != NULL && NCONF_load_bio(conf, bio, NULL) > 0)
        ret = CONF_modules_load(conf, NULL, 0) > 0;

    BIO_free(bio);
    NCONF_free(conf);
    return ret;
}

/*
 * A library context that no configuration file reached still has the
 * configuration the UPKI library finds for itself, which is sought on
 * first use, and the defaults of the settings a section would give.
 */
static int test_upki_defaults(void)
{
    OSSL_LIB_CTX *libctx = NULL;
    char *path = NULL;
    int ret;

    ret = TEST_ptr(libctx = OSSL_LIB_CTX_new())
        && TEST_true(ossl_upki_has_config(libctx))
        && TEST_ptr_null(path = ossl_upki_get1_config_path(libctx))
        && TEST_true(ossl_upki_get_activate(libctx));

    OPENSSL_free(path);
    OSSL_LIB_CTX_free(libctx);
    return ret;
}

/*
 * A section is read as the OpenSSL configuration is loaded, so that a
 * verification does not have to parse the UPKI configuration file, and
 * the settings it gives can be read back.  A name the section leaves
 * out takes its default again.
 */
static int test_upki_section_loaded(void)
{
    OSSL_LIB_CTX *libctx = NULL;
    char *path = NULL;
    int ret = 0;

    if (!TEST_ptr(libctx = OSSL_LIB_CTX_new())
        || !TEST_int_eq(OSSL_LIB_CTX_load_config(libctx, good_cnf), 1)
        || !TEST_true(ossl_upki_has_config(libctx))
        || !TEST_ptr(path = ossl_upki_get1_config_path(libctx))
        || !TEST_str_eq(path, toml)
        /* the section named no setting, so both keep their defaults */
        || !TEST_true(ossl_upki_get_activate(libctx)))
        goto end;

    ret = 1;

end:
    OPENSSL_free(path);
    OSSL_LIB_CTX_free(libctx);
    return ret;
}

/*
 * A section that cannot be read makes loading the configuration fail
 * and leaves the library context as it was.  Its settings are applied
 * as a whole.
 *
 * @config says whether a configuration is left in place: a file the
 * section named and that could not be read leaves none, and is
 * reported as revocation data that could not be consulted rather than
 * quietly replaced by whatever the UPKI library would find for itself.
 */
static int test_upki_bad_section(int idx)
{
    static const struct {
        const char *desc;
        const char *body;
        int config;
    } bad[] = {
        { "a name that means nothing", "frobnicate = yes\n", 1 },
        { "activate that is not a boolean", "activate = maybe\n", 1 },
        { "a configuration file that cannot be read",
            "config = /nonexistent/upki.toml\n", 0 },
        { "activate beside a file that cannot be read",
            "activate = no\nconfig = /nonexistent/upki.toml\n", 0 },
    };
    OSSL_LIB_CTX *libctx = NULL;
    char cnf[256];
    int ret = 0;

    if (!TEST_ptr(libctx = OSSL_LIB_CTX_new()))
        goto end;

    snprintf(cnf, sizeof(cnf),
        "openssl_conf = init\n\n[init]\nupki_section = u\n\n[u]\n%s",
        bad[idx].body);

    if (!TEST_false(upki_load_config_string(libctx, cnf))
        || !TEST_true(ossl_upki_get_activate(libctx))
        || !TEST_int_eq(ossl_upki_has_config(libctx), bad[idx].config)) {
        TEST_info("section with %s", bad[idx].desc);
        goto end;
    }
    ret = 1;

end:
    ERR_clear_error();
    OSSL_LIB_CTX_free(libctx);
    return ret;
}

/*
 * Setting the configuration file directly takes a path or NULL, which
 * asks the UPKI library for the one it finds itself.  A set that fails
 * keeps the configuration that was there.
 */
static int test_upki_set1_config(void)
{
    OSSL_LIB_CTX *libctx = NULL;
    char *path = NULL;
    int ret;

    ret = TEST_ptr(libctx = OSSL_LIB_CTX_new())
        && TEST_true(ossl_upki_set1_config(libctx, NULL))
        && TEST_true(ossl_upki_has_config(libctx))
        && TEST_ptr_null(path = ossl_upki_get1_config_path(libctx))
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
        || !TEST_ptr(toml = test_get_argument(1)))
        return 0;

    ADD_TEST(test_upki_defaults);
    ADD_TEST(test_upki_section_loaded);
    ADD_TEST(test_upki_config_is_per_libctx);
    ADD_ALL_TESTS(test_upki_bad_section, 2);
    ADD_TEST(test_upki_set1_config);
    return 1;
}
