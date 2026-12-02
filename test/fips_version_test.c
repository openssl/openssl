/*
 * Copyright 2022-2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/provider.h>
#include "testutil.h"

static OSSL_LIB_CTX *libctx = NULL;
static OSSL_PROVIDER *libprov = NULL;
static int version_queries;
static int version_query_error;

/* Use a fixed version to check results and operand evaluation. */
static int version_get_params(void *provctx, OSSL_PARAM params[])
{
    OSSL_PARAM *p = OSSL_PARAM_locate(params, OSSL_PROV_PARAM_VERSION);

    version_queries++;
    return version_queries != version_query_error
        && p != NULL
        && OSSL_PARAM_set_utf8_ptr(p, "3.12.15");
}

static int version_provider_init(const OSSL_CORE_HANDLE *handle,
    const OSSL_DISPATCH *in, const OSSL_DISPATCH **out, void **provctx)
{
    static const OSSL_DISPATCH functions[] = {
        { OSSL_FUNC_PROVIDER_GET_PARAMS, (void (*)(void))version_get_params },
        OSSL_DISPATCH_END
    };

    *out = functions;
    *provctx = NULL;
    return 1;
}

static const struct {
    const char *expression;
    int result;
    int queries;
} version_tests[] = {
    { "=3.12.15", 1, 1 },
    { "=3.12.14", 0, 1 },
    { "!3.12.15", 0, 1 },
    { "!3.12.14", 1, 1 },
    { "<3.12.15", 0, 1 },
    { "<3.12.16", 1, 1 },
    { "<=3.12.15", 1, 1 },
    { "<=3.12.14", 0, 1 },
    { ">3.12.15", 0, 1 },
    { ">3.12.14", 1, 1 },
    { ">=3.12.15", 1, 1 },
    { ">=3.12.16", 0, 1 },
    { ">4.0.0", 0, 1 },
    { "<4.0.0", 1, 1 },
    { ">3.13.0", 0, 1 },
    { "<3.13.0", 1, 1 },
    { ">3.11.99", 1, 1 },
    { "<3.11.99", 0, 1 },
    { "  >=  3.12.15  ", 1, 1 },
    { "\t!\t3.12.14\n", 1, 1 },
    { "=03.012.015", 1, 1 },
    { "3.12.15", 1, 1 },
    { "3.12.14", 0, 1 },
    { "3.12.15 AND >3.0.0", 1, 2 },
    { "3.12.15 >3.0.0", 1, 2 },
    { "<3.0.0 OR 3.12.15", 1, 2 },
    { "<0.0.0", 0, 1 },
    { ">=0.0.0", 1, 1 },
    { "=3.12.15 AND >3.0.0", 1, 2 },
    { "=3.12.15 AND >4.0.0", 0, 2 },
    { "<3.0.0 AND =3.12.15", 0, 2 },
    { "<3.0.0 AND >4.0.0", 0, 2 },
    { "=3.12.15 OR >3.0.0", 1, 2 },
    { "=3.12.15 OR >4.0.0", 1, 2 },
    { "<3.0.0 OR =3.12.15", 1, 2 },
    { "<3.0.0 OR >4.0.0", 0, 2 },
    { "=3.12.15 OR <3.0.0 AND >4.0.0", 1, 3 },
    { "<3.0.0 AND =3.12.15 OR >3.0.0", 1, 3 },
    { "<3.0.0 OR =3.12.15 AND >4.0.0", 0, 3 },
    { "<3.0.0 OR =3.12.15 AND >3.0.0", 1, 3 },
    { "<3.0.0 OR >4.0.0 OR =3.12.15", 1, 3 },
    { "=3.12.15 OR >4.0.0 OR <3.0.0", 1, 3 },
    { ">3.0.0 AND <4.0.0 AND =3.12.15", 1, 3 },
    { ">4.0.0 AND <4.0.0 AND =3.12.15", 0, 3 },
    { "(=3.12.15)", 1, 1 },
    { "(((=3.12.15)))", 1, 1 },
    { "(=3.12.15 OR <3.0.0) AND >4.0.0", 0, 3 },
    { "<3.0.0 AND (=3.12.15 OR >4.0.0) OR >3.0.0", 1, 4 },
    { "=3.12.15 OR (<3.0.0 AND >4.0.0) AND <3.0.0", 1, 4 },
    { "(<3.0.0 OR =3.12.15) AND (>4.0.0 OR <4.0.0)", 1, 4 },
    { " ( > 3.0.0 AND ( < 4.0.0 OR = 0.0.0 ) ) ", 1, 3 },
    { ">3.0.0 <4.0.0", 1, 2 },
    { ">3.0.0<4.0.0", 1, 2 },
    { ">3.0.0 <4.0.0 AND =3.12.15", 1, 3 },
    { ">3.0.0 AND <4.0.0 =3.12.15", 1, 3 },
    { "=3.12.15 OR <3.0.0 >4.0.0", 1, 3 },
    { "<3.0.0 =3.12.15 OR >3.0.0", 1, 3 },
    { "(=3.12.15 OR <3.0.0) (>4.0.0 OR <4.0.0)", 1, 4 },
    { "<3.0.0 (=3.12.15 OR >4.0.0) OR >3.0.0", 1, 4 },
    { "=3.12.15(>3.0.0)", 1, 2 },
    { "(=3.12.15)>3.0.0", 1, 2 },
    { "NOT =3.12.15", 0, 1 },
    { "NOT =3.12.14", 1, 1 },
    { "NOT !3.12.15", 1, 1 },
    { "NOT !3.12.14", 0, 1 },
    { "NOT <3.12.15", 1, 1 },
    { "NOT >=3.12.15", 0, 1 },
    { "  NOT \t=3.12.15  ", 0, 1 },
    { "NOT(=3.12.15)", 0, 1 },
    { "NOT (=3.12.14)", 1, 1 },
    { "NOT (NOT =3.12.15)", 1, 1 },
    { "NOT (NOT =3.12.14)", 0, 1 },
    { "NOT (NOT (NOT =3.12.15))", 0, 1 },
    { "NOT =3.12.14 AND >4.0.0", 0, 2 },
    { "NOT =3.12.15 OR >3.0.0", 1, 2 },
    { "NOT (=3.12.15 OR >3.0.0)", 0, 2 },
    { "NOT (=3.12.14 AND >4.0.0)", 1, 2 },
    { "NOT =3.12.15 AND <3.0.0 OR =3.12.15", 1, 3 },
    { "=3.12.15 OR NOT <3.0.0 AND >4.0.0", 1, 3 },
    { "(NOT =3.12.15 OR >3.0.0) AND NOT >4.0.0", 1, 3 },
    { "=3.12.15 NOT <3.0.0", 1, 2 },
    { "NOT =3.12.15 =3.12.15", 0, 2 },
    { "NOT <3.0.0 NOT >4.0.0", 1, 2 },
    { "(NOT <3.0.0)(NOT >4.0.0)", 1, 2 },
    { "NOT NOT =3.12.15", 1, 1 },
    { "NOT NOT (=3.12.15)", 1, 1 },
    { "NOT NOT =3.12.14", 0, 1 },
    { "NOT NOT NOT =3.12.15", 0, 1 },
    { "NOT NOT NOT NOT =3.12.15", 1, 1 },
    { "NOT NOT =3.12.15 AND >3.0.0", 1, 2 },
    { "NOT NOT =3.12.14 OR >4.0.0", 0, 2 },
    { "NOT NOT NOT =3.12.14 AND >3.0.0", 1, 2 },
    { "NOT NOT (=3.12.15 OR <3.0.0)", 1, 2 },
    { "NOT NOT NOT (=3.12.15 AND >4.0.0)", 1, 2 },
    { "=3.12.15 NOT NOT >3.0.0", 1, 2 },
    { "NOT (NOT NOT =3.12.15)", 0, 1 },
    { ">3.0.0AND <4.0.0", 1, 2 },
    { "<3.0.0OR =3.12.15", 1, 2 },
    { "NOT(=3.12.15 AND >4.0.0)OR NOT(<3.0.0)", 1, 3 },
    { ">3.0.0AND NOT >4.0.0", 1, 2 },
    { "<3.0.0OR NOT =3.12.14", 1, 2 },
    { "NOT\tNOT\t=3.12.15", 1, 1 },
    { "NOT\nNOT\n=3.12.15", 1, 1 },
    { ">3.0.0AND\tNOT\t>4.0.0", 1, 2 },
    { "<3.0.0OR\nNOT\t=3.12.14", 1, 2 },
    { "NOT(NOT =3.12.15)", 1, 1 },
    { "NOT NOT(=3.12.15)", 1, 1 },
    { "=3.12.15AND(NOT <3.0.0)", 1, 2 },
    { "<3.0.0OR(=3.12.15)", 1, 2 },
    { "=3.12.15AND(>3.0.0)", 1, 2 },
    { ">=3.12.15AND <=3.12.15", 1, 2 },
    { "=3.12.15NOT <3.0.0", 1, 2 },
    { ">3.0.0AND<4.0.0", 1, 2 },
    { "<3.0.0OR=3.12.15", 1, 2 },
    { "NOT=3.12.14", 1, 1 },
    { "NOT NOT=3.12.15", 1, 1 },
    { "NOT<=3.12.15", 0, 1 },
    { "=3.12.15OR>=4.0.0", 1, 2 },
    { "=3.12.15AND!3.12.14", 1, 2 },
    { "NOT!3.12.15", 1, 1 },
    { "NOT<3.12.15", 1, 1 },
    { "NOT>3.12.15", 1, 1 },
    { "NOT>=3.12.15", 0, 1 },
    { "NOT=3.12.15", 0, 1 },
    { ">3.0.0AND NOT>4.0.0", 1, 2 },
    { "", -1, 0 },
    { "   ", -1, 0 },
    { "NOT(=3.12.15 AND >4.0.0)ORNOT(<3.0.0)", -1, 0 },
    { ">3.0.0ANDNOT>4.0.0", -1, 0 },
    { "<3.0.0ORNOT=3.12.14", -1, 0 },
    { "NOTNOT=3.12.15", -1, 0 },
    { "NOTNOTNOTNOT=3.12.15", -1, 0 },
    { "NOTNOT =3.12.15", -1, 0 },
    { "=3.12.15 ANDNOT(=3.12.15)", -1, 0 },
    { "=3.12.15 ORNOT(=3.12.15)", -1, 0 },
    { ">3.0.0ANDNOT >4.0.0", -1, 0 },
    { "NOT NOT", -1, 0 },
    { "NOT NOT ()", -1, 0 },
    { "NOT NOT OR =3.12.15", -1, 0 },
    { "NOT NOT =3.12", -1, 0 },
    { "NOT", -1, 0 },
    { "NOT ", -1, 0 },
    { "NOT ()", -1, 0 },
    { "NOT (", -1, 0 },
    { "NOT =", -1, 0 },
    { "NOT AND =3.12.15", -1, 0 },
    { "NOT OR =3.12.15", -1, 0 },
    { "not =3.12.15", -1, 0 },
    { "N OT =3.12.15", -1, 0 },
    { "NO T =3.12.15", -1, 0 },
    { "NOTABLE =3.12.15", -1, 0 },
    { "NOT !=3.12.15", -1, 0 },
    { "NOT =3.12", -1, 0 },
    { "NOT =3. 12.15", -1, 0 },
    { "NOT (=3.12.15 OR)", -1, 0 },
    { "NOT (=3.12.15))", -1, 0 },
    { "<3.0.0 AND NOT", -1, 0 },
    { "=3.12.15 OR NOT", -1, 0 },
    { "=", -1, 0 },
    { "> =3.12.15", -1, 0 },
    { "< =3.12.15", -1, 0 },
    { "!=3.12.15", -1, 0 },
    { "==3.12.15", -1, 0 },
    { "! =3.12.15", -1, 0 },
    { "= 3 .12.15", -1, 0 },
    { "=3. 12.15", -1, 0 },
    { "=3.12 .15", -1, 0 },
    { "=3.12. 15", -1, 0 },
    { "=3.12.1 5", -1, 0 },
    { "=3.12", -1, 0 },
    { "=3.12.", -1, 0 },
    { "=3..15", -1, 0 },
    { "=.12.15", -1, 0 },
    { "=-3.12.15", -1, 0 },
    { "=3.+12.15", -1, 0 },
    { "=3.12.-15", -1, 0 },
    { "=3.12.15.0", -1, 0 },
    { "=3.12.15beta", -1, 0 },
    { "=3.12.15 =3.12.15", 1, 2 },
    { "<3.0.0 >4.0.0", 0, 2 },
    { "=3.12.15 AND", -1, 0 },
    { "=3.12.15 OR", -1, 0 },
    { "<3.0.0 AND", -1, 0 },
    { "OR =3.12.15", -1, 0 },
    { "=3.12.15 AND OR =3.12.15", -1, 0 },
    { "=3.12.15 and =3.12.15", -1, 0 },
    { "=3.12.15 A ND =3.12.15", -1, 0 },
    { "=3.12.15 O R =3.12.15", -1, 0 },
    { "=3.12.15 ANDY =3.12.15", -1, 0 },
    { "=3.12.15 ORACLE =3.12.15", -1, 0 },
    { "()", -1, 0 },
    { "(=3.12.15", -1, 0 },
    { "=3.12.15)", -1, 0 },
    { "(=3.12.15))", -1, 0 },
    { "(=3.12.15)(>3.0.0)", 1, 2 },
    { "=3.12.15 OR (", -1, 0 },
    { "<3.0.0 AND (=3.12.15", -1, 0 },
    { "=3.12.15 OR (AND =3.12.15)", -1, 0 },
    { "<3.0.0 AND =3.12. 15", -1, 0 },
    { "<3.0.0 =3.12. 15", -1, 0 },
    { "<3.0.0 (=3.12.15", -1, 0 }
};

static const struct {
    const char *expression;
    int query;
} version_error_tests[] = {
    { "=3.12.15", 1 },
    { "NOT =3.12.15", 1 },
    { "NOT (=3.12.15)", 1 },
    { "=3.12.15 OR <3.0.0", 2 },
    { "<3.0.0 AND =3.12.15", 2 },
    { "<3.0.0 =3.12.15", 2 },
    { "=3.12.15 OR NOT <3.0.0", 2 },
    { "<3.0.0 AND NOT =3.12.15", 2 },
    { "NOT (=3.12.15 OR <3.0.0)", 2 },
    { "NOT (NOT =3.12.15)", 1 },
    { "NOT NOT =3.12.15", 1 },
    { "NOT NOT (=3.12.15 OR <3.0.0)", 2 }
};

static int test_version_expression(int n)
{
    int result;

    version_queries = 0;
    result = fips_provider_version_match(libctx, version_tests[n].expression);
    TEST_info("Expression: %s", version_tests[n].expression);
    return TEST_int_eq(result, version_tests[n].result)
        && (result < 0
            || TEST_int_eq(version_queries, version_tests[n].queries));
}

static int test_version_query_error(int n)
{
    int result;

    version_queries = 0;
    version_query_error = version_error_tests[n].query;
    result = fips_provider_version_match(libctx, version_error_tests[n].expression);
    version_query_error = 0;
    TEST_info("Expression: %s", version_error_tests[n].expression);
    return TEST_int_eq(result, -1)
        && TEST_int_eq(version_queries, version_error_tests[n].query);
}

static int test_version_no_fips(void)
{
    OSSL_LIB_CTX *ctx = OSSL_LIB_CTX_new();
    int ret = 0;

    if (!TEST_ptr(ctx))
        return 0;
    ret = TEST_int_eq(fips_provider_version_match(ctx, "<0.0.0"), 1)
        && TEST_int_eq(fips_provider_version_match(ctx,
                           "<0.0.0 AND (>9.9.9 OR =0.0.0)"),
            1)
        && TEST_int_eq(fips_provider_version_match(ctx, "NOT <0.0.0"), 1)
        && TEST_int_eq(fips_provider_version_match(ctx,
                           "NOT (>9.9.9 OR =0.0.0)"),
            1)
        && TEST_int_eq(fips_provider_version_match(ctx,
                           "NOT =1.2.3 AND NOT (=4.5.6)"),
            1)
        && TEST_int_eq(fips_provider_version_match(ctx, "NOT (NOT =1.2.3)"), 1)
        && TEST_int_eq(fips_provider_version_match(ctx, "NOT NOT =1.2.3"), 1)
        && TEST_int_eq(fips_provider_version_match(ctx, "NOT NOT NOT =1.2.3"), 1)
        && TEST_int_eq(fips_provider_version_match(ctx, "NOT NOT"), -1)
        && TEST_int_eq(fips_provider_version_match(ctx, "NOTNOT =1.2.3"), -1)
        && TEST_int_eq(fips_provider_version_match(ctx, "NOT=1.2.3"), 1)
        && TEST_int_eq(fips_provider_version_match(ctx, "<0.0.0OR>9.9.9"), 1)
        && TEST_int_eq(fips_provider_version_match(ctx, "NOT (=1.2.3 OR)"), -1)
        && TEST_int_eq(fips_provider_version_match(ctx, "=1.2.3 OR ("), -1);
    OSSL_LIB_CTX_free(ctx);
    return ret;
}

typedef enum OPTION_choice {
    OPT_ERR = -1,
    OPT_EOF = 0,
    OPT_CONFIG_FILE,
    OPT_TEST_ENUM
} OPTION_CHOICE;

const OPTIONS *test_get_options(void)
{
    static const OPTIONS test_options[] = {
        OPT_TEST_OPTIONS_DEFAULT_USAGE,
        { "config", OPT_CONFIG_FILE, '<',
            "The configuration file to use for the libctx" },
        { NULL }
    };
    return test_options;
}

static int test_fips_version(int n)
{
    const char *version = test_get_argument(n);

    if (!TEST_ptr(version))
        return 0;
    return TEST_int_eq(fips_provider_version_match(libctx, version), 1);
}

int setup_tests(void)
{
    char *config_file = NULL;
    OPTION_CHOICE o;
    size_t n;

    while ((o = opt_next()) != OPT_EOF) {
        switch (o) {
        case OPT_CONFIG_FILE:
            config_file = opt_arg();
            break;
        case OPT_TEST_CASES:
            break;
        default:
        case OPT_ERR:
            return 0;
        }
    }

    if (!test_get_libctx(&libctx, NULL, config_file, &libprov, NULL))
        return 0;

    n = test_get_argument_count();
    if (n == 0) {
        if (!TEST_true(OSSL_PROVIDER_add_builtin(libctx, "fips",
                version_provider_init))
            || !TEST_ptr(libprov = OSSL_PROVIDER_load(libctx, "fips")))
            return 0;
        ADD_ALL_TESTS(test_version_expression, OSSL_NELEM(version_tests));
        ADD_ALL_TESTS(test_version_query_error, OSSL_NELEM(version_error_tests));
        ADD_TEST(test_version_no_fips);
    } else {
        ADD_ALL_TESTS(test_fips_version, (int)n);
    }
    return 1;
}

void cleanup_tests(void)
{
    OSSL_PROVIDER_unload(libprov);
    OSSL_LIB_CTX_free(libctx);
}
