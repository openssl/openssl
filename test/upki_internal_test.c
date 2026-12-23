/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

/* Internal tests for the UPKI configuration module */

#include <stdio.h>
#include <string.h>

#include <openssl/conf.h>
#include <openssl/ssl.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/provider.h>
#include <openssl/x509_vfy.h>
#include <openssl/x509v3.h>
#include "internal/dane.h"
#include "internal/nelem.h"
#include "internal/upki.h"
#include "testutil.h"

static char *good_cnf = NULL;
static char *toml = NULL;
static char *revoked_ee = NULL;
static char *revoked_issuer = NULL;
static char *empty_toml = NULL;
static char *revoked_toml = NULL;
static char *appearing_toml = NULL;
static char *appearing_dir = NULL;
static char *populated_dir = NULL;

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
        && TEST_true(ossl_upki_get_activate(libctx))
        && TEST_int_eq(ossl_upki_get_retry(libctx), OSSL_UPKI_DEFAULT_RETRY);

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
        || !TEST_true(ossl_upki_get_activate(libctx))
        || !TEST_int_eq(ossl_upki_get_retry(libctx), OSSL_UPKI_DEFAULT_RETRY))
        goto end;

    /* and a section that names them is read */
    if (!TEST_true(upki_load_config_string(libctx,
            "openssl_conf = init\n\n[init]\nupki_section = u\n\n"
            "[u]\nactivate = no\nretry = 60\n"))
        || !TEST_false(ossl_upki_get_activate(libctx))
        || !TEST_int_eq(ossl_upki_get_retry(libctx), 60))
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
        { "retry that is not a count", "retry = tomorrow\n", 1 },
        { "retry that is negative", "retry = -1\n", 1 },
        { "retry beyond the year it is bounded by", "retry = 31536001\n", 1 },
        { "retry left empty", "retry = \n", 1 },
        { "retry carrying a unit", "retry = 60s\n", 1 },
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
        || !TEST_int_eq(ossl_upki_get_retry(libctx), OSSL_UPKI_DEFAULT_RETRY)
        || !TEST_int_eq(ossl_upki_has_config(libctx), bad[idx].config)
        || !TEST_int_eq(ossl_upki_config_failed(libctx), !bad[idx].config)) {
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

static int noop_check_revocation(X509_STORE_CTX *ctx)
{
    return 1;
}

/*
 * The UPKI check is a step of the verification in its own right, so a
 * certificate the revocation data covers is rejected as revoked even
 * where the application has replaced the revocation checking function
 * with X509_STORE_set_check_revocation().
 *
 * The default library context is used, as the recipe points OPENSSL_CONF
 * at a configuration naming a cache that holds the end entity
 * certificate revoked.
 */
static int test_upki_survives_replaced_check_revocation(void)
{
    X509 *ee = NULL, *issuer = NULL;
    X509_STORE *store = NULL;
    X509_STORE_CTX *ctx = NULL;
    int code = 0;
    int ret = 0;

    if (!TEST_ptr(ee = load_cert_pem(revoked_ee, NULL))
        || !TEST_ptr(issuer = load_cert_pem(revoked_issuer, NULL))
        || !TEST_ptr(store = X509_STORE_new())
        || !TEST_true(X509_STORE_add_cert(store, issuer))
        || !TEST_ptr(ctx = X509_STORE_CTX_new()))
        goto end;

    X509_STORE_set_check_revocation(store, noop_check_revocation);

    if (!TEST_true(X509_STORE_CTX_init(ctx, store, ee, NULL)))
        goto end;
    /* a context that has verified nothing has made no check */
    if (!TEST_int_eq(X509_STORE_CTX_get_upki_status(ctx, &code),
            X509_UPKI_NOT_CHECKED)
        || !TEST_int_eq(code, 0))
        goto end;
    if (!TEST_true(X509_STORE_CTX_set_purpose(ctx, X509_PURPOSE_SSL_SERVER)))
        goto end;

    ret = TEST_int_eq(X509_verify_cert(ctx), 0)
        && TEST_int_eq(X509_STORE_CTX_get_error(ctx), X509_V_ERR_CERT_REVOKED)
        && TEST_int_eq(X509_STORE_CTX_get_upki_status(ctx, &code),
            X509_UPKI_REVOKED)
        /* and the result the UPKI library gave is reported as it is */
        && TEST_int_ne(code, 0);

end:
    X509_STORE_CTX_free(ctx);
    X509_STORE_free(store);
    X509_free(issuer);
    X509_free(ee);
    return ret;
}

/*
 * Ask the UPKI library about the chain the recipe built the caches
 * around, in @libctx, reporting the status and the result code.
 *
 * Returns 1 if the verification succeeded, 0 if it failed, and -1 if
 * the setup did.
 */
static int upki_verify_in(OSSL_LIB_CTX *libctx, int *status, int *code)
{
    X509 *ee = NULL, *issuer = NULL;
    X509_STORE *store = NULL;
    X509_STORE_CTX *ctx = NULL;
    int ret = -1;

    if (!TEST_ptr(ee = load_cert_pem(revoked_ee, libctx))
        || !TEST_ptr(issuer = load_cert_pem(revoked_issuer, libctx))
        || !TEST_ptr(store = X509_STORE_new())
        || !TEST_true(X509_STORE_add_cert(store, issuer))
        || !TEST_ptr(ctx = X509_STORE_CTX_new_ex(libctx, NULL))
        || !TEST_true(X509_STORE_CTX_init(ctx, store, ee, NULL))
        || !TEST_true(X509_STORE_CTX_set_purpose(ctx, X509_PURPOSE_SSL_SERVER)))
        goto end;

    ret = X509_verify_cert(ctx);
    *status = X509_STORE_CTX_get_upki_status(ctx, code);

end:
    X509_STORE_CTX_free(ctx);
    X509_STORE_free(store);
    X509_free(issuer);
    X509_free(ee);
    return ret;
}

/*
 * A library context given the cache at @config and @retry seconds,
 * having made one verification that found no revocation data there.
 *
 * That verification is checked: the data is reported unavailable, and
 * the result code it carries is the UPKI library's own, so the library
 * was asked.  A later verification that reports no code was not given
 * to the library at all, which is how the hold-off is seen from here.
 */
static OSSL_LIB_CTX *upki_libctx_with_no_data_at(const char *config, int retry)
{
    OSSL_LIB_CTX *libctx = NULL;
    int status = 0, code = 0;

    if (!TEST_ptr(libctx = OSSL_LIB_CTX_new())
        || !TEST_true(ossl_upki_set1_config(libctx, config)))
        goto err;

    if (retry != OSSL_UPKI_DEFAULT_RETRY) {
        char cnf[128];

        snprintf(cnf, sizeof(cnf),
            "openssl_conf = init\n\n[init]\nupki_section = u\n\n"
            "[u]\nretry = %d\n",
            retry);
        /* the section names no configuration file, so the cache stands */
        if (!TEST_true(upki_load_config_string(libctx, cnf)))
            goto err;
    }
    if (!TEST_int_eq(ossl_upki_get_retry(libctx), retry))
        goto err;

    if (!TEST_int_eq(upki_verify_in(libctx, &status, &code), 1)
        || !TEST_int_eq(status, X509_UPKI_UNAVAILABLE)
        || !TEST_int_ne(code, 0))
        goto err;

    return libctx;

err:
    OSSL_LIB_CTX_free(libctx);
    return NULL;
}

/*
 * The probe is held off once the UPKI library has answered that it has
 * no revocation data, so that a host which fetched none does not open
 * an absent index on every verification.
 *
 * A verification that was not given to the library carries no result
 * code, which is how the hold-off is seen from here: the first one
 * below asks and is told there is nothing, and whether the second one
 * asks at all is what each case is about.
 */
static int test_upki_retry(int idx)
{
    static const struct {
        const char *desc;
        int retry;
        int wait_ms;
        int probes;
    } cases[] = {
        { "an interval that cannot pass while this runs", 3600, 0, 0 },
        { "an interval that passes", 1, 1500, 1 },
        { "no retry at all", 0, 1500, 0 },
    };
    OSSL_LIB_CTX *libctx = NULL;
    int status = 0, code = 0;
    int ret = 0;

    if ((libctx = upki_libctx_with_no_data_at(empty_toml,
             cases[idx].retry))
        == NULL)
        return 0;

    if (cases[idx].wait_ms != 0)
        OSSL_sleep(cases[idx].wait_ms);

    if (!TEST_int_eq(upki_verify_in(libctx, &status, &code), 1)
        || !TEST_int_eq(status, X509_UPKI_UNAVAILABLE)
        || !TEST_int_eq(code != 0, cases[idx].probes)) {
        TEST_info("with %s", cases[idx].desc);
        goto end;
    }
    ret = 1;

end:
    OSSL_LIB_CTX_free(libctx);
    return ret;
}

/*
 * Revocation data a distribution installs while a program runs reaches
 * it once the interval has passed, with no reload of the
 * configuration.  The files are the index and the one filter the
 * recipe wrote into the cache it populated.
 */
static int test_upki_data_that_appears_is_found(void)
{
    static const char *files[] = { "index.bin", "filter" };
    OSSL_LIB_CTX *libctx = NULL;
    int status = 0, code = 0;
    size_t i;
    int ret = 0;

    if ((libctx = upki_libctx_with_no_data_at(appearing_toml, 1)) == NULL)
        return 0;

    for (i = 0; i < OSSL_NELEM(files); i++) {
        char from[1024], to[1024];
        BIO *in = NULL, *out = NULL;
        char buf[4096];
        int len;

        snprintf(from, sizeof(from), "%s/revocation/%s", populated_dir,
            files[i]);
        snprintf(to, sizeof(to), "%s/revocation/%s", appearing_dir, files[i]);
        if (!TEST_ptr(in = BIO_new_file(from, "rb"))
            || !TEST_ptr(out = BIO_new_file(to, "wb"))) {
            BIO_free(in);
            BIO_free(out);
            goto end;
        }
        while ((len = BIO_read(in, buf, sizeof(buf))) > 0)
            if (!TEST_int_eq(BIO_write(out, buf, len), len))
                len = -1;
        BIO_free(out);
        BIO_free(in);
        if (!TEST_int_eq(len, 0))
            goto end;
    }

    OSSL_sleep(1500);

    ret = TEST_int_eq(upki_verify_in(libctx, &status, &code), 0)
        && TEST_int_eq(status, X509_UPKI_REVOKED)
        && TEST_int_ne(code, 0);

end:
    OSSL_LIB_CTX_free(libctx);
    return ret;
}

/*
 * Revocation data that was found and answered with leaves no hold-off
 * behind, so a cache that holds the chain revoked is read every time.
 */
static int test_upki_answer_leaves_no_hold_off(void)
{
    OSSL_LIB_CTX *libctx = NULL;
    int status = 0, code = 0;
    int ret = 0;

    if (!TEST_ptr(libctx = OSSL_LIB_CTX_new())
        || !TEST_true(ossl_upki_set1_config(libctx, revoked_toml)))
        goto end;

    ret = TEST_int_eq(upki_verify_in(libctx, &status, &code), 0)
        && TEST_int_eq(status, X509_UPKI_REVOKED)
        && TEST_int_ne(code, 0)
        /* and again */
        && TEST_int_eq(upki_verify_in(libctx, &status, &code), 0)
        && TEST_int_eq(status, X509_UPKI_REVOKED)
        && TEST_int_ne(code, 0);

end:
    OSSL_LIB_CTX_free(libctx);
    return ret;
}

/*
 * Verify the chain the recipe holds revoked as libssl does, optionally
 * with a DANE-EE(3) TLSA record that matches the end entity
 * certificate.
 *
 * A DANE-EE(3) match authenticates the certificate from the record
 * alone: no chain is built, internal_verify() does not run, and the
 * success at depth 0 is signalled by dane_verify() itself.  RFC 7671
 * has the domain that publishes the record withdraw trust by removing
 * it, so there is no revocation check to make, and the status says that
 * none was made.
 *
 * The default library context is used, as the recipe points OPENSSL_CONF
 * at a configuration naming a cache that holds the certificate revoked.
 */
static int upki_verify_dane(int with_tlsa, int expected, int expected_status)
{
    SSL_CTX *sctx = NULL;
    SSL *ssl = NULL;
    X509 *ee = NULL, *issuer = NULL;
    STACK_OF(X509) *chain = NULL;
    X509_STORE *store;
    X509_STORE_CTX *ctx = NULL;
    unsigned char *der = NULL;
    int derlen;
    int ret = 0;

    if (!TEST_ptr(ee = load_cert_pem(revoked_ee, NULL))
        || !TEST_ptr(issuer = load_cert_pem(revoked_issuer, NULL))
        || !TEST_ptr(sctx = SSL_CTX_new(TLS_method()))
        || !TEST_int_gt(SSL_CTX_dane_enable(sctx), 0)
        || !TEST_ptr(store = SSL_CTX_get_cert_store(sctx))
        || !TEST_true(X509_STORE_add_cert(store, issuer))
        || !TEST_ptr(ssl = SSL_new(sctx)))
        goto end;

    SSL_set_connect_state(ssl);
    if (with_tlsa) {
        if (!TEST_int_gt(SSL_dane_enable(ssl, "server.example"), 0))
            goto end;
        /* the name of the certificate is not what this is about */
        SSL_dane_set_flags(ssl, DANE_FLAG_NO_DANE_EE_NAMECHECKS);
        /* usage DANE-EE(3), selector Cert(0), matching Full(0) */
        if (!TEST_int_gt(derlen = i2d_X509(ee, &der), 0)
            || !TEST_int_gt(SSL_dane_tlsa_add(ssl, 3, 0, 0, der, derlen), 0))
            goto end;
    }

    if (!TEST_ptr(chain = sk_X509_new_null())
        || !TEST_true(sk_X509_push(chain, ee))
        || !TEST_true(sk_X509_push(chain, issuer))
        || !TEST_ptr(ctx = X509_STORE_CTX_new())
        || !TEST_true(X509_STORE_CTX_init(ctx, store, NULL, chain))
        || !TEST_true(X509_STORE_CTX_set_ex_data(ctx,
            SSL_get_ex_data_X509_STORE_CTX_idx(), ssl))
        || !TEST_true(X509_STORE_CTX_set_default(ctx, "ssl_server")))
        goto end;
    X509_STORE_CTX_set0_dane(ctx, SSL_get0_dane(ssl));

    ret = TEST_int_eq(X509_STORE_CTX_verify(ctx), expected)
        && TEST_int_eq(X509_STORE_CTX_get_upki_status(ctx, NULL),
            expected_status);

end:
    OPENSSL_free(der);
    X509_STORE_CTX_free(ctx);
    sk_X509_free(chain);
    SSL_free(ssl);
    SSL_CTX_free(sctx);
    X509_free(issuer);
    X509_free(ee);
    return ret;
}

/* Without a TLSA record the chain is built and found revoked */
static int test_upki_dane_chain_is_checked(void)
{
    return upki_verify_dane(0, 0, X509_UPKI_REVOKED);
}

/* A DANE-EE(3) match replaces the PKIX rules, and makes no check */
static int test_upki_dane_ee_is_not_checked(void)
{
    return upki_verify_dane(1, 1, X509_UPKI_NOT_CHECKED);
}

/*
 * The events the verification callback is given, so that a check that
 * finds a certificate revoked can be shown to replace the event for the
 * end entity certificate rather than to add one after it.
 */
#define SEQ_MAX 16
static int seq_n;
static int seq_depth[SEQ_MAX];
static int seq_ok[SEQ_MAX];
static int seq_err[SEQ_MAX];
static int seq_waive_revoked;

static int record_sequence(int ok, X509_STORE_CTX *ctx)
{
    if (seq_n < SEQ_MAX) {
        seq_depth[seq_n] = X509_STORE_CTX_get_error_depth(ctx);
        seq_ok[seq_n] = ok;
        seq_err[seq_n] = X509_STORE_CTX_get_error(ctx);
    }
    seq_n++;
    if (!ok && X509_STORE_CTX_get_error(ctx) == X509_V_ERR_CERT_REVOKED)
        return seq_waive_revoked;
    return ok;
}

/*
 * Verify the chain the recipe holds revoked, recording the events the
 * callback is given.  @upki_check is given to
 * X509_VERIFY_PARAM_set_upki_check() unless it is -1.
 *
 * The default library context is used, as the recipe points OPENSSL_CONF
 * at a configuration naming a cache that holds the certificate revoked.
 *
 * Returns what X509_verify_cert() returned, or -1 if the setup failed.
 */
static int upki_verify_recording(int upki_check, int *status)
{
    X509 *ee = NULL, *issuer = NULL;
    X509_STORE *store = NULL;
    X509_STORE_CTX *ctx = NULL;
    int ret = -1;

    seq_n = 0;
    if (!TEST_ptr(ee = load_cert_pem(revoked_ee, NULL))
        || !TEST_ptr(issuer = load_cert_pem(revoked_issuer, NULL))
        || !TEST_ptr(store = X509_STORE_new())
        || !TEST_true(X509_STORE_add_cert(store, issuer))
        || !TEST_ptr(ctx = X509_STORE_CTX_new())
        || !TEST_true(X509_STORE_CTX_init(ctx, store, ee, NULL))
        || !TEST_true(X509_STORE_CTX_set_purpose(ctx, X509_PURPOSE_SSL_SERVER)))
        goto end;

    if (upki_check >= 0)
        X509_VERIFY_PARAM_set_upki_check(X509_STORE_CTX_get0_param(ctx),
            upki_check);

    X509_STORE_CTX_set_verify_cb(ctx, record_sequence);
    ret = X509_verify_cert(ctx);
    *status = X509_STORE_CTX_get_upki_status(ctx, NULL);

end:
    X509_STORE_CTX_free(ctx);
    X509_STORE_free(store);
    X509_free(issuer);
    X509_free(ee);
    return ret;
}

/*
 * The check gives the callback the same events as it would be given
 * without it, except that a revoked certificate replaces the success at
 * depth 0.  Nothing is added, and the order does not change.
 */
static int test_upki_revoked_replaces_depth_0_success(void)
{
    int base_depth[SEQ_MAX];
    int base_n, base_last, status = 0;
    int i;

    seq_waive_revoked = 0;

    /* the same verification with the check turned off, for comparison */
    if (!TEST_int_eq(upki_verify_recording(0, &status), 1)
        || !TEST_int_eq(status, X509_UPKI_NOT_CHECKED)
        || !TEST_int_gt(seq_n, 0)
        || !TEST_int_le(seq_n, SEQ_MAX)
        /* which ends with the end entity certificate having succeeded */
        || !TEST_int_eq(seq_depth[seq_n - 1], 0)
        || !TEST_int_eq(seq_ok[seq_n - 1], 1))
        return 0;

    base_n = seq_n;
    base_last = seq_n - 1;
    memcpy(base_depth, seq_depth, sizeof(base_depth));

    if (!TEST_int_eq(upki_verify_recording(-1, &status), 0)
        || !TEST_int_eq(status, X509_UPKI_REVOKED)
        /* no event was added */
        || !TEST_int_eq(seq_n, base_n))
        return 0;

    /* and none before the last one changed */
    for (i = 0; i < base_last; i++) {
        if (!TEST_int_eq(seq_depth[i], base_depth[i])
            || !TEST_int_eq(seq_ok[i], 1))
            return 0;
    }

    /* the last one is the revocation, in place of the success */
    return TEST_int_eq(seq_depth[base_last], 0)
        && TEST_int_eq(seq_ok[base_last], 0)
        && TEST_int_eq(seq_err[base_last], X509_V_ERR_CERT_REVOKED);
}

/*
 * A callback that waives the revocation is given no success for the end
 * entity certificate afterwards, as it was told about that certificate
 * already, and the status still says what the check found.
 */
static int test_upki_waived_revocation_adds_no_event(void)
{
    int base_n, status = 0;

    seq_waive_revoked = 0;
    if (!TEST_int_eq(upki_verify_recording(0, &status), 1))
        return 0;
    base_n = seq_n;

    seq_waive_revoked = 1;
    status = 0;
    if (!TEST_int_eq(upki_verify_recording(-1, &status), 1)
        || !TEST_int_eq(status, X509_UPKI_REVOKED)
        || !TEST_int_eq(seq_n, base_n)
        || !TEST_int_eq(seq_ok[seq_n - 1], 0)
        || !TEST_int_eq(seq_err[seq_n - 1], X509_V_ERR_CERT_REVOKED)) {
        seq_waive_revoked = 0;
        return 0;
    }
    seq_waive_revoked = 0;
    return 1;
}

static int noop_verify(X509_STORE_CTX *ctx)
{
    return 1;
}

/*
 * The check is made by the function that verifies the chain, which it
 * needs for the signatures to have been checked and for the callback to
 * be told in the right place.  An application that replaces that
 * function with X509_STORE_set_verify() therefore does not get the
 * check and has to make it itself.
 */
static int test_upki_replaced_verify_is_not_checked(void)
{
    X509 *ee = NULL, *issuer = NULL;
    X509_STORE *store = NULL;
    X509_STORE_CTX *ctx = NULL;
    int ret = 0;

    if (!TEST_ptr(ee = load_cert_pem(revoked_ee, NULL))
        || !TEST_ptr(issuer = load_cert_pem(revoked_issuer, NULL))
        || !TEST_ptr(store = X509_STORE_new())
        || !TEST_true(X509_STORE_add_cert(store, issuer)))
        goto end;

    X509_STORE_set_verify(store, noop_verify);

    if (!TEST_ptr(ctx = X509_STORE_CTX_new())
        || !TEST_true(X509_STORE_CTX_init(ctx, store, ee, NULL))
        || !TEST_true(X509_STORE_CTX_set_purpose(ctx, X509_PURPOSE_SSL_SERVER)))
        goto end;

    /* even asked for explicitly */
    X509_VERIFY_PARAM_set_upki_check(X509_STORE_CTX_get0_param(ctx), 1);

    ret = TEST_int_eq(X509_verify_cert(ctx), 1)
        && TEST_int_eq(X509_STORE_CTX_get_upki_status(ctx, NULL),
            X509_UPKI_NOT_CHECKED);

end:
    X509_STORE_CTX_free(ctx);
    X509_STORE_free(store);
    X509_free(issuer);
    X509_free(ee);
    return ret;
}

static int waive_everything(int ok, X509_STORE_CTX *ctx)
{
    return 1;
}

/*
 * Verify the chain the recipe holds revoked in a library context of its
 * own, given the cache that holds it revoked.
 *
 * With @break_signatures the library context has the null provider
 * only, so it has no signature algorithms and every signature of the
 * chain fails to verify, and the callback waives everything.  The
 * certificates are decoded in the default library context, as the
 * signatures are checked in the one the store context was made in.
 */
static int upki_verify_without_signatures(int break_signatures)
{
    OSSL_LIB_CTX *libctx = NULL;
    OSSL_PROVIDER *nullprov = NULL;
    X509 *ee = NULL, *issuer = NULL;
    X509_STORE *store = NULL;
    X509_STORE_CTX *ctx = NULL;
    int ret = 0;

    if (!TEST_ptr(libctx = OSSL_LIB_CTX_new()))
        goto end;
    if (break_signatures
        && !TEST_ptr(nullprov = OSSL_PROVIDER_load(libctx, "null")))
        goto end;

    if (!TEST_true(ossl_upki_set1_config(libctx, revoked_toml))
        || !TEST_ptr(ee = load_cert_pem(revoked_ee, NULL))
        || !TEST_ptr(issuer = load_cert_pem(revoked_issuer, NULL))
        || !TEST_ptr(store = X509_STORE_new())
        || !TEST_true(X509_STORE_add_cert(store, issuer))
        || !TEST_ptr(ctx = X509_STORE_CTX_new_ex(libctx, NULL))
        || !TEST_true(X509_STORE_CTX_init(ctx, store, ee, NULL))
        || !TEST_true(X509_STORE_CTX_set_purpose(ctx, X509_PURPOSE_SSL_SERVER)))
        goto end;

    if (break_signatures) {
        X509_STORE_CTX_set_verify_cb(ctx, waive_everything);
        /*
         * The chain is not one the UPKI library may be given: nothing
         * showed that it is the chain it claims to be.  It holds the
         * certificate the cache has revoked, so a check would be seen.
         */
        ret = TEST_int_eq(X509_verify_cert(ctx), 1)
            && TEST_int_ne(X509_STORE_CTX_get_error(ctx), X509_V_OK)
            && TEST_int_eq(X509_STORE_CTX_get_upki_status(ctx, NULL),
                X509_UPKI_NOT_CHECKED);
    } else {
        /* the same without breaking anything does find it revoked */
        ret = TEST_int_eq(X509_verify_cert(ctx), 0)
            && TEST_int_eq(X509_STORE_CTX_get_error(ctx),
                X509_V_ERR_CERT_REVOKED)
            && TEST_int_eq(X509_STORE_CTX_get_upki_status(ctx, NULL),
                X509_UPKI_REVOKED);
    }

end:
    X509_STORE_CTX_free(ctx);
    X509_STORE_free(store);
    X509_free(issuer);
    X509_free(ee);
    OSSL_PROVIDER_unload(nullprov);
    OSSL_LIB_CTX_free(libctx);
    return ret;
}

/* The cache named here holds the certificate revoked */
static int test_upki_own_libctx_finds_revoked(void)
{
    return upki_verify_without_signatures(0);
}

/*
 * And a chain whose signatures did not hold is not given to the UPKI
 * library even though they were waived, as the library states that the
 * caller verified the chain before the call.
 */
static int test_upki_waived_signature_is_not_checked(void)
{
    return upki_verify_without_signatures(1);
}

/*
 * Building our own chain is not verifying a peer, so the UPKI library
 * is not asked about it even where the store says to make the check.
 *
 * The default library context is used, as the recipe points OPENSSL_CONF
 * at a configuration naming a cache that holds the certificate revoked:
 * a check would reject the chain and fail the call.
 */
static int test_upki_own_chain_is_not_checked(void)
{
    X509 *ee = NULL, *issuer = NULL;
    SSL_CTX *sctx = NULL;
    X509_STORE *store;
    int ret = 0;

    if (!TEST_ptr(ee = load_cert_pem(revoked_ee, NULL))
        || !TEST_ptr(issuer = load_cert_pem(revoked_issuer, NULL))
        || !TEST_ptr(sctx = SSL_CTX_new(TLS_method()))
        || !TEST_true(SSL_CTX_use_certificate(sctx, ee))
        || !TEST_ptr(store = SSL_CTX_get_cert_store(sctx))
        || !TEST_true(X509_STORE_add_cert(store, issuer)))
        goto end;

    /* even asked for explicitly, which is more than a purpose would do */
    X509_VERIFY_PARAM_set_upki_check(X509_STORE_get0_param(store), 1);

    ret = TEST_int_gt(SSL_CTX_build_cert_chain(sctx,
                          SSL_BUILD_CHAIN_FLAG_UNTRUSTED
                              | SSL_BUILD_CHAIN_FLAG_NO_ROOT),
        0);

end:
    SSL_CTX_free(sctx);
    X509_free(issuer);
    X509_free(ee);
    return ret;
}

int setup_tests(void)
{
    if (!TEST_ptr(good_cnf = test_get_argument(0))
        || !TEST_ptr(toml = test_get_argument(1))
        || !TEST_ptr(revoked_ee = test_get_argument(2))
        || !TEST_ptr(revoked_issuer = test_get_argument(3))
        || !TEST_ptr(empty_toml = test_get_argument(4))
        || !TEST_ptr(revoked_toml = test_get_argument(5))
        || !TEST_ptr(appearing_toml = test_get_argument(6))
        || !TEST_ptr(appearing_dir = test_get_argument(7))
        || !TEST_ptr(populated_dir = test_get_argument(8)))
        return 0;

    ADD_TEST(test_upki_defaults);
    ADD_TEST(test_upki_section_loaded);
    ADD_ALL_TESTS(test_upki_bad_section, 7);
    ADD_TEST(test_upki_set1_config);
    ADD_TEST(test_upki_survives_replaced_check_revocation);
    ADD_ALL_TESTS(test_upki_retry, 3);
    ADD_TEST(test_upki_data_that_appears_is_found);
    ADD_TEST(test_upki_answer_leaves_no_hold_off);
    ADD_TEST(test_upki_dane_chain_is_checked);
    ADD_TEST(test_upki_dane_ee_is_not_checked);
    ADD_TEST(test_upki_revoked_replaces_depth_0_success);
    ADD_TEST(test_upki_waived_revocation_adds_no_event);
    ADD_TEST(test_upki_replaced_verify_is_not_checked);
    ADD_TEST(test_upki_own_libctx_finds_revoked);
    ADD_TEST(test_upki_waived_signature_is_not_checked);
    ADD_TEST(test_upki_own_chain_is_not_checked);
    return 1;
}
