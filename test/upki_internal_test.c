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
#include <openssl/ssl.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/x509_vfy.h>
#include <openssl/x509v3.h>
#include "internal/upki.h"
#include "testutil.h"

static char *good_cnf = NULL;
static char *bad_cnf = NULL;
static char *badpath_cnf = NULL;
static char *badactivate_cnf = NULL;
static char *toml = NULL;
static char *revoked_ee = NULL;
static char *revoked_issuer = NULL;
static char *broken_toml = NULL;
static char *empty_toml = NULL;
static char *off_cnf = NULL;
static char *badpath_off_cnf = NULL;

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

/*
 * Verify a chain the revocation data holds revoked against a library
 * context configured with activate = no.  @decide asks for the
 * check, -1 leaving the parameter alone and 1 asking for the check.
 */
static int upki_verify_deactivated(int decide, int expected_err)
{
    OSSL_LIB_CTX *libctx = NULL;
    X509 *ee = NULL, *issuer = NULL;
    X509_STORE *store = NULL;
    X509_STORE_CTX *ctx = NULL;
    int ret = 0;

    if (!TEST_ptr(libctx = OSSL_LIB_CTX_new())
        || !TEST_int_eq(OSSL_LIB_CTX_load_config(libctx, off_cnf), 1)
        || !TEST_false(ossl_upki_get_activate(libctx))
        || !TEST_ptr(ee = load_cert_pem(revoked_ee, libctx))
        || !TEST_ptr(issuer = load_cert_pem(revoked_issuer, libctx))
        || !TEST_ptr(store = X509_STORE_new())
        || !TEST_true(X509_STORE_add_cert(store, issuer))
        || !TEST_ptr(ctx = X509_STORE_CTX_new_ex(libctx, NULL))
        || !TEST_true(X509_STORE_CTX_init(ctx, store, ee, NULL))
        || !TEST_true(X509_STORE_CTX_set_purpose(ctx, X509_PURPOSE_SSL_SERVER)))
        goto end;

    if (decide >= 0)
        X509_VERIFY_PARAM_set_upki_check(X509_STORE_CTX_get0_param(ctx), 1);

    ret = TEST_int_eq(X509_verify_cert(ctx), expected_err == X509_V_OK)
        && TEST_int_eq(X509_STORE_CTX_get_error(ctx), expected_err);

end:
    X509_STORE_CTX_free(ctx);
    X509_STORE_free(store);
    X509_free(issuer);
    X509_free(ee);
    OSSL_LIB_CTX_free(libctx);
    return ret;
}

/* activate = no leaves a revoked certificate unchecked */
static int test_upki_deactivated_skips_check(void)
{
    return upki_verify_deactivated(-1, X509_V_OK);
}

/* Asking for the check explicitly wins over the setting */
static int test_upki_flag_overrides_deactivated(void)
{
    return upki_verify_deactivated(1, X509_V_ERR_CERT_REVOKED);
}

/*
 * Verify a chain the revocation data holds revoked with
 * the check turned off, through a parameter that is applied to
 * the store rather than being the one the verification ends up using, as
 * the commands do with the parameter they build from their options.
 *
 * The default library context is used, as the recipe points OPENSSL_CONF
 * at a configuration naming a cache that holds the certificate revoked.
 */
static int upki_verify_cleared(int through_store)
{
    X509 *ee = NULL, *issuer = NULL;
    X509_STORE *store = NULL;
    X509_STORE_CTX *ctx = NULL;
    X509_VERIFY_PARAM *vpm = NULL;
    int ret = 0;

    if (!TEST_ptr(ee = load_cert_pem(revoked_ee, NULL))
        || !TEST_ptr(issuer = load_cert_pem(revoked_issuer, NULL))
        || !TEST_ptr(store = X509_STORE_new())
        || !TEST_true(X509_STORE_add_cert(store, issuer))
        || !TEST_ptr(ctx = X509_STORE_CTX_new()))
        goto end;

    if (through_store) {
        if (!TEST_ptr(vpm = X509_VERIFY_PARAM_new()))
            goto end;
        X509_VERIFY_PARAM_set_upki_check(vpm, 0);
        if (!TEST_true(X509_STORE_set1_param(store, vpm)))
            goto end;
    }

    if (!TEST_true(X509_STORE_CTX_init(ctx, store, ee, NULL))
        || !TEST_true(X509_STORE_CTX_set_purpose(ctx, X509_PURPOSE_SSL_SERVER)))
        goto end;

    if (!through_store)
        X509_VERIFY_PARAM_set_upki_check(X509_STORE_CTX_get0_param(ctx), 0);

    ret = TEST_int_eq(X509_verify_cert(ctx), 1)
        && TEST_int_eq(X509_STORE_CTX_get_error(ctx), X509_V_OK);

end:
    X509_VERIFY_PARAM_free(vpm);
    X509_STORE_CTX_free(ctx);
    X509_STORE_free(store);
    X509_free(issuer);
    X509_free(ee);
    return ret;
}

/*
 * A blanket X509_VERIFY_PARAM_clear_flags() followed by a restore with
 * X509_VERIFY_PARAM_set_flags(), is the save/clear/restore idiom
 * apps/cmp.c uses around SSL_CTX_build_cert_chain().  It must leave the
 * check as it was.
 */
static int test_upki_survives_flag_save_restore(void)
{
    X509 *ee = NULL, *issuer = NULL;
    X509_STORE *store = NULL;
    X509_STORE_CTX *ctx = NULL;
    X509_VERIFY_PARAM *vpm;
    unsigned long bak_flags;
    int ret = 0;

    if (!TEST_ptr(ee = load_cert_pem(revoked_ee, NULL))
        || !TEST_ptr(issuer = load_cert_pem(revoked_issuer, NULL))
        || !TEST_ptr(store = X509_STORE_new())
        || !TEST_true(X509_STORE_add_cert(store, issuer))
        || !TEST_ptr(vpm = X509_STORE_get0_param(store)))
        goto end;

    bak_flags = X509_VERIFY_PARAM_get_flags(vpm);
    X509_VERIFY_PARAM_clear_flags(vpm,
        ~(X509_V_FLAG_USE_CHECK_TIME | X509_V_FLAG_NO_CHECK_TIME
            | X509_V_FLAG_PARTIAL_CHAIN | X509_V_FLAG_POLICY_CHECK));
    X509_VERIFY_PARAM_set_flags(vpm, bak_flags);

    if (!TEST_ptr(ctx = X509_STORE_CTX_new())
        || !TEST_true(X509_STORE_CTX_init(ctx, store, ee, NULL))
        || !TEST_true(X509_STORE_CTX_set_purpose(ctx, X509_PURPOSE_SSL_SERVER)))
        goto end;

    ret = TEST_int_eq(X509_verify_cert(ctx), 0)
        && TEST_int_eq(X509_STORE_CTX_get_error(ctx), X509_V_ERR_CERT_REVOKED);

end:
    X509_STORE_CTX_free(ctx);
    X509_STORE_free(store);
    X509_free(issuer);
    X509_free(ee);
    return ret;
}

/* Clearing the flag on the parameter the verification uses turns it off */
static int test_upki_cleared_on_ctx(void)
{
    return upki_verify_cleared(0);
}

/* And so does clearing it on a parameter applied to the store */
static int test_upki_cleared_through_store(void)
{
    return upki_verify_cleared(1);
}

/* A configuration file that cannot be loaded is an error */
static int test_upki_unloadable_config(void)
{
    OSSL_LIB_CTX *libctx = NULL;
    char *path = NULL;
    int ret;

    ret = TEST_ptr(libctx = OSSL_LIB_CTX_new())
        && TEST_int_eq(OSSL_LIB_CTX_load_config(libctx, badpath_cnf), 0)
        /* and is not quietly replaced by whatever libupki would find */
        && TEST_false(ossl_upki_has_config(libctx))
        && TEST_true(ossl_upki_config_failed(libctx))
        && TEST_ptr_null(path = ossl_upki_get1_config_path(libctx));

    ERR_clear_error();
    OPENSSL_free(path);
    OSSL_LIB_CTX_free(libctx);
    return ret;
}

/*
 * A section that fails leaves the library context as it was, including
 * the activate setting it also named.
 */
static int test_upki_failed_section_changes_nothing(void)
{
    OSSL_LIB_CTX *libctx = NULL;
    char *path = NULL;
    int ret;

    ret = TEST_ptr(libctx = OSSL_LIB_CTX_new())
        && TEST_int_eq(OSSL_LIB_CTX_load_config(libctx, badpath_off_cnf), 0)
        /* the activate = no of the failed section was not applied */
        && TEST_true(ossl_upki_get_activate(libctx))
        && TEST_false(ossl_upki_has_config(libctx))
        && TEST_true(ossl_upki_config_failed(libctx))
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

static int noop_check_revocation(X509_STORE_CTX *ctx)
{
    return 1;
}

/*
 * The UPKI check is a step of the verification in its own right, so an
 * application that replaces the revocation checking function with
 * X509_STORE_set_check_revocation() still gets it.
 *
 * The default library context is used, as the recipe points OPENSSL_CONF
 * at a configuration naming a cache that holds the end entity
 * certificate revoked.
 */
static int upki_verify_revoked(int replace_check_revocation)
{
    X509 *ee = NULL, *issuer = NULL;
    X509_STORE *store = NULL;
    X509_STORE_CTX *ctx = NULL;
    int ret = 0;

    if (!TEST_ptr(ee = load_cert_pem(revoked_ee, NULL))
        || !TEST_ptr(issuer = load_cert_pem(revoked_issuer, NULL))
        || !TEST_ptr(store = X509_STORE_new())
        || !TEST_true(X509_STORE_add_cert(store, issuer))
        || !TEST_ptr(ctx = X509_STORE_CTX_new()))
        goto end;

    if (replace_check_revocation)
        X509_STORE_set_check_revocation(store, noop_check_revocation);

    if (!TEST_true(X509_STORE_CTX_init(ctx, store, ee, NULL)))
        goto end;
    if (!TEST_true(X509_STORE_CTX_set_purpose(ctx, X509_PURPOSE_SSL_SERVER)))
        goto end;

    ret = TEST_int_eq(X509_verify_cert(ctx), 0)
        && TEST_int_eq(X509_STORE_CTX_get_error(ctx), X509_V_ERR_CERT_REVOKED);

end:
    X509_STORE_CTX_free(ctx);
    X509_STORE_free(store);
    X509_free(issuer);
    X509_free(ee);
    return ret;
}

/* A certificate the revocation data covers is rejected as revoked */
static int test_upki_revoked_is_rejected(void)
{
    return upki_verify_revoked(0);
}

/*
 * And still is when the application has replaced the revocation checking
 * function, which the UPKI check is not part of.
 */
static int test_upki_survives_replaced_check_revocation(void)
{
    return upki_verify_revoked(1);
}

static int advisory_seen;
static int advisory_fatal;

static int record_advisory(int ok, X509_STORE_CTX *ctx)
{
    if (ok && X509_STORE_CTX_get_error(ctx) == X509_V_ERR_UPKI_CHECK_FAILED) {
        advisory_seen++;
        return !advisory_fatal;
    }
    return ok;
}

/*
 * Verify the chain against a UPKI configuration whose cache cannot be
 * read, with a verification callback that records being told about it.
 */
static int upki_verify_with_broken_cache(void)
{
    OSSL_LIB_CTX *libctx = NULL;
    X509 *ee = NULL, *issuer = NULL;
    X509_STORE *store = NULL;
    X509_STORE_CTX *ctx = NULL;
    int ret = -1;

    advisory_seen = 0;
    if (!TEST_ptr(libctx = OSSL_LIB_CTX_new())
        || !TEST_true(ossl_upki_set1_config(libctx, broken_toml))
        || !TEST_ptr(ee = load_cert_pem(revoked_ee, libctx))
        || !TEST_ptr(issuer = load_cert_pem(revoked_issuer, libctx))
        || !TEST_ptr(store = X509_STORE_new())
        || !TEST_true(X509_STORE_add_cert(store, issuer))
        || !TEST_ptr(ctx = X509_STORE_CTX_new_ex(libctx, NULL))
        || !TEST_true(X509_STORE_CTX_init(ctx, store, ee, NULL))
        || !TEST_true(X509_STORE_CTX_set_purpose(ctx,
            X509_PURPOSE_SSL_SERVER)))
        goto end;

    X509_STORE_CTX_set_verify_cb(ctx, record_advisory);
    ret = X509_verify_cert(ctx);
    if (ret > 0 && !TEST_int_eq(X509_STORE_CTX_get_error(ctx), X509_V_OK))
        ret = -1;
    else if (ret <= 0
        && !TEST_int_eq(X509_STORE_CTX_get_error(ctx),
            X509_V_ERR_UPKI_CHECK_FAILED))
        ret = -1;

end:
    X509_STORE_CTX_free(ctx);
    X509_STORE_free(store);
    X509_free(issuer);
    X509_free(ee);
    OSSL_LIB_CTX_free(libctx);
    return ret;
}

/*
 * A cache that holds no revocation data is an installation that has yet
 * to fetch any, not a check that went wrong, so nothing is reported.
 */
static int test_upki_empty_cache_is_quiet(void)
{
    OSSL_LIB_CTX *libctx = NULL;
    X509 *ee = NULL, *issuer = NULL;
    X509_STORE *store = NULL;
    X509_STORE_CTX *ctx = NULL;
    int ret = 0;

    advisory_seen = 0;
    advisory_fatal = 0;
    if (!TEST_ptr(libctx = OSSL_LIB_CTX_new())
        || !TEST_true(ossl_upki_set1_config(libctx, empty_toml))
        || !TEST_ptr(ee = load_cert_pem(revoked_ee, libctx))
        || !TEST_ptr(issuer = load_cert_pem(revoked_issuer, libctx))
        || !TEST_ptr(store = X509_STORE_new())
        || !TEST_true(X509_STORE_add_cert(store, issuer))
        || !TEST_ptr(ctx = X509_STORE_CTX_new_ex(libctx, NULL))
        || !TEST_true(X509_STORE_CTX_init(ctx, store, ee, NULL))
        || !TEST_true(X509_STORE_CTX_set_purpose(ctx, X509_PURPOSE_SSL_SERVER)))
        goto end;

    X509_STORE_CTX_set_verify_cb(ctx, record_advisory);

    ret = TEST_int_eq(X509_verify_cert(ctx), 1)
        && TEST_int_eq(advisory_seen, 0);

end:
    X509_STORE_CTX_free(ctx);
    X509_STORE_free(store);
    X509_free(issuer);
    X509_free(ee);
    OSSL_LIB_CTX_free(libctx);
    return ret;
}

/*
 * The callback sees the advisory as the last event of the verification,
 * after the chain's own certificates, and is told which certificate it
 * is about: the UPKI check runs once the signatures hold, so an
 * application that acts on the end entity certificate at ok = 1 is not
 * called about it before the chain has been verified.
 */
#define SEQ_MAX 16
static int seq_depth[SEQ_MAX];
static int seq_n;
static int seq_advisory_at = -1;
static X509 *seq_advisory_cert;
static X509 *seq_advisory_issuer;

static int record_sequence(int ok, X509_STORE_CTX *ctx)
{
    if (seq_n < SEQ_MAX)
        seq_depth[seq_n] = X509_STORE_CTX_get_error_depth(ctx);
    if (ok && X509_STORE_CTX_get_error(ctx) == X509_V_ERR_UPKI_CHECK_FAILED) {
        seq_advisory_at = seq_n;
        seq_advisory_cert = X509_STORE_CTX_get_current_cert(ctx);
        seq_advisory_issuer = X509_STORE_CTX_get0_current_issuer(ctx);
    }
    seq_n++;
    return ok;
}

static int noop_verify(X509_STORE_CTX *ctx)
{
    return 1;
}

static int upki_advisory_context(int replace_verify)
{
    OSSL_LIB_CTX *libctx = NULL;
    X509 *ee = NULL, *issuer = NULL;
    X509_STORE *store = NULL;
    X509_STORE_CTX *ctx = NULL;
    int ret = 0;

    seq_n = 0;
    seq_advisory_at = -1;
    seq_advisory_cert = NULL;
    seq_advisory_issuer = NULL;

    if (!TEST_ptr(libctx = OSSL_LIB_CTX_new())
        || !TEST_true(ossl_upki_set1_config(libctx, broken_toml))
        || !TEST_ptr(ee = load_cert_pem(revoked_ee, libctx))
        || !TEST_ptr(issuer = load_cert_pem(revoked_issuer, libctx))
        || !TEST_ptr(store = X509_STORE_new())
        || !TEST_true(X509_STORE_add_cert(store, issuer))
        || !TEST_ptr(ctx = X509_STORE_CTX_new_ex(libctx, NULL)))
        goto end;

    /*
     * A chain verification function of the application's own does not
     * have to leave the current certificate and issuer set, so the UPKI
     * step establishes them itself.
     */
    if (replace_verify)
        X509_STORE_set_verify(store, noop_verify);

    if (!TEST_true(X509_STORE_CTX_init(ctx, store, ee, NULL))
        || !TEST_true(X509_STORE_CTX_set_purpose(ctx, X509_PURPOSE_SSL_SERVER)))
        goto end;

    X509_STORE_CTX_set_verify_cb(ctx, record_sequence);

    if (!TEST_int_eq(X509_verify_cert(ctx), 1)
        /* the advisory happened, and was the last event */
        || !TEST_int_ge(seq_advisory_at, 0)
        || !TEST_int_eq(seq_advisory_at, seq_n - 1)
        /* the end entity certificate's own event came before it */
        || (!replace_verify
            && (!TEST_int_ge(seq_n, 2) || !TEST_int_eq(seq_depth[seq_n - 2], 0)))
        /* and the callback was told what the advisory is about */
        || !TEST_int_eq(seq_depth[seq_advisory_at], 0)
        || !TEST_ptr_eq(seq_advisory_cert, ee)
        || !TEST_ptr(seq_advisory_issuer)
        || !TEST_int_eq(X509_cmp(seq_advisory_issuer, issuer), 0)
        /* accepting it leaves nothing of it behind */
        || !TEST_int_eq(X509_STORE_CTX_get_error(ctx), X509_V_OK))
        goto end;

    ret = 1;

end:
    X509_STORE_CTX_free(ctx);
    X509_STORE_free(store);
    X509_free(issuer);
    X509_free(ee);
    OSSL_LIB_CTX_free(libctx);
    return ret;
}

static int test_upki_advisory_callback_context(void)
{
    return upki_advisory_context(0);
}

/* And the step sets them even when the chain verification was replaced */
static int test_upki_advisory_context_replaced_verify(void)
{
    return upki_advisory_context(1);
}

/*
 * Building our own chain is not verifying a peer, so the UPKI library
 * is not asked about it even where the store says to make the check.
 * The cache here cannot be read, so a check would report an advisory.
 */
static int test_upki_own_chain_is_not_checked(void)
{
    OSSL_LIB_CTX *libctx = NULL;
    X509 *ee = NULL, *issuer = NULL;
    SSL_CTX *sctx = NULL;
    X509_STORE *store;
    int ret = 0;

    advisory_seen = 0;
    advisory_fatal = 0;
    if (!TEST_ptr(libctx = OSSL_LIB_CTX_new())
        || !TEST_true(ossl_upki_set1_config(libctx, broken_toml))
        || !TEST_ptr(ee = load_cert_pem(revoked_ee, libctx))
        || !TEST_ptr(issuer = load_cert_pem(revoked_issuer, libctx))
        || !TEST_ptr(sctx = SSL_CTX_new_ex(libctx, NULL, TLS_method()))
        || !TEST_true(SSL_CTX_use_certificate(sctx, ee))
        || !TEST_ptr(store = SSL_CTX_get_cert_store(sctx))
        || !TEST_true(X509_STORE_add_cert(store, issuer)))
        goto end;

    /* even asked for explicitly, which is more than a purpose would do */
    X509_VERIFY_PARAM_set_upki_check(X509_STORE_get0_param(store), 1);
    X509_STORE_set_verify_cb(store, record_advisory);

    if (!TEST_int_gt(SSL_CTX_build_cert_chain(sctx,
                         SSL_BUILD_CHAIN_FLAG_UNTRUSTED | SSL_BUILD_CHAIN_FLAG_NO_ROOT),
            0))
        goto end;

    ret = TEST_int_eq(advisory_seen, 0);

end:
    SSL_CTX_free(sctx);
    X509_free(issuer);
    X509_free(ee);
    OSSL_LIB_CTX_free(libctx);
    return ret;
}

/* Having no answer is told to the callback and is not fatal by itself */
static int test_upki_no_answer_is_advisory(void)
{
    advisory_fatal = 0;

    return TEST_int_eq(upki_verify_with_broken_cache(), 1)
        && TEST_int_eq(advisory_seen, 1);
}

/* A callback that refuses makes it fatal */
static int test_upki_no_answer_callback_may_refuse(void)
{
    int ret;

    advisory_fatal = 1;
    ret = TEST_int_eq(upki_verify_with_broken_cache(), 0)
        && TEST_int_eq(advisory_seen, 1);
    advisory_fatal = 0;
    return ret;
}

/*
 * A configuration file the UPKI library finds for itself and refuses is
 * reported to the verification callback rather than quietly turning the
 * check off.  The recipe runs this on its own, with the places the UPKI
 * library searches pointed at a configuration it will not load.
 */
static int test_upki_broken_search_is_reported(void)
{
    X509 *ee = NULL, *issuer = NULL;
    X509_STORE *store = NULL;
    X509_STORE_CTX *ctx = NULL;
    int ret = 0;

    advisory_seen = 0;
    advisory_fatal = 0;
    if (!TEST_false(ossl_upki_has_config(NULL))
        || !TEST_true(ossl_upki_config_failed(NULL))
        || !TEST_ptr(ee = load_cert_pem(revoked_ee, NULL))
        || !TEST_ptr(issuer = load_cert_pem(revoked_issuer, NULL))
        || !TEST_ptr(store = X509_STORE_new())
        || !TEST_true(X509_STORE_add_cert(store, issuer))
        || !TEST_ptr(ctx = X509_STORE_CTX_new())
        || !TEST_true(X509_STORE_CTX_init(ctx, store, ee, NULL))
        || !TEST_true(X509_STORE_CTX_set_purpose(ctx, X509_PURPOSE_SSL_SERVER)))
        goto end;

    X509_STORE_CTX_set_verify_cb(ctx, record_advisory);

    /* told about, and not fatal by itself */
    ret = TEST_int_eq(X509_verify_cert(ctx), 1)
        && TEST_int_eq(advisory_seen, 1);

end:
    X509_STORE_CTX_free(ctx);
    X509_STORE_free(store);
    X509_free(issuer);
    X509_free(ee);
    return ret;
}

int setup_tests(void)
{
    if (!TEST_ptr(good_cnf = test_get_argument(0))
        || !TEST_ptr(bad_cnf = test_get_argument(1))
        || !TEST_ptr(badpath_cnf = test_get_argument(2))
        || !TEST_ptr(badactivate_cnf = test_get_argument(3))
        || !TEST_ptr(toml = test_get_argument(4))
        || !TEST_ptr(revoked_ee = test_get_argument(5))
        || !TEST_ptr(revoked_issuer = test_get_argument(6))
        || !TEST_ptr(broken_toml = test_get_argument(7))
        || !TEST_ptr(empty_toml = test_get_argument(8))
        || !TEST_ptr(off_cnf = test_get_argument(9))
        || !TEST_ptr(badpath_off_cnf = test_get_argument(10)))
        return 0;

    /*
     * Run on its own, with the UPKI library's own search pointed at a
     * configuration file it will not load.
     */
    if (getenv("OSSL_TEST_UPKI_BROKEN_SEARCH") != NULL) {
        ADD_TEST(test_upki_broken_search_is_reported);
        return 1;
    }

    ADD_TEST(test_upki_revoked_is_rejected);
    ADD_TEST(test_upki_survives_replaced_check_revocation);
    ADD_TEST(test_upki_empty_cache_is_quiet);
    ADD_TEST(test_upki_advisory_callback_context);
    ADD_TEST(test_upki_advisory_context_replaced_verify);
    ADD_TEST(test_upki_own_chain_is_not_checked);
    ADD_TEST(test_upki_no_answer_is_advisory);
    ADD_TEST(test_upki_no_answer_callback_may_refuse);
    ADD_TEST(test_upki_default_without_section);
    ADD_TEST(test_upki_config_loaded);
    ADD_TEST(test_upki_config_is_per_libctx);
    ADD_TEST(test_upki_unknown_name);
    ADD_TEST(test_upki_bad_activate);
    ADD_TEST(test_upki_activate_defaults_on);
    ADD_TEST(test_upki_deactivated_skips_check);
    ADD_TEST(test_upki_flag_overrides_deactivated);
    ADD_TEST(test_upki_survives_flag_save_restore);
    ADD_TEST(test_upki_cleared_on_ctx);
    ADD_TEST(test_upki_cleared_through_store);
    ADD_TEST(test_upki_unloadable_config);
    ADD_TEST(test_upki_failed_section_changes_nothing);
    ADD_TEST(test_upki_default_config);
    ADD_TEST(test_upki_failed_set_keeps_config);
    return 1;
}
