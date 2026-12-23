/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include <errno.h>
#include <stdlib.h>

#include <upki/upki.h>

#include <openssl/conf.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/trace.h>
#include "internal/conf.h"
#include "internal/cryptlib.h"
#include "internal/time.h"
#include "internal/upki.h"
#include "crypto/context.h"

/*
 * Per library context UPKI configuration, holding the parsed result of a
 * UPKI configuration file and the path it was read from.
 */
typedef struct upki_global_st {
    CRYPTO_RWLOCK *lock;
    char *config_path;
    struct upki_config *config;
    /* Whether the configuration the UPKI library finds itself was sought */
    int searched;
    /* Whether that search found a configuration it would not load */
    int search_failed;
    /* The default the "activate" setting gives a verification */
    int activate;
    /* The "retry" setting, in seconds; 0 forbids the retry */
    int retry;
    /*
     * When the UPKI library may be asked again, after it answered that
     * it has no revocation data to answer from.  Zero while there is
     * nothing to hold off, and infinite once "retry" of 0 has stopped
     * the probe for good.
     */
    OSSL_TIME retry_at;
} UPKI_GLOBAL;

void *ossl_upki_ctx_new(OSSL_LIB_CTX *libctx)
{
    UPKI_GLOBAL *upki = OPENSSL_zalloc(sizeof(*upki));

    if (upki == NULL)
        return NULL;

    if ((upki->lock = CRYPTO_THREAD_lock_new()) == NULL) {
        OPENSSL_free(upki);
        return NULL;
    }
    /*
     * When the build supports UPKI, it is on by default until switched
     * off deliberately.
     */
    upki->activate = 1;
    upki->retry = OSSL_UPKI_DEFAULT_RETRY;
    return upki;
}

void ossl_upki_ctx_free(void *vupki)
{
    UPKI_GLOBAL *upki = vupki;

    if (upki == NULL)
        return;

    upki_config_free(upki->config);
    OPENSSL_free(upki->config_path);
    CRYPTO_THREAD_lock_free(upki->lock);
    OPENSSL_free(upki);
}

static UPKI_GLOBAL *upki_get_global(OSSL_LIB_CTX *libctx)
{
    return ossl_lib_ctx_get_data(libctx, OSSL_LIB_CTX_UPKI_INDEX);
}

/*
 * Let the UPKI library look for a configuration of its own.
 *
 * It consults $HOME and the XDG environment variables to find one, which
 * set-user-ID and set-group-ID programs must not act on, so they are
 * given none.  Every search goes through here, so that the check is not
 * left out of one of them.
 */
static struct upki_config *upki_search_config(int *failed)
{
    struct upki_config *config = NULL;

    if (OPENSSL_issetugid())
        return NULL;
    if (upki_config_new(NULL, &config) != UPKI_OK) {
        *failed = 1;
        return NULL;
    }
    return config;
}

/*
 * Take the read lock, having let the UPKI library look for a
 * configuration of its own if that has not been done and nothing else
 * has been configured.
 *
 * Returns 1 holding the read lock, 0 holding no lock.  A configuration
 * that cannot be loaded is not reported and is not looked for again: the
 * library context is left without one, as it is for a program that has
 * no UPKI configuration at all.
 */
static int upki_read_lock_configured(UPKI_GLOBAL *upki)
{
    struct upki_config *config = NULL;
    int failed = 0;

    if (!CRYPTO_THREAD_read_lock(upki->lock))
        return 0;
    if (upki->searched)
        return 1;
    CRYPTO_THREAD_unlock(upki->lock);

    config = upki_search_config(&failed);

    if (!CRYPTO_THREAD_write_lock(upki->lock)) {
        upki_config_free(config);
        return 0;
    }
    /* Another thread may have got here first. */
    if (upki->searched) {
        upki_config_free(config);
    } else {
        upki->searched = 1;
        if (upki->config == NULL) {
            upki->config = config;
            upki->search_failed = failed;
        } else {
            upki_config_free(config);
        }
    }
    CRYPTO_THREAD_unlock(upki->lock);

    return CRYPTO_THREAD_read_lock(upki->lock);
}

int ossl_upki_set1_config(OSSL_LIB_CTX *libctx, const char *path)
{
    UPKI_GLOBAL *upki = upki_get_global(libctx);
    struct upki_config *config = NULL;
    char *tmp = NULL;
    enum upki_result res;
    int failed = 0;

    if (upki == NULL)
        return 0;

    if (path == NULL) {
        /* Use UPKI library defaults */
        config = upki_search_config(&failed);
    } else {
        if ((tmp = OPENSSL_strdup(path)) == NULL)
            return 0;

        res = upki_config_new(path, &config);
        if (res != UPKI_OK) {
            ERR_raise_data(ERR_LIB_CRYPTO, CRYPTO_R_UPKI_CONFIG_FAILURE,
                "path=%s, upki_result=%d", path, (int)res);
            OPENSSL_free(tmp);

            if (CRYPTO_THREAD_write_lock(upki->lock)) {
                if (upki->config == NULL) {
                    upki->searched = 1;
                    upki->search_failed = 1;
                }
                CRYPTO_THREAD_unlock(upki->lock);
            }
            return 0;
        }
    }

    if (!CRYPTO_THREAD_write_lock(upki->lock)) {
        upki_config_free(config);
        OPENSSL_free(tmp);
        return 0;
    }
    upki_config_free(upki->config);
    upki->config = config;
    OPENSSL_free(upki->config_path);
    upki->config_path = tmp;
    /* Searching again would not add anything, whatever happened here. */
    upki->searched = 1;
    upki->search_failed = failed;
    /* Another configuration may name another cache, so probe again. */
    upki->retry_at = ossl_time_zero();
    CRYPTO_THREAD_unlock(upki->lock);
    return 1;
}

int ossl_upki_has_config(OSSL_LIB_CTX *libctx)
{
    UPKI_GLOBAL *upki = upki_get_global(libctx);
    int ret;

    if (upki == NULL || !upki_read_lock_configured(upki))
        return 0;
    ret = upki->config != NULL;
    CRYPTO_THREAD_unlock(upki->lock);
    return ret;
}

int ossl_upki_get_activate(OSSL_LIB_CTX *libctx)
{
    UPKI_GLOBAL *upki = upki_get_global(libctx);
    int ret;

    if (upki == NULL)
        return 0;

    if (!CRYPTO_THREAD_read_lock(upki->lock))
        return 0;
    ret = upki->activate;
    CRYPTO_THREAD_unlock(upki->lock);
    return ret;
}

int ossl_upki_get_retry(OSSL_LIB_CTX *libctx)
{
    UPKI_GLOBAL *upki = upki_get_global(libctx);
    int ret;

    if (upki == NULL)
        return 0;

    if (!CRYPTO_THREAD_read_lock(upki->lock))
        return 0;
    ret = upki->retry;
    CRYPTO_THREAD_unlock(upki->lock);
    return ret;
}

/*
 * Apply the settings a UPKI section gave, as a whole: a section that
 * omits a name gives it its default again.
 */
static int upki_apply_settings(OSSL_LIB_CTX *libctx, int activate, int retry)
{
    UPKI_GLOBAL *upki = upki_get_global(libctx);

    if (upki == NULL)
        return 0;

    if (!CRYPTO_THREAD_write_lock(upki->lock))
        return 0;
    upki->activate = activate;
    upki->retry = retry;
    upki->retry_at = ossl_time_zero();
    CRYPTO_THREAD_unlock(upki->lock);
    return 1;
}

int ossl_upki_config_failed(OSSL_LIB_CTX *libctx)
{
    UPKI_GLOBAL *upki = upki_get_global(libctx);
    int ret;

    if (upki == NULL || !upki_read_lock_configured(upki))
        return 0;
    ret = upki->config == NULL && upki->search_failed;
    CRYPTO_THREAD_unlock(upki->lock);
    return ret;
}

/*
 * Whether the UPKI library may be asked, having answered before that it
 * has no revocation data to answer from.
 *
 * The caller holds a lock.
 */
static int upki_may_probe(const UPKI_GLOBAL *upki, OSSL_TIME now)
{
    OSSL_TIME left;

    if (ossl_time_is_zero(upki->retry_at))
        return 1; /* nothing has been held off */
    if (ossl_time_is_infinite(upki->retry_at))
        return 0; /* "retry" of 0 stopped the probe for good */
    if (ossl_time_compare(now, upki->retry_at) >= 0)
        return 1;

    left = ossl_time_subtract(upki->retry_at, now);
    return ossl_time_compare(left,
               ossl_seconds2time((uint64_t)upki->retry))
        > 0;
}

/*
 * Record whether the UPKI library had revocation data to answer from.
 */
static void upki_note_data(UPKI_GLOBAL *upki, int no_data)
{
    if (!CRYPTO_THREAD_write_lock(upki->lock))
        return;
    if (!no_data)
        upki->retry_at = ossl_time_zero();
    else if (upki->retry <= 0)
        upki->retry_at = ossl_time_infinite();
    else
        upki->retry_at = ossl_time_add(ossl_time_now(),
            ossl_seconds2time((uint64_t)upki->retry));
    CRYPTO_THREAD_unlock(upki->lock);
}

int ossl_upki_check_chain(OSSL_LIB_CTX *libctx, const unsigned char **ders,
    const size_t *lens, size_t n, int *upki_code)
{
    UPKI_GLOBAL *upki = upki_get_global(libctx);
    struct upki_certificate_der *certs;
    enum upki_result res;
    size_t i;
    int no_data = 0;
    int ret = X509_UPKI_UNAVAILABLE;

    if (upki_code != NULL)
        *upki_code = 0;

    if (upki == NULL || n < 2)
        return X509_UPKI_UNAVAILABLE;

    if ((certs = OPENSSL_malloc_array(n, sizeof(*certs))) == NULL)
        return X509_UPKI_UNAVAILABLE;
    for (i = 0; i < n; i++) {
        certs[i].data = ders[i];
        certs[i].len = lens[i];
    }

    /*
     * The read lock is held across the call: ossl_upki_set1_config() frees
     * the configuration it replaces.
     */
    if (!upki_read_lock_configured(upki)) {
        OPENSSL_free(certs);
        return X509_UPKI_UNAVAILABLE;
    }
    if (upki->config == NULL || !upki_may_probe(upki, ossl_time_now())) {
        /*
         * Nothing is called while the probe is held off, which is the
         * point of holding it off, so there is no result to report.
         */
        CRYPTO_THREAD_unlock(upki->lock);
        OPENSSL_free(certs);
        return X509_UPKI_UNAVAILABLE;
    }
    res = upki_check_revocation(upki->config, certs, n);
    CRYPTO_THREAD_unlock(upki->lock);
    OPENSSL_free(certs);

    if (upki_code != NULL)
        *upki_code = (int)res;

    /*
     * The results that are an answer about the certificate are named
     * because they are stable across UPKI releases, while the error
     * codes are added to, and a release that adds one reports it through
     * the single code UPKI_ERR_UNKNOWN.
     *
     * UPKI_ERR_REVOCATION_NO_ISSUER is one of the conditions the
     * specification gives for a certificate not being covered: the
     * issuer of the end entity certificate was not matched in the chain,
     * as happens when two issuer names are equal but their DER bytes
     * differ.
     *
     * Everything else is the data not having been consulted: a cache
     * that holds nothing yet, one that cannot be read, a chain the UPKI
     * library will not parse, or a failure of its own.
     * An application that wants to tell these apart has the result code itself.
     *
     * Of those, the ones that are the data rather than the chain hold
     * the next probe off.  A chain the UPKI library would not parse
     * says nothing about whether there is data for the chains that come
     * after it, and must not turn the check off for them.
     */
    switch (res) {
    case UPKI_OK:
    case UPKI_REVOCATION_NOT_REVOKED:
        ret = X509_UPKI_NOT_REVOKED;
        break;
    case UPKI_REVOCATION_REVOKED:
        ret = X509_UPKI_REVOKED;
        break;
    case UPKI_REVOCATION_NOT_COVERED:
    case UPKI_ERR_REVOCATION_NO_ISSUER:
        ret = X509_UPKI_NOT_COVERED;
        break;
    case UPKI_ERR_REVOCATION_NO_DATA:
    case UPKI_ERR_REVOCATION_INDEX_DECODE:
    case UPKI_ERR_REVOCATION_FILE_READ:
    case UPKI_ERR_REVOCATION_FILE_DECODE:
    case UPKI_ERR_NO_CACHE_DIR:
        no_data = 1;
        break;
    default:
        break;
    }
    upki_note_data(upki, no_data);
    return ret;
}

char *ossl_upki_get1_config_path(OSSL_LIB_CTX *libctx)
{
    UPKI_GLOBAL *upki = upki_get_global(libctx);
    char *ret = NULL;

    if (upki == NULL)
        return NULL;

    if (!CRYPTO_THREAD_read_lock(upki->lock))
        return NULL;
    if (upki->config_path != NULL)
        ret = OPENSSL_strdup(upki->config_path);
    CRYPTO_THREAD_unlock(upki->lock);
    return ret;
}

/*
 * Parse the "retry" setting: a count of seconds, with 0 saying that the
 * probe is not to be made again.
 *
 * Returns 1 on success, 0 if @value is not a count of seconds this can
 * hold.
 */
static int upki_parse_retry(const char *value, int *result)
{
    long seconds;
    char *end;

    if (value == NULL || *value == '\0')
        return 0;

    errno = 0;
    seconds = strtol(value, &end, 10);
    if (errno != 0 || *end != '\0' || end == value)
        return 0;
    /*
     * An interval is a wait and not a date, so a year is past any use
     * for one, and the bound keeps the arithmetic on it plain.
     */
    if (seconds < 0 || seconds > OSSL_UPKI_MAX_RETRY)
        return 0;

    *result = (int)seconds;
    return 1;
}

/*
 * Read the UPKI section.  A section that is absent leaves the library
 * context as it is, with UPKI activated and the configuration file the
 * UPKI library finds for itself, so a configuration file needs a
 * section only to say something other than that.
 */
static int upki_conf_init(CONF_IMODULE *md, const CONF *cnf)
{
    STACK_OF(CONF_VALUE) *elist;
    CONF_VALUE *cval;
    OSSL_LIB_CTX *libctx = NCONF_get0_libctx((CONF *)cnf);
    const char *path = NULL;
    int activate = 1;
    int retry = OSSL_UPKI_DEFAULT_RETRY;
    int i;

    OSSL_TRACE1(CONF, "Loading UPKI module: section %s\n",
        CONF_imodule_get_value(md));

    /* Value is a section containing the UPKI configuration */
    elist = NCONF_get_section(cnf, CONF_imodule_get_value(md));
    if (elist == NULL) {
        ERR_raise(ERR_LIB_CRYPTO, CRYPTO_R_UPKI_SECTION_ERROR);
        return 0;
    }

    for (i = 0; i < sk_CONF_VALUE_num(elist); i++) {
        cval = sk_CONF_VALUE_value(elist, i);
        if (OPENSSL_strcasecmp(cval->name, "config") == 0) {
            path = cval->value;
        } else if (OPENSSL_strcasecmp(cval->name, "activate") == 0) {
            if (!ossl_conf_parse_bool(cval->value, &activate)) {
                ERR_raise_data(ERR_LIB_CRYPTO, CRYPTO_R_INVALID_UPKI_ACTIVATE,
                    "activate=%s", cval->value);
                return 0;
            }
        } else if (OPENSSL_strcasecmp(cval->name, "retry") == 0) {
            if (!upki_parse_retry(cval->value, &retry)) {
                ERR_raise_data(ERR_LIB_CRYPTO, CRYPTO_R_INVALID_UPKI_RETRY,
                    "retry=%s", cval->value);
                return 0;
            }
        } else {
            ERR_raise_data(ERR_LIB_CRYPTO,
                CRYPTO_R_UNKNOWN_NAME_IN_UPKI_SECTION,
                "name=%s, value=%s", cval->name, cval->value);
            return 0;
        }
    }

    /*
     * A path is loaded whether or not UPKI is activated here, so that a
     * verification that asks for the check with
     * X509_VERIFY_PARAM_set_upki_check() has the configuration file the
     * section named for it.
     *
     * It is loaded before the activate setting is applied, so that a
     * section which fails leaves the library context as it was rather
     * than half read.
     */
    if (path != NULL && !ossl_upki_set1_config(libctx, path))
        return 0;

    return upki_apply_settings(libctx, activate, retry);
}

static void upki_conf_deinit(CONF_IMODULE *md)
{
    OSSL_TRACE(CONF, "Cleaned up UPKI\n");
}

void ossl_upki_add_conf_module(void)
{
    OSSL_TRACE(CONF, "Adding config module 'upki_section'\n");
    CONF_module_add("upki_section", upki_conf_init, upki_conf_deinit);
}
