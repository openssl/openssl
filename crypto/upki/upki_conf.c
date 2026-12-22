/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include <upki/upki.h>

#include <openssl/conf.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/trace.h>
#include "internal/conf.h"
#include "internal/cryptlib.h"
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
    /* The default the "activate" setting gives a verification */
    int activate;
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
 *
 * Returns NULL when there is nothing to be had, which is not an error.
 */
static struct upki_config *upki_search_config(void)
{
    struct upki_config *config = NULL;

    if (OPENSSL_issetugid())
        return NULL;
    if (upki_config_new(NULL, &config) != UPKI_OK)
        return NULL;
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

    if (!CRYPTO_THREAD_read_lock(upki->lock))
        return 0;
    if (upki->searched)
        return 1;
    CRYPTO_THREAD_unlock(upki->lock);

    config = upki_search_config();

    if (!CRYPTO_THREAD_write_lock(upki->lock)) {
        upki_config_free(config);
        return 0;
    }
    /* Another thread may have got here first. */
    if (upki->searched) {
        upki_config_free(config);
    } else {
        upki->searched = 1;
        if (upki->config == NULL)
            upki->config = config;
        else
            upki_config_free(config);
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

    if (upki == NULL)
        return 0;

    if (path == NULL) {
        /*
         * No path is a request for whatever the UPKI library finds for
         * itself, which is a search and may come to nothing.
         */
        config = upki_search_config();
    } else {
        if ((tmp = OPENSSL_strdup(path)) == NULL)
            return 0;

        res = upki_config_new(path, &config);
        if (res != UPKI_OK) {
            ERR_raise_data(ERR_LIB_CRYPTO, CRYPTO_R_UPKI_CONFIG_FAILURE,
                "path=%s, upki_result=%d", path, (int)res);
            OPENSSL_free(tmp);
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

static int upki_set_activate(OSSL_LIB_CTX *libctx, int activate)
{
    UPKI_GLOBAL *upki = upki_get_global(libctx);

    if (upki == NULL)
        return 0;

    if (!CRYPTO_THREAD_write_lock(upki->lock))
        return 0;
    upki->activate = activate;
    CRYPTO_THREAD_unlock(upki->lock);
    return 1;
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
        } else {
            ERR_raise_data(ERR_LIB_CRYPTO,
                CRYPTO_R_UNKNOWN_NAME_IN_UPKI_SECTION,
                "name=%s, value=%s", cval->name, cval->value);
            return 0;
        }
    }

    if (!upki_set_activate(libctx, activate))
        return 0;

    /*
     * A path is loaded whether or not UPKI is activated here, so that a
     * verification that asks for the check with
     * X509_VERIFY_PARAM_set_upki_check() has the configuration file the
     * section named for it.
     */
    if (path != NULL)
        return ossl_upki_set1_config(libctx, path);

    return 1;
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
