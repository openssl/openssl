/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#if !defined(OSSL_INTERNAL_UPKI_H)
#define OSSL_INTERNAL_UPKI_H

#include <openssl/types.h>

#if !defined(OPENSSL_NO_UPKI)

struct upki_config;

/**
 * @brief Report whether UPKI checks are activated for @p libctx.
 *
 * This is the default the "activate" setting of the UPKI configuration
 * section gives a verification whose parameter says nothing with
 * X509_VERIFY_PARAM_set_upki_check().
 *
 * @param libctx the library context to read from
 * @returns 1 if UPKI checks are activated, 0 if not
 */
int ossl_upki_get_activate(OSSL_LIB_CTX *libctx);

/**
 * @brief Load a UPKI configuration file and give it to @p libctx.
 *
 * On failure the configuration of @p libctx is left unchanged.
 *
 * @param libctx the library context to configure
 * @param path the UPKI configuration file to load, or NULL to let libupki
 *             search for one itself
 * @returns 1 on success, 0 on failure
 */
int ossl_upki_set1_config(OSSL_LIB_CTX *libctx, const char *path);

/**
 * @brief Report whether @p libctx has a UPKI configuration.
 *
 * Lets the UPKI library look for a configuration of its own first, if
 * nothing has been configured and that search has not been made yet, so
 * the answer is false only once both have come to nothing.
 *
 * @param libctx the library context to read from
 * @returns 1 if there is a UPKI configuration, 0 if not
 */
int ossl_upki_has_config(OSSL_LIB_CTX *libctx);

/**
 * @brief Return the path the UPKI configuration of @p libctx came from.
 *
 * @param libctx the library context to read from
 * @returns a copy of the path, which the caller must free with
 *          OPENSSL_free(), or NULL if no path was configured (so libupki
 *          picked the location itself), if there is no configuration at
 *          all, or if the allocation failed
 */
char *ossl_upki_get1_config_path(OSSL_LIB_CTX *libctx);

#endif /* !defined(OPENSSL_NO_UPKI) */

/**
 * @brief Register the "upki_section" configuration module.
 *
 * A build without UPKI registers one that accepts the section and does
 * nothing with it, so that a configuration file written for a build that
 * has UPKI leaves the modules named after it loadable.
 */
void ossl_upki_add_conf_module(void);
#endif /* !defined(OSSL_INTERNAL_UPKI_H) */
