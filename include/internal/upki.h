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
#include <openssl/x509_vfy.h>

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

/* The default of the "retry" setting, in seconds */
#define OSSL_UPKI_DEFAULT_RETRY 300
/* The largest "retry" setting accepted, in seconds */
#define OSSL_UPKI_MAX_RETRY 31536000

/**
 * @brief Report the "retry" setting of @p libctx, in seconds.
 *
 * This is how long the UPKI library is left alone after it answered
 * that it has no revocation data to answer from.  Zero says that it is
 * not to be asked again at all.
 *
 * @param libctx the library context to read from
 * @returns the interval in seconds
 */
int ossl_upki_get_retry(OSSL_LIB_CTX *libctx);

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
 * @brief Report whether the UPKI configuration of @p libctx is broken.
 *
 * True when the UPKI library found a configuration file of its own and
 * refused it, which is a configuration to repair rather than an
 * installation that does not use UPKI.
 *
 * @param libctx the library context to read from
 * @returns 1 if the configuration could not be loaded, 0 if not
 */
int ossl_upki_config_failed(OSSL_LIB_CTX *libctx);

/**
 * @brief Ask the UPKI library about the revocation status of a chain.
 *
 * The chain is given end entity certificate first, and the answer is
 * about that certificate.  @p n must be at least 2, as the UPKI library
 * needs the issuer.
 *
 * The configuration of @p libctx is held for the duration of the call,
 * so that a concurrent reconfiguration cannot free it; this is why the
 * configuration itself is not handed out.
 *
 * The UPKI library is not called at all while a previous answer of
 * having no revocation data holds the probe off; see the "retry"
 * setting.  X509_UPKI_UNAVAILABLE is then given with a result code of
 * 0, as nothing was asked.
 *
 * @param libctx the library context whose UPKI configuration to use
 * @param ders the DER encoded certificates of the chain
 * @param lens the length of each certificate in @p ders
 * @param n the number of certificates
 * @param upki_code where to write the result the UPKI library gave, as
 *                  the numeric value of its enum upki_result, or NULL
 * @returns X509_UPKI_REVOKED if the certificate is revoked,
 *          X509_UPKI_NOT_REVOKED if the UPKI library holds that it is
 *          not, X509_UPKI_NOT_COVERED if the revocation data does not
 *          cover it, and X509_UPKI_UNAVAILABLE if the data could not be
 *          consulted, which includes a cache holding no revocation data
 *          at all, a chain the UPKI library will not parse and a result
 *          code this build does not know
 */
int ossl_upki_check_chain(OSSL_LIB_CTX *libctx, const unsigned char **ders,
    const size_t *lens, size_t n, int *upki_code);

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
